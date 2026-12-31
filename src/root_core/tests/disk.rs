//! The real directory.

use std::{
    fs::{self, Permissions},
    io,
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
    thread::sleep,
    time::{Duration, Instant},
};

use super::support::*;
use crate::root_core::{
    disk::{is_private, Disk, NewFile, PrivateDirectory, MOST_BYTES, ROOT},
    ids::{CollectionId, DeviceId, ItemId},
    keys::LocalKeySealer,
    store::{Problem, Store, SEALED_LOCAL_KEY, STORE},
    StoreError,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let name = format!("alohomora-store-{}", uuid::Uuid::new_v4());
        // The real path, because no symbolic link is accepted on the way.
        let path = fs::canonicalize(std::env::temp_dir()).unwrap().join(name);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }

    /// Once nobody has it open any more. A child that another test starts holds a copy of every lock until it
    /// runs its program, so for a moment this can be in use although it was closed.
    fn open(&self) -> Result<PrivateDirectory, StoreError> {
        let start = Instant::now();
        loop {
            match self.open_at_once() {
                Err(StoreError::InUse) if start.elapsed() < Duration::from_secs(5) => {
                    sleep(Duration::from_millis(5));
                }
                opened => return opened,
            }
        }
    }

    fn open_at_once(&self) -> Result<PrivateDirectory, StoreError> {
        PrivateDirectory::open(&self.0)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn walk(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        found.push(path.clone());
        if path.is_dir() {
            walk(&path, found);
        }
    }
}

/// A store with one emergency device, collection and item, closed.
fn small_store(dir: &TempDir) -> (DeviceId, CollectionId, ItemId) {
    let store = Store::create_with_cost(dir.open().unwrap(), &TestSealer, CHEAP).unwrap();
    let id = store.enrol_first_device(emergency(PASSPHRASE)).unwrap();
    let master = store.open_emergency(&id, &passphrase(PASSPHRASE)).unwrap();
    let place = store
        .create_collection(&collection("Default", &[]))
        .unwrap();
    let item = store
        .create_item(&master, &place, &metadata("one"), b"value")
        .unwrap();
    (id, place, item)
}

fn reopen(dir: &TempDir) -> Result<Store<PrivateDirectory>, StoreError> {
    let sealed = fs::read(dir.0.join(SEALED_LOCAL_KEY)).unwrap();
    let local_key = TestSealer.unseal(&sealed).unwrap();
    Store::open_with_cost(dir.open().unwrap(), local_key, CHEAP)
}

/// Whatever is planted in place of a file is skipped, nothing outside is read or changed, and
/// nothing hangs.
#[test]
fn links_and_other_things_in_place_of_files() {
    let plant = |what: &str, path: &Path, outside: &Path| match what {
        "symbolic link" => symlink(outside, path).unwrap(),
        "pipe" => rustix::fs::mknodat(
            rustix::fs::CWD,
            path,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap(),
        "directory" => fs::create_dir(path).unwrap(),
        "huge file" => {
            let file = fs::File::create(path).unwrap();
            file.set_len(MOST_BYTES + 1).unwrap();
        }
        what => panic!("{what}"),
    };
    for what in ["symbolic link", "pipe", "directory", "huge file"] {
        let (dir, elsewhere) = (TempDir::new(), TempDir::new());
        let (device, place, item) = small_store(&dir);
        // The link leads to the right contents, so only the link itself can be refused.
        let outside = elsewhere.0.join("file");
        let replace = |path: &str| {
            let path = dir.0.join(path);
            fs::rename(&path, &outside).unwrap();
            plant(what, &path, &outside);
        };

        replace(&item_path(&item));
        let before = fs::read(&outside).unwrap();
        let read = dir.open().unwrap().read("store/items", &item.to_string());
        assert_eq!(read.unwrap_err().kind(), io::ErrorKind::InvalidData);
        let store = reopen(&dir).unwrap();
        assert_eq!(store.problems().unwrap(), [Problem::UnreadableItem(item)]);
        let master = store
            .open_emergency(&device, &passphrase(PASSPHRASE))
            .unwrap();
        assert!(matches!(
            store.read_secret(&master, &item),
            Err(StoreError::Damaged(_))
        ));
        // Only a request to delete it removes it, and never what it leads to.
        assert_eq!(store.delete_item(&item).is_ok(), what != "directory");
        assert_eq!(fs::read(&outside).unwrap(), before);

        replace(&collection_path(&place));
        let problems = store.problems().unwrap();
        assert!(problems.contains(&Problem::UnreadableCollection(place)));
        drop(store);

        replace(&device_path(&device));
        let store = reopen(&dir).unwrap();
        assert!(store.devices().unwrap().is_empty());
        drop(store);

        replace(HOST_KEY);
        assert!(reopen(&dir).is_err());
    }
}

/// In place of a folder, a link is not followed either.
#[test]
fn links_in_place_of_folders() {
    let (dir, elsewhere) = (TempDir::new(), TempDir::new());
    small_store(&dir);
    let outside = elsewhere.0.join("folder");
    let replace = |path: &str| {
        let path = dir.0.join(path);
        fs::rename(&path, &outside).unwrap();
        symlink(&outside, &path).unwrap();
        path
    };
    let link = replace("store/items");
    let store = reopen(&dir).unwrap();
    assert!(store.items().unwrap().is_empty());
    assert_eq!(store.devices().unwrap().len(), 1);
    drop(store);
    fs::remove_file(&link).unwrap();
    fs::rename(&outside, &link).unwrap();

    replace("store/devices");
    assert!(reopen(&dir).is_err());
}

/// A link with the name of an unfinished file is replaced, and never written through.
#[test]
fn a_link_in_place_of_an_unfinished_file() {
    let (dir, elsewhere) = (TempDir::new(), TempDir::new());
    let (device, _, item) = small_store(&dir);
    let store = reopen(&dir).unwrap();
    let outside = elsewhere.0.join("file");
    fs::write(&outside, "untouched").unwrap();
    symlink(&outside, dir.0.join(format!("{}.new", item_path(&item)))).unwrap();
    let master = store
        .open_emergency(&device, &passphrase(PASSPHRASE))
        .unwrap();
    store
        .replace_secret(&master, &item, &metadata("one"), b"new")
        .unwrap();
    assert_eq!(*store.read_secret(&master, &item).unwrap(), b"new");
    assert_eq!(fs::read(&outside).unwrap(), b"untouched");
}

#[test]
fn exchanges_two_folders() {
    let dir = TempDir::new();
    let disk = dir.open().unwrap();
    for name in ["a", "b"] {
        disk.create_directory(ROOT, name).unwrap();
        disk.create(name, name)
            .unwrap()
            .write(name.as_bytes())
            .unwrap();
    }
    disk.exchange(ROOT, "a", "b").unwrap();
    assert_eq!(disk.read("a", "b").unwrap(), b"b");
    assert_eq!(disk.read("b", "a").unwrap(), b"a");
    let age = jiff::Timestamp::now().duration_since(disk.modified("b", "a").unwrap());
    assert!((-2..60).contains(&age.as_secs()), "{age}");
    assert!(disk.exchange(ROOT, "a", "missing").is_err());
    assert_eq!(disk.list(ROOT).unwrap().len(), 2);
}

/// Prints how long a large store takes. Run it with a directory on the disk in question as `TMPDIR`.
#[test]
#[ignore = "a measurement"]
fn time_a_large_store() {
    let dir = TempDir::new();
    let (device, place, _) = small_store(&dir);
    let mut store = reopen(&dir).unwrap();
    let time = |what: &str, start: std::time::Instant| println!("{what}: {:?}", start.elapsed());
    let master = store
        .open_emergency(&device, &passphrase(PASSPHRASE))
        .unwrap();
    let start = std::time::Instant::now();
    for number in 0..5000 {
        let label = metadata(&format!("item {number}"));
        store
            .create_item(&master, &place, &label, &[0; 200])
            .unwrap();
    }
    time("write 5000 items", start);
    let start = std::time::Instant::now();
    store.search(&metadata("item 7").attributes).unwrap();
    time("search", start);
    let start = std::time::Instant::now();
    store.rotate(&master, &keep(device, PASSPHRASE)).unwrap();
    time("rotate", start);
    drop(store);
    let start = std::time::Instant::now();
    reopen(&dir).unwrap();
    time("open", start);
}

#[test]
fn a_store_on_a_real_disk() {
    let dir = TempDir::new();
    let mut store = Store::create_with_cost(dir.open().unwrap(), &TestSealer, CHEAP).unwrap();
    let id = store.enrol_first_device(emergency(PASSPHRASE)).unwrap();
    let master = store.open_emergency(&id, &passphrase(PASSPHRASE)).unwrap();
    let place = store
        .create_collection(&collection("Default", &[]))
        .unwrap();
    let item = store
        .create_item(&master, &place, &metadata("one"), b"value")
        .unwrap();
    assert!(matches!(dir.open_at_once(), Err(StoreError::InUse)));
    store.rotate(&master, &keep(id, PASSPHRASE)).unwrap();
    drop(store);

    let mut found = vec![];
    walk(&dir.0, &mut found);
    let mut expected = vec![
        SEALED_LOCAL_KEY.to_owned(),
        STORE.to_owned(),
        format!("{STORE}/collections"),
        format!("{STORE}/devices"),
        format!("{STORE}/items"),
        format!("{STORE}/push_addresses"),
        HOST_KEY.to_owned(),
        MASTER_CHECK.to_owned(),
        MASTER_CHECK_COPY.to_owned(),
        collection_path(&place),
        device_path(&id),
        item_path(&item),
    ];
    expected.sort();
    let mut names: Vec<_> = found
        .into_iter()
        .map(|path| {
            let expected = if path.is_dir() { 0o700 } else { 0o600 };
            let mode = path.metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o7777, expected, "{path:?}");
            let path = path.strip_prefix(&dir.0).unwrap();
            path.to_str().unwrap().to_owned()
        })
        .collect();
    names.sort();
    assert_eq!(names, expected);

    let local_key = TestSealer
        .unseal(&fs::read(dir.0.join(SEALED_LOCAL_KEY)).unwrap())
        .unwrap();
    let store = Store::open_with_cost(dir.open().unwrap(), local_key, CHEAP).unwrap();
    let master = store.open_emergency(&id, &passphrase(PASSPHRASE)).unwrap();
    assert_eq!(*store.read_secret(&master, &item).unwrap(), b"value");
}

#[test]
fn only_the_users_own_private_directory_is_private() {
    let dir = TempDir::new();
    let stat = rustix::fs::stat(&dir.0).unwrap();
    assert!(is_private(&stat, stat.st_uid));
    assert!(!is_private(&stat, stat.st_uid + 1));
}

#[test]
fn an_unsafe_directory_is_refused() {
    let dir = TempDir::new();
    for mode in [0o750, 0o701, 0o1700] {
        fs::set_permissions(&dir.0, Permissions::from_mode(mode)).unwrap();
        assert!(matches!(dir.open(), Err(StoreError::UnsafeDirectory)));
    }
    fs::set_permissions(&dir.0, Permissions::from_mode(0o700)).unwrap();

    // A link in place of the directory, on the way to it, or in place of a file.
    let outer = TempDir::new();
    let link = outer.0.join("link");
    symlink(&dir.0, &link).unwrap();
    assert!(PrivateDirectory::open(&link).is_err());
    fs::create_dir(dir.0.join("inner")).unwrap();
    fs::set_permissions(dir.0.join("inner"), Permissions::from_mode(0o700)).unwrap();
    assert!(PrivateDirectory::open(&dir.0.join("inner")).is_ok());
    assert!(PrivateDirectory::open(&link.join("inner")).is_err());

    symlink(outer.0.join("elsewhere"), dir.0.join("file")).unwrap();
    let directory = dir.open().unwrap();
    assert!(directory.exists(ROOT, "file").unwrap());
    assert!(directory.read(ROOT, "file").is_err());
    assert!(directory.create(ROOT, "file").is_err());
    assert!(!outer.0.join("elsewhere").exists());
}
