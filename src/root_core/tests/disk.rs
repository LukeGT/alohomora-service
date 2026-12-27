//! The real directory.

use std::{
    fs::{self, Permissions},
    os::unix::fs::{symlink, PermissionsExt},
    path::PathBuf,
};

use super::support::*;
use crate::root_core::{
    disk::{is_private, Disk, PrivateDirectory},
    keys::LocalKeySealer,
    store::{Store, SEALED_LOCAL_KEY, STORE},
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

    fn open(&self) -> Result<PrivateDirectory, StoreError> {
        PrivateDirectory::open(&self.0)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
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
    assert!(matches!(dir.open(), Err(StoreError::InUse)));
    store.rotate(&master, &keep(id, PASSPHRASE)).unwrap();
    drop(store);

    let mut names: Vec<_> = fs::read_dir(&dir.0)
        .unwrap()
        .map(|entry| entry.unwrap())
        .inspect(|entry| {
            assert_eq!(
                entry.metadata().unwrap().permissions().mode() & 0o777,
                0o600
            )
        })
        .map(|entry| entry.file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, [SEALED_LOCAL_KEY, STORE]);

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

    symlink(outer.0.join("elsewhere"), dir.0.join(STORE)).unwrap();
    let directory = dir.open().unwrap();
    assert!(directory.exists(STORE).unwrap());
    assert!(directory.open(STORE).is_err());
    assert!(directory.create(STORE).is_err());
    assert!(!outer.0.join("elsewhere").exists());
}
