//! Where the secret store lives on disk, and the move out of an older location.
//!
//! The daemon runs as root, so nobody else may be able to change any directory
//! on the way to the store: they could point root's reads and writes elsewhere.
//! Older installs kept the store in the user's home, which fails that rule.

use std::{
    fs::{self, DirBuilder, File, FileType, OpenOptions},
    io::{self, ErrorKind, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
};

use log::{info, warn};

use crate::{
    error::{Error, Result},
    secret_store::{
        redb::{ATTRIBUTES_DB, COLLECTIONS_DB},
        PASS_SUBDIR,
    },
    sudo_auth::effective_uid,
};

/// The migrated copy while it is incomplete; never read, removed on the next attempt.
const STAGING_DIR: &str = ".secret-service.migrating";
/// What the old store is renamed to once it has been migrated.
const RETIRED_DIR: &str = "secret-service.migrated";
const SECRET_EXTENSION: &str = ".gpg";
/// Longest file name on Linux filesystems.
const NAME_MAX: usize = 255;

/// An older password store directory to move into the current one, if configured.
pub fn migration_source() -> Option<PathBuf> {
    std::env::var_os("ALOHOMORA_MIGRATE_STORE_FROM").map(PathBuf::from)
}

/// Check that only root can change `directory`, and move an older store into it
/// if it has none yet. Until this succeeds the store must not be opened: it
/// would be created empty, and the older one never migrated.
pub fn prepare(directory: &Path, migrate_from: Option<&Path>) -> Result {
    prepare_within(Path::new("/"), directory, migrate_from)
}

/// `trusted_root` stands in for `/` in tests.
fn prepare_within(trusted_root: &Path, directory: &Path, migrate_from: Option<&Path>) -> Result {
    let store = directory.join(PASS_SUBDIR);
    verify_protected(trusted_root, &store)?;
    // Nobody else can write to the existing part of the path, so creating the rest is safe.
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)?;

    let Some(old_root) = migrate_from else {
        return Ok(());
    };
    let old_store = old_root.join(PASS_SUBDIR);
    if store.try_exists()? {
        // The user controls the old location, so it must neither replace anything nor stop us.
        if old_store.symlink_metadata().is_ok() {
            warn!(
                "Ignoring the older secret store {}: {} is in use",
                old_store.display(),
                store.display()
            );
        }
        return Ok(());
    }

    let Some((old_parent, old)) = open_old_store(old_root)? else {
        info!("No older secret store at {}", old_store.display());
        return Ok(());
    };
    migrate(&old, &old_store, directory)?;
    info!(
        "Migrated the secret store from {} to {}",
        old_store.display(),
        store.display()
    );

    // The new store is complete, so a leftover old one is only untidy.
    if let Err(err) = fs::rename(
        entry_path(&old_parent, PASS_SUBDIR),
        entry_path(&old_parent, RETIRED_DIR),
    ) {
        warn!(
            "Could not rename the unused {} to {RETIRED_DIR}: {err}",
            old_store.display()
        );
    }
    Ok(())
}

fn refused(path: &Path, reason: impl std::fmt::Display) -> Error {
    Error::InvalidState(format!("refusing to use {}: {reason}", path.display()))
}

/// Why someone other than this process's user could change the file, if they could.
fn exposure(meta: &fs::Metadata) -> Option<String> {
    let mode = meta.mode() & 0o7777;
    if meta.uid() != effective_uid() {
        Some(format!(
            "it is owned by uid {}, not {}",
            meta.uid(),
            effective_uid()
        ))
    } else if mode & 0o022 != 0 {
        Some(format!("it is group- or world-writable ({mode:o})"))
    } else {
        None
    }
}

/// Every existing component of `path` must be a real directory that only this
/// process's user (root) can change.
fn verify_protected(trusted_root: &Path, path: &Path) -> Result {
    let relative = path
        .strip_prefix(trusted_root)
        .ok()
        .filter(|relative| {
            relative
                .components()
                .all(|component| matches!(component, Component::Normal(_)))
        })
        .ok_or_else(|| refused(path, "it must be an absolute path without `..`"))?;

    let mut current = trusted_root.to_path_buf();
    let mut components = relative.components();
    loop {
        let meta = match fs::symlink_metadata(&current) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(refused(&current, err)),
        };
        if !meta.is_dir() {
            return Err(refused(&current, "it is not a real directory"));
        }
        if let Some(reason) = exposure(&meta) {
            return Err(refused(&current, reason));
        }
        match components.next() {
            Some(component) => current.push(component),
            None => return Ok(()),
        }
    }
}

/// Path of an entry of an open directory. The kernel resolves it from the
/// directory itself, so renaming or replacing its ancestors has no effect.
fn entry_path(dir: &File, name: impl AsRef<Path>) -> PathBuf {
    Path::new("/proc/self/fd")
        .join(dir.as_raw_fd().to_string())
        .join(name)
}

fn open_dir_at(dir: &File, name: impl AsRef<Path>) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(entry_path(dir, name))
}

/// Open the old password store directory and the secret store in it, without
/// following any symlink. `None` if either does not exist. A missing parent is
/// an error: it may just not be mounted.
fn open_old_store(old_root: &Path) -> Result<Option<(File, File)>> {
    let (parent, name) = old_root
        .strip_prefix("/")
        .ok()
        .and_then(|relative| Some((relative.parent()?, relative.file_name()?)))
        .ok_or_else(|| refused(old_root, "it must be an absolute path to a directory"))?;
    let parent_dir = parent
        .components()
        .try_fold(File::open("/")?, |dir, component| {
            open_dir_at(&dir, component)
        })
        .map_err(|err| refused(old_root, format!("cannot open its parent directory: {err}")))?;
    let open = || -> io::Result<_> {
        let root = open_dir_at(&parent_dir, name)?;
        let store = open_dir_at(&root, PASS_SUBDIR)?;
        Ok((root, store))
    };
    match open() {
        Ok(dirs) => Ok(Some(dirs)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(refused(&old_root.join(PASS_SUBDIR), err)),
    }
}

/// Copy the old store beside its final place, then rename it into place, so an
/// interrupted migration leaves no partial store behind.
///
/// Files that the store uses must be real files that only root could have
/// written, otherwise nothing is migrated. Anything else is left behind.
fn migrate(old: &File, old_path: &Path, directory: &Path) -> Result {
    require_protected(old, old_path)?;
    let staging = directory.join(STAGING_DIR);
    match fs::remove_dir_all(&staging) {
        Err(err) if err.kind() != ErrorKind::NotFound => return Err(err.into()),
        _ => {}
    }
    create_private_dir(&staging)?;

    for (name, file_type) in list(old)? {
        let path = old_path.join(&name);
        if name == COLLECTIONS_DB {
            copy_file(old, old_path, &name, &staging)?;
        } else if file_type.is_dir() && is_id(&name, NAME_MAX) {
            let collection = open_dir_at(old, &name).map_err(|err| refused(&path, err))?;
            copy_collection(&collection, &path, &staging.join(&name))?;
        } else {
            warn!("Not migrating {path:?}: not part of the secret store");
        }
    }

    File::open(&staging)?.sync_all()?;
    fs::rename(&staging, directory.join(PASS_SUBDIR))?;
    File::open(directory)?.sync_all()?;
    Ok(())
}

fn copy_collection(old: &File, old_path: &Path, target: &Path) -> Result {
    require_protected(old, old_path)?;
    create_private_dir(target)?;
    for (name, file_type) in list(old)? {
        let is_secret = file_type.is_file()
            && name
                .strip_suffix(SECRET_EXTENSION)
                .is_some_and(|id| is_id(id, NAME_MAX - SECRET_EXTENSION.len()));
        if name == ATTRIBUTES_DB || is_secret {
            copy_file(old, old_path, &name, target)?;
        } else {
            let path = old_path.join(&name);
            warn!("Not migrating {path:?}: not part of the secret store");
        }
    }
    let target = File::open(target)?;
    target.set_modified(old.metadata()?.modified()?)?;
    target.sync_all()?;
    Ok(())
}

fn copy_file(old_dir: &File, old_dir_path: &Path, name: &str, target_dir: &Path) -> Result {
    let old_path = old_dir_path.join(name);
    let old = OpenOptions::new()
        .read(true)
        // O_NONBLOCK: opening a FIFO must not wait for a writer.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(entry_path(old_dir, name))
        .map_err(|err| refused(&old_path, err))?;
    let meta = old.metadata()?;
    if !meta.is_file() {
        return Err(refused(&old_path, "it is not a regular file"));
    }
    require_protected(&old, &old_path)?;
    // An open database is locked by the process using it, and a copy could be torn.
    if unsafe { libc::flock(old.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
        return Err(refused(&old_path, io::Error::last_os_error()));
    }

    let mut contents = Vec::new();
    (&old).read_to_end(&mut contents)?;
    let target_path = target_dir.join(name);
    let mut target = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&target_path)?;
    target.write_all(&contents)?;
    target.set_modified(meta.modified()?)?;
    target.sync_all()?;
    if fs::read(&target_path)? != contents {
        return Err(refused(&target_path, "it differs from the original"));
    }
    Ok(())
}

fn require_protected(file: &File, path: &Path) -> Result {
    match exposure(&file.metadata()?) {
        Some(reason) => Err(refused(path, reason)),
        None => Ok(()),
    }
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)
}

/// Names that are not UTF-8 come back altered; those are never valid store names.
fn list(dir: &File) -> io::Result<Vec<(String, FileType)>> {
    fs::read_dir(entry_path(dir, ""))?
        .map(|entry| {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            Ok((name, entry.file_type()?))
        })
        .collect()
}

/// Ids are file names and D-Bus object path elements.
fn is_id(name: &str, max_len: usize) -> bool {
    (1..=max_len).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use std::{
        fs::Permissions,
        os::unix::{
            fs::{symlink, PermissionsExt},
            net::UnixListener,
        },
        time::{Duration, SystemTime},
    };

    const PASSWORD_STORE: &str = "var/lib/alohomora-service/password-store";

    /// A stand-in for the host's `/`, with a user's home holding an old store.
    struct Host {
        root: TempDir,
    }

    impl Host {
        fn new() -> Self {
            let host = Host {
                root: TempDir::new(),
            };
            chmod(host.root.path(), 0o755);
            host.mkdir("var/lib/alohomora-service");
            host.mkdir("home/user/.password-store/secret-service/login_a1");
            host.write("collections.redb", "collections");
            host.write("login_a1/attributes.redb", "attributes");
            host.write("login_a1/chrome_x_1.gpg", "ciphertext");
            host
        }

        fn at(&self, path: &str) -> PathBuf {
            self.root.path().join(path)
        }

        fn old(&self, path: &str) -> PathBuf {
            self.at("home/user/.password-store/secret-service")
                .join(path)
        }

        fn new_store(&self, path: &str) -> PathBuf {
            self.at(PASSWORD_STORE).join("secret-service").join(path)
        }

        fn retired(&self) -> PathBuf {
            self.at("home/user/.password-store/secret-service.migrated")
        }

        fn mkdir(&self, path: &str) {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(self.at(path))
                .unwrap();
        }

        fn write(&self, path: &str, contents: &str) {
            fs::write(self.old(path), contents).unwrap();
            chmod(&self.old(path), 0o600);
        }

        fn prepare(&self) -> Result {
            prepare_within(
                self.root.path(),
                &self.at(PASSWORD_STORE),
                Some(&self.at("home/user/.password-store")),
            )
        }

        /// The error, after checking that neither the old nor the new store changed.
        fn refusal(&self) -> String {
            let error = self.prepare().unwrap_err().to_string();
            assert!(!self.new_store("").exists(), "a store appeared: {error}");
            assert!(!self.retired().exists(), "the old store was retired");
            assert!(self.old("").exists());
            error
        }
    }

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }

    fn read(path: PathBuf) -> String {
        fs::read_to_string(path).unwrap()
    }

    fn names(dir: PathBuf) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn migrates_once_and_keeps_the_old_store_as_a_backup() {
        let host = Host::new();
        let modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let secret = "login_a1/chrome_x_1.gpg";
        File::open(host.old(secret))
            .unwrap()
            .set_modified(modified)
            .unwrap();
        // the source may be less strict than what we create
        chmod(&host.old("login_a1"), 0o755);
        chmod(&host.old("collections.redb"), 0o644);

        host.prepare().unwrap();

        assert_eq!(read(host.new_store("collections.redb")), "collections");
        assert_eq!(
            read(host.new_store("login_a1/attributes.redb")),
            "attributes"
        );
        assert_eq!(read(host.new_store(secret)), "ciphertext");
        let meta = fs::metadata(host.new_store(secret)).unwrap();
        assert_eq!(meta.modified().unwrap(), modified);
        for dir in ["", "login_a1"] {
            assert_eq!(mode(&host.new_store(dir)), 0o700);
        }
        for file in ["collections.redb", "login_a1/attributes.redb", secret] {
            assert_eq!(mode(&host.new_store(file)), 0o600);
        }
        assert_eq!(names(host.at(PASSWORD_STORE)), ["secret-service"]);
        assert!(!host.old("").exists());
        assert_eq!(read(host.retired().join(secret)), "ciphertext");

        fs::write(host.new_store(secret), "newer").unwrap();
        host.prepare().unwrap();
        assert_eq!(read(host.new_store(secret)), "newer");
    }

    #[test]
    fn an_existing_store_is_never_replaced_or_blocked_by_the_old_location() {
        let host = Host::new();
        host.mkdir(&format!("{PASSWORD_STORE}/secret-service/login_a1"));
        fs::write(host.new_store("login_a1/chrome_x_1.gpg"), "current").unwrap();
        host.prepare().unwrap();
        assert_eq!(read(host.new_store("login_a1/chrome_x_1.gpg")), "current");
        assert_eq!(names(host.new_store("")), ["login_a1"]);
        assert!(host.old("collections.redb").exists());

        fs::remove_dir_all(host.at("home/user/.password-store")).unwrap();
        symlink("/etc", host.at("home/user/.password-store")).unwrap();
        host.prepare().unwrap();
    }

    #[test]
    fn a_partial_copy_is_discarded() {
        let host = Host::new();
        host.mkdir(&format!("{PASSWORD_STORE}/{STAGING_DIR}/stale"));
        host.prepare().unwrap();
        assert_eq!(names(host.new_store("")), ["collections.redb", "login_a1"]);
        assert_eq!(names(host.at(PASSWORD_STORE)), ["secret-service"]);
    }

    #[test]
    fn a_host_without_an_old_store_starts_empty() {
        let host = Host::new();
        fs::remove_dir_all(host.old("")).unwrap();
        host.prepare().unwrap();
        fs::remove_dir_all(host.at("home/user/.password-store")).unwrap();
        host.prepare().unwrap();
        assert!(names(host.at(PASSWORD_STORE)).is_empty());
        assert_eq!(mode(&host.at(PASSWORD_STORE)), 0o700);

        // an unmounted home must not look like a host without an old store
        fs::remove_dir_all(host.at("home/user")).unwrap();
        let error = host.prepare().unwrap_err().to_string();
        assert!(error.contains("parent directory"), "{error}");
    }

    #[test]
    fn symlinked_old_locations_are_refused() {
        let host = Host::new();
        for path in [
            "home/user/.password-store/secret-service",
            "home/user/.password-store",
            "home/user",
        ] {
            let moved = host.at("moved");
            fs::rename(host.at(path), &moved).unwrap();
            symlink(&moved, host.at(path)).unwrap();
            host.refusal();
            fs::remove_file(host.at(path)).unwrap();
            fs::rename(&moved, host.at(path)).unwrap();
        }
        host.prepare().unwrap();
    }

    #[test]
    fn files_the_store_uses_must_be_regular_files_only_root_could_write() {
        for file in ["collections.redb", "login_a1/attributes.redb"] {
            let host = Host::new();
            let outside = host.at("outside");
            fs::write(&outside, "outside").unwrap();
            fs::remove_file(host.old(file)).unwrap();
            symlink(&outside, host.old(file)).unwrap();
            assert!(host.refusal().contains(file));

            fs::remove_file(host.old(file)).unwrap();
            let fifo = std::ffi::CString::new(host.old(file).to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
            assert!(host.refusal().contains("not a regular file"));

            fs::remove_file(host.old(file)).unwrap();
            fs::create_dir(host.old(file)).unwrap();
            assert!(host.refusal().contains("not a regular file"));
        }
        for path in ["", "login_a1", "login_a1/chrome_x_1.gpg"] {
            let host = Host::new();
            chmod(&host.old(path), 0o777);
            assert!(host.refusal().contains("world-writable"), "{path:?}");
        }
    }

    #[test]
    fn a_store_still_in_use_is_not_copied() {
        let host = Host::new();
        let database = redb::Database::create(host.old("login_a1/other.redb")).unwrap();
        fs::rename(
            host.old("login_a1/other.redb"),
            host.old("login_a1/attributes.redb"),
        )
        .unwrap();
        host.refusal();
        drop(database);
        host.prepare().unwrap();
    }

    #[test]
    fn entries_that_are_not_part_of_a_store_are_left_behind() {
        let host = Host::new();
        let outside = host.at("outside");
        host.mkdir("outside");
        fs::write(outside.join("attributes.redb"), "outside").unwrap();
        symlink(&outside, host.old("linked")).unwrap();
        symlink(outside.join("x"), host.old("login_a1/linked.gpg")).unwrap();
        for dir in ["with space", ".hidden", "dot.dot", "caf\u{e9}"] {
            fs::create_dir(host.old(dir)).unwrap();
        }
        host.write("note.txt", "x");
        for file in [
            "login_a1/.gpg",
            "login_a1/a b.gpg",
            "login_a1/..gpg",
            "login_a1/plain",
        ] {
            host.write(file, "x");
        }
        fs::create_dir(host.old("login_a1/nested")).unwrap();
        let _socket = UnixListener::bind(host.old("login_a1/socket.gpg")).unwrap();

        host.prepare().unwrap();

        assert_eq!(names(host.new_store("")), ["collections.redb", "login_a1"]);
        assert_eq!(
            names(host.new_store("login_a1")),
            ["attributes.redb", "chrome_x_1.gpg"]
        );
        assert!(host.retired().join("login_a1/a b.gpg").exists());
    }

    #[test]
    fn the_new_location_must_be_protected() {
        for path in ["", "var", "var/lib/alohomora-service"] {
            let host = Host::new();
            chmod(&host.at(path), 0o775);
            assert!(host.refusal().contains("group- or world-writable"));
            chmod(&host.at(path), 0o755);
            host.prepare().unwrap();
            chmod(&host.at(path), 0o757);
            assert!(host.prepare().is_err());
        }

        for path in ["var/lib", "var/lib/alohomora-service"] {
            let host = Host::new();
            let moved = host.at("moved");
            fs::rename(host.at(path), &moved).unwrap();
            symlink(&moved, host.at(path)).unwrap();
            assert!(host.refusal().contains("not a real directory"));
            assert!(!moved.join("password-store").exists());
        }

        let host = Host::new();
        host.mkdir(PASSWORD_STORE);
        symlink(
            host.at("home"),
            host.at(PASSWORD_STORE).join("secret-service"),
        )
        .unwrap();
        assert!(host.prepare().is_err());
    }

    #[test]
    fn the_owner_and_the_whole_path_are_checked() {
        // `/proc/1` belongs to root and this file to whoever runs the tests.
        let is_root = effective_uid() == 0;
        assert_eq!(
            exposure(&fs::metadata("/proc/1").unwrap()).is_none(),
            is_root
        );
        // The real check starts at `/`: the temp directory is world-writable.
        let host = Host::new();
        assert!(prepare(&host.at(PASSWORD_STORE), None).is_err());
        assert!(!host.at(PASSWORD_STORE).exists());
        for path in ["relative/store", "/var/../tmp/store"] {
            let error = prepare(Path::new(path), None).unwrap_err().to_string();
            assert!(error.contains("absolute path"), "{error}");
        }
    }
}
