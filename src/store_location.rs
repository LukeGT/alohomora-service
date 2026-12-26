//! Where the secret store lives on disk, and the move out of an older location.
//!
//! The daemon runs as root, so nobody else may be able to change any directory
//! on the way to the store: they could point root's reads and writes elsewhere.
//! Older installs kept the store in the user's home, which fails that rule.
//!
//! A store is only ever created by `initialize`, during first-time setup. The
//! daemon never starts with an empty one by itself: a client that finds its
//! secret gone creates a new one, and what the old one encrypted is lost.

use std::{
    fmt,
    fs::{self, DirBuilder, File, FileType, Metadata, OpenOptions},
    io::{self, ErrorKind, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
    time::SystemTime,
};

use log::{info, warn};
use redb::{backends::InMemoryBackend, Database, StorageBackend};

use crate::{
    error::{Error, IntoResult, Result},
    secret_store::{
        redb::{ATTRIBUTES_DB, COLLECTIONS_DB},
        CollectionId, SecretId, PASS_SUBDIR,
    },
    sudo_auth::effective_uid,
};

/// A store while it is being created; never read, removed on the next attempt.
const STAGING_DIR: &str = ".secret-service.new";
const SECRET_EXTENSION: &str = ".gpg";
/// How a redb file starts. redb silently overwrites any other file with a new, empty database.
const REDB_MAGIC: &[u8] = b"redb\x1A\x0A\xA9\x0D\x0A";

/// An older password store directory to copy into the current one, if configured.
pub fn migration_source() -> Option<PathBuf> {
    std::env::var_os("ALOHOMORA_MIGRATE_STORE_FROM").map(PathBuf::from)
}

/// Make sure there is a store in `directory` that only root can change, copying
/// the older one if there is none yet. The store must not be opened otherwise.
pub fn prepare(directory: &Path, migrate_from: Option<&Path>) -> Result {
    Protection::system().prepare(directory, migrate_from)
}

/// Create an empty store unless there is one. Only for first-time setup.
pub fn initialize(directory: &Path) -> Result {
    Protection::system().initialize(directory)
}

/// Find out whether `prepare` would succeed, without changing anything.
pub fn check_migration(directory: &Path, old_root: &Path) -> Result<MigrationCheck> {
    Protection::system().check_migration(directory, old_root)
}

#[derive(Debug, PartialEq, Eq)]
pub enum MigrationCheck {
    AlreadyInPlace,
    Ready { collections: usize, secrets: usize },
}

impl fmt::Display for MigrationCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyInPlace => f.write_str("The store is already in place"),
            Self::Ready {
                collections,
                secrets,
            } => write!(
                f,
                "The store can be migrated: {collections} collection(s), {secrets} secret(s)"
            ),
        }
    }
}

/// What to do about databases that a running service may be writing to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum InUse {
    Refuse,
    /// Contents read while in use may be inconsistent, so do not judge them.
    SkipDatabaseCheck,
}

/// Who may own the store and the directories leading to it.
struct Protection<'a> {
    /// Directories above this one are not checked.
    root: &'a Path,
    owner: u32,
}

impl Protection<'static> {
    fn system() -> Self {
        Self {
            root: Path::new("/"),
            owner: effective_uid(),
        }
    }
}

impl Protection<'_> {
    fn prepare(&self, directory: &Path, migrate_from: Option<&Path>) -> Result {
        let store = directory.join(PASS_SUBDIR);
        if self.find_store(&store)? {
            return Ok(());
        }
        let old_root = migrate_from.ok_or_else(|| {
            refused(
                &store,
                "there is no store. Restore it from a backup, set ALOHOMORA_MIGRATE_STORE_FROM to \
                 the password store directory that contains it, or run alohomora-setup on a new host",
            )
        })?;
        let old = self.read_old_store(old_root, InUse::Refuse)?;
        self.create_store(directory, &old)?;
        info!(
            "Copied {} collection(s) and {} secret(s) from {} to {}. The old store is no longer used",
            old.collections.len(),
            old.secret_count(),
            old_root.join(PASS_SUBDIR).display(),
            store.display()
        );
        Ok(())
    }

    fn initialize(&self, directory: &Path) -> Result {
        if self.find_store(&directory.join(PASS_SUBDIR))? {
            return Ok(());
        }
        let backend = MemoryDatabase::default();
        drop(open_database(backend.clone())?);
        let empty = StoreContents {
            collections_db: StoredFile {
                name: COLLECTIONS_DB.into(),
                contents: backend.contents()?,
                modified: SystemTime::now(),
            },
            collections: vec![],
        };
        self.create_store(directory, &empty)
    }

    fn check_migration(&self, directory: &Path, old_root: &Path) -> Result<MigrationCheck> {
        if self.find_store(&directory.join(PASS_SUBDIR))? {
            return Ok(MigrationCheck::AlreadyInPlace);
        }
        let old = self.read_old_store(old_root, InUse::SkipDatabaseCheck)?;
        Ok(MigrationCheck::Ready {
            collections: old.collections.len(),
            secrets: old.secret_count(),
        })
    }

    /// Whether there is a store, after checking the path to it. A directory
    /// without the database would be opened as an empty store, so it is refused.
    fn find_store(&self, store: &Path) -> Result<bool> {
        self.verify_path(store)?;
        if !store.try_exists()? {
            return Ok(false);
        }
        let database = store.join(COLLECTIONS_DB);
        let mut start = Vec::new();
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&database)
            .and_then(|file| file.take(REDB_MAGIC.len() as u64).read_to_end(&mut start))
            .map_err(|err| refused(&database, err))?;
        if start == REDB_MAGIC {
            Ok(true)
        } else {
            Err(refused(&database, "it is not a database"))
        }
    }

    /// Every existing component of `path` must be a real directory that only
    /// the owner (root) can change.
    fn verify_path(&self, path: &Path) -> Result {
        let relative = path
            .strip_prefix(self.root)
            .ok()
            .filter(|relative| {
                relative
                    .components()
                    .all(|component| matches!(component, Component::Normal(_)))
            })
            .ok_or_else(|| refused(path, "it must be an absolute path without `..`"))?;

        let mut current = self.root.to_path_buf();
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
            if let Some(reason) = self.exposure(&meta) {
                return Err(refused(&current, reason));
            }
            match components.next() {
                Some(component) => current.push(component),
                None => return Ok(()),
            }
        }
    }

    /// Why someone other than the owner could change the file, if they could.
    fn exposure(&self, meta: &Metadata) -> Option<String> {
        let mode = meta.mode() & 0o7777;
        if meta.uid() != self.owner {
            Some(format!(
                "it is owned by uid {}, not {}",
                meta.uid(),
                self.owner
            ))
        } else if mode & 0o022 != 0 {
            Some(format!("it is group- or world-writable ({mode:o})"))
        } else {
            None
        }
    }

    /// Write a store beside its final place, then rename it into place, so an
    /// interruption leaves no partial store behind.
    fn create_store(&self, directory: &Path, contents: &StoreContents) -> Result {
        self.verify_path(directory)?;
        // Nobody else can write to the existing part of the path, so creating the rest is safe.
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)?;
        let staging = directory.join(STAGING_DIR);
        match fs::remove_dir_all(&staging) {
            Err(err) if err.kind() != ErrorKind::NotFound => return Err(err.into()),
            _ => {}
        }

        create_private_dir(&staging)?;
        contents.collections_db.write_to(&staging)?;
        for collection in &contents.collections {
            let dir = staging.join(collection.id.as_str());
            create_private_dir(&dir)?;
            for file in &collection.files {
                file.write_to(&dir)?;
            }
            let dir = File::open(dir)?;
            dir.set_modified(collection.modified)?;
            dir.sync_all()?;
        }
        File::open(&staging)?.sync_all()?;
        fs::rename(&staging, directory.join(PASS_SUBDIR))?;
        File::open(directory)?.sync_all()?;
        Ok(())
    }

    fn read_old_store(&self, old_root: &Path, in_use: InUse) -> Result<StoreContents> {
        let path = old_root.join(PASS_SUBDIR);
        let store = open_old_store(old_root).map_err(|err| refused(&path, err))?;
        self.read_store(&store, &path, in_use)
            .map_err(|err| match err {
                Error::InvalidState(reason) => {
                    Error::InvalidState(format!("cannot migrate the old secret store: {reason}"))
                }
                err => err,
            })
    }

    /// Read a store that others may have tampered with. Files that the store
    /// uses must be real files that only the owner could have written, otherwise
    /// the whole store is refused. Anything else is left out.
    fn read_store(&self, store: &File, path: &Path, in_use: InUse) -> Result<StoreContents> {
        self.require_protected(store, path)?;
        let mut collections = vec![];
        for (name, file_type) in list(store)? {
            if name == COLLECTIONS_DB {
                continue;
            }
            let path = path.join(&name);
            match CollectionId::parse(&name) {
                Ok(id) if file_type.is_dir() => {
                    let dir = open_dir_at(store, &name).map_err(|err| refused(&path, err))?;
                    collections.push(self.read_collection(id, &dir, &path, in_use)?);
                }
                _ => warn!("Leaving out {path:?}: not part of the secret store"),
            }
        }
        // The service always creates a default collection.
        if collections.is_empty() {
            return Err(refused(path, "it has no collections"));
        }
        Ok(StoreContents {
            collections_db: self.read_file(store, path, COLLECTIONS_DB, in_use)?,
            collections,
        })
    }

    fn read_collection(
        &self,
        id: CollectionId,
        dir: &File,
        path: &Path,
        in_use: InUse,
    ) -> Result<CollectionContents> {
        self.require_protected(dir, path)?;
        let mut files = vec![self.read_file(dir, path, ATTRIBUTES_DB, in_use)?];
        for (name, file_type) in list(dir)? {
            if name == ATTRIBUTES_DB {
                continue;
            }
            let is_secret = file_type.is_file()
                && name
                    .strip_suffix(SECRET_EXTENSION)
                    .is_some_and(|id| SecretId::parse(id).is_ok());
            if is_secret {
                files.push(self.read_file(dir, path, &name, in_use)?);
            } else {
                let path = path.join(&name);
                warn!("Leaving out {path:?}: not part of the secret store");
            }
        }
        Ok(CollectionContents {
            id,
            modified: dir.metadata()?.modified()?,
            files,
        })
    }

    fn read_file(
        &self,
        dir: &File,
        dir_path: &Path,
        name: &str,
        in_use: InUse,
    ) -> Result<StoredFile> {
        let path = dir_path.join(name);
        let mut file = OpenOptions::new()
            .read(true)
            // O_NONBLOCK: opening a FIFO must not wait for a writer.
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(entry_path(dir, name))
            .map_err(|err| refused(&path, err))?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(refused(&path, "it is not a regular file"));
        }
        self.require_protected(&file, &path)?;

        // redb locks a database for as long as it is open.
        let locked = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0;
        if !locked && in_use == InUse::Refuse {
            return Err(refused(&path, io::Error::last_os_error()));
        }
        let mut contents = Vec::new();
        file.read_to_end(&mut contents)?;
        let stored = StoredFile {
            name: name.into(),
            contents,
            modified: meta.modified()?,
        };
        if [COLLECTIONS_DB, ATTRIBUTES_DB].contains(&name) && locked {
            stored
                .verify_database()
                .map_err(|err| refused(&path, format!("it is not a usable database: {err}")))?;
        }
        Ok(stored)
    }

    fn require_protected(&self, file: &File, path: &Path) -> Result {
        match self.exposure(&file.metadata()?) {
            Some(reason) => Err(refused(
                path,
                format!(
                    "{reason}. If you trust its contents, run: \
                     sudo chown -RPh root:root '{0}' && sudo chmod -R go-w '{0}'",
                    path.display()
                ),
            )),
            None => Ok(()),
        }
    }
}

struct StoreContents {
    collections_db: StoredFile,
    collections: Vec<CollectionContents>,
}

impl StoreContents {
    fn secret_count(&self) -> usize {
        self.collections
            .iter()
            .flat_map(|collection| &collection.files)
            .filter(|file| file.name != ATTRIBUTES_DB)
            .count()
    }
}

struct CollectionContents {
    id: CollectionId,
    modified: SystemTime,
    files: Vec<StoredFile>,
}

struct StoredFile {
    name: String,
    contents: Vec<u8>,
    modified: SystemTime,
}

impl StoredFile {
    /// Open a copy, since opening a database can repair and thus change it.
    fn verify_database(&self) -> Result {
        if !self.contents.starts_with(REDB_MAGIC) {
            return Err(Error::InvalidState("it is not a redb file".into()));
        }
        let backend = MemoryDatabase::default();
        backend.set_len(self.contents.len() as u64)?;
        backend.write(0, &self.contents)?;
        let tx = open_database(backend)?.begin_read().into_result()?;
        tx.list_tables().into_result()?;
        Ok(())
    }

    fn write_to(&self, dir: &Path) -> Result {
        let path = dir.join(&self.name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        file.write_all(&self.contents)?;
        file.set_modified(self.modified)?;
        file.sync_all()?;
        if fs::read(&path)? != self.contents {
            return Err(refused(&path, "it differs from what was written"));
        }
        Ok(())
    }
}

/// An in-memory redb file whose contents stay readable after closing it.
#[derive(Clone, Debug, Default)]
struct MemoryDatabase(std::sync::Arc<InMemoryBackend>);

impl MemoryDatabase {
    fn contents(&self) -> io::Result<Vec<u8>> {
        self.read(0, self.len()? as usize)
    }
}

impl StorageBackend for MemoryDatabase {
    fn len(&self) -> io::Result<u64> {
        self.0.len()
    }
    fn read(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        StorageBackend::read(&*self.0, offset, len)
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        self.0.set_len(len)
    }
    fn sync_data(&self, eventual: bool) -> io::Result<()> {
        self.0.sync_data(eventual)
    }
    fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        StorageBackend::write(&*self.0, offset, data)
    }
}

fn open_database(backend: MemoryDatabase) -> Result<Database> {
    redb::Builder::new()
        .create_with_backend(backend)
        .into_result()
}

fn refused(path: &Path, reason: impl fmt::Display) -> Error {
    Error::InvalidState(format!("refusing to use {}: {reason}", path.display()))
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

/// Open the secret store in an old password store directory, without following
/// any symlink.
fn open_old_store(old_root: &Path) -> io::Result<File> {
    old_root
        .strip_prefix("/")
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "not an absolute path"))?
        .join(PASS_SUBDIR)
        .components()
        .try_fold(File::open("/")?, |dir, component| {
            open_dir_at(&dir, component)
        })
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
        time::Duration,
    };

    const PASSWORD_STORE: &str = "var/lib/alohomora-service/password-store";
    const OLD_PASSWORD_STORE: &str = "home/user/.password-store";
    const SECRET: &str = "login_a1/chrome_x_1.gpg";
    const READY: MigrationCheck = MigrationCheck::Ready {
        collections: 1,
        secrets: 1,
    };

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
            host.mkdir(&format!("{OLD_PASSWORD_STORE}/secret-service/login_a1"));
            for file in [COLLECTIONS_DB, "login_a1/attributes.redb"] {
                drop(Database::create(host.old(file)).unwrap());
                chmod(&host.old(file), 0o600);
            }
            host.write(SECRET, "ciphertext");
            host
        }

        fn at(&self, path: &str) -> PathBuf {
            self.root.path().join(path)
        }

        fn old(&self, path: &str) -> PathBuf {
            self.at(OLD_PASSWORD_STORE)
                .join("secret-service")
                .join(path)
        }

        fn new_store(&self, path: &str) -> PathBuf {
            self.at(PASSWORD_STORE).join("secret-service").join(path)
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

        fn protection(&self) -> Protection<'_> {
            Protection {
                root: self.root.path(),
                owner: effective_uid(),
            }
        }

        fn prepare(&self) -> Result {
            self.protection()
                .prepare(&self.at(PASSWORD_STORE), Some(&self.at(OLD_PASSWORD_STORE)))
        }

        fn check(&self) -> Result<MigrationCheck> {
            self.protection()
                .check_migration(&self.at(PASSWORD_STORE), &self.at(OLD_PASSWORD_STORE))
        }

        /// The error, after checking that the preflight reports the same one and
        /// that no store appeared.
        fn refusal(&self) -> String {
            let error = self.prepare().unwrap_err().to_string();
            assert_eq!(self.check().unwrap_err().to_string(), error);
            assert!(!self.new_store("").exists(), "a store appeared: {error}");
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
    fn migrates_once_and_leaves_the_old_store_unchanged() {
        let host = Host::new();
        let modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        File::open(host.old(SECRET))
            .unwrap()
            .set_modified(modified)
            .unwrap();
        // the source may be less strict than what we create
        chmod(&host.old("login_a1"), 0o755);
        chmod(&host.old(COLLECTIONS_DB), 0o644);
        let files = [COLLECTIONS_DB, "login_a1/attributes.redb", SECRET];
        let before = files.map(|file| fs::read(host.old(file)).unwrap());

        assert_eq!(host.check().unwrap(), READY);
        assert!(!host.at(PASSWORD_STORE).exists(), "the check wrote");
        host.prepare().unwrap();

        for (file, before) in files.iter().zip(&before) {
            assert_eq!(&fs::read(host.new_store(file)).unwrap(), before);
            assert_eq!(&fs::read(host.old(file)).unwrap(), before);
            assert_eq!(mode(&host.new_store(file)), 0o600);
        }
        for dir in ["", "login_a1"] {
            assert_eq!(mode(&host.new_store(dir)), 0o700);
        }
        let meta = fs::metadata(host.new_store(SECRET)).unwrap();
        assert_eq!(meta.modified().unwrap(), modified);
        assert_eq!(names(host.at(PASSWORD_STORE)), ["secret-service"]);
        assert_eq!(names(host.at(OLD_PASSWORD_STORE)), ["secret-service"]);

        // from now on the old location neither replaces nor blocks the store
        fs::write(host.new_store(SECRET), "newer").unwrap();
        host.prepare().unwrap();
        fs::remove_dir_all(host.at(OLD_PASSWORD_STORE)).unwrap();
        symlink("/etc", host.at(OLD_PASSWORD_STORE)).unwrap();
        host.prepare().unwrap();
        assert_eq!(host.check().unwrap(), MigrationCheck::AlreadyInPlace);
        assert_eq!(read(host.new_store(SECRET)), "newer");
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
    fn a_missing_store_is_never_replaced_by_an_empty_one() {
        let host = Host::new();
        let error = host
            .protection()
            .prepare(&host.at(PASSWORD_STORE), None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("there is no store"), "{error}");
        for path in [
            "home/user/.password-store/secret-service",
            OLD_PASSWORD_STORE,
            "home/user",
        ] {
            let hidden = host.at("hidden");
            fs::rename(host.at(path), &hidden).unwrap();
            assert!(host.refusal().contains("No such file"));
            fs::rename(&hidden, host.at(path)).unwrap();
        }
    }

    #[test]
    fn incomplete_old_stores_are_refused() {
        let host = Host::new();
        fs::remove_dir_all(host.old("login_a1")).unwrap();
        assert!(host.refusal().contains("no collections"));
        fs::remove_file(host.old(COLLECTIONS_DB)).unwrap();
        assert!(host.refusal().contains("no collections"));

        for file in [COLLECTIONS_DB, "login_a1/attributes.redb"] {
            for contents in [None, Some(""), Some("not a database"), Some("redb\x1A\n")] {
                let host = Host::new();
                match contents {
                    None => fs::remove_file(host.old(file)).unwrap(),
                    Some(contents) => host.write(file, contents),
                }
                assert!(host.refusal().contains(file), "{file} {contents:?}");
            }
        }
    }

    #[test]
    fn an_incomplete_new_store_is_refused() {
        for contents in [None, Some(""), Some("not a database")] {
            let host = Host::new();
            host.mkdir(&format!("{PASSWORD_STORE}/secret-service"));
            if let Some(contents) = contents {
                fs::write(host.new_store(COLLECTIONS_DB), contents).unwrap();
            }
            assert!(host.prepare().is_err());
            assert!(host.check().is_err());
        }
    }

    #[tokio::test]
    async fn setup_creates_an_empty_store_that_opens() {
        use crate::{
            pass::PasswordStore,
            secret_store::{redb::RedbSecretStore, SecretStore},
        };
        let host = Host::new();
        let directory = host.at(PASSWORD_STORE);
        host.protection().initialize(&directory).unwrap();
        host.protection().prepare(&directory, None).unwrap();
        assert_eq!(names(host.new_store("")), ["collections.redb"]);

        let pass = Box::leak(Box::new(
            PasswordStore::from_env(Some(directory.clone()), "x".into()).unwrap(),
        ));
        let store = RedbSecretStore::new(pass).await.unwrap();
        store
            .create_collection(Some("Default".into()), Some("default".into()))
            .await
            .unwrap();
        drop(store);

        // running setup again keeps what is there
        let before = names(host.new_store(""));
        assert_eq!(before.len(), 2);
        host.protection().initialize(&directory).unwrap();
        assert_eq!(names(host.new_store("")), before);
    }

    #[test]
    fn symlinked_old_locations_are_refused() {
        let host = Host::new();
        for path in [
            "home/user/.password-store/secret-service",
            OLD_PASSWORD_STORE,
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
    fn swapping_the_old_location_during_the_copy_has_no_effect() {
        let host = Host::new();
        let store = open_old_store(&host.at(OLD_PASSWORD_STORE)).unwrap();
        let collection = open_dir_at(&store, "login_a1").unwrap();

        let decoy = Host::new();
        decoy.write(SECRET, "decoy");
        fs::rename(host.at(OLD_PASSWORD_STORE), host.at("moved")).unwrap();
        symlink(decoy.at(OLD_PASSWORD_STORE), host.at(OLD_PASSWORD_STORE)).unwrap();
        let contents = host
            .protection()
            .read_store(&store, Path::new("old"), InUse::Refuse)
            .unwrap();
        let secret = &contents.collections[0].files[1];
        assert_eq!(secret.contents, b"ciphertext");

        // a file replaced after it was listed
        let secret = host.at("moved/secret-service").join(SECRET);
        fs::remove_file(&secret).unwrap();
        symlink(decoy.old(SECRET), &secret).unwrap();
        let read = host.protection().read_file(
            &collection,
            Path::new("old"),
            "chrome_x_1.gpg",
            InUse::Refuse,
        );
        assert!(read.is_err());
    }

    #[test]
    fn files_the_store_uses_must_be_regular_files_only_root_could_write() {
        for file in [COLLECTIONS_DB, "login_a1/attributes.redb"] {
            let host = Host::new();
            let outside = host.at("outside");
            fs::rename(host.old(file), &outside).unwrap();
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
        for path in ["", "login_a1", SECRET, COLLECTIONS_DB] {
            let host = Host::new();
            chmod(&host.old(path), 0o777);
            assert!(host.refusal().contains("world-writable"), "{path:?}");
        }
    }

    #[test]
    fn wrong_owners_are_refused_with_a_remedy() {
        let host = Host::new();
        let someone_else = Protection {
            root: host.root.path(),
            owner: effective_uid() + 1,
        };
        let store = open_old_store(&host.at(OLD_PASSWORD_STORE)).unwrap();
        let path = host.old("");
        let directory = someone_else.read_store(&store, &path, InUse::Refuse);
        let file = someone_else.read_file(&store, &path, COLLECTIONS_DB, InUse::Refuse);
        for error in [directory.err(), file.err()] {
            let error = error.unwrap().to_string();
            assert!(error.contains("it is owned by uid"), "{error}");
            assert!(error.contains("sudo chown -RPh root:root"), "{error}");
        }
        assert!(someone_else
            .prepare(&host.at(PASSWORD_STORE), None)
            .unwrap_err()
            .to_string()
            .contains("it is owned by uid"));
    }

    #[test]
    fn a_store_still_in_use_can_be_checked_but_not_copied() {
        let host = Host::new();
        let database = Database::create(host.old("login_a1/attributes.redb")).unwrap();
        assert!(host.prepare().is_err());
        assert!(!host.new_store("").exists());
        assert_eq!(host.check().unwrap(), READY);
        drop(database);
        host.prepare().unwrap();
    }

    #[test]
    fn entries_that_are_not_part_of_a_store_are_left_out() {
        let host = Host::new();
        let outside = host.at("outside");
        host.mkdir("outside");
        fs::write(outside.join("attributes.redb"), "outside").unwrap();
        symlink(&outside, host.old("linked")).unwrap();
        symlink(outside.join("x"), host.old("login_a1/linked.gpg")).unwrap();
        for dir in ["with space", ".hidden", "dot.dot", "caf\u{e9}"] {
            fs::create_dir(host.old(dir)).unwrap();
        }
        host.write("note", "x");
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

        assert_eq!(host.check().unwrap(), READY);
        host.prepare().unwrap();

        assert_eq!(names(host.new_store("")), ["collections.redb", "login_a1"]);
        assert_eq!(
            names(host.new_store("login_a1")),
            ["attributes.redb", "chrome_x_1.gpg"]
        );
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
            assert!(host
                .protection()
                .initialize(&host.at(PASSWORD_STORE))
                .is_err());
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
    fn the_whole_path_is_checked() {
        // The real check starts at `/`: the temp directory is world-writable.
        let host = Host::new();
        assert!(initialize(&host.at(PASSWORD_STORE)).is_err());
        assert!(!host.at(PASSWORD_STORE).exists());
        for path in ["relative/store", "/var/../tmp/store"] {
            let error = prepare(Path::new(path), None).unwrap_err().to_string();
            assert!(error.contains("absolute path"), "{error}");
        }
    }
}
