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
        redb::{referenced_collections, ATTRIBUTES_DB, COLLECTIONS_DB},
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

/// Check the store in any password store directory by the rules for migration,
/// without changing anything.
pub fn check_store(root: &Path) -> Result<StoreSummary> {
    let store = Protection::system().read_old_store(root, InUse::SkipDatabaseCheck)?;
    Ok(store.summary())
}

#[derive(Debug, PartialEq, Eq)]
pub enum MigrationCheck {
    AlreadyInPlace(StoreSummary),
    Ready(StoreSummary),
}

impl fmt::Display for MigrationCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyInPlace(summary) => write!(f, "The store is already in place: {summary}"),
            Self::Ready(summary) => write!(f, "The store can be migrated: {summary}"),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct StoreSummary {
    collections: usize,
    secrets: usize,
    /// A running service was using a database, so its contents were not checked.
    in_use: bool,
}

impl fmt::Display for StoreSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} collection(s), {} secret(s)",
            self.collections, self.secrets
        )?;
        if self.in_use {
            f.write_str("; in use, so the databases were not checked")?;
        }
        Ok(())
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
        if self.find_store(&store, InUse::Refuse)?.is_some() {
            return Ok(());
        }
        let old_root = migrate_from.ok_or_else(|| {
            refused(
                &store,
                "there is no store. Restore it from a backup, set ALOHOMORA_MIGRATE_STORE_FROM to \
                 the password store directory that contains it, or run alohomora-setup on a new host",
            )
        })?;
        let old = self
            .read_old_store(old_root, InUse::Refuse)
            .map_err(cannot_migrate)?;
        self.create_store(directory, &old)?;
        info!(
            "Copied {} from {} to {}. The old store is no longer used",
            old.summary(),
            old_root.join(PASS_SUBDIR).display(),
            store.display()
        );
        Ok(())
    }

    fn initialize(&self, directory: &Path) -> Result {
        let store = directory.join(PASS_SUBDIR);
        if self.find_store(&store, InUse::SkipDatabaseCheck)?.is_some() {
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
            in_use: false,
        };
        self.create_store(directory, &empty)
    }

    fn check_migration(&self, directory: &Path, old_root: &Path) -> Result<MigrationCheck> {
        let in_use = InUse::SkipDatabaseCheck;
        if let Some(store) = self.find_store(&directory.join(PASS_SUBDIR), in_use)? {
            return Ok(MigrationCheck::AlreadyInPlace(store.summary()));
        }
        let old = self
            .read_old_store(old_root, in_use)
            .map_err(cannot_migrate)?;
        Ok(MigrationCheck::Ready(old.summary()))
    }

    /// The store that is already there, after checking it and the path to it.
    fn find_store(&self, store: &Path, in_use: InUse) -> Result<Option<StoreContents>> {
        self.verify_path(store)?;
        if !store.try_exists()? {
            return Ok(None);
        }
        self.read_store(&File::open(store)?, store, in_use)
            .map(Some)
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
            .and_then(|contents| match contents.secret_count() {
                // What an older version creates when it finds no store.
                0 => Err(refused(&path, "it has no secrets")),
                _ => Ok(contents),
            })
    }

    /// Read a complete store that others may have tampered with, since redb turns
    /// a missing or damaged database into an empty one. Files that the store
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
        let (collections_db, database) = self.read_database(store, path, COLLECTIONS_DB, in_use)?;
        let in_use = database.is_none() || collections.iter().any(|collection| collection.in_use);
        if let Some(database) = database {
            for id in referenced_collections(&database)? {
                if !collections.iter().any(|collection| collection.id == id) {
                    return Err(refused(path, format!("the collection {id} is missing")));
                }
            }
        }
        Ok(StoreContents {
            collections_db,
            collections,
            in_use,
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
        let (attributes_db, database) = self.read_database(dir, path, ATTRIBUTES_DB, in_use)?;
        let mut files = vec![attributes_db];
        for (name, file_type) in list(dir)? {
            if name == ATTRIBUTES_DB {
                continue;
            }
            let is_secret = file_type.is_file()
                && name
                    .strip_suffix(SECRET_EXTENSION)
                    .is_some_and(|id| SecretId::parse(id).is_ok());
            if is_secret {
                files.push(self.read_file(dir, path, &name, in_use)?.0);
            } else {
                let path = path.join(&name);
                warn!("Leaving out {path:?}: not part of the secret store");
            }
        }
        Ok(CollectionContents {
            id,
            modified: dir.metadata()?.modified()?,
            files,
            in_use: database.is_none(),
        })
    }

    /// The database is `None` if it is in use and thus not checked.
    fn read_database(
        &self,
        dir: &File,
        dir_path: &Path,
        name: &str,
        in_use: InUse,
    ) -> Result<(StoredFile, Option<Database>)> {
        let (file, locked) = self.read_file(dir, dir_path, name, in_use)?;
        let database = locked
            .then(|| file.open_database())
            .transpose()
            .map_err(|err| {
                refused(
                    &dir_path.join(name),
                    format!("it is not a usable database: {err}"),
                )
            })?;
        Ok((file, database))
    }

    /// The file, and whether no other process was using it.
    fn read_file(
        &self,
        dir: &File,
        dir_path: &Path,
        name: &str,
        in_use: InUse,
    ) -> Result<(StoredFile, bool)> {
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
        Ok((stored, locked))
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
    in_use: bool,
}

impl StoreContents {
    fn summary(&self) -> StoreSummary {
        StoreSummary {
            collections: self.collections.len(),
            secrets: self.secret_count(),
            in_use: self.in_use,
        }
    }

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
    in_use: bool,
}

struct StoredFile {
    name: String,
    contents: Vec<u8>,
    modified: SystemTime,
}

impl StoredFile {
    /// Open a copy, since opening a database can repair and thus change it.
    fn open_database(&self) -> Result<Database> {
        if !self.contents.starts_with(REDB_MAGIC) {
            return Err(Error::InvalidState("it is not a redb file".into()));
        }
        let backend = MemoryDatabase::default();
        backend.set_len(self.contents.len() as u64)?;
        backend.write(0, &self.contents)?;
        open_database(backend)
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

fn cannot_migrate(err: Error) -> Error {
    match err {
        Error::InvalidState(reason) => {
            Error::InvalidState(format!("cannot migrate the old secret store: {reason}"))
        }
        err => err,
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
    use crate::{secret_store::redb::tests::label_collection, test_support::TempDir};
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
    const SUMMARY: StoreSummary = StoreSummary {
        collections: 1,
        secrets: 1,
        in_use: false,
    };
    const READY: MigrationCheck = MigrationCheck::Ready(SUMMARY);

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
                let database = Database::create(host.old(file)).unwrap();
                if file == COLLECTIONS_DB {
                    label_collection(&database, "login_a1");
                }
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
        assert_eq!(
            host.check().unwrap(),
            MigrationCheck::AlreadyInPlace(SUMMARY)
        );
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

    /// Ways a store can lose what it needs, and what the error mentions.
    fn damage() -> Vec<(&'static str, fn(&Path))> {
        fn drop_collection(store: &Path) {
            fs::remove_dir_all(store.join("login_a1")).unwrap();
        }
        fn replace(path: PathBuf, contents: &str) {
            fs::write(&path, contents).unwrap();
        }
        const ATTRIBUTES: &str = "login_a1/attributes.redb";
        vec![
            ("login_a1 is missing", drop_collection),
            (ATTRIBUTES, |s| fs::remove_file(s.join(ATTRIBUTES)).unwrap()),
            (ATTRIBUTES, |s| replace(s.join(ATTRIBUTES), "")),
            (ATTRIBUTES, |s| replace(s.join(ATTRIBUTES), "garbage")),
            (ATTRIBUTES, |s| replace(s.join(ATTRIBUTES), "redb\x1A\n")),
            (COLLECTIONS_DB, |s| {
                fs::remove_file(s.join(COLLECTIONS_DB)).unwrap()
            }),
            (COLLECTIONS_DB, |s| replace(s.join(COLLECTIONS_DB), "")),
            (COLLECTIONS_DB, |s| {
                replace(s.join(COLLECTIONS_DB), "garbage")
            }),
        ]
    }

    fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut files = vec![];
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files.extend(self::files(&path));
            } else {
                files.push((path.clone(), fs::read(path).unwrap()));
            }
        }
        files.sort();
        files
    }

    #[test]
    fn incomplete_old_stores_are_refused() {
        for (mentioned, damage) in damage() {
            let host = Host::new();
            damage(&host.old(""));
            let error = host.refusal();
            assert!(error.contains(mentioned), "{mentioned}: {error}");
        }
    }

    #[test]
    fn an_old_store_without_secrets_is_refused() {
        let host = Host::new();
        fs::remove_file(host.old(SECRET)).unwrap();
        assert!(host.refusal().contains("no secrets"));
    }

    #[test]
    fn an_incomplete_store_in_use_is_refused_and_not_touched() {
        for (mentioned, damage) in damage() {
            let host = Host::new();
            host.prepare().unwrap();
            damage(&host.new_store(""));
            let before = files(&host.new_store(""));
            for error in [host.prepare().err(), host.check().err()] {
                let error = error.expect(mentioned).to_string();
                assert!(error.contains(mentioned), "{mentioned}: {error}");
            }
            assert_eq!(files(&host.new_store("")), before);
        }

        let host = Host::new();
        host.mkdir(&format!("{PASSWORD_STORE}/secret-service"));
        assert!(host.prepare().is_err());
        assert!(host
            .protection()
            .initialize(&host.at(PASSWORD_STORE))
            .is_err());
    }

    #[test]
    fn any_store_can_be_checked_whichever_is_in_place() {
        let host = Host::new();
        let check = |root: &str| {
            let checked = check_store(&host.at(root));
            assert!(!host.at(root).join(STAGING_DIR).exists());
            checked
        };
        assert!(check(PASSWORD_STORE).is_err());
        host.prepare().unwrap();
        assert_eq!(check(OLD_PASSWORD_STORE).unwrap(), SUMMARY);
        assert_eq!(check(PASSWORD_STORE).unwrap(), SUMMARY);

        for (mentioned, damage) in damage() {
            let host = Host::new();
            host.prepare().unwrap();
            damage(&host.old(""));
            let error = check_store(&host.at(OLD_PASSWORD_STORE)).unwrap_err();
            assert!(
                error.to_string().contains(mentioned),
                "{mentioned}: {error}"
            );
        }
        fs::remove_file(host.old(SECRET)).unwrap();
        assert!(check(OLD_PASSWORD_STORE).is_err());
        assert_eq!(check(PASSWORD_STORE).unwrap(), SUMMARY);
    }

    #[tokio::test]
    async fn interrupted_collection_changes_leave_a_store_that_opens() {
        use crate::{
            pass::PasswordStore,
            secret_store::{
                redb::{RedbSecretStore, Step, CRASH_AT},
                SecretStore,
            },
        };
        use std::sync::Arc;

        for (step, left_behind) in [
            (Step::DirectoryBuilt, 0),
            (Step::DirectoryPublished, 1),
            (Step::CreationCommitted, 1),
            (Step::RemovalCommitted, 1),
            (Step::DirectoryRetired, 0),
        ] {
            let host = Host::new();
            host.prepare().unwrap();
            let pass = PasswordStore::from_env(Some(host.at(PASSWORD_STORE)), "x".into()).unwrap();
            let store = RedbSecretStore::new(&pass).await.unwrap();
            let kept = CollectionId::parse("login_a1").unwrap();
            let doomed = store
                .create_collection(Some("Doomed".into()), Some("doomed".into()))
                .await
                .unwrap();
            let is_creation = !matches!(step, Step::RemovalCommitted | Step::DirectoryRetired);
            let crash = CRASH_AT
                .scope(step, async {
                    if is_creation {
                        store
                            .create_collection(Some("New".into()), Some("new".into()))
                            .await
                            .map(drop)
                    } else {
                        store.delete_collection(doomed.clone()).await
                    }
                })
                .await;
            assert!(crash.unwrap_err().to_string().contains("crashed"));
            drop(store);

            host.prepare()
                .unwrap_or_else(|err| panic!("{step:?}: {err}"));
            let store = RedbSecretStore::new(&pass).await.unwrap();
            let collections = store.collections().await;
            let expected = 1 + usize::from(is_creation) + left_behind;
            assert_eq!(collections.len(), expected, "{step:?}: {collections:?}");
            assert_eq!(
                collections.contains(&doomed),
                step != Step::DirectoryRetired
            );
            assert_eq!(store.get_label(kept.clone()).await.unwrap(), "label");
            assert_eq!(store.list_secrets(&kept).await.unwrap().len(), 1);
            let hidden = names(host.new_store(""));
            assert!(!hidden.iter().any(|n| n.starts_with('.')), "{hidden:?}");

            // the interrupted change can be made again
            if is_creation {
                let id = store
                    .create_collection(Some("New".into()), Some("new".into()))
                    .await
                    .unwrap();
                let alias = store.get_alias(Arc::new("new".into())).await.unwrap();
                assert_eq!(alias, id);
            } else if step == Step::RemovalCommitted {
                store.delete_collection(doomed.clone()).await.unwrap();
                assert!(!store.collections().await.contains(&doomed));
            }
            drop(store);
            host.prepare().unwrap();
        }
    }

    #[test]
    fn a_store_may_lose_all_its_secrets_after_the_move() {
        let host = Host::new();
        host.prepare().unwrap();
        fs::remove_file(host.new_store(SECRET)).unwrap();
        host.prepare().unwrap();
        assert!(!host.new_store(SECRET).exists());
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
        let summary = host.check().unwrap().to_string();
        assert!(summary.contains("1 secret(s); in use"), "{summary}");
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
        // bound at a short path: socket paths have a length limit
        let _socket = UnixListener::bind(host.at("s")).unwrap();
        fs::rename(host.at("s"), host.old("login_a1/socket.gpg")).unwrap();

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
