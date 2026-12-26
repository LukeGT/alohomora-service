//! Durable, symlink-safe file operations.
//!
//! The store may be in a directory that an unprivileged user can change, so
//! nothing below its root is reached through a symlink.

use std::{
    ffi::OsStr,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, ErrorKind, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{fchown, DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
    time::SystemTime,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Holds a file's new contents until they are complete. There is one per
/// directory; an interrupted run's leftover is replaced by the next run.
const TEMP_NAME: &str = ".alohomora-rotating";

/// What a replaced file keeps. The modification time is what the Secret
/// Service API reports as a secret's age.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attributes {
    mode: u32,
    uid: u32,
    gid: u32,
    modified: SystemTime,
}

pub fn sha256_hex(contents: &[u8]) -> String {
    format!("{:x}", Sha256::digest(contents))
}

fn invalid_path() -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, "path outside its directory")
}

/// Opens the parent directory of `relative`, and returns it with the file name.
fn open_parent<'a>(root: &Path, relative: &'a Path) -> io::Result<(File, &'a OsStr)> {
    let name = relative.file_name().ok_or_else(invalid_path)?;
    let parents = relative.parent().ok_or_else(invalid_path)?;
    let dir =
        parents
            .components()
            .try_fold(File::open(root)?, |dir, component| match component {
                Component::Normal(name) => OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                    .open(entry(&dir, name)),
                _ => Err(invalid_path()),
            })?;
    Ok((dir, name))
}

/// A path that stays inside the open directory, whatever happens to its name.
fn entry(dir: &File, name: impl AsRef<Path>) -> PathBuf {
    Path::new("/proc/self/fd")
        .join(dir.as_raw_fd().to_string())
        .join(name)
}

fn open_regular(path: &Path, options: &mut OpenOptions) -> io::Result<File> {
    // O_NONBLOCK: opening a FIFO must not wait for its other end.
    let file = options
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(io::Error::new(
            ErrorKind::InvalidInput,
            "not a regular file",
        ))
    }
}

fn found<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// The file's contents and attributes, or `None` if there is no such file.
pub fn read(root: &Path, relative: &Path) -> io::Result<Option<(Vec<u8>, Attributes)>> {
    let (dir, name) = open_parent(root, relative)?;
    let Some(mut file) = found(open_regular(
        &entry(&dir, name),
        OpenOptions::new().read(true),
    ))?
    else {
        return Ok(None);
    };
    let meta = file.metadata()?;
    let mut contents = Vec::new();
    file.read_to_end(&mut contents)?;
    let attributes = Attributes {
        mode: meta.mode() & 0o7777,
        uid: meta.uid(),
        gid: meta.gid(),
        modified: meta.modified()?,
    };
    Ok(Some((contents, attributes)))
}

/// Atomically replace a file (or create it, if it is missing), then overwrite
/// the replaced one's data. `before_rename` runs once the new contents are on disk.
pub fn replace(
    root: &Path,
    relative: &Path,
    contents: &[u8],
    attributes: &Attributes,
    before_rename: impl FnOnce(),
) -> io::Result<()> {
    let (dir, name) = open_parent(root, relative)?;
    let target = entry(&dir, name);
    let temp = entry(&dir, TEMP_NAME);
    let file = create_temp(&temp, contents)?;
    let created = file.metadata()?;
    if (created.uid(), created.gid()) != (attributes.uid, attributes.gid) {
        fchown(&file, Some(attributes.uid), Some(attributes.gid))?;
    }
    file.set_permissions(fs::Permissions::from_mode(attributes.mode))?;
    file.set_modified(attributes.modified)?;
    file.sync_all()?;

    let replaced = found(open_regular(&target, OpenOptions::new().write(true)))?;
    before_rename();
    fs::rename(&temp, &target)?;
    dir.sync_all()?;
    replaced.map_or(Ok(()), |file| overwrite(&file))
}

/// A new private file at `path`, instead of what an interrupted run left there. Not synced yet.
fn create_temp(path: &Path, contents: &[u8]) -> io::Result<File> {
    found(fs::remove_file(path))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents)?;
    Ok(file)
}

/// Create or replace a file in a directory only root can enter. The directory still needs `sync_dir`.
pub fn write_atomically(path: &Path, contents: &[u8]) -> io::Result<()> {
    let temp = path.with_file_name(TEMP_NAME);
    create_temp(&temp, contents)?.sync_all()?;
    fs::rename(temp, path)
}

/// Make an earlier `replace` durable that may have been interrupted before it was.
pub fn sync_parent(root: &Path, relative: &Path) -> io::Result<()> {
    open_parent(root, relative)?.0.sync_all()
}

/// Best effort: storage that writes elsewhere (SSD, copy-on-write) may keep the old data.
fn overwrite(mut file: &File) -> io::Result<()> {
    let length = file.metadata()?.len();
    io::copy(&mut io::repeat(0).take(length), &mut file)?;
    file.sync_all()
}

pub fn create_private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)
}

/// Write a new file, and its parents, inside a directory only root can enter.
/// The directories still need `sync_tree`.
pub fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    create_private_dir(path.parent().ok_or_else(invalid_path)?)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

pub fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

/// Sync a directory and every directory below it.
pub fn sync_tree(path: &Path) -> io::Result<()> {
    for item in fs::read_dir(path)? {
        let item = item?;
        if item.file_type()?.is_dir() {
            sync_tree(&item.path())?;
        }
    }
    sync_dir(path)
}

/// Overwrite and remove a root-only directory, which may already be partly or fully gone.
pub fn erase_tree(path: &Path) -> io::Result<()> {
    let Some(items) = found(fs::read_dir(path))? else {
        return Ok(());
    };
    for item in items {
        let item = item?;
        let file_type = item.file_type()?;
        if file_type.is_dir() {
            erase_tree(&item.path())?;
            continue;
        }
        if file_type.is_file() {
            overwrite(&open_regular(&item.path(), OpenOptions::new().write(true))?)?;
        }
        fs::remove_file(item.path())?;
    }
    fs::remove_dir(path)
}
