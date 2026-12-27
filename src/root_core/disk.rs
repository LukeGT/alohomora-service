//! The store's directory.

use std::{
    ffi::CString,
    io,
    os::{fd::OwnedFd, unix::ffi::OsStrExt},
    path::Path,
};

use redb4::{backends::FileBackend, StorageBackend};
use rustix::{
    fs::{self, AtFlags, FlockOperation, Mode, OFlags, ResolveFlags},
    io::Errno,
};

use super::{Result, StoreError};

/// What the store needs of a directory. The tests put one behind it that fails at any step.
pub trait Disk {
    type File: StorageBackend;

    fn exists(&self, name: &str) -> Result<bool>;
    /// Creates a file that must not exist.
    fn create(&self, name: &str) -> Result<Self::File>;
    fn open(&self, name: &str) -> Result<Self::File>;
    /// Replaces `to` in one step.
    fn rename(&self, from: &str, to: &str) -> io::Result<()>;
    fn remove(&self, name: &str) -> io::Result<()>;
    /// Makes created, renamed and removed names permanent.
    fn sync(&self) -> io::Result<()>;
}

/// Removes what an interrupted operation left behind.
pub(super) fn remove_leftover(disk: &impl Disk, name: &str) -> Result<()> {
    if disk.exists(name)? {
        disk.remove(name)?;
        disk.sync()?;
    }
    Ok(())
}

/// Writes a whole file so that `name` is either absent or complete, whatever happens.
pub(super) fn write_atomically(
    disk: &impl Disk,
    name: &str,
    temporary: &str,
    contents: &[u8],
) -> Result<()> {
    remove_leftover(disk, temporary)?;
    let file = disk.create(temporary)?;
    file.set_len(contents.len() as u64)?;
    file.write(0, contents)?;
    file.sync_data()?;
    disk.rename(temporary, name)?;
    disk.sync()?;
    Ok(())
}

pub(super) fn read(disk: &impl Disk, name: &str) -> Result<Vec<u8>> {
    let file = disk.open(name)?;
    let length = usize::try_from(file.len()?).map_err(io::Error::other)?;
    let mut contents = vec![0; length];
    file.read(0, &mut contents)?;
    Ok(contents)
}

pub(super) fn is_private(stat: &fs::Stat, user: u32) -> bool {
    stat.st_uid == user && Mode::from_raw_mode(stat.st_mode) == Mode::RWXU
}

/// A real directory, owned by the current user with mode 0700, and locked for as long as this
/// exists. No symbolic link is followed, on the way to it or inside it.
#[derive(Debug)]
pub struct PrivateDirectory(OwnedFd);

impl PrivateDirectory {
    pub fn open(path: &Path) -> Result<Self> {
        let path = CString::new(path.as_os_str().as_bytes()).map_err(io::Error::from)?;
        let directory = fs::openat2(
            fs::CWD,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
        .map_err(io::Error::from)?;
        let stat = fs::fstat(&directory).map_err(io::Error::from)?;
        if !is_private(&stat, rustix::process::geteuid().as_raw()) {
            return Err(StoreError::UnsafeDirectory);
        }
        match fs::flock(&directory, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Self(directory)),
            Err(Errno::WOULDBLOCK) => Err(StoreError::InUse),
            Err(error) => Err(io::Error::from(error).into()),
        }
    }

    fn open_file(&self, name: &str, extra: OFlags) -> Result<FileBackend> {
        let flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | extra;
        let file =
            fs::openat(&self.0, name, flags, Mode::RUSR | Mode::WUSR).map_err(io::Error::from)?;
        Ok(FileBackend::new(file.into())?)
    }
}

impl Disk for PrivateDirectory {
    type File = FileBackend;

    fn exists(&self, name: &str) -> Result<bool> {
        match fs::statat(&self.0, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(error) => Err(io::Error::from(error).into()),
        }
    }

    fn create(&self, name: &str) -> Result<FileBackend> {
        self.open_file(name, OFlags::CREATE | OFlags::EXCL)
    }

    fn open(&self, name: &str) -> Result<FileBackend> {
        self.open_file(name, OFlags::empty())
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        Ok(fs::renameat(&self.0, from, &self.0, to)?)
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        Ok(fs::unlinkat(&self.0, name, AtFlags::empty())?)
    }

    fn sync(&self) -> io::Result<()> {
        Ok(fs::fsync(&self.0)?)
    }
}
