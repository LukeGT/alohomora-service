//! The store's directory.

use std::{
    ffi::CString,
    fs::File,
    io::{self, Read, Write},
    os::{fd::OwnedFd, unix::ffi::OsStrExt},
    path::Path,
};

use jiff::Timestamp;
use rustix::{
    fs::{self, AtFlags, Dir, FileType, FlockOperation, Mode, OFlags, RenameFlags, ResolveFlags},
    io::Errno,
};

use super::{Result, StoreError};

/// The directory itself, as opposed to one inside it.
pub const ROOT: &str = ".";

/// The most that one file may hold. D-Bus limits a message to 128 MiB, which base64 makes a third
/// longer. A larger file is refused before it is read, so that it cannot use up the memory that a
/// sudo approval needs.
pub const MOST_BYTES: u64 = 256 * 1024 * 1024;

/// What the store needs of a directory. The tests put one behind it that fails at any step.
///
/// `directory` is [`ROOT`] or a path below it, and `name` is one name in it.
pub trait Disk {
    type File: NewFile;

    /// Whether there is anything with this name, also if it is not a file.
    fn exists(&self, directory: &str, name: &str) -> io::Result<bool>;
    /// Every name in it. One that is not text is changed so that it can be shown, and then is no
    /// name of ours.
    fn list(&self, directory: &str) -> io::Result<Vec<String>>;
    /// `InvalidData` for anything that is not a regular file, or is too large.
    fn read(&self, directory: &str, name: &str) -> io::Result<Vec<u8>>;
    /// When the contents last changed.
    fn modified(&self, directory: &str, name: &str) -> io::Result<Timestamp>;
    /// Creates a file that must not exist.
    fn create(&self, directory: &str, name: &str) -> io::Result<Self::File>;
    /// Creates a directory that must not exist.
    fn create_directory(&self, directory: &str, name: &str) -> io::Result<()>;
    /// Replaces the file `to` in one step.
    fn rename(&self, directory: &str, from: &str, to: &str) -> io::Result<()>;
    /// Gives each of the two the other's name, in one step. `Unsupported` if the file system
    /// cannot, and then nothing has changed.
    fn exchange(&self, directory: &str, a: &str, b: &str) -> io::Result<()>;
    fn remove_file(&self, directory: &str, name: &str) -> io::Result<()>;
    /// Removes a directory that must be empty.
    fn remove_directory(&self, directory: &str, name: &str) -> io::Result<()>;
    /// Makes created, renamed and removed names in it permanent.
    fn sync(&self, directory: &str) -> io::Result<()>;
}

/// A file that is being written for the first time.
pub trait NewFile {
    fn write(&mut self, contents: &[u8]) -> io::Result<()>;
    fn sync(&mut self) -> io::Result<()>;
}

/// What the name of a file ends in while it is written.
pub(super) const TEMPORARY_SUFFIX: &str = ".new";

/// The name of a file while it is written.
pub(super) fn temporary(name: &str) -> String {
    format!("{name}{TEMPORARY_SUFFIX}")
}

/// Says in an error which file or directory it was about.
pub(super) fn about(directory: &str, name: &str) -> impl Fn(io::Error) -> StoreError {
    let path = match (directory, name) {
        (ROOT, name) => name.to_owned(),
        (directory, ROOT) => directory.to_owned(),
        _ => format!("{directory}/{name}"),
    };
    move |cause| StoreError::File {
        path: path.clone(),
        cause,
    }
}

/// Creates a file with these contents and syncs it, but not its name.
pub(super) fn create_file(
    disk: &impl Disk,
    directory: &str,
    name: &str,
    contents: &[u8],
) -> Result<()> {
    if contents.len() as u64 > MOST_BYTES {
        return Err(StoreError::TooLarge);
    }
    disk.create(directory, name)
        .and_then(|mut file| {
            file.write(contents)?;
            file.sync()
        })
        .map_err(about(directory, name))
}

/// Writes a whole file so that `name` is as before or complete, whatever happens. It is as before after
/// any error but [`StoreError::MayBeDone`].
pub(super) fn write_atomically(
    disk: &impl Disk,
    directory: &str,
    name: &str,
    contents: &[u8],
) -> Result<()> {
    let temporary = temporary(name);
    remove_if_there(disk, directory, &temporary)?;
    let written = create_file(disk, directory, &temporary, contents).and_then(|()| {
        disk.rename(directory, &temporary, name)
            .map_err(about(directory, name))
    });
    if written.is_err() {
        // The first error is the one to report. If this fails too, the next write or the next
        // start removes the file.
        let _ = disk.remove_file(directory, &temporary);
    }
    written?;
    disk.sync(directory)
        .map_err(|error| about(directory, ROOT)(error).may_be_done())
}

/// Whether there was a file to remove.
pub(super) fn remove_if_there(disk: &impl Disk, directory: &str, name: &str) -> Result<bool> {
    match disk.remove_file(directory, name) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(about(directory, name)(error)),
    }
}

pub(super) fn is_private(stat: &fs::Stat, user: u32) -> bool {
    stat.st_uid == user && Mode::from_raw_mode(stat.st_mode) == Mode::RWXU
}

/// A real directory, owned by the current user with mode 0700, and locked for as long as this
/// exists. No symbolic link is followed, on the way to it or inside it.
///
/// A hard link in place of a file is harmless: files are never changed, only replaced, and what is
/// read has to be authentic for its name.
#[derive(Debug)]
pub struct PrivateDirectory(OwnedFd);

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

impl PrivateDirectory {
    pub fn open(path: &Path) -> Result<Self> {
        let path = CString::new(path.as_os_str().as_bytes()).map_err(io::Error::from)?;
        let directory = fs::openat2(
            fs::CWD,
            path,
            DIRECTORY,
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

    /// Opened again for each use, because an exchange changes what a path leads to.
    fn directory(&self, path: &str) -> io::Result<OwnedFd> {
        let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH;
        Ok(fs::openat2(
            &self.0,
            path,
            DIRECTORY,
            Mode::empty(),
            resolve,
        )?)
    }
}

impl NewFile for File {
    fn write(&mut self, contents: &[u8]) -> io::Result<()> {
        self.write_all(contents)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.sync_all()
    }
}

impl Disk for PrivateDirectory {
    type File = File;

    fn exists(&self, directory: &str, name: &str) -> io::Result<bool> {
        match fs::statat(self.directory(directory)?, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    fn list(&self, directory: &str) -> io::Result<Vec<String>> {
        Dir::new(self.directory(directory)?)?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .filter(|name| !matches!(name.as_deref(), Ok("." | "..")))
            .collect()
    }

    fn read(&self, directory: &str, name: &str) -> io::Result<Vec<u8>> {
        // `NONBLOCK`: opening a named pipe would wait for a writer.
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = match fs::openat(self.directory(directory)?, name, flags, Mode::empty()) {
            Err(Errno::LOOP) => return Err(io::ErrorKind::InvalidData.into()),
            file => file?,
        };
        let stat = fs::fstat(&file)?;
        let length = u64::try_from(stat.st_size).map_err(io::Error::other)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || length > MOST_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut contents = Vec::with_capacity(length as usize);
        File::from(file)
            .take(MOST_BYTES)
            .read_to_end(&mut contents)?;
        Ok(contents)
    }

    fn modified(&self, directory: &str, name: &str) -> io::Result<Timestamp> {
        let stat = fs::statat(self.directory(directory)?, name, AtFlags::SYMLINK_NOFOLLOW)?;
        Timestamp::from_second(stat.st_mtime).map_err(io::Error::other)
    }

    fn create(&self, directory: &str, name: &str) -> io::Result<File> {
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mode = Mode::RUSR | Mode::WUSR;
        Ok(fs::openat(self.directory(directory)?, name, flags, mode)?.into())
    }

    fn create_directory(&self, directory: &str, name: &str) -> io::Result<()> {
        Ok(fs::mkdirat(self.directory(directory)?, name, Mode::RWXU)?)
    }

    fn rename(&self, directory: &str, from: &str, to: &str) -> io::Result<()> {
        let directory = self.directory(directory)?;
        Ok(fs::renameat(&directory, from, &directory, to)?)
    }

    fn exchange(&self, directory: &str, a: &str, b: &str) -> io::Result<()> {
        let directory = self.directory(directory)?;
        fs::renameat_with(&directory, a, &directory, b, RenameFlags::EXCHANGE).map_err(|error| {
            match error {
                // What Linux answers, before it does anything, if a file system lacks this.
                Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP => io::ErrorKind::Unsupported.into(),
                error => error.into(),
            }
        })
    }

    fn remove_file(&self, directory: &str, name: &str) -> io::Result<()> {
        Ok(fs::unlinkat(
            self.directory(directory)?,
            name,
            AtFlags::empty(),
        )?)
    }

    fn remove_directory(&self, directory: &str, name: &str) -> io::Result<()> {
        Ok(fs::unlinkat(
            self.directory(directory)?,
            name,
            AtFlags::REMOVEDIR,
        )?)
    }

    fn sync(&self, directory: &str) -> io::Result<()> {
        Ok(fs::fsync(self.directory(directory)?)?)
    }
}
