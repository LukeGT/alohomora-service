//! Files as the sudo process sees them. It may have another root and other mounts than the core, whose
//! sandbox hides `/home` and `/tmp`, so every path is resolved from the process's own root directory.

use std::{
    fs::File,
    io::{self, Read},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
};

use rustix::{
    fs::{self, FileType, Mode, OFlags, ResolveFlags, Stat},
    io::Errno,
};
use sha2::{Digest, Sha256};

/// How much of changeable files is read for one request, all of them together. Beyond that only
/// what the file system says about a file tells that it changed.
const MOST_READ: u64 = 16 * 1024 * 1024;
const WRITABLE_BY_OTHERS: u32 = 0o022;
const STICKY: u32 = 0o1000;

/// The root directory of a process.
pub struct Root {
    directory: OwnedFd,
    /// Where that is, as the kernel shows paths: `/` unless it was changed.
    path: PathBuf,
}

/// One version of a file. If anything about it differs, it is another one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    /// Device, inode, size, and the seconds and nanoseconds of the last change of the contents and
    /// of anything about it. Only root can set the last.
    pub facts: [i128; 7],
    /// Of what the requester can change. A mapped file can change without its time changing at once.
    pub hash: Option<[u8; 32]>,
}

/// A regular file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// With every link followed.
    pub path: PathBuf,
    /// The requester could change it, or put another one in its place.
    pub is_changeable: bool,
    pub version: Version,
}

/// How much may still be read.
pub struct Budget(u64);

impl Budget {
    pub fn new() -> Self {
        Self(MOST_READ)
    }
}

impl Root {
    pub fn of(pid: u32) -> io::Result<Self> {
        let path = format!("/proc/{pid}/root");
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let directory = fs::open(path, flags, Mode::empty())?;
        Ok(Self {
            path: path_of(&directory)?,
            directory,
        })
    }

    fn open(&self, path: &Path) -> io::Result<OwnedFd> {
        // Without the last, `/dev/stdin` would be the core's own.
        let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS;
        let flags = OFlags::PATH | OFlags::CLOEXEC;
        for _ in 0..8 {
            match fs::openat2(&self.directory, path, flags, Mode::empty(), resolve) {
                // Something was renamed at the same time.
                Err(Errno::AGAIN) => {}
                opened => return Ok(opened?),
            }
        }
        Err(Errno::AGAIN.into())
    }

    fn stat(&self, path: &Path) -> io::Result<Stat> {
        Ok(fs::fstat(self.open(path)?)?)
    }

    /// With every link followed, as the process would see it.
    pub fn canonical(&self, path: &Path) -> io::Result<PathBuf> {
        self.path_in(&self.open(path)?)
    }

    fn path_in(&self, file: &OwnedFd) -> io::Result<PathBuf> {
        let path = path_of(file)?;
        let inside = path.strip_prefix(&self.path).map_err(io::Error::other)?;
        Ok(Path::new("/").join(inside))
    }

    pub fn is_executable(&self, path: &Path) -> bool {
        let stat = self.stat(path);
        stat.is_ok_and(|stat| is_file(&stat) && stat.st_mode & 0o111 != 0)
    }

    /// `None` if there is no such regular file. `path` is absolute.
    pub fn find(&self, path: &Path, uid: u32, budget: &mut Budget) -> Option<Found> {
        let file = self.open(path).ok()?;
        let stat = fs::fstat(&file).ok()?;
        if !is_file(&stat) {
            return None;
        }
        let real = self.path_in(&file).ok()?;
        // Also the way to it: a link on it could be made to lead elsewhere.
        let is_changeable = self.can_change(&real, uid) || self.can_change(path, uid);
        let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
        let hash = if is_changeable && size <= budget.0 {
            budget.0 -= size;
            hash_of(&file, size).ok()
        } else {
            None
        };
        Some(Found {
            path: real,
            is_changeable,
            version: Version {
                facts: facts(&stat),
                hash,
            },
        })
    }

    /// Whether this user can change the file, or any directory on the way to it. In a sticky
    /// directory, such as `/tmp`, only the owner of a file can replace it.
    fn can_change(&self, path: &Path, uid: u32) -> bool {
        path.ancestors().any(|part| {
            let Ok(stat) = self.stat(part) else {
                // If it cannot be told, the phone warns.
                return true;
            };
            let is_open = stat.st_mode & WRITABLE_BY_OTHERS != 0;
            let is_sticky = !is_file(&stat) && stat.st_mode & STICKY != 0;
            stat.st_uid == uid || (is_open && !is_sticky)
        })
    }
}

fn is_file(stat: &Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
}

/// Where the kernel says that an open file is.
fn path_of(file: &OwnedFd) -> io::Result<PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

// The types of these differ between processor architectures.
#[allow(clippy::unnecessary_cast)]
pub fn facts(stat: &Stat) -> [i128; 7] {
    [
        stat.st_dev as i128,
        stat.st_ino as i128,
        stat.st_size as i128,
        stat.st_mtime as i128,
        stat.st_mtime_nsec as i128,
        stat.st_ctime as i128,
        stat.st_ctime_nsec as i128,
    ]
}

/// Of the first `size` bytes. One that has grown since has another size next time.
fn hash_of(file: &OwnedFd, size: u64) -> io::Result<[u8; 32]> {
    let file = File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
    let mut hasher = Sha256::new();
    io::copy(&mut file.take(size), &mut hasher)?;
    Ok(hasher.finalize().into())
}

/// Finds a command as sudo does: it looks through `path` unless there is a slash in the name, follows
/// links in the directory, and leaves the file itself as it is named.
pub fn resolve(root: &Root, command: &[u8], working: &Path, path: Option<&str>) -> Option<PathBuf> {
    let name = Path::new(std::ffi::OsStr::from_bytes(command));
    let found = if command.contains(&b'/') {
        working.join(name)
    } else {
        let directories = path?
            .split(':')
            .filter(|directory| directory.starts_with('/'));
        let mut candidates = directories.map(|directory| Path::new(directory).join(name));
        candidates.find(|candidate| root.is_executable(candidate))?
    };
    let resolved = root
        .canonical(found.parent()?)
        .ok()?
        .join(found.file_name()?);
    root.stat(&resolved).ok()?;
    Some(resolved)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{symlink, PermissionsExt};

    use super::*;
    use crate::test_support::TempDir;

    fn own() -> Root {
        Root::of(std::process::id()).unwrap()
    }

    fn uid() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    fn find(path: &Path) -> Option<Found> {
        own().find(path, uid(), &mut Budget::new())
    }

    #[test]
    fn every_change_of_a_file_shows() {
        let directory = TempDir::new();
        let file = directory.path().join("script");
        std::fs::write(&file, "one").unwrap();
        let first = find(&file).unwrap();
        assert!(first.is_changeable);
        assert_eq!(find(&file).unwrap(), first);

        std::fs::write(&file, "two").unwrap();
        let second = find(&file).unwrap();
        assert_ne!(second.version.hash, first.version.hash);
        // The same contents in another file.
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, "two").unwrap();
        assert_ne!(find(&file).unwrap(), second);
    }

    #[test]
    fn a_link_that_the_user_can_change_makes_the_file_changeable() {
        let directory = TempDir::new();
        let link = directory.path().join("link");
        symlink("/usr/bin/env", &link).unwrap();
        let found = find(&link).unwrap();
        assert_eq!(
            found.path,
            Path::new("/usr/bin/env").canonicalize().unwrap()
        );
        assert!(found.is_changeable);
        if uid() != 0 {
            assert!(!find(Path::new("/usr/bin/env")).unwrap().is_changeable);
        }
    }

    #[test]
    fn only_regular_files_are_found() {
        let directory = TempDir::new();
        assert!(find(directory.path()).is_none());
        assert!(find(Path::new("/dev/null")).is_none());
        // This would be the core's own input.
        assert!(find(Path::new("/dev/stdin")).is_none());
        assert!(find(&directory.path().join("nothing")).is_none());
    }

    #[test]
    fn what_is_too_large_is_not_read() {
        let directory = TempDir::new();
        let file = directory.path().join("large");
        File::create(&file).unwrap().set_len(MOST_READ + 1).unwrap();
        assert_eq!(find(&file).unwrap().version.hash, None);
    }

    #[test]
    fn commands_are_found_as_sudo_finds_them() {
        let directory = TempDir::new();
        let place = directory.path().canonicalize().unwrap();
        std::fs::create_dir(place.join("bin")).unwrap();
        symlink("bin", place.join("sbin")).unwrap();
        let tool = place.join("bin/tool");
        std::fs::write(&tool, "").unwrap();
        let path = format!("relative:/nowhere:{}/sbin", place.display());
        let find = |command: &str| resolve(&own(), command.as_bytes(), &place, Some(&path));
        assert_eq!(find("tool"), None);
        let executable = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(&tool, executable).unwrap();
        for command in ["tool", "sbin/tool", "./bin/tool"] {
            assert_eq!(find(command).as_ref(), Some(&tool), "{command}");
        }
        // The last link stays: the phone shows both.
        symlink("tool", place.join("bin/link")).unwrap();
        assert_eq!(find("link"), Some(place.join("bin/link")));
        assert_eq!(resolve(&own(), b"tool", &place, None), None);
    }
}
