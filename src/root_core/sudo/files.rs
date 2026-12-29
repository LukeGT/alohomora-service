//! Files as the sudo process sees them. It may have another root and other mounts than the core, whose
//! sandbox hides `/home` and `/tmp`, so every path is resolved from the process's own root directory.

use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Read},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::{Component, Path, PathBuf},
};

use rustix::{
    fs::{self, FileType, Mode, OFlags, ResolveFlags, Stat},
    io::Errno,
};
use sha2::{Digest, Sha256};

/// How much is read of changeable files that will run for one request, all of them together. Beyond that only
/// what the file system says about a file tells that it changed.
const MOST_READ: u64 = 16 * 1024 * 1024;
/// As much of the first line of a script as Linux reads.
const FIRST_LINE: u64 = 256;
const STICKY: u32 = 0o1000;
/// As many as Linux follows.
const MOST_LINKS: usize = 40;

/// Who called sudo.
#[derive(Clone, Debug)]
pub struct User {
    pub uid: u32,
    pub groups: Vec<u32>,
}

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
    /// With every link followed, unless it is changeable. Then it is as it was named.
    pub path: PathBuf,
    /// The requester could change it, or put another one in its place.
    pub is_changeable: bool,
}

/// One that will run, and what it is now.
pub struct Running {
    pub file: Found,
    pub version: Version,
    /// Its first bytes. They say what runs a script.
    pub start: Vec<u8>,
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
        self.open_with(path, OFlags::empty())
    }

    fn open_with(&self, path: &Path, more: OFlags) -> io::Result<OwnedFd> {
        // Without the last, `/dev/stdin` would be the core's own.
        let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS;
        let flags = OFlags::PATH | OFlags::CLOEXEC | more;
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
    pub fn find(&self, path: &Path, user: &User) -> Option<Found> {
        self.look(path, user).map(|(found, _, _)| found)
    }

    /// The same, for one that will run.
    pub fn find_running(&self, path: &Path, user: &User, budget: &mut Budget) -> Option<Running> {
        let (found, file, stat) = self.look(path, user)?;
        let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
        let hash = if found.is_changeable && size <= budget.0 {
            budget.0 -= size;
            hash_of(&file, size).ok()
        } else {
            None
        };
        let mut start = Vec::new();
        // One that cannot be read says nothing about what runs it.
        let _ = reopen(&file).and_then(|file| file.take(FIRST_LINE).read_to_end(&mut start));
        Some(Running {
            file: found,
            version: Version {
                facts: facts(&stat),
                hash,
            },
            start,
        })
    }

    fn look(&self, path: &Path, user: &User) -> Option<(Found, OwnedFd, Stat)> {
        let file = self.open(path).ok()?;
        let stat = fs::fstat(&file).ok()?;
        if !is_file(&stat) {
            return None;
        }
        let real = self.path_in(&file).ok()?;
        let is_changeable = self.can_change(path, user);
        let found = Found {
            // Where it leads now says nothing about later.
            path: if is_changeable { tidy(path) } else { real },
            is_changeable,
        };
        Some((found, file, stat))
    }

    /// Which directory this is, whatever its name.
    pub fn identity(&self, path: &Path) -> io::Result<[i128; 2]> {
        let [device, inode, ..] = facts(&self.stat(path)?);
        Ok([device, inode])
    }

    /// Whether this user can change what is at `path`, or make it lead elsewhere: anything on the way
    /// to it, and so every link, whatever it leads to now. In a sticky directory, such as `/tmp`, only
    /// the owner of an entry can replace it. If it cannot be told, the phone warns.
    pub fn can_change(&self, path: &Path, user: &User) -> bool {
        match self.walk(path, user) {
            Ok(can_change) => can_change,
            // Up to there it could not be changed, so the user cannot make it either.
            Err(error) => error.kind() != io::ErrorKind::NotFound,
        }
    }

    /// Whether this user can write to the file, or put another entry into the directory in the place
    /// of one that is not the user's own.
    fn can_write(&self, file: &OwnedFd, user: &User) -> io::Result<bool> {
        let stat = fs::fstat(file)?;
        let is_sticky = !is_file(&stat) && stat.st_mode & STICKY != 0;
        let by_group = || {
            // With an access list, the bits of the group stand for everybody in the list. Who that is
            // is not looked up.
            let path = format!("/proc/self/fd/{}", file.as_raw_fd());
            let list = fs::getxattr(path, "system.posix_acl_access", &mut [0; 0]);
            user.groups.contains(&stat.st_gid) || list.is_ok()
        };
        let is_open = stat.st_mode & 0o002 != 0 || (stat.st_mode & 0o020 != 0 && by_group());
        Ok(stat.st_uid == user.uid || (is_open && !is_sticky))
    }

    fn walk(&self, path: &Path, user: &User) -> io::Result<bool> {
        let mut left: Vec<PathBuf> = steps(path);
        let mut at = PathBuf::from("/");
        let mut links = 0;
        let mut can_replace = self.can_write(&self.open(&at)?, user)?;
        while let Some(step) = left.pop() {
            if can_replace {
                return Ok(true);
            }
            if step == Path::new("..") {
                at.pop();
                can_replace = self.can_write(&self.open(&at)?, user)?;
                continue;
            }
            let entry = at.join(&step);
            let file = self.open_with(&entry, OFlags::NOFOLLOW)?;
            let stat = fs::fstat(&file)?;
            // Its owner, also of a link in a sticky directory.
            if stat.st_uid == user.uid {
                return Ok(true);
            }
            if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink {
                links += 1;
                if links > MOST_LINKS {
                    return Err(Errno::LOOP.into());
                }
                let target = fs::readlinkat(&file, "", Vec::new())?;
                let target = PathBuf::from(OsStr::from_bytes(target.to_bytes()));
                if target.is_absolute() {
                    at = "/".into();
                }
                left.extend(steps(&target));
                can_replace = self.can_write(&self.open(&at)?, user)?;
            } else {
                at = entry;
                can_replace = self.can_write(&file, user)?;
            }
        }
        Ok(can_replace)
    }
}

/// The parts of a path, the first of them last.
fn steps(path: &Path) -> Vec<PathBuf> {
    let parts = path.components().rev().filter_map(|part| match part {
        Component::Normal(name) => Some(PathBuf::from(name)),
        Component::ParentDir => Some("..".into()),
        Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
    });
    parts.collect()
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

/// For reading what was opened only to look at it.
fn reopen(file: &OwnedFd) -> io::Result<File> {
    File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

/// Of the first `size` bytes. One that has grown since has another size next time.
fn hash_of(file: &OwnedFd, size: u64) -> io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    io::copy(&mut reopen(file)?.take(size), &mut hasher)?;
    Ok(hasher.finalize().into())
}

/// Without `.` and double slashes. Links and `..` stay.
fn tidy(path: &Path) -> PathBuf {
    path.components().collect()
}

/// A command, as sudo finds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    /// As sudo shows it: links in the directory are followed, and the file itself stays as it is named.
    pub path: PathBuf,
    /// The requester can make its name mean another program.
    ///
    /// **sudo has found its command before it asks PAM, and does not tell which file that is.** What is
    /// found here is found later. If the way to it could be changed in between, it can be another one.
    pub is_uncertain: bool,
}

/// Finds a command as sudo does: it looks through `path` unless there is a slash in the name.
pub fn resolve(
    root: &Root,
    command: &[u8],
    working: &Path,
    path: Option<&str>,
    user: &User,
) -> Option<Program> {
    let name = Path::new(OsStr::from_bytes(command));
    let mut is_uncertain = false;
    let found = if command.contains(&b'/') {
        working.join(name)
    } else {
        let directories = path?
            .split(':')
            .filter(|directory| directory.starts_with('/'));
        let mut candidates = directories.map(|directory| Path::new(directory).join(name));
        candidates.find(|candidate| {
            // Something may have been here a moment ago.
            is_uncertain |= candidate
                .parent()
                .is_some_and(|directory| root.can_change(directory, user));
            root.is_executable(candidate)
        })?
    };
    let resolved = root
        .canonical(found.parent()?)
        .ok()?
        .join(found.file_name()?);
    root.stat(&resolved).ok()?;
    Some(Program {
        is_uncertain: is_uncertain || root.can_change(&found, user),
        path: resolved,
    })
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

    fn me() -> User {
        User {
            uid: uid(),
            groups: vec![],
        }
    }

    fn find(path: &Path) -> Option<Found> {
        own().find(path, &me())
    }

    fn version(path: &Path) -> Version {
        let found = own().find_running(path, &me(), &mut Budget::new());
        found.unwrap().version
    }

    #[test]
    fn every_change_of_a_file_shows() {
        let directory = TempDir::new();
        let file = directory.path().join("script");
        std::fs::write(&file, "one").unwrap();
        assert!(find(&file).unwrap().is_changeable);
        let first = version(&file);
        assert_eq!(version(&file), first);

        std::fs::write(&file, "two").unwrap();
        let second = version(&file);
        assert_ne!(second.hash, first.hash);
        // The same contents in another file.
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, "two").unwrap();
        assert_ne!(version(&file), second);
    }

    #[test]
    fn a_link_that_the_user_can_change_makes_the_file_changeable() {
        let directory = TempDir::new();
        let link = directory.path().join("link");
        symlink("/usr/bin/env", &link).unwrap();
        let found = find(&link).unwrap();
        // Where it leads now is not what the phone should show.
        assert_eq!(found.path, link);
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
        assert_eq!(version(&file).hash, None);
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
        let find = |command: &str| {
            let found = resolve(&own(), command.as_bytes(), &place, Some(&path), &me());
            found.map(|program| program.path)
        };
        assert_eq!(find("tool"), None);
        let executable = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(&tool, executable).unwrap();
        for command in ["tool", "sbin/tool", "./bin/tool"] {
            assert_eq!(find(command).as_ref(), Some(&tool), "{command}");
        }
        // The last link stays: the phone shows both.
        symlink("tool", place.join("bin/link")).unwrap();
        assert_eq!(find("link"), Some(place.join("bin/link")));
        assert_eq!(resolve(&own(), b"tool", &place, None, &me()), None);
    }

    /// A user who owns none of this.
    fn stranger(groups: &[u32]) -> User {
        User {
            uid: 54321,
            groups: groups.to_vec(),
        }
    }

    #[test]
    fn every_part_of_the_way_counts() {
        let directory = TempDir::new();
        let place = directory.path().canonicalize().unwrap();
        let mode = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(&place, 0o755);
        for name in ["safe", "open", "sticky"] {
            std::fs::create_dir(place.join(name)).unwrap();
        }
        let file = place.join("safe/file");
        std::fs::write(&file, "").unwrap();
        // The way through a directory that others can write to, and back again.
        symlink(place.join("safe"), place.join("open/link")).unwrap();
        symlink(place.join("safe"), place.join("sticky/link")).unwrap();
        symlink("open/link/file", place.join("far")).unwrap();
        mode(&place.join("open"), 0o777);
        mode(&place.join("sticky"), 0o1777);
        let can_change = |path: &str| own().can_change(&place.join(path), &stranger(&[]));
        for path in [
            "safe/file",
            "sticky/link/file",
            "safe/../safe/file",
            "nothing",
            "no/thing",
        ] {
            assert!(!can_change(path), "{path}");
        }
        for path in [
            "open/link/file",
            "far",
            "safe/../open/link/file",
            "open/nothing",
        ] {
            assert!(can_change(path), "{path}");
        }
        mode(&file, 0o606);
        assert!(can_change("safe/file"));
        mode(&file, 0o664);
        assert!(!can_change("safe/file"));
        let group = std::os::unix::fs::MetadataExt::gid(&std::fs::metadata(&file).unwrap());
        assert!(own().can_change(&file, &stranger(&[group])));
        mode(&file, 0o644);
        assert!(!can_change("safe/file"));
        // The owner can always.
        assert!(own().can_change(&file, &me()));
    }

    #[test]
    fn links_in_a_circle_end() {
        let directory = TempDir::new();
        symlink("b", directory.path().join("a")).unwrap();
        symlink("a", directory.path().join("b")).unwrap();
        assert!(own().can_change(&directory.path().join("a"), &stranger(&[])));
    }

    #[test]
    fn a_program_is_uncertain_if_its_name_can_come_to_mean_another() {
        let directory = TempDir::new();
        let place = directory.path().canonicalize().unwrap();
        symlink("/usr/bin", place.join("link")).unwrap();
        let find = |command: &str, path: &str| {
            let found = resolve(&own(), command.as_bytes(), &place, Some(path), &me());
            found.unwrap().is_uncertain
        };
        if uid() == 0 {
            return;
        }
        assert!(!find("env", "/usr/bin"));
        assert!(!find("/usr/bin/env", ""));
        assert!(find("link/env", ""));
        // It is not in the first directory now, but may have been.
        assert!(find("env", &format!("{}:/usr/bin", place.display())));
        assert!(!find("env", "/nowhere:/usr/bin"));
    }
}
