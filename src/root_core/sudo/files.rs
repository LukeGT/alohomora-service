//! Files as the sudo process sees them. It may have another root and other mounts than the core, whose
//! sandbox hides `/home` and `/tmp`, so every path is resolved from the process's own root directory.
//!
//! **What a path names is certain only if that is proven** ([`Root::is_certain`]): nobody but root can
//! change, replace, remove or create anything on the way to it. Whatever cannot be proven is uncertain,
//! and the phone warns about it.

use std::{
    cell::RefCell,
    collections::HashMap,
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
/// In Linux, for the name of a file and for a path with the zero at its end.
const LONGEST_NAME: usize = 255;
const LONGEST_PATH: usize = 4096;
/// As many as Linux follows.
const MOST_LINKS: usize = 40;
/// How often a file is opened again because something was renamed or mounted at the same time. Anybody
/// can cause that by renaming files of their own all the time.
const MOST_TRIES: usize = 10_000;
/// File systems that keep the owners and modes that this machine gave them: ext, XFS, Btrfs, tmpfs,
/// overlayfs, SquashFS, ZFS, F2FS, EROFS and bcachefs. FUSE is not one: any user can make one that says
/// that its files are root's.
const FILE_SYSTEMS: &[u64] = &[
    0xef53,
    0x5846_5342,
    0x9123_683e,
    0x0102_1994,
    0x794c_7630,
    0x7371_7368,
    0x2fc1_2fc1,
    0xf2f5_2010,
    0xe0f5_e1e2,
    0xca45_1a4e,
];

/// The root directory of a process.
pub struct Root {
    directory: OwnedFd,
    /// Where that is, as the kernel shows paths: `/` unless it was changed.
    path: PathBuf,
    /// Whose files are certain: root's, but for tests.
    owner: u32,
    /// Whether only root can change what is in a directory, by its real path. This lives no longer
    /// than reading one process, and there can be thousands of files in the same directory.
    closed: RefCell<HashMap<PathBuf, bool>>,
    /// [`MOST_TRIES`], but for tests.
    tries: usize,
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

/// A file, by what the phone shows of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// With every link followed if it is certain, and otherwise as it was named.
    pub path: PathBuf,
    pub is_certain: bool,
}

/// One that will run, and what it is now.
pub struct Running {
    pub file: Found,
    /// `None` if there is no regular file now.
    pub version: Option<Version>,
    /// Its first bytes. They say what runs a script.
    pub start: Vec<u8>,
}

/// How much may still be done for one request. The user can name very many files, and many ways to them.
pub struct Budget {
    /// How many bytes may be read.
    read: u64,
    /// How many may be looked at, as the room that they take.
    room: usize,
}

/// Enough for 50,000 files.
const MOST_ROOM: usize = 64 * 1024 * 1024;
/// What looking at one takes, besides its name.
const EACH: usize = 512;

impl Budget {
    pub fn new() -> Self {
        Self {
            read: MOST_READ,
            room: MOST_ROOM,
        }
    }

    /// Whether there is room for one more, whose name has this length. Once there is none, there never is again.
    pub fn allows(&mut self, length: usize) -> bool {
        self.room = self.room.saturating_sub(EACH + length);
        !self.is_spent()
    }

    pub fn is_spent(&self) -> bool {
        self.room == 0
    }
}

impl Root {
    pub fn of(pid: u32) -> io::Result<Self> {
        let path = format!("/proc/{pid}/root");
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let directory = fs::open(path, flags, Mode::empty())?;
        Self::at(directory, 0)
    }

    fn at(directory: OwnedFd, owner: u32) -> io::Result<Self> {
        Ok(Self {
            path: path_of(&directory)?,
            directory,
            owner,
            closed: RefCell::default(),
            tries: MOST_TRIES,
        })
    }

    fn open(&self, path: &Path) -> io::Result<OwnedFd> {
        self.open_with(path, OFlags::empty())
    }

    fn open_with(&self, path: &Path, more: OFlags) -> io::Result<OwnedFd> {
        // Without the last, `/dev/stdin` would be the core's own.
        let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS;
        let flags = OFlags::PATH | OFlags::CLOEXEC | more;
        for _ in 0..self.tries {
            match fs::openat2(&self.directory, path, flags, Mode::empty(), resolve) {
                // Something was renamed at the same time, anywhere on the machine.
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

    /// An error if that cannot be told.
    fn is_executable(&self, path: &Path) -> io::Result<bool> {
        match self.stat(path) {
            Ok(stat) => Ok(is_file(&stat) && stat.st_mode & 0o111 != 0),
            Err(error) if names_nothing(&error, path) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// `None` if there is no such regular file now. **If that cannot be told, it is an uncertain one**, or
    /// whoever keeps this from looking at a file could hide it. `path` is absolute.
    pub fn find(&self, path: &Path) -> Option<Found> {
        match self.look(path) {
            Ok(seen) => seen.map(|(real, _, _)| self.found(path, Some(real))),
            Err(_) => Some(self.found(path, None)),
        }
    }

    /// The same for one that will run, also if it is not there. It can still be made.
    pub fn find_running(&self, path: &Path, budget: &mut Budget) -> Running {
        let Ok(Some((real, file, stat))) = self.look(path) else {
            return Running {
                file: self.found(path, None),
                version: None,
                start: Vec::new(),
            };
        };
        let found = self.found(path, Some(real));
        let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
        let hash = if !found.is_certain && size <= budget.read {
            budget.read -= size;
            hash_of(&file, size).ok()
        } else {
            None
        };
        let mut start = Vec::new();
        // One that cannot be read says nothing about what runs it.
        let _ = reopen(&file).and_then(|file| file.take(FIRST_LINE).read_to_end(&mut start));
        Running {
            file: found,
            version: Some(Version {
                facts: facts(&stat),
                hash,
            }),
            start,
        }
    }

    fn found(&self, path: &Path, real: Option<PathBuf>) -> Found {
        match real.filter(|_| self.is_certain(path)) {
            Some(path) => Found {
                path,
                is_certain: true,
            },
            // Where it leads now, if anywhere, says nothing about later.
            None => Found {
                path: tidy(path),
                is_certain: false,
            },
        }
    }

    /// `None` if it is certain that there is no regular file.
    fn look(&self, path: &Path) -> io::Result<Option<(PathBuf, OwnedFd, Stat)>> {
        let file = match self.open(path) {
            Err(error) if names_nothing(&error, path) => return Ok(None),
            file => file?,
        };
        let stat = fs::fstat(&file)?;
        if !is_file(&stat) {
            return Ok(None);
        }
        Ok(Some((self.path_in(&file)?, file, stat)))
    }

    /// Which directory this is, whatever its name.
    pub fn identity(&self, path: &Path) -> io::Result<[i128; 2]> {
        let [device, inode, ..] = facts(&self.stat(path)?);
        Ok([device, inode])
    }

    /// Whether it is proven that root alone decides what this path names, **or that it names nothing**.
    /// Every directory on the way has to be root's and closed to everybody else, also behind links, and
    /// so does the file. It makes no difference that a directory is sticky: anybody can still add
    /// entries to it, and could have had one there before.
    pub fn is_certain(&self, path: &Path) -> bool {
        // What cannot be read is not proven.
        self.prove(path).unwrap_or(false)
    }

    fn prove(&self, path: &Path) -> io::Result<bool> {
        if !path.is_absolute() {
            return Ok(false);
        }
        let mut left: Vec<PathBuf> = steps(path);
        let mut at = PathBuf::from("/");
        let mut links = 0;
        // Here `at` is a directory, and nothing before it can be changed.
        while let Some(step) = left.pop() {
            if !self.is_closed_directory(&at)? {
                return Ok(false);
            }
            if step == Path::new("..") {
                at.pop();
                continue;
            }
            let entry = at.join(&step);
            if self.closed.borrow().get(&entry) == Some(&true) {
                at = entry;
                continue;
            }
            let file = match self.open_with(&entry, OFlags::NOFOLLOW) {
                // Only root could make it.
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
                file => file?,
            };
            let stat = fs::fstat(&file)?;
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::Symlink => {
                    links += 1;
                    if links > MOST_LINKS {
                        return Ok(false);
                    }
                    let target = fs::readlinkat(&file, "", Vec::new())?;
                    let target = PathBuf::from(OsStr::from_bytes(target.to_bytes()));
                    if target.is_absolute() {
                        at = "/".into();
                    }
                    left.extend(steps(&target));
                }
                FileType::Directory => at = entry,
                FileType::RegularFile => return Ok(left.is_empty() && self.is_closed(&file)?),
                // A pipe or a device says nothing about what comes out of it.
                _ => return Ok(false),
            }
        }
        self.is_closed_directory(&at)
    }

    fn is_closed_directory(&self, path: &Path) -> io::Result<bool> {
        if let Some(is_closed) = self.closed.borrow().get(path) {
            return Ok(*is_closed);
        }
        let is_closed = self.is_closed(&self.open(path)?)?;
        self.closed.borrow_mut().insert(path.to_owned(), is_closed);
        Ok(is_closed)
    }

    /// Whether it is proven that only root can write to it.
    fn is_closed(&self, file: &OwnedFd) -> io::Result<bool> {
        let stat = fs::fstat(file)?;
        // Others invent owners, or have them from another machine.
        let is_known = FILE_SYSTEMS.contains(&(fs::fstatfs(file)?.f_type as u64 & 0xffff_ffff));
        let by_group = stat.st_mode & 0o020 != 0 && stat.st_gid != 0;
        let by_others = stat.st_mode & 0o002 != 0;
        // An access list can let in anybody.
        let list = fs::getxattr(
            format!("/proc/self/fd/{}", file.as_raw_fd()),
            "system.posix_acl_access",
            &mut [0; 0],
        );
        let has_no_list = matches!(list, Err(Errno::NODATA | Errno::OPNOTSUPP));
        Ok(is_known && stat.st_uid == self.owner && !by_group && !by_others && has_no_list)
    }
}

/// Whether an error says that nothing has this path.
fn names_nothing(error: &io::Error, path: &Path) -> bool {
    match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => true,
        // A name can be too long for any file, as a text among the arguments often is. A whole path can only be
        // too long from here: the command may start in a directory further down.
        _ if error.raw_os_error() == Some(Errno::NAMETOOLONG.raw_os_error()) => {
            path.iter().any(|name| name.len() > LONGEST_NAME)
        }
        _ => false,
    }
}

/// Whether a program could open something by this argument. Linux takes no longer paths.
pub fn can_be_a_path(argument: &[u8]) -> bool {
    argument.len() < LONGEST_PATH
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

/// A command, as it can be found now.
///
/// **sudo has found its command before it asks PAM, and does not tell which file that is.** What is
/// found here is found later. If it is not certain, it can be another one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    /// As sudo shows it: links in the directory are followed, and the file itself stays as it is
    /// named. `None` if there is none now.
    pub path: Option<PathBuf>,
    pub is_certain: bool,
}

/// Finds a command as sudo does: it looks through `path` unless there is a slash in the name. Without
/// `path`, that is not known.
pub fn resolve(root: &Root, command: &[u8], working: &Path, path: Option<&str>) -> Program {
    let name = Path::new(OsStr::from_bytes(command));
    let mut is_certain = true;
    let found = if command.contains(&b'/') {
        let found = working.join(name);
        is_certain = root.is_certain(&found);
        Some(found)
    } else {
        // Up to the first that is there, the name must not have meant anything else before.
        path.and_then(|path| {
            let mut candidates = path
                .split(':')
                .map(|directory| Path::new(directory).join(name));
            candidates.find(|candidate| {
                let is_executable = root.is_executable(candidate);
                // If this one may be there, a later one is not certain.
                is_certain &= root.is_certain(candidate) && is_executable.is_ok();
                candidate.is_absolute() && is_executable.unwrap_or(false)
            })
        })
    };
    let resolved = found.and_then(|found| {
        let directory = root.canonical(found.parent()?).ok()?;
        let resolved = directory.join(found.file_name()?);
        root.look(&resolved).ok()?.map(|_| resolved)
    });
    Program {
        is_certain: is_certain && resolved.is_some(),
        path: resolved,
    }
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
        own().find(path)
    }

    fn version(path: &Path) -> Version {
        let running = own().find_running(path, &mut Budget::new());
        running.version.unwrap()
    }

    #[test]
    fn every_change_of_a_file_shows() {
        let directory = TempDir::new();
        let file = directory.path().join("script");
        std::fs::write(&file, "one").unwrap();
        assert!(!find(&file).unwrap().is_certain);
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
    fn a_link_that_is_not_roots_makes_the_file_uncertain() {
        let directory = TempDir::new();
        let link = directory.path().join("link");
        symlink("/usr/bin/env", &link).unwrap();
        let found = find(&link).unwrap();
        // Where it leads now is not what the phone should show.
        assert_eq!(found.path, link);
        assert!(!found.is_certain);
        assert!(find(Path::new("/usr/bin/env")).unwrap().is_certain);
    }

    #[test]
    fn only_regular_files_are_found() {
        let directory = TempDir::new();
        assert!(find(directory.path()).is_none());
        assert!(find(Path::new("/dev/null")).is_none());
        // The core's own input is not taken for it.
        let input = find(Path::new("/dev/stdin")).unwrap();
        assert_eq!((input.path, input.is_certain), ("/dev/stdin".into(), false));
        assert!(find(&directory.path().join("nothing")).is_none());
    }

    /// Whoever keeps this from looking at a file must not hide it by that.
    #[test]
    fn a_file_that_cannot_be_looked_at_is_uncertain() {
        let directory = TempDir::new();
        let place = directory.path().canonicalize().unwrap();
        let own = own();
        let is_shown = |root: &Root, path: &Path| {
            let found = root.find(path);
            found.is_some_and(|found| !found.is_certain && found.path == path)
        };
        // Files are renamed all the time, so that no path is ever followed to its end.
        let mut busy = Root::of(std::process::id()).unwrap();
        busy.tries = 0;
        std::fs::write(place.join("file"), "").unwrap();
        assert!(is_shown(&busy, &place.join("file")));
        // Links in a circle can be put right after this.
        symlink("b", place.join("a")).unwrap();
        symlink("a", place.join("b")).unwrap();
        assert!(is_shown(&own, &place.join("a")));
        // A path that is too long from the root, but not from the directory of the command.
        let deep = place.join(format!("{}file", "../".repeat(1500)));
        assert!(is_shown(&own, &deep));
        // Where nothing is, there is nothing to show.
        assert_eq!(own.find(&place.join("nothing")), None);
        assert_eq!(own.find(&place.join("file/below")), None);
        assert_eq!(own.find(&place.join("a text ".repeat(100))), None);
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
        let find = |command: &str| resolve(&own(), command.as_bytes(), &place, Some(&path)).path;
        assert_eq!(find("tool"), None);
        let executable = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(&tool, executable).unwrap();
        for command in ["tool", "sbin/tool", "./bin/tool"] {
            assert_eq!(find(command).as_ref(), Some(&tool), "{command}");
        }
        // The last link stays: the phone shows both.
        symlink("tool", place.join("bin/link")).unwrap();
        assert_eq!(find("link"), Some(place.join("bin/link")));
        let unknown = resolve(&own(), b"tool", &place, None);
        assert_eq!((unknown.path, unknown.is_certain), (None, false));
    }

    /// A directory as the root of everything, whose owner takes the place of root.
    fn world(directory: &TempDir) -> Root {
        mode(directory.path(), 0o755);
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let opened = fs::open(directory.path(), flags, Mode::empty()).unwrap();
        Root::at(opened, uid()).unwrap()
    }

    fn mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn it_is_certain_only_if_everything_on_the_way_is_closed() {
        let directory = TempDir::new();
        let root = world(&directory);
        let place = directory.path();
        for (name, bits) in [
            ("safe", 0o755),
            ("open", 0o777),
            ("sticky", 0o1777),
            ("group", 0o775),
        ] {
            std::fs::create_dir(place.join(name)).unwrap();
            std::fs::write(place.join(name).join("file"), "").unwrap();
            symlink("/safe", place.join(name).join("link")).unwrap();
            mode(&place.join(name), bits);
        }
        symlink("open/link/file", place.join("far")).unwrap();
        symlink("safe/link/file", place.join("near")).unwrap();
        std::fs::write(place.join("safe/writable"), "").unwrap();
        mode(&place.join("safe/writable"), 0o666);
        for path in [
            "/safe/file",
            "/safe/link/file",
            "/safe/../safe/file",
            "/near",
            // Only root could make these.
            "/safe/nothing",
            "/no/thing",
        ] {
            assert!(root.is_certain(Path::new(path)), "{path}");
        }
        for path in [
            "/open/file",
            "/open/link/file",
            "/far",
            "/safe/../open/link/file",
            "/sticky/file",
            "/sticky/link/file",
            "/group/file",
            "/safe/writable",
            "/open/nothing",
            "/sticky/nothing",
            "/open/no/thing",
            "safe/file",
            "/safe/file/below",
        ] {
            assert!(!root.is_certain(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn what_is_not_roots_or_is_no_file_is_uncertain() {
        let directory = TempDir::new();
        std::fs::write(directory.path().join("file"), "").unwrap();
        let root = world(&directory);
        assert!(root.is_certain(Path::new("/file")));
        let of_somebody_else = Root {
            owner: uid() + 1,
            ..world(&directory)
        };
        assert!(!of_somebody_else.is_certain(Path::new("/file")));
        for path in ["/dev/null", "/dev/stdin", "/proc/self/exe", "/proc/version"] {
            assert!(!own().is_certain(Path::new(path)), "{path}");
        }
        symlink("b", directory.path().join("a")).unwrap();
        symlink("a", directory.path().join("b")).unwrap();
        assert!(!root.is_certain(Path::new("/a")));
    }

    /// Something on the way that somebody else than root can use.
    #[derive(Clone, Copy, Debug)]
    enum Hole {
        OpenDirectory,
        StickyDirectory,
        GroupDirectory,
        /// The name is missing in a directory of each of these kinds.
        AbsentInOpen,
        AbsentInSticky,
        /// A link in an open directory, which leads back to a closed one.
        LinkInOpen,
        LinkInSticky,
        /// A closed link that leads through an open directory.
        LinkThroughOpen,
        WritableFile,
    }

    const HOLES: &[Hole] = &[
        Hole::OpenDirectory,
        Hole::StickyDirectory,
        Hole::GroupDirectory,
        Hole::AbsentInOpen,
        Hole::AbsentInSticky,
        Hole::LinkInOpen,
        Hole::LinkInSticky,
        Hole::LinkThroughOpen,
        Hole::WritableFile,
    ];

    /// Makes a route of random parts in a directory, with `hole` somewhere on it if there is one. The
    /// path of the program at its end, from the root of everything.
    fn route(place: &Path, name: &str, hole: Option<Hole>, random: &mut impl rand::Rng) -> PathBuf {
        let length = random.gen_range(1..6);
        let hole_at = random.gen_range(0..length);
        // `real` is where the parts are made, and `typed` what leads there.
        let mut real = PathBuf::from(format!("route-{}", random.gen::<u64>()));
        let on_disk = |path: &Path| place.join(path);
        std::fs::create_dir(on_disk(&real)).unwrap();
        let mut typed = Path::new("/").join(&real);
        let link = |at: &Path, target: &Path| symlink(target, on_disk(at)).unwrap();
        for step in 0..length {
            let hole = hole.filter(|_| step == hole_at);
            let part = format!("part-{step}");
            let next = real.join(&part);
            let aside = real.join(format!("aside-{step}"));
            std::fs::create_dir(on_disk(&next)).unwrap();
            std::fs::create_dir(on_disk(&aside)).unwrap();
            typed.push(&part);
            match hole {
                Some(Hole::OpenDirectory) => mode(&on_disk(&next), 0o777),
                Some(Hole::StickyDirectory) => mode(&on_disk(&next), 0o1777),
                Some(Hole::GroupDirectory) => mode(&on_disk(&next), 0o775),
                Some(kind @ (Hole::AbsentInOpen | Hole::AbsentInSticky)) => {
                    let bits = match kind {
                        Hole::AbsentInOpen => 0o777,
                        _ => 0o1777,
                    };
                    mode(&on_disk(&next), bits);
                    return typed.join("absent").join(name);
                }
                Some(kind @ (Hole::LinkInOpen | Hole::LinkInSticky)) => {
                    link(&aside.join("back"), &Path::new("/").join(&next));
                    let bits = match kind {
                        Hole::LinkInOpen => 0o777,
                        _ => 0o1777,
                    };
                    mode(&on_disk(&aside), bits);
                    typed.pop();
                    typed.push(format!("aside-{step}/back"));
                }
                Some(Hole::LinkThroughOpen) => {
                    link(&aside.join("back"), &Path::new("/").join(&next));
                    mode(&on_disk(&aside), 0o777);
                    link(&real.join(format!("far-{step}")), &aside_link(step));
                    typed.pop();
                    typed.push(format!("far-{step}"));
                }
                Some(Hole::WritableFile) | None => match random.gen_range(0..4) {
                    // Closed ways that look unusual.
                    0 => typed.push("."),
                    1 => typed.push(format!("../{part}")),
                    2 => {
                        link(&aside.join("back"), &Path::new("..").join(&part));
                        typed.pop();
                        typed.push(format!("aside-{step}/back"));
                    }
                    _ => {}
                },
            }
            real = next;
        }
        let program = on_disk(&real).join(name);
        std::fs::write(&program, "").unwrap();
        mode(&program, 0o755);
        if matches!(hole, Some(Hole::WritableFile)) {
            mode(&program, 0o777);
        }
        typed.join(name)
    }

    fn aside_link(step: usize) -> PathBuf {
        PathBuf::from(format!("aside-{step}/back"))
    }

    /// Whatever else is on the way, one hole anywhere is enough. This is for paths, and for commands
    /// that are looked for in several directories.
    #[test]
    fn no_route_with_a_hole_is_ever_certain() {
        use rand::{seq::SliceRandom, Rng, SeedableRng};
        for seed in 0..600 {
            let mut random = rand::rngs::StdRng::seed_from_u64(seed);
            let directory = TempDir::new();
            let root = world(&directory);
            let place = directory.path();
            let hole = *HOLES.choose(&mut random).unwrap();
            let closed = route(place, "tool", None, &mut random);
            let holed = route(place, "tool", Some(hole), &mut random);
            let what = format!("seed {seed}: {hole:?} in {holed:?}, and {closed:?}");
            assert!(root.is_certain(&closed), "{what}");
            assert!(!root.is_certain(&holed), "{what}");

            let resolve = |command: &Path, path: &str| {
                let command = command.as_os_str().as_bytes();
                resolve(&root, command, Path::new("/"), Some(path)).is_certain
            };
            assert!(resolve(&closed, ""), "{what}");
            assert!(!resolve(&holed, ""), "{what}");

            // The one with the hole is searched first. Its tool may be gone by now.
            let [closed, holed] = [&closed, &holed].map(|tool| tool.parent().unwrap().to_owned());
            if random.gen() {
                let _ =
                    std::fs::remove_file(place.join(holed.strip_prefix("/").unwrap()).join("tool"));
            }
            let [closed, holed] = [closed, holed].map(|path| path.to_str().unwrap().to_owned());
            let name = Path::new("tool");
            // A file that others can write to is no hole once it is gone.
            if !matches!(hole, Hole::WritableFile) {
                assert!(
                    !resolve(name, &format!("/nowhere:{holed}:{closed}")),
                    "{what}"
                );
            }
            assert!(
                resolve(name, &format!("/nowhere:{closed}:{holed}")),
                "{what}"
            );
            assert!(!resolve(name, &format!("relative:{closed}")), "{what}");
            assert!(!resolve(name, "/nowhere"), "{what}");
        }
    }
}
