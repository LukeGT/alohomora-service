//! Copies of the old daemon's files, and the proof that they are the same.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    process::Command,
};

use rustix::fs::{renameat_with, syncfs, RenameFlags, CWD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::super::{failed, show::escape, ToolError};

/// Beside the file that it is going to replace. sudo ignores such a name.
const BESIDE: &str = ".alohomora-migrate";

/// A file, a directory or a link, with everything that counts about it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    mode: u32,
    user: u32,
    group: u32,
    kind: Kind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Kind {
    Directory,
    Link(PathBuf),
    File {
        sha256: String,
        /// In nanoseconds: the old daemon takes it for the time at which a secret was changed.
        modified: i64,
    },
}

/// Everything below a path, by the path relative to it. Empty if there is nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Tree(BTreeMap<PathBuf, Entry>);

impl Tree {
    pub fn of(path: &Path) -> Result<Self, ToolError> {
        let mut tree = Self::default();
        tree.add(path, Path::new(""))
            .map_err(|error| about(path, &error))?;
        Ok(tree)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn add(&mut self, root: &Path, inside: &Path) -> io::Result<()> {
        // `join` with nothing would add a slash, which follows a link.
        let path = match inside.as_os_str().is_empty() {
            true => root.to_owned(),
            false => root.join(inside),
        };
        let about = match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            about => about?,
        };
        let kind = about.file_type();
        // gpg's agent leaves some. They mean nothing without the program that made them.
        if kind.is_socket() {
            return Ok(());
        }
        let kind = if kind.is_dir() {
            for entry in fs::read_dir(&path)? {
                self.add(root, &inside.join(entry?.file_name()))?;
            }
            Kind::Directory
        } else if kind.is_symlink() {
            Kind::Link(fs::read_link(&path)?)
        } else if kind.is_file() {
            let mut hash = Sha256::new();
            io::copy(&mut File::open(&path)?, &mut hash)?;
            Kind::File {
                sha256: format!("{:x}", hash.finalize()),
                modified: about.mtime() * 1_000_000_000 + about.mtime_nsec(),
            }
        } else {
            return Err(io::Error::other("it is neither a file nor a directory"));
        };
        let entry = Entry {
            mode: about.mode() & 0o7777,
            user: about.uid(),
            group: about.gid(),
            kind,
        };
        self.0.insert(inside.to_owned(), entry);
        Ok(())
    }
}

pub fn about(path: &Path, error: &io::Error) -> ToolError {
    let path = escape(path.as_os_str().as_encoded_bytes());
    failed(format!("{path}: {error}"))
}

/// Copies whatever is there, with owners, modes and times, and compares it. `to` must not exist.
/// It is on the disk afterwards.
pub fn copy(from: &Path, to: &Path) -> Result<Tree, ToolError> {
    let tree = Tree::of(from)?;
    if tree.is_empty() {
        return Ok(tree);
    }
    let parent = parent(to);
    fs::create_dir_all(parent).map_err(|error| about(parent, &error))?;
    let output = Command::new("cp")
        .args(["-a", "-T", "--"])
        .args([from, to])
        .output()?;
    if !output.status.success() {
        return Err(failed(escape(output.stderr.trim_ascii())));
    }
    sync(parent)?;
    match Tree::of(to)? == tree {
        true => Ok(tree),
        false => Err(failed(format!(
            "{} is not as it should be after it was copied",
            to.display()
        ))),
    }
}

/// Makes `path` what `tree` describes, from the copy of it. It does nothing if it is that already, and after a
/// crash it can be repeated. `path` is there all the time.
pub fn restore(path: &Path, copy_of_it: &Path, tree: &Tree) -> Result<(), ToolError> {
    // There was none when the copy was made. What is there now is not the old daemon's.
    if tree.is_empty() || Tree::of(path)? == *tree {
        return Ok(());
    }
    let beside = with_suffix(path, BESIDE);
    remove(&beside)?;
    if copy(copy_of_it, &beside)? != *tree {
        return Err(failed(format!("{} was changed", copy_of_it.display())));
    }
    let failed_at = |error: io::Error| about(path, &error);
    let is_there = fs::symlink_metadata(path).is_ok();
    // A directory cannot be renamed over another, but the two can change places.
    match is_there {
        true => renameat_with(CWD, &beside, CWD, path, RenameFlags::EXCHANGE).map_err(Into::into),
        false => fs::rename(&beside, path),
    }
    .map_err(failed_at)?;
    sync(parent(path))?;
    remove(&beside)
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

pub fn parent(path: &Path) -> &Path {
    path.parent().unwrap_or(Path::new("/"))
}

/// Whatever it is, if it is there.
pub fn remove(path: &Path) -> Result<(), ToolError> {
    let removed = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => Err(error),
        Ok(about) if about.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
    };
    removed.map_err(|error| about(path, &error))
}

/// Everything on the file system of this directory, with all names.
pub fn sync(directory: &Path) -> Result<(), ToolError> {
    let sync = || Ok(syncfs(File::open(directory)?)?);
    sync().map_err(|error| about(directory, &error))
}

/// Moves a directory, and can be repeated after a crash. Either is there, before and after.
pub fn rename(from: &Path, to: &Path) -> Result<(), ToolError> {
    if fs::symlink_metadata(from).is_err() && fs::symlink_metadata(to).is_ok() {
        return Ok(());
    }
    if fs::symlink_metadata(to).is_ok() {
        return Err(failed(format!("{} is there already", to.display())));
    }
    fs::rename(from, to).map_err(|error| about(from, &error))?;
    sync(parent(from))?;
    sync(parent(to))
}

/// Writes a small file in one step.
pub fn write(path: &Path, contents: &[u8], mode: u32) -> Result<(), ToolError> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let beside = with_suffix(path, BESIDE);
    remove(&beside)?;
    let write = || {
        let mut file = File::options()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&beside)?;
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&beside, path)?;
        File::open(parent(path))?.sync_all()
    };
    write().map_err(|error| about(path, &error))
}
