//! A copy of the old keys and the old store together, made before a rotation.
//! Either half is useless, and harmful to restore, without the other.

use std::{
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::ErrorKind,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use super::files;
use crate::error::{Error, Result};

fn refused(message: impl std::fmt::Display) -> Error {
    Error::InvalidState(format!("nothing was changed: {message}"))
}

fn run_tar(arguments: &[&OsStr], stdout: Stdio) -> Result {
    let output = Command::new("tar")
        .args(arguments)
        .stdout(stdout)
        .stderr(Stdio::piped())
        .spawn()?
        .wait_with_output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(refused(format!(
            "the backup failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

/// Archive `key_dir` and `store` to the new file `target`, and compare the
/// archive with them. Member names are relative to `/`.
pub fn create(target: &Path, key_dir: &Path, store: &Path) -> Result {
    let parent = target
        .parent()
        .filter(|_| target.is_absolute())
        .ok_or_else(|| refused("the backup must be an absolute path to a file"))?;
    let directories: Vec<PathBuf> = [key_dir, store]
        .iter()
        .map(fs::canonicalize)
        .collect::<std::io::Result<_>>()?;
    let real_parent =
        fs::canonicalize(parent).map_err(|err| refused(format!("{}: {err}", parent.display())))?;
    if directories.iter().any(|dir| real_parent.starts_with(dir)) {
        return Err(refused("the backup must be outside the directories in it"));
    }
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(target)
        .map_err(|err| match err.kind() {
            ErrorKind::AlreadyExists => refused(format!(
                "{} exists; choose another file for the backup",
                target.display()
            )),
            _ => refused(format!("{}: {err}", target.display())),
        })?;

    let result = write(file, target, &directories);
    if result.is_err() {
        // Incomplete, and in the way of the next attempt.
        fs::remove_file(target)?;
    }
    result?;
    files::sync_dir(parent)?;
    Ok(())
}

fn write(file: File, target: &Path, directories: &[PathBuf]) -> Result {
    let [key_dir, store] = directories else {
        unreachable!("the key directory and the store");
    };
    let members = std::iter::once(key_dir)
        // The store is normally inside the key directory.
        .chain((!store.starts_with(key_dir)).then_some(store))
        .map(|dir| dir.strip_prefix("/").map(Path::as_os_str))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(refused)?;
    let options = ["--create", "--directory=/", "--"].map(OsStr::new);
    let arguments = [options.as_slice(), &members].concat();
    run_tar(&arguments, file.try_clone()?.into())?;
    file.sync_all()?;
    let options = ["--compare", "--directory=/", "--file"].map(OsStr::new);
    run_tar(
        &[options.as_slice(), &[target.as_os_str()]].concat(),
        Stdio::piped(),
    )
}
