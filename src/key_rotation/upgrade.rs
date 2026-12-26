//! Coordination with the host's upgrade scripts, which restart the service and
//! may put an older copy of the key directory back.

use std::{
    fs::{self, File, OpenOptions},
    io::ErrorKind,
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use super::{files, journal};
use crate::error::{Error, Result};

/// The upgrade scripts' state directory.
pub const UPGRADE_DIR: &str = "/opt/alohomora-upgrade";
/// Exists from the start of an upgrade until it has succeeded or was rolled back.
const PHASE_FILE: &str = "phase";
/// Locked while an upgrade or a rollback runs.
const LOCK_FILE: &str = ".lock";

/// In the key directory: the SHA-256 (lowercase hex, one per line) of every
/// `local_key.bin` that a rotation replaced. A backup that contains one of them
/// is older than the rotation, and must not be restored over the new keys.
pub const RETIRED_KEYS_FILE: &str = "retired-local-keys";

/// Refuse during an upgrade or rollback, and keep one from starting while the
/// returned lock is held. `None` if the host has no such scripts.
pub fn exclude(upgrade_dir: &Path) -> Result<Option<File>> {
    if !upgrade_dir.try_exists()? {
        return Ok(None);
    }
    let lock = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .open(upgrade_dir.join(LOCK_FILE))?;
    if !journal::try_lock(&lock, libc::LOCK_EX)? {
        return Err(Error::InvalidState(
            "an upgrade or rollback of alohomora-service is running; wait for it to end".into(),
        ));
    }
    if upgrade_dir.join(PHASE_FILE).try_exists()? {
        return Err(Error::InvalidState(format!(
            "an upgrade of alohomora-service was not completed. Run {}/bin/rollback.sh first",
            upgrade_dir.display()
        )));
    }
    Ok(Some(lock))
}

/// Record that backups with this `local_key.bin` are stale. Repeating it is harmless.
pub fn retire_local_key(key_dir: &Path, sha256: &str) -> Result {
    let path = key_dir.join(RETIRED_KEYS_FILE);
    let retired = match fs::read_to_string(&path) {
        Ok(retired) => retired,
        Err(err) if err.kind() == ErrorKind::NotFound => String::new(),
        Err(err) => return Err(err.into()),
    };
    if !retired.lines().any(|line| line == sha256) {
        files::write_atomically(&path, format!("{retired}{sha256}\n").as_bytes())?;
    }
    // Also if an interrupted run wrote it: it may not have got this far.
    files::sync_dir(key_dir)?;
    Ok(())
}
