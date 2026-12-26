//! The switch from the old files to the new ones, which can be resumed after a crash.
//!
//! The name of the rotation's directory, inside the key directory, says how far
//! it got. Each step to the next name is one atomic rename:
//!
//! 1. [`PREPARING`]: new files are being written. The old ones are in use and
//!    untouched, so an interrupted rotation is simply discarded.
//! 2. [`SWITCHING`]: the new files are complete and verified, and are being
//!    copied into place. This can only be completed, which needs no key and no
//!    approval. The live files are a mixture, so the service must not start.
//! 3. [`ERASING`]: the new files are in use. Only old copies are left to erase.

use std::{
    fs::{self, File},
    io::ErrorKind,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use super::{
    files::{self, Attributes},
    upgrade, Step,
};
use crate::{
    error::{Error, Result},
    key_store::{self, LOCAL_KEY_FILE, TEMP_PAIRING_KEYS_DIR},
};

const PREPARING: &str = "key-rotation.preparing";
const SWITCHING: &str = "key-rotation.switching";
const ERASING: &str = "key-rotation.erasing";

const JOURNAL_FILE: &str = "journal.json";
const NEW_DIR: &str = "new";
const OLD_DIR: &str = "old";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Preparing,
    Switching,
    Erasing,
}

impl Phase {
    pub fn read(key_dir: &Path) -> Result<Self> {
        for (name, phase) in [
            (SWITCHING, Self::Switching),
            (ERASING, Self::Erasing),
            (PREPARING, Self::Preparing),
        ] {
            if key_dir.join(name).try_exists()? {
                return Ok(phase);
            }
        }
        Ok(Self::Idle)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Area {
    Keys,
    Store,
}

impl Area {
    fn dir_name(self) -> &'static str {
        match self {
            Area::Keys => "keys",
            Area::Store => "store",
        }
    }
}

/// One file that is encrypted with an old key.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub area: Area,
    /// Relative to the key directory or the password store directory.
    pub path: PathBuf,
    pub old_sha256: String,
    pub new_sha256: String,
    pub attributes: Attributes,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub store_dir: PathBuf,
    pub entries: Vec<Entry>,
}

/// Whether the lock was free. It is released when `file` is closed.
pub fn try_lock(file: &File, operation: libc::c_int) -> std::io::Result<bool> {
    if unsafe { libc::flock(file.as_raw_fd(), operation | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.kind() == ErrorKind::WouldBlock {
        Ok(false)
    } else {
        Err(err)
    }
}

/// Keep the keys from being rotated for as long as the returned lock is held.
/// Fails if they are being rotated, or a rotation was interrupted half-way.
pub fn use_keys(key_dir: &Path) -> Result<Option<File>> {
    let lock = match File::open(key_dir) {
        // Not set up yet, so there is nothing to rotate.
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        dir => dir?,
    };
    if !try_lock(&lock, libc::LOCK_SH)? {
        return Err(Error::InvalidState(
            "the keys are being rotated; try again when that is done".into(),
        ));
    }
    match Phase::read(key_dir)? {
        Phase::Idle | Phase::Preparing => {}
        Phase::Switching => {
            return Err(Error::InvalidState(
                "a key rotation was interrupted and some files still use the old keys. Nothing is \
                 lost. As root, stop alohomora-service, run `alohomora-setup --rotate-keys` again \
                 to complete it (no approval needed), then start alohomora-service"
                    .into(),
            ))
        }
        Phase::Erasing => log::warn!(
            "The keys were rotated, but old copies are left. Stop the service and run \
             `alohomora-setup --rotate-keys` again to erase them"
        ),
    }
    Ok(Some(lock))
}

/// Exclude the service, the setup tool and other rotations.
pub fn lock_for_rotation(key_dir: &Path) -> Result<File> {
    let lock = File::open(key_dir)?;
    if try_lock(&lock, libc::LOCK_EX)? {
        Ok(lock)
    } else {
        Err(Error::InvalidState(
            "the keys are in use by alohomora-service or alohomora-setup; stop it first".into(),
        ))
    }
}

/// The new and old copies while they are being written.
pub struct Preparation<'a> {
    key_dir: &'a Path,
}

impl<'a> Preparation<'a> {
    pub fn start(key_dir: &'a Path) -> Result<Self> {
        discard_preparation(key_dir)?;
        files::create_private_dir(&key_dir.join(PREPARING))?;
        Ok(Self { key_dir })
    }

    fn copy_path(&self, which: &str, area: Area, path: &Path) -> PathBuf {
        copy_path(&self.key_dir.join(PREPARING), which, area, path)
    }

    /// Returns where the new contents were written, to verify them.
    pub fn write(&self, area: Area, path: &Path, old: &[u8], new: &[u8]) -> Result<PathBuf> {
        files::write_private(&self.copy_path(OLD_DIR, area, path), old)?;
        let new_path = self.copy_path(NEW_DIR, area, path);
        files::write_private(&new_path, new)?;
        Ok(new_path)
    }

    /// From here on the rotation can only be completed.
    pub fn commit(self, journal: &Journal) -> Result {
        let dir = self.key_dir.join(PREPARING);
        let json = serde_json::to_vec_pretty(journal)
            .map_err(|err| Error::InvalidState(format!("cannot write the journal: {err}")))?;
        files::write_private(&dir.join(JOURNAL_FILE), &json)?;
        files::sync_tree(&dir)?;
        fs::rename(dir, self.key_dir.join(SWITCHING))?;
        files::sync_dir(self.key_dir)?;
        Ok(())
    }
}

pub fn discard_preparation(key_dir: &Path) -> Result {
    Ok(files::erase_tree(&key_dir.join(PREPARING))?)
}

fn copy_path(dir: &Path, which: &str, area: Area, path: &Path) -> PathBuf {
    dir.join(which).join(area.dir_name()).join(path)
}

/// Put every new file in place. Repeating this after an interruption is harmless.
pub fn switch(key_dir: &Path, checkpoint: &(dyn Fn(Step) + Sync)) -> Result<Journal> {
    let dir = key_dir.join(SWITCHING);
    let journal: Journal = serde_json::from_slice(&fs::read(dir.join(JOURNAL_FILE))?)
        .map_err(|err| Error::InvalidState(format!("cannot read the journal: {err}")))?;
    let root = |area| match area {
        Area::Keys => key_dir,
        Area::Store => journal.store_dir.as_path(),
    };

    // Before anything is replaced: from here on, older backups no longer fit.
    for entry in &journal.entries {
        if entry.area == Area::Keys && entry.path == Path::new(LOCAL_KEY_FILE) {
            upgrade::retire_local_key(key_dir, &entry.old_sha256)?;
        }
    }
    for entry in &journal.entries {
        checkpoint(Step::Switch);
        switch_entry(&dir, root(entry.area), entry, checkpoint)
            .map_err(|err| about(root(entry.area), entry, err))?;
    }
    // Judge the result by what is on disk now, before the old copies go.
    for entry in &journal.entries {
        let live = files::read(root(entry.area), &entry.path)?
            .map(|(contents, _)| files::sha256_hex(&contents));
        if live.as_ref() != Some(&entry.new_sha256) {
            return Err(about(
                root(entry.area),
                entry,
                Error::InvalidState("it changed during the switch".into()),
            ));
        }
    }
    key_store::unseal_local_key(&key_dir.join(LOCAL_KEY_FILE))?;

    // Wrapped with the old keys, so no longer usable.
    files::erase_tree(&key_dir.join(TEMP_PAIRING_KEYS_DIR))?;
    checkpoint(Step::Finish);
    fs::rename(dir, key_dir.join(ERASING))?;
    files::sync_dir(key_dir)?;
    Ok(journal)
}

fn about(root: &Path, entry: &Entry, err: Error) -> Error {
    Error::InvalidState(format!("{}: {err}", root.join(&entry.path).display()))
}

fn switch_entry(
    dir: &Path,
    root: &Path,
    entry: &Entry,
    checkpoint: &(dyn Fn(Step) + Sync),
) -> Result {
    let live = files::read(root, &entry.path)?.map(|(contents, _)| files::sha256_hex(&contents));
    match live {
        Some(live) if live == entry.new_sha256 => {
            return Ok(files::sync_parent(root, &entry.path)?);
        }
        Some(live) if live != entry.old_sha256 => {
            return Err(Error::InvalidState(
                "it changed since the rotation began. Move it out of the way, then run this \
                 command again to put the rotated file there"
                    .into(),
            ));
        }
        _ => {}
    }
    let new = fs::read(copy_path(dir, NEW_DIR, entry.area, &entry.path))?;
    if files::sha256_hex(&new) != entry.new_sha256 {
        return Err(Error::InvalidState("its new copy is damaged".into()));
    }
    files::replace(root, &entry.path, &new, &entry.attributes, || {
        checkpoint(Step::Replace)
    })?;
    Ok(())
}

/// Erase the old copies, once the new files are in use.
pub fn erase_old_copies(key_dir: &Path) -> Result {
    files::erase_tree(&key_dir.join(ERASING))?;
    files::sync_dir(key_dir)?;
    Ok(())
}
