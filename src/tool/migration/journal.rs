//! How far a migration is, on the disk, so that it can go on after a power cut.
//!
//! Nothing else says it: whether the new daemon runs does not tell a finished migration from a half-finished
//! one, and the end of the rollback window is written nowhere else.
//!
//! | Phase | What is true | What ends it |
//! | --- | --- | --- |
//! | (no file) | Nothing is under way. The old daemon is in use, or there is none | `migrate` |
//! | [`Phase::Preparing`] | The old daemon is stopped or about to be. Nothing of it was changed | `migrate` starts over, `rollback` ends it |
//! | [`Phase::Forward`] | The new store is complete and checked | `migrate` puts it in place, `rollback` goes back |
//! | [`Phase::Open`] | The new daemon is in use | `rollback`, or whoever closes the window |
//! | [`Phase::Back`] | The old daemon's files are being put back | `rollback` |

use std::{
    fs::{self, DirBuilder},
    io,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    thread::sleep,
    time::{Duration, Instant},
};

use serde::{de::DeserializeOwned, Deserialize, Serialize};

use super::{
    super::{failed, ToolError},
    copies::{about, remove, write},
};
use crate::root_core::{disk::PrivateDirectory, StoreError};

const STATE: &str = "state.json";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CutOver {
    /// Its directory's name, which is when it began.
    pub id: String,
    /// How long the window is.
    pub days: u32,
    pub phase: Phase,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Phase {
    Preparing,
    Forward {
        /// What is to be put in place.
        store: PathBuf,
    },
    /// In milliseconds since 1970.
    Open {
        until: u64,
    },
    Back,
}

/// The directory of this tool. It is locked while this exists.
pub struct Journal {
    pub directory: PathBuf,
    _lock: PrivateDirectory,
}

impl Journal {
    pub fn open(directory: PathBuf) -> Result<Self, ToolError> {
        match DirBuilder::new().mode(0o700).create(&directory) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            made => made.map_err(|error| about(&directory, &error))?,
        }
        let _lock = open_directory(&directory).map_err(|error| match error {
            StoreError::InUse => failed("alohomora-migrate runs already. Nothing was changed."),
            error => failed(format!("{}: {error}", directory.display())),
        })?;
        Ok(Self { directory, _lock })
    }

    /// For looking only.
    pub fn read_in(directory: &Path) -> Result<Option<CutOver>, ToolError> {
        read_json(&directory.join(STATE))
    }

    pub fn read(&self) -> Result<Option<CutOver>, ToolError> {
        Self::read_in(&self.directory)
    }

    pub fn write(&self, cut_over: &CutOver) -> Result<(), ToolError> {
        write_json(&self.directory.join(STATE), cut_over)
    }

    pub fn clear(&self) -> Result<(), ToolError> {
        remove(&self.directory.join(STATE))?;
        let sync = || fs::File::open(&self.directory)?.sync_all();
        sync().map_err(|error| about(&self.directory, &error))
    }

    pub fn of(&self, id: &str) -> Place {
        Place(self.directory.join(id))
    }
}

/// Waits a moment if it is in use: a program that is being started has a copy of each lock until it runs.
pub fn open_directory(path: &Path) -> Result<PrivateDirectory, StoreError> {
    let start = Instant::now();
    loop {
        match PrivateDirectory::open(path) {
            Err(StoreError::InUse) if start.elapsed() < Duration::from_secs(1) => {
                sleep(Duration::from_millis(20));
            }
            opened => return opened,
        }
    }
}

/// What belongs to one cut-over.
#[derive(Clone, Debug)]
pub struct Place(pub PathBuf);

impl Place {
    /// The copy of the old daemon's file with this absolute path.
    pub fn old(&self, path: &str) -> PathBuf {
        self.0.join("old").join(path.trim_start_matches('/'))
    }

    /// What those copies were when they were made.
    pub fn manifest(&self) -> PathBuf {
        self.0.join("manifest.json")
    }

    /// What the new store was at the cut-over.
    pub fn baseline(&self) -> PathBuf {
        self.0.join("baseline.json")
    }

    /// A new store in the making.
    pub fn new_store(&self) -> PathBuf {
        self.0.join("new")
    }

    /// A store that a rollback set aside.
    pub fn set_aside(&self) -> PathBuf {
        self.0.join("store")
    }

    /// For gpg, or to look at a store. It is gone afterwards.
    pub fn scratch(&self) -> PathBuf {
        self.0.join("scratch")
    }
}

/// The last store that a rollback set aside, and the cut-over it is from.
pub fn last_set_aside(directory: &Path) -> Result<Option<Place>, ToolError> {
    let read = || {
        fs::read_dir(directory)?
            .map(|entry| Ok(Place(entry?.path())))
            .collect::<io::Result<Vec<_>>>()
    };
    let places = match read() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        read => read.map_err(|error| about(directory, &error))?,
    };
    let places = places
        .into_iter()
        .filter(|place| place.set_aside().is_dir());
    // Their names are times.
    Ok(places.max_by(|one, other| one.0.cmp(&other.0)))
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, ToolError> {
    match fs::read(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(about(path, &error)),
        Ok(text) => serde_json::from_slice(&text)
            .map(Some)
            .map_err(|error| about(path, &error.into())),
    }
}

pub fn write_json(path: &Path, value: &impl Serialize) -> Result<(), ToolError> {
    let text = serde_json::to_vec(value).map_err(io::Error::from)?;
    write(path, &text, 0o600)
}
