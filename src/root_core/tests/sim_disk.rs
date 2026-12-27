//! A directory in memory that can fail at any step, and shows what a crash or a power cut there
//! could leave behind.

use std::{
    collections::BTreeMap,
    io,
    sync::{Arc, Mutex, MutexGuard},
};

use rand::{rngs::StdRng, Rng, SeedableRng};
use redb::StorageBackend;

use crate::root_core::{disk::Disk, Result};

#[derive(Clone, Debug)]
enum FileChange {
    Length(usize),
    Write(usize, Vec<u8>),
}

#[derive(Clone, Debug, Default)]
struct Inode {
    now: Vec<u8>,
    synced: Vec<u8>,
    unsynced: Vec<FileChange>,
}

impl Inode {
    fn settled(contents: Vec<u8>) -> Self {
        Self {
            synced: contents.clone(),
            now: contents,
            unsynced: vec![],
        }
    }
}

fn apply(contents: &mut Vec<u8>, change: &FileChange) {
    match change {
        FileChange::Length(length) => contents.resize(*length, 0),
        FileChange::Write(offset, bytes) => {
            let end = offset + bytes.len();
            if contents.len() < end {
                contents.resize(end, 0);
            }
            contents[*offset..end].copy_from_slice(bytes);
        }
    }
}

type Names = BTreeMap<String, usize>;

#[derive(Debug, Default)]
struct SimState {
    inodes: Vec<Inode>,
    names: Names,
    synced_names: Names,
    /// The names after each change since the last sync, oldest first.
    unsynced_names: Vec<Names>,
    steps: usize,
    crash_at: Option<usize>,
    /// Every byte string that was ever written.
    written: Vec<Vec<u8>>,
}

impl SimState {
    /// Counts one step that changes the disk. From the crash on, every step fails.
    fn step(&mut self) -> io::Result<()> {
        if self.crash_at.is_some_and(|at| self.steps >= at) {
            return Err(io::Error::other("simulated crash"));
        }
        self.steps += 1;
        Ok(())
    }

    fn inode(&self, name: &str) -> io::Result<usize> {
        self.names
            .get(name)
            .copied()
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    fn change_names(&mut self, change: impl FnOnce(&mut Names)) -> io::Result<()> {
        self.step()?;
        change(&mut self.names);
        self.unsynced_names.push(self.names.clone());
        Ok(())
    }

    fn change_file(&mut self, inode: usize, change: FileChange) -> io::Result<()> {
        self.step()?;
        apply(&mut self.inodes[inode].now, &change);
        if let FileChange::Write(_, bytes) = &change {
            self.written.push(bytes.clone());
        }
        self.inodes[inode].unsynced.push(change);
        Ok(())
    }
}

/// How much of what was not synced survives.
#[derive(Clone, Copy, Debug)]
pub enum Crash {
    /// The process died: everything written is there.
    Process,
    /// The power went: only what was synced is there.
    PowerCut,
    /// The power went, and any part of the rest had reached the disk, in any order.
    PartlyWritten(u64),
}

#[derive(Clone, Debug, Default)]
pub struct SimDisk(Arc<Mutex<SimState>>);

impl SimDisk {
    fn state(&self) -> MutexGuard<'_, SimState> {
        self.0.lock().unwrap()
    }

    fn with_files(files: BTreeMap<String, Vec<u8>>) -> Self {
        let mut state = SimState::default();
        for (name, contents) in files {
            state.names.insert(name, state.inodes.len());
            state.inodes.push(Inode::settled(contents));
        }
        state.synced_names = state.names.clone();
        Self(Arc::new(Mutex::new(state)))
    }

    /// A separate disk with the same files.
    pub fn copy(&self) -> Self {
        self.after(Crash::Process)
    }

    /// The disk as it is found after a crash now.
    pub fn after(&self, crash: Crash) -> Self {
        let state = self.state();
        let mut rng = StdRng::seed_from_u64(match crash {
            Crash::PartlyWritten(seed) => seed,
            _ => 0,
        });
        let names = match crash {
            Crash::Process => &state.names,
            Crash::PowerCut => &state.synced_names,
            // A journalling file system keeps the order of names, so a prefix survives.
            Crash::PartlyWritten(_) => match rng.gen_range(0..=state.unsynced_names.len()) {
                0 => &state.synced_names,
                count => &state.unsynced_names[count - 1],
            },
        };
        let mut contents = |inode: usize| {
            let inode = &state.inodes[inode];
            match crash {
                Crash::Process => inode.now.clone(),
                Crash::PowerCut => inode.synced.clone(),
                Crash::PartlyWritten(_) => {
                    let mut contents = inode.synced.clone();
                    for change in &inode.unsynced {
                        if rng.gen() {
                            apply(&mut contents, change);
                        }
                    }
                    contents
                }
            }
        };
        Self::with_files(
            names
                .iter()
                .map(|(name, inode)| (name.clone(), contents(*inode)))
                .collect(),
        )
    }

    /// Lets this many further steps succeed.
    pub fn crash_after(&self, steps: usize) {
        let mut state = self.state();
        state.crash_at = Some(state.steps + steps);
    }

    pub fn has_crashed(&self) -> bool {
        let state = self.state();
        state.crash_at.is_some_and(|at| state.steps >= at)
    }

    pub fn file_names(&self) -> Vec<String> {
        self.state().names.keys().cloned().collect()
    }

    pub fn contents(&self, name: &str) -> Vec<u8> {
        let state = self.state();
        state.inodes[state.inode(name).unwrap()].now.clone()
    }

    pub fn replace(&self, name: &str, contents: Vec<u8>) {
        let mut state = self.state();
        let inode = state.inode(name).unwrap();
        state.inodes[inode] = Inode::settled(contents);
    }

    /// Everything that was ever written, and every file as it is now.
    pub fn everything_written(&self) -> Vec<Vec<u8>> {
        let state = self.state();
        let files = state.inodes.iter().map(|inode| inode.now.clone());
        state.written.iter().cloned().chain(files).collect()
    }
}

#[derive(Debug)]
pub struct SimFile {
    disk: SimDisk,
    inode: usize,
}

impl StorageBackend for SimFile {
    fn len(&self) -> io::Result<u64> {
        Ok(self.disk.state().inodes[self.inode].now.len() as u64)
    }

    fn read(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let offset = offset as usize;
        self.disk.state().inodes[self.inode]
            .now
            .get(offset..offset + len)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        self.disk
            .state()
            .change_file(self.inode, FileChange::Length(len as usize))
    }

    fn sync_data(&self, _eventual: bool) -> io::Result<()> {
        let mut state = self.disk.state();
        state.step()?;
        let inode = &mut state.inodes[self.inode];
        inode.synced = inode.now.clone();
        inode.unsynced.clear();
        Ok(())
    }

    fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.disk.state().change_file(
            self.inode,
            FileChange::Write(offset as usize, data.to_vec()),
        )
    }
}

impl Disk for SimDisk {
    type File = SimFile;

    fn exists(&self, name: &str) -> Result<bool> {
        Ok(self.state().names.contains_key(name))
    }

    fn create(&self, name: &str) -> Result<SimFile> {
        let mut state = self.state();
        if state.names.contains_key(name) {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists).into());
        }
        let inode = state.inodes.len();
        state.change_names(|names| {
            names.insert(name.to_owned(), inode);
        })?;
        state.inodes.push(Inode::default());
        Ok(SimFile {
            disk: self.clone(),
            inode,
        })
    }

    fn open(&self, name: &str) -> Result<SimFile> {
        let inode = self.state().inode(name)?;
        Ok(SimFile {
            disk: self.clone(),
            inode,
        })
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let mut state = self.state();
        let inode = state.inode(from)?;
        state.change_names(|names| {
            names.remove(from);
            names.insert(to.to_owned(), inode);
        })
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        let mut state = self.state();
        state.inode(name)?;
        state.change_names(|names| {
            names.remove(name);
        })
    }

    fn sync(&self) -> io::Result<()> {
        let mut state = self.state();
        state.step()?;
        state.synced_names = state.names.clone();
        state.unsynced_names.clear();
        Ok(())
    }
}
