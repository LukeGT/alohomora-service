//! A directory in memory that can fail at any step, and shows what a crash or a power cut there
//! could leave behind.

use std::{
    collections::BTreeMap,
    io,
    sync::{Arc, Mutex, MutexGuard},
};

use jiff::Timestamp;
use rand::{rngs::StdRng, Rng, SeedableRng};

use crate::root_core::disk::{Disk, NewFile, ROOT};

type Names = BTreeMap<String, usize>;

/// Contents now, what is certain to survive a power cut, and what may have reached the disk.
#[derive(Clone, Debug)]
enum Inode {
    File {
        now: Vec<u8>,
        synced: Vec<u8>,
        unsynced: Vec<Vec<u8>>,
    },
    Directory {
        now: Names,
        synced: Names,
        /// The names after each change since the last sync, oldest first.
        unsynced: Vec<Names>,
    },
}

impl Inode {
    fn file(contents: Vec<u8>) -> Self {
        Self::File {
            synced: contents.clone(),
            now: contents,
            unsynced: vec![],
        }
    }

    fn directory(names: Names) -> Self {
        Self::Directory {
            synced: names.clone(),
            now: names,
            unsynced: vec![],
        }
    }
}

#[derive(Debug)]
struct SimState {
    /// The first one is the root.
    inodes: Vec<Inode>,
    steps: usize,
    /// From this step on, changes fail.
    fault: Option<(usize, Fault)>,
    /// Which reads fail: how many succeed first, then how many fail, and of which file if not any.
    failing_reads: Option<FailingReads>,
    fail_syncs_of: Option<String>,
    sync_broke: bool,
    fail_removal_of: Option<String>,
    cannot_exchange: bool,
    /// Contents that turn up in a file whenever it is read.
    replacement: Option<(String, Vec<u8>)>,
    /// Every byte string that was ever written.
    written: Vec<Vec<u8>>,
}

impl Default for SimState {
    fn default() -> Self {
        Self {
            inodes: vec![Inode::directory(Names::new())],
            steps: 0,
            fault: None,
            failing_reads: None,
            fail_syncs_of: None,
            sync_broke: false,
            fail_removal_of: None,
            cannot_exchange: false,
            replacement: None,
            written: vec![],
        }
    }
}

#[derive(Debug)]
struct FailingReads {
    path: Option<String>,
    after: usize,
    count: usize,
}

/// What goes wrong with the disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Crash,
    /// Nothing new fits. Renaming, removing and syncing still work.
    Full,
    /// Nothing can be changed, but syncing works.
    ReadOnly,
    /// The next sync fails, and from then on the file system is read-only, as Linux does it.
    BrokenSync,
    /// The next sync fails, and nothing else.
    OneSync,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Grow,
    Rename,
    Sync,
}

fn missing() -> io::Error {
    io::ErrorKind::NotFound.into()
}

impl SimState {
    /// Counts one step that changes the disk.
    fn step(&mut self, step: Step) -> io::Result<()> {
        match self.fault.filter(|(at, _)| self.steps >= *at) {
            Some((_, Fault::Crash)) => return Err(io::Error::other("simulated crash")),
            Some((_, Fault::Full)) if step == Step::Grow => {
                return Err(io::ErrorKind::StorageFull.into())
            }
            Some((_, Fault::ReadOnly)) if step != Step::Sync => {
                return Err(io::ErrorKind::ReadOnlyFilesystem.into())
            }
            Some((_, Fault::BrokenSync)) if self.sync_broke || step == Step::Sync => {
                self.sync_broke = true;
                return Err(io::ErrorKind::ReadOnlyFilesystem.into());
            }
            Some((_, Fault::OneSync)) if !self.sync_broke && step == Step::Sync => {
                self.sync_broke = true;
                return Err(io::Error::other("simulated error"));
            }
            _ => {}
        }
        self.steps += 1;
        Ok(())
    }

    fn try_read(&mut self, path: &str) -> io::Result<()> {
        let Some(failing) = &mut self.failing_reads else {
            return Ok(());
        };
        if failing.path.as_deref().is_some_and(|of| of != path) || failing.count == 0 {
            return Ok(());
        }
        if failing.after > 0 {
            failing.after -= 1;
            return Ok(());
        }
        failing.count -= 1;
        Err(io::Error::other("simulated read error"))
    }

    fn find(&self, path: &str) -> io::Result<usize> {
        path.split('/')
            .filter(|part| *part != ROOT)
            .try_fold(0, |at, part| match &self.inodes[at] {
                Inode::Directory { now, .. } => now.get(part).copied().ok_or_else(missing),
                Inode::File { .. } => Err(io::ErrorKind::NotADirectory.into()),
            })
    }

    fn names(&self, directory: &str) -> io::Result<&Names> {
        match &self.inodes[self.find(directory)?] {
            Inode::Directory { now, .. } => Ok(now),
            Inode::File { .. } => Err(io::ErrorKind::NotADirectory.into()),
        }
    }

    fn change_names(
        &mut self,
        directory: &str,
        step: Step,
        change: impl FnOnce(&mut Names),
    ) -> io::Result<()> {
        let at = self.find(directory)?;
        self.step(step)?;
        let Inode::Directory { now, unsynced, .. } = &mut self.inodes[at] else {
            return Err(io::ErrorKind::NotADirectory.into());
        };
        change(now);
        unsynced.push(now.clone());
        Ok(())
    }

    fn add(&mut self, directory: &str, name: &str, inode: Inode) -> io::Result<usize> {
        if self.names(directory)?.contains_key(name) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let at = self.inodes.len();
        self.change_names(directory, Step::Grow, |names| {
            names.insert(name.to_owned(), at);
        })?;
        self.inodes.push(inode);
        Ok(at)
    }

    /// Copies what is found after a crash to `into`, and returns its place there.
    fn survivor(&self, at: usize, crash: Crash, rng: &mut StdRng, into: &mut Vec<Inode>) -> usize {
        fn pick<'a, T>(
            crash: Crash,
            rng: &mut StdRng,
            now: &'a T,
            synced: &'a T,
            unsynced: &'a [T],
        ) -> &'a T {
            match crash {
                Crash::Process => now,
                Crash::PowerCut => synced,
                // Each file and directory got to a point of its own.
                Crash::PartlyWritten(_) => match rng.gen_range(0..=unsynced.len()) {
                    0 => synced,
                    count => &unsynced[count - 1],
                },
            }
        }
        let place = into.len();
        match &self.inodes[at] {
            Inode::File {
                now,
                synced,
                unsynced,
            } => into.push(Inode::file(pick(crash, rng, now, synced, unsynced).clone())),
            Inode::Directory {
                now,
                synced,
                unsynced,
            } => {
                into.push(Inode::directory(Names::new()));
                let names = pick(crash, rng, now, synced, unsynced);
                let names = names
                    .iter()
                    .map(|(name, at)| (name.clone(), self.survivor(*at, crash, rng, into)));
                let names = names.collect();
                into[place] = Inode::directory(names);
            }
        }
        place
    }

    fn paths_below(&self, directory: &str, into: &mut Vec<String>) {
        for (name, at) in self.names(directory).unwrap() {
            let path = match directory {
                ROOT => name.clone(),
                _ => format!("{directory}/{name}"),
            };
            match self.inodes[*at] {
                Inode::File { .. } => into.push(path),
                Inode::Directory { .. } => self.paths_below(&path, into),
            }
        }
    }
}

/// How much of what was not synced survives.
#[derive(Clone, Copy, Debug)]
pub enum Crash {
    /// The process died: everything written is there.
    Process,
    /// The power went: only what was synced is there.
    PowerCut,
    /// The power went, and any part of the rest had reached the disk.
    PartlyWritten(u64),
}

#[derive(Clone, Debug, Default)]
pub struct SimDisk(Arc<Mutex<SimState>>);

fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or((ROOT, path))
}

impl SimDisk {
    fn state(&self) -> MutexGuard<'_, SimState> {
        self.0.lock().unwrap()
    }

    /// A separate disk with the same files.
    pub fn copy(&self) -> Self {
        self.after(Crash::Process)
    }

    /// The disk as it is found after a crash now.
    pub fn after(&self, crash: Crash) -> Self {
        let mut rng = StdRng::seed_from_u64(match crash {
            Crash::PartlyWritten(seed) => seed,
            _ => 0,
        });
        let mut inodes = vec![];
        self.state().survivor(0, crash, &mut rng, &mut inodes);
        Self(Arc::new(Mutex::new(SimState {
            inodes,
            ..SimState::default()
        })))
    }

    /// What is in this directory, as a disk of its own.
    pub fn below(&self, directory: &str) -> Self {
        let (state, mut inodes) = (self.state(), vec![]);
        let at = state.find(directory).unwrap();
        state.survivor(
            at,
            Crash::Process,
            &mut StdRng::seed_from_u64(0),
            &mut inodes,
        );
        Self(Arc::new(Mutex::new(SimState {
            inodes,
            ..SimState::default()
        })))
    }

    /// Lets this many further steps succeed.
    pub fn crash_after(&self, steps: usize) {
        self.fail_after(steps, Fault::Crash);
    }

    pub fn fail_after(&self, steps: usize, fault: Fault) {
        let mut state = self.state();
        state.fault = Some((state.steps + steps, fault));
    }

    pub fn repair(&self) {
        let mut state = self.state();
        state.fault = None;
        state.sync_broke = false;
    }

    /// Lets `after` reads of this file, or of any file and directory, succeed and then `count` fail.
    pub fn fail_reads(&self, path: Option<&str>, after: usize, count: usize) {
        self.state().failing_reads = Some(FailingReads {
            path: path.map(str::to_owned),
            after,
            count,
        });
    }

    /// Whether every read that was to fail has done so.
    pub fn reads_have_failed(&self) -> bool {
        let state = self.state();
        state.failing_reads.as_ref().is_none_or(|f| f.count == 0)
    }

    /// Every sync of this directory fails, until this is called with `None`.
    pub fn fail_syncs_of(&self, directory: Option<&str>) {
        self.state().fail_syncs_of = directory.map(str::to_owned);
    }

    /// This file cannot be removed, until this is called with `None`.
    pub fn fail_removal_of(&self, path: Option<&str>) {
        self.state().fail_removal_of = path.map(str::to_owned);
    }

    pub fn forbid_exchange(&self) {
        self.state().cannot_exchange = true;
    }

    /// A disk that does not give back what was written to it.
    pub fn replace_when_read(&self, path: &str, contents: Vec<u8>) {
        self.state().replacement = Some((path.to_owned(), contents));
    }

    pub fn sync_broke(&self) -> bool {
        self.state().sync_broke
    }

    pub fn has_crashed(&self) -> bool {
        let state = self.state();
        state.fault.is_some_and(|(at, _)| state.steps >= at)
    }

    /// The paths of all files, sorted.
    pub fn files(&self) -> Vec<String> {
        let mut paths = vec![];
        self.state().paths_below(ROOT, &mut paths);
        paths
    }

    pub fn all_contents(&self) -> BTreeMap<String, Vec<u8>> {
        let files = self.files().into_iter();
        files
            .map(|path| (path.clone(), self.contents(&path)))
            .collect()
    }

    pub fn contents(&self, path: &str) -> Vec<u8> {
        let state = self.state();
        match &state.inodes[state.find(path).unwrap()] {
            Inode::File { now, .. } => now.clone(),
            Inode::Directory { .. } => panic!("{path} is a directory"),
        }
    }

    /// Puts a file there, past the store, and in place of any that is there.
    pub fn put(&self, path: &str, contents: impl Into<Vec<u8>>) {
        let mut state = self.state();
        let (directory, name) = split(path);
        let (directory, at) = (state.find(directory).unwrap(), state.inodes.len());
        state.inodes.push(Inode::file(contents.into()));
        let Inode::Directory { now, synced, .. } = &mut state.inodes[directory] else {
            panic!("not a directory");
        };
        now.insert(name.to_owned(), at);
        synced.insert(name.to_owned(), at);
    }

    /// Removes a file, or a directory with everything in it, past the store.
    pub fn take(&self, path: &str) {
        let (directory, name) = split(path);
        let mut state = self.state();
        let directory = state.find(directory).unwrap();
        let Inode::Directory { now, synced, .. } = &mut state.inodes[directory] else {
            panic!("not a directory");
        };
        now.remove(name).unwrap();
        synced.remove(name);
    }

    pub fn swap(&self, a: &str, b: &str) {
        let (of_a, of_b) = (self.contents(a), self.contents(b));
        self.put(a, of_b);
        self.put(b, of_a);
    }

    /// Everything that was ever written, and every file as it is now.
    pub fn everything_written(&self) -> Vec<Vec<u8>> {
        let written = self.state().written.clone();
        written
            .into_iter()
            .chain(self.all_contents().into_values())
            .collect()
    }
}

#[derive(Debug)]
pub struct SimFile {
    disk: SimDisk,
    inode: usize,
}

impl NewFile for SimFile {
    /// In two steps, so that a crash can come in the middle.
    fn write(&mut self, contents: &[u8]) -> io::Result<()> {
        let mut state = self.disk.state();
        state.written.push(contents.to_vec());
        let (first, second) = contents.split_at(contents.len() / 2);
        for part in [first, second] {
            state.step(Step::Grow)?;
            let Inode::File { now, unsynced, .. } = &mut state.inodes[self.inode] else {
                panic!("not a file");
            };
            now.extend_from_slice(part);
            unsynced.push(now.clone());
        }
        Ok(())
    }

    fn sync(&mut self) -> io::Result<()> {
        let mut state = self.disk.state();
        state.step(Step::Sync)?;
        let Inode::File {
            now,
            synced,
            unsynced,
        } = &mut state.inodes[self.inode]
        else {
            panic!("not a file");
        };
        *synced = now.clone();
        unsynced.clear();
        Ok(())
    }
}

impl Disk for SimDisk {
    type File = SimFile;

    fn exists(&self, directory: &str, name: &str) -> io::Result<bool> {
        Ok(self.state().names(directory)?.contains_key(name))
    }

    fn list(&self, directory: &str) -> io::Result<Vec<String>> {
        let mut state = self.state();
        state.try_read(directory)?;
        Ok(state.names(directory)?.keys().cloned().collect())
    }

    fn read(&self, directory: &str, name: &str) -> io::Result<Vec<u8>> {
        let mut state = self.state();
        let path = format!("{directory}/{name}");
        state.try_read(&path)?;
        if let Some((_, contents)) = state.replacement.as_ref().filter(|(of, _)| *of == path) {
            return Ok(contents.clone());
        }
        match &state.inodes[state.find(&path)?] {
            Inode::File { now, .. } => Ok(now.clone()),
            Inode::Directory { .. } => Err(io::ErrorKind::InvalidData.into()),
        }
    }

    /// A different time for each file, in the order in which they were made.
    fn modified(&self, directory: &str, name: &str) -> io::Result<Timestamp> {
        let inode = self.state().find(&format!("{directory}/{name}"))?;
        Timestamp::from_second(inode as i64).map_err(io::Error::other)
    }

    fn create(&self, directory: &str, name: &str) -> io::Result<SimFile> {
        let inode = self.state().add(directory, name, Inode::file(vec![]))?;
        Ok(SimFile {
            disk: self.clone(),
            inode,
        })
    }

    fn create_directory(&self, directory: &str, name: &str) -> io::Result<()> {
        let inode = Inode::directory(Names::new());
        self.state().add(directory, name, inode).map(drop)
    }

    fn rename(&self, directory: &str, from: &str, to: &str) -> io::Result<()> {
        let mut state = self.state();
        let inode = *state.names(directory)?.get(from).ok_or_else(missing)?;
        state.change_names(directory, Step::Rename, |names| {
            names.remove(from);
            names.insert(to.to_owned(), inode);
        })
    }

    fn exchange(&self, directory: &str, a: &str, b: &str) -> io::Result<()> {
        let mut state = self.state();
        if state.cannot_exchange {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let names = state.names(directory)?;
        let of = |name| names.get(name).copied().ok_or_else(missing);
        let (of_a, of_b) = (of(a)?, of(b)?);
        state.change_names(directory, Step::Rename, |names| {
            names.insert(a.to_owned(), of_b);
            names.insert(b.to_owned(), of_a);
        })
    }

    fn remove_file(&self, directory: &str, name: &str) -> io::Result<()> {
        let mut state = self.state();
        let inode = *state.names(directory)?.get(name).ok_or_else(missing)?;
        if matches!(state.inodes[inode], Inode::Directory { .. }) {
            return Err(io::ErrorKind::IsADirectory.into());
        }
        if state.fail_removal_of.as_deref() == Some(&format!("{directory}/{name}")) {
            return Err(io::Error::other("simulated error"));
        }
        state.change_names(directory, Step::Rename, |names| {
            names.remove(name);
        })
    }

    fn remove_directory(&self, directory: &str, name: &str) -> io::Result<()> {
        let mut state = self.state();
        let inode = *state.names(directory)?.get(name).ok_or_else(missing)?;
        match &state.inodes[inode] {
            Inode::Directory { now, .. } if now.is_empty() => {}
            _ => return Err(io::ErrorKind::DirectoryNotEmpty.into()),
        }
        state.change_names(directory, Step::Rename, |names| {
            names.remove(name);
        })
    }

    fn sync(&self, directory: &str) -> io::Result<()> {
        let mut state = self.state();
        let at = state.find(directory)?;
        state.step(Step::Sync)?;
        if state.fail_syncs_of.as_deref() == Some(directory) {
            return Err(io::Error::other("simulated error"));
        }
        let Inode::Directory {
            now,
            synced,
            unsynced,
        } = &mut state.inodes[at]
        else {
            panic!("not a directory");
        };
        *synced = now.clone();
        unsynced.clear();
        Ok(())
    }
}
