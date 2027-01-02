//! A disk in memory, for a store that may not be written anywhere yet.

use std::{
    collections::BTreeMap,
    io,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use jiff::Timestamp;

use super::super::disk::{Disk, NewFile, ROOT};

#[derive(Clone)]
pub(super) enum Entry {
    Directory,
    File(Vec<u8>),
}

/// Every path, in the order in which they have to be made: a directory comes before what is in it.
type Entries = BTreeMap<String, Entry>;

/// What a [`Store`](super::Store) keeps here is encrypted as on a disk.
#[derive(Default)]
pub struct MemoryDisk(Arc<Mutex<Entries>>);

pub struct MemoryFile {
    entries: Arc<Mutex<Entries>>,
    path: String,
}

fn path(directory: &str, name: &str) -> String {
    match (directory, name) {
        (ROOT, name) => name.to_owned(),
        (directory, ROOT) => directory.to_owned(),
        _ => format!("{directory}/{name}"),
    }
}

/// The path after `from` has become `to`.
fn moved(path: &str, from: &str, to: &str) -> Option<String> {
    let rest = path.strip_prefix(from)?;
    (rest.is_empty() || rest.starts_with('/')).then(|| format!("{to}{rest}"))
}

fn lock(entries: &Mutex<Entries>) -> MutexGuard<'_, Entries> {
    entries.lock().unwrap_or_else(PoisonError::into_inner)
}

impl MemoryDisk {
    /// Another one with the same files.
    pub(super) fn copy(&self) -> Self {
        Self(Arc::new(Mutex::new(self.entries())))
    }

    pub(super) fn entries(&self) -> Entries {
        lock(&self.0).clone()
    }

    fn add(&self, path: String, entry: Entry) -> io::Result<()> {
        let mut entries = lock(&self.0);
        let parent = path.rsplit_once('/').map(|(parent, _)| parent);
        if parent.is_some_and(|parent| !matches!(entries.get(parent), Some(Entry::Directory))) {
            return Err(io::ErrorKind::NotFound.into());
        }
        if entries.contains_key(&path) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        entries.insert(path, entry);
        Ok(())
    }

    /// Gives every path the name that `rename` returns for it, if it does.
    fn rename_all(&self, rename: impl Fn(&str) -> Option<String>) {
        let mut entries = lock(&self.0);
        *entries = std::mem::take(&mut *entries)
            .into_iter()
            .map(|(path, entry)| (rename(&path).unwrap_or(path), entry))
            .collect();
    }

    fn require(&self, path: &str) -> io::Result<()> {
        let is_there = lock(&self.0).contains_key(path);
        is_there
            .then_some(())
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }
}

impl NewFile for MemoryFile {
    fn write(&mut self, contents: &[u8]) -> io::Result<()> {
        match lock(&self.entries).get_mut(&self.path) {
            Some(Entry::File(file)) => file.extend_from_slice(contents),
            _ => return Err(io::ErrorKind::NotFound.into()),
        }
        Ok(())
    }

    fn sync(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Disk for MemoryDisk {
    type File = MemoryFile;

    fn exists(&self, directory: &str, name: &str) -> io::Result<bool> {
        Ok(lock(&self.0).contains_key(&path(directory, name)))
    }

    fn list(&self, directory: &str) -> io::Result<Vec<String>> {
        if directory != ROOT {
            self.require(directory)?;
        }
        let entries = lock(&self.0);
        let inside = entries.keys().filter_map(|path| match directory {
            ROOT => Some(path.as_str()),
            _ => path.strip_prefix(directory)?.strip_prefix('/'),
        });
        let names = inside.filter(|rest| !rest.contains('/'));
        Ok(names.map(str::to_owned).collect())
    }

    fn read(&self, directory: &str, name: &str) -> io::Result<Vec<u8>> {
        match lock(&self.0).get(&path(directory, name)) {
            Some(Entry::File(contents)) => Ok(contents.clone()),
            Some(Entry::Directory) => Err(io::ErrorKind::InvalidData.into()),
            None => Err(io::ErrorKind::NotFound.into()),
        }
    }

    /// It is not known.
    fn modified(&self, _directory: &str, _name: &str) -> io::Result<Timestamp> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn create(&self, directory: &str, name: &str) -> io::Result<MemoryFile> {
        let path = path(directory, name);
        self.add(path.clone(), Entry::File(vec![]))?;
        let entries = self.0.clone();
        Ok(MemoryFile { entries, path })
    }

    fn create_directory(&self, directory: &str, name: &str) -> io::Result<()> {
        self.add(path(directory, name), Entry::Directory)
    }

    fn rename(&self, directory: &str, from: &str, to: &str) -> io::Result<()> {
        let (from, to) = (path(directory, from), path(directory, to));
        self.require(&from)?;
        lock(&self.0).remove(&to);
        self.rename_all(|path| moved(path, &from, &to));
        Ok(())
    }

    fn exchange(&self, directory: &str, a: &str, b: &str) -> io::Result<()> {
        let (a, b) = (path(directory, a), path(directory, b));
        self.require(&a)?;
        self.require(&b)?;
        self.rename_all(|path| moved(path, &a, &b).or_else(|| moved(path, &b, &a)));
        Ok(())
    }

    fn remove_file(&self, directory: &str, name: &str) -> io::Result<()> {
        let path = path(directory, name);
        self.require(&path)?;
        lock(&self.0).remove(&path);
        Ok(())
    }

    fn remove_directory(&self, directory: &str, name: &str) -> io::Result<()> {
        let path = path(directory, name);
        if !self.list(&path)?.is_empty() {
            return Err(io::ErrorKind::DirectoryNotEmpty.into());
        }
        lock(&self.0).remove(&path);
        Ok(())
    }

    fn sync(&self, _directory: &str) -> io::Result<()> {
        Ok(())
    }
}
