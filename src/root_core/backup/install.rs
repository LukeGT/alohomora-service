//! Putting a restored store in place, with its local key sealed to this machine, in one step.

use std::io;

use super::{
    super::{
        disk::{self, about, Disk, ROOT},
        keys::LocalKeySealer,
        store::{Store, SEALED_LOCAL_KEY},
        Result, StoreError,
    },
    memory::{Entry, MemoryDisk},
};

/// The store's directory, in the one that `disk` is here.
const CURRENT: &str = "current";
/// The same, while it is written.
const NEXT: &str = "next";

/// Fails if there is a store, or anything else where it belongs. Nothing of that is ever replaced: whoever
/// wants it gone has to move it away.
pub fn require_no_store(disk: &impl Disk) -> Result<()> {
    match disk.list(CURRENT) {
        Ok(names) if names.is_empty() => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(StoreError::AlreadyExists),
        Err(error) => Err(about(CURRENT, ROOT)(error)),
    }
}

/// Writes the store to `disk`, which is the directory that holds [`CURRENT`]. After a crash or an error
/// there is all of it or nothing, and after nothing it can be done again. Only after
/// [`StoreError::MayBeDone`] is that not certain.
pub fn install(
    disk: &impl Disk,
    store: &Store<MemoryDisk>,
    sealer: &impl LocalKeySealer,
) -> Result<()> {
    require_no_store(disk)?;
    // Left by one that was interrupted.
    remove_all(disk, NEXT)?;
    let result = write(disk, store, sealer).and_then(|()| {
        // An empty one, or this fails.
        match disk.remove_directory(ROOT, CURRENT) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                return Err(about(ROOT, CURRENT)(error));
            }
            _ => {}
        }
        disk.rename(ROOT, NEXT, CURRENT)
            .map_err(about(ROOT, CURRENT))
    });
    if let Err(error) = result {
        // The first error is the one to report. If this fails too, the next restore does it.
        let _ = remove_all(disk, NEXT);
        return Err(error);
    }
    disk.sync(ROOT)
        .map_err(|error| about(ROOT, CURRENT)(error).may_be_done())
}

fn write(disk: &impl Disk, store: &Store<MemoryDisk>, sealer: &impl LocalKeySealer) -> Result<()> {
    let local_key = store.local_key();
    let sealed = sealer.seal(local_key)?;
    // Must open before anything depends on it.
    let unsealed = sealer.unseal(&sealed)?;
    if !local_key.expose(|key| unsealed.expose(|other| key == other)) {
        return Err(StoreError::Seal("it came back as another one".to_owned()));
    }

    let inside = |path: &str| {
        let path = format!("{NEXT}/{path}");
        let (directory, name) = path.rsplit_once('/').expect("it has one");
        (directory.to_owned(), name.to_owned())
    };
    disk.create_directory(ROOT, NEXT)
        .map_err(about(ROOT, NEXT))?;
    let mut entries = store.disk().entries();
    entries.insert(SEALED_LOCAL_KEY.to_owned(), Entry::File(sealed));
    let mut directories = vec![NEXT.to_owned()];
    for (path, entry) in &entries {
        let (directory, name) = inside(path);
        match entry {
            Entry::Directory => {
                let made = disk.create_directory(&directory, &name);
                made.map_err(about(&directory, &name))?;
                directories.push(format!("{directory}/{name}"));
            }
            Entry::File(contents) => disk::create_file(disk, &directory, &name, contents)?,
        }
    }
    for directory in &directories {
        disk.sync(directory).map_err(about(directory, ROOT))?;
    }
    for (path, entry) in &entries {
        let (directory, name) = inside(path);
        let Entry::File(contents) = entry else {
            continue;
        };
        let found = disk
            .read(&directory, &name)
            .map_err(about(&directory, &name))?;
        if found != *contents {
            return Err(StoreError::Damaged("the new folder"));
        }
    }
    Ok(())
}

/// Removes a directory with everything in it, if it is there. No link is followed.
fn remove_all(disk: &impl Disk, name: &str) -> Result<()> {
    match disk.list(ROOT) {
        Ok(names) if !names.iter().any(|other| other == name) => return Ok(()),
        _ => {}
    }
    remove_below(disk, ROOT, name)
}

fn remove_below(disk: &impl Disk, directory: &str, name: &str) -> Result<()> {
    let path = match directory {
        ROOT => name.to_owned(),
        _ => format!("{directory}/{name}"),
    };
    let error = about(directory, name);
    let Ok(names) = disk.list(&path) else {
        // Not a directory.
        return disk.remove_file(directory, name).map_err(error);
    };
    for inside in names {
        remove_below(disk, &path, &inside)?;
    }
    disk.remove_directory(directory, name).map_err(error)
}
