//! What a backup holds of a store (10), and a folder made of it again. How that is encrypted, and what a
//! restore does with it, is in [`super::super::backup`].

use super::{
    super::{
        disk::{self, Disk},
        ids::ItemId,
        keys::LocalKey,
        Result, StoreError,
    },
    current,
    folder::{self, Problem},
    Store, STORE,
};

impl<D: Disk> Store<D> {
    /// For a backup, and nothing else.
    pub(in super::super) fn local_key(&self) -> &LocalKey {
        &self.keys.local_key
    }

    pub(in super::super) fn disk(&self) -> &D {
        &self.disk
    }

    /// Gives every file that can be read to `put`, by its path in the store's folder. Everything in them
    /// is encrypted as it is on the disk. Returns what is left out because it cannot be read.
    ///
    /// The store can be used meanwhile, because each secret is read by itself: one that is deleted or
    /// added in between may be there or not. The master key cannot change, since [`Self::rotate`] needs
    /// the store for itself.
    pub(in super::super) fn back_up(
        &self,
        mut put: impl FnMut(&str, &[u8]) -> Result<()>,
    ) -> Result<Vec<Problem>> {
        let folder = self.folder();
        let (files, items, mut left_out) = {
            let state = self.read_items()?;
            let files = folder.without_items(&self.keys)?;
            let mut problems = folder.problems(&self.keys, &state.items);
            problems.retain(Problem::is_a_loss);
            let items: Vec<ItemId> = state.items.keys().copied().collect();
            (files, items, problems)
        };
        for (path, contents) in files {
            put(&path, &contents)?;
        }
        for id in items {
            // Not while `put` runs, which may wait for somebody.
            let file = {
                let _state = self.read()?;
                folder.item_file(&self.keys, &id)
            };
            match file {
                Ok((path, contents)) => put(&path, &contents)?,
                Err(StoreError::NotFound(_)) => {}
                Err(StoreError::Damaged(_)) => left_out.push(Problem::UnreadableItem(id)),
                Err(error) => return Err(error),
            }
        }
        Ok(left_out)
    }
}

/// An empty folder for [`put_back`].
pub(in super::super) fn make_folder(disk: &impl Disk) -> Result<()> {
    current(disk).make_directories()
}

/// Puts a file there that [`Store::back_up`] gave. Any other path is refused.
pub(in super::super) fn put_back(disk: &impl Disk, path: &str, contents: &[u8]) -> Result<()> {
    if !folder::is_own_path(path) {
        return Err(StoreError::Damaged("the backup"));
    }
    let path = format!("{STORE}/{path}");
    let (directory, name) = path.rsplit_once('/').expect("it has one");
    disk::create_file(disk, directory, name, contents)
}
