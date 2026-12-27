//! The folder with the records: one file for each secret, collection and device.
//!
//! | Name | Contents |
//! | --- | --- |
//! | `host_key` | The host key's record |
//! | `master_check` | The check value. Absent until the first device is there |
//! | `devices/<device id>` | A device's record |
//! | `collections/<collection id>` | A collection's record |
//! | `items/<item id>` | [`StoredItem`]: an item's metadata and its secret |
//!
//! Ids are in lower-case hexadecimal. A file whose name ends in `.new` was never completed.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
};

use zeroize::Zeroizing;

use super::{
    super::{
        crypto::OVERHEAD,
        disk::{self, Disk, ROOT},
        ids::{parse_hex, CollectionId, DeviceId, ItemId},
        keys::MasterKey,
        Result, StoreError,
    },
    records::{self, Collection, CollectionInfo, Device, Item, ItemMetadata, StoredItem},
    sealing::{self, HostKeys, ItemRecord},
};

const HOST_KEY: &str = "host_key";
const MASTER_CHECK: &str = "master_check";
const CHECK_VALUE: &str = "the check value";

/// Every item that can be read, by its id.
pub type Items = BTreeMap<ItemId, Item>;

/// The three folders inside, each with files of one kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Devices,
    Collections,
    Items,
}

impl Kind {
    const ALL: [Self; 3] = [Self::Devices, Self::Collections, Self::Items];

    const fn name(self) -> &'static str {
        match self {
            Self::Devices => "devices",
            Self::Collections => "collections",
            Self::Items => "items",
        }
    }
}

/// Something that the store works without, but that somebody has to look at. Nothing of this is
/// ever deleted by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    /// The device can approve nothing. Pair it again, and remove this one.
    UnreadableDevice(DeviceId),
    /// Its items are still there. Giving it a label again repairs it.
    UnreadableCollection(CollectionId),
    /// There are items of this collection, but it has no file. Giving it a label repairs it.
    MissingCollection(CollectionId),
    UnreadableItem(ItemId),
    /// The label can be read, but not the secret. Only the master key can tell.
    UnreadableSecret(ItemId),
    /// Everything of this kind is out of reach.
    UnusableFolder(Kind),
    /// No secret can be read or written, because no master key can be checked.
    UnusableCheckValue,
    /// Nothing can be approved, except by the Linux password.
    NoDevice,
    /// A name that the store did not make, and leaves alone.
    UnexpectedName {
        directory: String,
        name: String,
    },
}

impl Problem {
    /// Whether a new folder would lack something that this one has.
    fn blocks_rotation(&self) -> bool {
        !matches!(self, Self::MissingCollection(_) | Self::NoDevice)
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnreadableDevice(id) => write!(f, "the device {id} cannot be read"),
            Self::UnreadableCollection(id) => write!(f, "the collection {id} cannot be read"),
            Self::MissingCollection(id) => {
                write!(
                    f,
                    "there are items of the collection {id}, but it is missing"
                )
            }
            Self::UnreadableItem(id) => write!(f, "the item {id} cannot be read"),
            Self::UnreadableSecret(id) => write!(f, "the secret of the item {id} cannot be read"),
            Self::UnusableFolder(kind) => write!(f, "the folder {} cannot be read", kind.name()),
            Self::UnusableCheckValue => write!(f, "the check value is missing or damaged"),
            Self::NoDevice => write!(f, "there is no device that can approve anything"),
            // Quoted, because somebody else chose the name.
            Self::UnexpectedName { directory, name } => {
                write!(f, "{name:?} in {directory:?} does not belong there")
            }
        }
    }
}

/// An id that names a file.
pub trait RecordId: Copy + Ord + fmt::Display {
    const KIND: Kind;
    const NAME: &'static str;
    const DAMAGED: &'static str;

    /// Strict, so that a file has one name only.
    fn parse(name: &str) -> Option<Self>;
    fn unreadable(self) -> Problem;
}

macro_rules! record_id {
    ($id:ident, $kind:ident, $name:literal, $damaged:literal, $problem:ident) => {
        impl RecordId for $id {
            const KIND: Kind = Kind::$kind;
            const NAME: &'static str = $name;
            const DAMAGED: &'static str = $damaged;

            fn parse(name: &str) -> Option<Self> {
                parse_hex(name).map(Self::from_bytes)
            }

            fn unreadable(self) -> Problem {
                Problem::$problem(self)
            }
        }
    };
}

record_id!(
    DeviceId,
    Devices,
    "device",
    "a device record",
    UnreadableDevice
);
record_id!(
    CollectionId,
    Collections,
    "collection",
    "a collection",
    UnreadableCollection
);
record_id!(ItemId, Items, "item", "an item", UnreadableItem);

/// The names in one of the three folders.
struct Names<I> {
    ids: BTreeSet<I>,
    /// Of files that were never completed.
    unfinished: Vec<String>,
    unexpected: Vec<String>,
}

/// What could be read, and what could not.
pub struct Readable<T> {
    pub records: Vec<T>,
    pub problems: Vec<Problem>,
}

/// One folder on the disk: the store's, or a new one that is to take its place.
pub struct Folder<'a, D> {
    pub disk: &'a D,
    /// Its name in the store's directory.
    pub name: &'static str,
}

impl<D: Disk> Folder<'_, D> {
    fn directory(&self, kind: Kind) -> String {
        format!("{}/{}", self.name, kind.name())
    }

    // The files as such

    fn names<I: RecordId>(&self) -> io::Result<Names<I>> {
        let mut names = Names {
            ids: BTreeSet::new(),
            unfinished: vec![],
            unexpected: vec![],
        };
        for name in self.disk.list(&self.directory(I::KIND))? {
            let is_unfinished = || {
                let id = name.strip_suffix(disk::TEMPORARY_SUFFIX)?;
                I::parse(id)
            };
            if let Some(id) = I::parse(&name) {
                names.ids.insert(id);
            } else if is_unfinished().is_some() {
                names.unfinished.push(name);
            } else {
                names.unexpected.push(name);
            }
        }
        Ok(names)
    }

    pub fn ids<I: RecordId>(&self) -> Result<BTreeSet<I>> {
        Ok(self.names()?.ids)
    }

    pub fn exists<I: RecordId>(&self, id: &I) -> Result<bool> {
        Ok(self
            .disk
            .exists(&self.directory(I::KIND), &id.to_string())?)
    }

    /// `NotFound` only if there is nothing with this name.
    pub fn read<I: RecordId>(&self, id: &I) -> Result<Vec<u8>> {
        self.disk
            .read(&self.directory(I::KIND), &id.to_string())
            .map_err(|error| match error.kind() {
                io::ErrorKind::NotFound => StoreError::NotFound(I::NAME),
                io::ErrorKind::InvalidData => StoreError::Damaged(I::DAMAGED),
                _ => error.into(),
            })
    }

    /// Puts one file in place, or replaces it, in one step.
    pub fn write<I: RecordId>(&self, id: &I, contents: &[u8]) -> Result<()> {
        disk::write_atomically(
            self.disk,
            &self.directory(I::KIND),
            &id.to_string(),
            contents,
        )
    }

    /// Writes a file of a folder that is not in use yet. [`Self::sync`] has to follow.
    pub fn create<I: RecordId>(&self, id: &I, contents: &[u8]) -> Result<()> {
        disk::create_file(
            self.disk,
            &self.directory(I::KIND),
            &id.to_string(),
            contents,
        )
    }

    /// Deletes files of one kind, also ones that cannot be read, and says how many there were. They
    /// are gone for good when this returns `Ok`, also if an earlier attempt removed them without
    /// the disk confirming it.
    pub fn remove<I: RecordId>(&self, ids: impl IntoIterator<Item = I>) -> Result<usize> {
        let directory = self.directory(I::KIND);
        let mut count = 0;
        for id in ids {
            match self.disk.remove_file(&directory, &id.to_string()) {
                Ok(()) => count += 1,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        self.disk.sync(&directory)?;
        Ok(count)
    }

    // The folder

    /// An empty one with the host key, which must not exist.
    pub fn make(&self, host_key: &[u8]) -> Result<()> {
        self.disk.create_directory(ROOT, self.name)?;
        for kind in Kind::ALL {
            self.disk.create_directory(self.name, kind.name())?;
        }
        disk::create_file(self.disk, self.name, HOST_KEY, host_key)
    }

    pub fn create_check(&self, check: &[u8]) -> Result<()> {
        disk::create_file(self.disk, self.name, MASTER_CHECK, check)
    }

    /// Makes every name in it permanent, but not its own.
    pub fn sync(&self) -> Result<()> {
        for kind in Kind::ALL {
            self.disk.sync(&self.directory(kind))?;
        }
        Ok(self.disk.sync(self.name)?)
    }

    /// Only the names that every approval depends on. The others must not be able to stop sudo.
    pub fn sync_devices(&self) -> Result<()> {
        self.disk
            .sync(&self.directory(Kind::Devices))
            .and_then(|()| self.disk.sync(self.name))
            .map_err(|error| match error.kind() {
                io::ErrorKind::NotFound => StoreError::Damaged("the folder with the devices"),
                _ => error.into(),
            })
    }

    /// Removes files that were never completed, in one of the three folders.
    fn clean<I: RecordId>(&self) -> Result<()> {
        let directory = self.directory(I::KIND);
        for name in self.names::<I>()?.unfinished {
            self.disk.remove_file(&directory, &name)?;
        }
        Ok(self.disk.sync(&directory)?)
    }

    /// The same in each of them. None of it matters enough to stop.
    pub fn clean_all(&self) {
        let results = [
            self.clean::<DeviceId>(),
            self.clean::<CollectionId>(),
            self.clean::<ItemId>(),
        ];
        for (kind, result) in Kind::ALL.iter().zip(results) {
            if let Err(error) = result {
                log::warn!("Could not tidy up {}: {error}", kind.name());
            }
        }
    }

    /// Deletes the whole folder if it is there. Files that the store did not make are not deleted,
    /// and then this fails.
    pub fn delete(&self) -> Result<()> {
        if !self.disk.exists(ROOT, self.name)? {
            return Ok(());
        }
        self.empty::<DeviceId>()?;
        self.empty::<CollectionId>()?;
        self.empty::<ItemId>()?;
        for name in [HOST_KEY, MASTER_CHECK] {
            if self.disk.exists(self.name, name)? {
                self.disk.remove_file(self.name, name)?;
            }
        }
        self.disk.remove_directory(ROOT, self.name)?;
        Ok(self.disk.sync(ROOT)?)
    }

    fn empty<I: RecordId>(&self) -> Result<()> {
        // It may be missing if this was interrupted before.
        if !self.disk.exists(self.name, I::KIND.name())? {
            return Ok(());
        }
        let directory = self.directory(I::KIND);
        let names = self.names::<I>()?;
        let ids = names.ids.iter().map(ToString::to_string);
        for name in ids.chain(names.unfinished) {
            self.disk.remove_file(&directory, &name)?;
        }
        Ok(self.disk.remove_directory(self.name, I::KIND.name())?)
    }

    // Host key and check value

    pub fn host_key_record(&self) -> Result<Vec<u8>> {
        self.read_single(HOST_KEY, "the host key")
    }

    fn check(&self) -> Result<Vec<u8>> {
        let check = self.read_single(MASTER_CHECK, CHECK_VALUE)?;
        // It encrypts an empty text.
        (check.len() == OVERHEAD)
            .then_some(check)
            .ok_or(StoreError::Damaged(CHECK_VALUE))
    }

    fn read_single(&self, name: &str, what: &'static str) -> Result<Vec<u8>> {
        self.disk
            .read(self.name, name)
            .map_err(|error| match error.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::InvalidData => StoreError::Damaged(what),
                _ => error.into(),
            })
    }

    /// Whether there never was a master key. If only the check value is missing, that is damage.
    pub fn is_uninitialised(&self) -> Result<bool> {
        if self.disk.exists(self.name, MASTER_CHECK)? {
            return Ok(false);
        }
        (self.ids::<DeviceId>()?.is_empty() && self.ids::<ItemId>()?.is_empty())
            .then_some(true)
            .ok_or(StoreError::Damaged(CHECK_VALUE))
    }

    /// Refuses a master key that is not the current one (5.3).
    pub fn require_current(&self, keys: &HostKeys, master: &MasterKey) -> Result<()> {
        master
            .opens_check(&self.check()?, keys.pin())?
            .then_some(())
            .ok_or(StoreError::OutdatedKey)
    }

    // Devices

    pub fn device(&self, keys: &HostKeys, id: &DeviceId) -> Result<Device> {
        keys.open_device(id, &self.read(id)?)
    }

    pub fn devices(&self, keys: &HostKeys) -> Result<Readable<(DeviceId, Device)>> {
        self.read_each(|id| Ok((*id, self.device(keys, id)?)))
    }

    /// Everything of one kind, without what cannot be read. That is logged each time.
    fn read_each<I: RecordId, T>(&self, read: impl Fn(&I) -> Result<T>) -> Result<Readable<T>> {
        let mut readable = Readable {
            records: vec![],
            problems: vec![],
        };
        for id in self.ids::<I>()? {
            match read(&id) {
                Ok(record) => readable.records.push(record),
                Err(error) => {
                    log::error!("Skipped {} {id}: {error}", I::NAME);
                    readable.problems.push(id.unreadable());
                }
            }
        }
        Ok(readable)
    }

    // Collections

    fn collection(&self, keys: &HostKeys, id: &CollectionId) -> Result<Collection> {
        let bytes = keys.open_collection(id, &self.read(id)?)?;
        let info: CollectionInfo = records::decode(&bytes, CollectionId::DAMAGED)?;
        Ok(Collection { id: *id, info })
    }

    /// If two claim the same alias, for example because the file of one was restored from a backup,
    /// the one with the higher id counts as unreadable.
    pub fn collections(&self, keys: &HostKeys) -> Result<Readable<Collection>> {
        let mut readable = self.read_each(|id| self.collection(keys, id))?;
        let mut taken = BTreeSet::new();
        readable.records.retain(|Collection { id, info }| {
            let is_free = taken.is_disjoint(&info.aliases);
            if is_free {
                taken.extend(info.aliases.iter().cloned());
            } else {
                log::error!("Skipped collection {id}: another one has the same alias");
                readable.problems.push(id.unreadable());
            }
            is_free
        });
        Ok(readable)
    }

    // Items

    /// An item with its secret still encrypted.
    fn stored_item(&self, keys: &HostKeys, id: &ItemId) -> Result<(ItemRecord, Vec<u8>)> {
        let stored: StoredItem = records::decode(&self.read(id)?, ItemId::DAMAGED)?;
        let collection = CollectionId::from_bytes(stored.collection);
        let record = keys.open_item(id, collection, &stored.metadata)?;
        Ok((record, stored.secret))
    }

    pub fn item(&self, keys: &HostKeys, id: &ItemId) -> Result<Item> {
        let (record, _) = self.stored_item(keys, id)?;
        parse_item(id, &record)
    }

    pub fn items(&self, keys: &HostKeys) -> Result<Readable<Item>> {
        self.read_each(|id| self.item(keys, id))
    }

    /// `known` is what the item was when somebody last looked at its label. A file that says
    /// something else by now was changed behind the store's back, and is refused.
    pub fn secret(
        &self,
        keys: &HostKeys,
        master: &MasterKey,
        known: &Item,
    ) -> Result<(ItemRecord, Zeroizing<Vec<u8>>)> {
        let (record, secret) = self.stored_item(keys, &known.id)?;
        if parse_item(&known.id, &record)? != *known {
            return Err(StoreError::Damaged(ItemId::DAMAGED));
        }
        let value = sealing::open_secret(master, &known.id, &record, &secret)?;
        Ok((record, value))
    }

    // All of it

    /// Everything that is wrong, apart from secrets that only the master key can check. `items` is
    /// what could be read of them.
    pub fn problems(&self, keys: &HostKeys, items: &Items) -> Vec<Problem> {
        let expected = Kind::ALL.map(Kind::name);
        let expected = [&expected[..], &[HOST_KEY, MASTER_CHECK]].concat();
        let beside = self.disk.list(self.name).unwrap_or_default().into_iter();
        let mut problems: Vec<_> = beside
            .filter(|name| !expected.contains(&name.as_str()))
            .map(|name| Problem::UnexpectedName {
                directory: self.name.to_owned(),
                name,
            })
            .collect();

        match self.devices(keys) {
            Ok(devices) => {
                if devices.records.is_empty() && !matches!(self.is_uninitialised(), Ok(true)) {
                    problems.push(Problem::NoDevice);
                }
                problems.extend(devices.problems);
            }
            Err(_) => problems.push(Problem::UnusableFolder(Kind::Devices)),
        }
        if !matches!(self.is_uninitialised(), Ok(true)) && self.check().is_err() {
            problems.push(Problem::UnusableCheckValue);
        }

        match self.collections(keys) {
            Ok(collections) => problems.extend(collections.problems),
            Err(_) => problems.push(Problem::UnusableFolder(Kind::Collections)),
        }
        let collections = self.ids::<CollectionId>().unwrap_or_default();
        let used: BTreeSet<_> = items.values().map(|item| item.collection).collect();
        let missing = used.difference(&collections).copied();
        problems.extend(missing.map(Problem::MissingCollection));

        match self.ids::<ItemId>() {
            Ok(ids) => {
                let unreadable = ids.into_iter().filter(|id| !items.contains_key(id));
                problems.extend(unreadable.map(RecordId::unreadable));
            }
            Err(_) => problems.push(Problem::UnusableFolder(Kind::Items)),
        }

        problems.extend(self.unexpected::<DeviceId>());
        problems.extend(self.unexpected::<CollectionId>());
        problems.extend(self.unexpected::<ItemId>());
        problems
    }

    fn unexpected<I: RecordId>(&self) -> Vec<Problem> {
        // If it cannot be read, that is reported already.
        let names = self.names::<I>().map(|names| names.unexpected);
        let directory = self.directory(I::KIND);
        names
            .unwrap_or_default()
            .into_iter()
            .map(|name| Problem::UnexpectedName {
                directory: directory.clone(),
                name,
            })
            .collect()
    }

    /// Fails if a new folder would lack something that this one has.
    pub fn require_complete(&self, keys: &HostKeys, items: &Items) -> Result<()> {
        let mut problems = self.problems(keys, items);
        problems.retain(Problem::blocks_rotation);
        problems
            .is_empty()
            .then_some(())
            .ok_or(StoreError::RotationBlocked(problems))
    }
}

pub fn seal_item(
    keys: &HostKeys,
    master: &MasterKey,
    id: &ItemId,
    record: &ItemRecord,
    value: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    Ok(records::encode(&StoredItem {
        collection: *record.collection.as_bytes(),
        metadata: keys.seal_item(id, record)?,
        secret: sealing::seal_secret(master, id, record, value)?,
    }))
}

fn parse_item(id: &ItemId, record: &ItemRecord) -> Result<Item> {
    let metadata: ItemMetadata = records::decode(&record.metadata, ItemId::DAMAGED)?;
    Ok(Item {
        id: *id,
        collection: record.collection,
        metadata,
    })
}
