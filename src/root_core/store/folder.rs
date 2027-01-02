//! The folder with the records: one file for each secret, collection and device.
//!
//! | Name | Contents |
//! | --- | --- |
//! | `host_key` | The host key's record |
//! | `master_check`, `master_check_copy` | The check value, twice. Absent until the first device is there |
//! | `devices/<device id>` | A device's record |
//! | `collections/<collection id>` | A collection's record |
//! | `items/<item id>` | [`StoredItem`]: an item's metadata and its secret |
//! | `push_addresses/<device id>` | Where a phone gets its push messages. It changes by itself, so it is not in the device's record, whose loss would cost the device |
//!
//! Ids are in lower-case hexadecimal. A file whose name ends in `.new` was never completed.
//!
//! A device that takes the place of another is first written as `<its id>.replaces.<old id>`. Then the
//! old one's file is deleted, and then the new one gets its plain name. **While there is such a name,
//! the old device can approve nothing.** The list of names alone says so, whatever is in the files, so
//! a file that cannot be read never says anything about another device.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
};

use jiff::Timestamp;
use zeroize::Zeroizing;

use super::{
    super::{
        disk::{self, about, Disk, ROOT},
        ids::{parse_hex, CollectionId, DeviceId, ItemId},
        keys::MasterKey,
        Result, StoreError,
    },
    records::{self, Collection, CollectionInfo, Device, Item, ItemMetadata, StoredItem},
    sealing::{self, HostKeys, ItemRecord},
};

const HOST_KEY: &str = "host_key";
const MASTER_CHECK: &str = "master_check";
/// Written with every new folder. Without it, one changed bit would shut out every secret.
const MASTER_CHECK_COPY: &str = "master_check_copy";
const CHECKS: [&str; 2] = [MASTER_CHECK, MASTER_CHECK_COPY];
const CHECK_VALUE: &str = "the check value";

/// Every item that can be read, by its id.
pub type Items = BTreeMap<ItemId, Item>;

/// The folders inside, each with files of one kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Devices,
    Collections,
    Items,
    PushAddresses,
}

impl Kind {
    const ALL: [Self; 4] = [
        Self::Devices,
        Self::Collections,
        Self::Items,
        Self::PushAddresses,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::Devices => "devices",
            Self::Collections => "collections",
            Self::Items => "items",
            Self::PushAddresses => "push_addresses",
        }
    }
}

/// The check value, from a copy that is intact.
pub struct CheckValue {
    value: Zeroizing<Vec<u8>>,
    /// The same, as it is in the file.
    record: Vec<u8>,
    /// The copies that are damaged or missing.
    pub damaged: Vec<&'static str>,
}

/// One copy of the check value, for whoever has to find out which one was restored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckCopy {
    pub path: String,
    /// `None` if the disk does not say.
    pub modified: Option<Timestamp>,
}

/// Two intact copies of the check value that differ.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckConflict(pub [CheckCopy; 2]);

impl fmt::Display for CheckConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [one, other] = &self.0;
        write!(
            f,
            "Two intact copies of the check value differ, so one was restored: {one} and {other}. \
             Move the restored copy out of the store; don't delete it."
        )
    }
}

impl fmt::Display for CheckCopy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.modified {
            Some(modified) => write!(f, "{} (changed {modified})", self.path),
            None => write!(f, "{} (date unknown)", self.path),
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
    /// One of its two copies is missing or damaged. The next time that a device opens the master
    /// key, it is written again.
    BadCheckValueCopy,
    /// No secret can be read or written until one of the two is moved away.
    ConflictingCheckValues(CheckConflict),
    /// There is a file with the name `<new>.replaces.<old>`, and so the old device can approve
    /// nothing. If the new one can be read, the next start deletes the old one's file. If it cannot,
    /// both files stay: remove either device, or move the file away if it does not belong there.
    UnfinishedReplacement {
        new: DeviceId,
        old: DeviceId,
    },
    /// Nothing can be approved, except by the Linux password.
    NoDevice,
    /// A name that the store did not make, and leaves alone.
    UnexpectedName {
        directory: String,
        name: String,
    },
}

impl Problem {
    /// Whether a new folder, or a backup, would lack something that this one has.
    pub fn is_a_loss(&self) -> bool {
        !matches!(
            self,
            Self::MissingCollection(_) | Self::NoDevice | Self::BadCheckValueCopy
        )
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
            Self::BadCheckValueCopy => write!(f, "one of the two copies of the check value is bad"),
            Self::ConflictingCheckValues(conflict) => conflict.fmt(f),
            Self::UnfinishedReplacement { new, old } => {
                let name = replacement_name(new, old);
                write!(
                    f,
                    "the device {old} was replaced, and that is not finished: {name}"
                )
            }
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

    /// The new and the old one, from the name of a file that is to take the old one's place.
    fn parse_replacement(_name: &str) -> Option<(Self, Self)> {
        None
    }

    /// Strict, so that a file has one name only.
    fn parse(name: &str) -> Option<Self>;
}

/// One whose file somebody has to look at if it cannot be read.
pub trait Reported: RecordId {
    fn unreadable(self) -> Problem;
}

/// Names the file with a phone's push address.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PushAddressId(pub DeviceId);

impl fmt::Display for PushAddressId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl RecordId for PushAddressId {
    const KIND: Kind = Kind::PushAddresses;
    const NAME: &'static str = "push address";
    const DAMAGED: &'static str = "a push address";

    fn parse(name: &str) -> Option<Self> {
        DeviceId::parse(name).map(Self)
    }
}

macro_rules! record_id {
    ($id:ident, $kind:ident, $name:literal, $damaged:literal, $problem:ident $(, $replacement:item)?) => {
        impl RecordId for $id {
            const KIND: Kind = Kind::$kind;
            const NAME: &'static str = $name;
            const DAMAGED: &'static str = $damaged;

            fn parse(name: &str) -> Option<Self> {
                parse_hex(name).map(Self::from_bytes)
            }

            $($replacement)?
        }

        impl Reported for $id {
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
    UnreadableDevice,
    fn parse_replacement(name: &str) -> Option<(Self, Self)> {
        let (new, old) = name.split_once(REPLACES)?;
        let (new, old) = (Self::parse(new)?, Self::parse(old)?);
        (new != old).then_some((new, old))
    }
);
record_id!(
    CollectionId,
    Collections,
    "collection",
    "a collection",
    UnreadableCollection
);
record_id!(ItemId, Items, "item", "an item", UnreadableItem);

fn outdated(devices: &[(DeviceId, Device)]) -> BTreeSet<DeviceId> {
    let each = devices.iter().filter_map(|(_, device)| match device {
        Device::Emergency { outdates, .. } => Some(outdates),
        Device::Phone { .. } => None,
    });
    each.flatten().copied().collect()
}

/// Only the current backup password's record says that an old one is outdated. **If somebody puts the
/// old one's file back and the current record cannot be read, the old password opens.** Whoever can do
/// both can also put the whole old store back (5.5).
///
/// A phone never is: its record may only have looked as if it could be a backup password.
fn is_outdated(device: &(DeviceId, Device), outdated: &BTreeSet<DeviceId>) -> bool {
    is_emergency(device) && outdated.contains(&device.0)
}

pub fn is_emergency((_, device): &(DeviceId, Device)) -> bool {
    matches!(device, Device::Emergency { .. })
}

const REPLACES: &str = ".replaces.";

fn replacement_name(new: &DeviceId, old: &DeviceId) -> String {
    format!("{new}{REPLACES}{old}")
}

/// The names in one of the folders.
struct Names<I> {
    ids: BTreeSet<I>,
    /// New and old ids. The new ones are among `ids`, too.
    replacements: BTreeSet<(I, I)>,
    /// Every file that is complete.
    files: Vec<String>,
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

    fn names<I: RecordId>(&self) -> Result<Names<I>> {
        let mut names = Names {
            ids: BTreeSet::new(),
            replacements: BTreeSet::new(),
            files: vec![],
            unfinished: vec![],
            unexpected: vec![],
        };
        let directory = self.directory(I::KIND);
        for name in self
            .disk
            .list(&directory)
            .map_err(about(&directory, ROOT))?
        {
            let is_unfinished = || {
                let name = name.strip_suffix(disk::TEMPORARY_SUFFIX)?;
                I::parse(name).or_else(|| Some(I::parse_replacement(name)?.0))
            };
            if let Some(id) = I::parse(&name) {
                names.ids.insert(id);
                names.files.push(name);
            } else if let Some((new, old)) = I::parse_replacement(&name) {
                names.ids.insert(new);
                names.replacements.insert((new, old));
                names.files.push(name);
            } else if is_unfinished().is_some() {
                names.unfinished.push(name);
            } else {
                names.unexpected.push(name);
            }
        }
        Ok(names)
    }

    pub fn ids<I: RecordId>(&self) -> Result<BTreeSet<I>> {
        self.names().map(|names| names.ids)
    }

    pub fn exists<I: RecordId>(&self, id: &I) -> Result<bool> {
        let directory = self.directory(I::KIND);
        self.disk
            .exists(&directory, &id.to_string())
            .map_err(about(&directory, &id.to_string()))
    }

    /// `NotFound` only if there is nothing with this name.
    pub fn read<I: RecordId>(&self, id: &I) -> Result<Vec<u8>> {
        self.read_file::<I>(&id.to_string())
    }

    fn read_file<I: RecordId>(&self, name: &str) -> Result<Vec<u8>> {
        let directory = self.directory(I::KIND);
        self.disk
            .read(&directory, name)
            .map_err(|error| match error.kind() {
                io::ErrorKind::NotFound => StoreError::NotFound(I::NAME),
                io::ErrorKind::InvalidData => StoreError::Damaged(I::DAMAGED),
                _ => about(&directory, name)(error),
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
    /// the disk confirming it. After [`StoreError::MayBeDone`], some or all of them are gone.
    pub fn remove<I: RecordId>(&self, ids: impl IntoIterator<Item = I>) -> Result<usize> {
        let directory = self.directory(I::KIND);
        let mut count = 0;
        for id in ids {
            match disk::remove_if_there(self.disk, &directory, &id.to_string()) {
                Ok(was_there) => count += usize::from(was_there),
                Err(error) if count == 0 => return Err(error),
                Err(error) => return Err(error.may_be_done()),
            }
        }
        self.disk
            .sync(&directory)
            .map_err(|error| about(&directory, ROOT)(error).may_be_done())?;
        Ok(count)
    }

    // The folder

    /// An empty one with the host key, which must not exist.
    pub fn make(&self, host_key: &[u8]) -> Result<()> {
        self.make_directories()?;
        disk::create_file(self.disk, self.name, HOST_KEY, host_key)
    }

    pub fn make_directories(&self) -> Result<()> {
        let create = |directory, name| {
            let created = self.disk.create_directory(directory, name);
            created.map_err(about(directory, name))
        };
        create(ROOT, self.name)?;
        for kind in Kind::ALL {
            create(self.name, kind.name())?;
        }
        Ok(())
    }

    pub fn create_check(&self, keys: &HostKeys, check: &[u8]) -> Result<()> {
        let record = keys.seal_check(check)?;
        CHECKS
            .iter()
            .try_for_each(|name| disk::create_file(self.disk, self.name, name, &record))
    }

    /// Makes every name in it permanent, but not its own.
    pub fn sync(&self) -> Result<()> {
        for kind in Kind::ALL {
            let directory = self.directory(kind);
            self.disk
                .sync(&directory)
                .map_err(about(&directory, ROOT))?;
        }
        self.disk.sync(self.name).map_err(about(self.name, ROOT))
    }

    /// Only the names that every approval depends on. The others must not be able to stop sudo.
    pub fn sync_devices(&self) -> Result<()> {
        self.disk
            .sync(&self.directory(Kind::Devices))
            .and_then(|()| self.disk.sync(self.name))
            .map_err(|error| match error.kind() {
                io::ErrorKind::NotFound => StoreError::Damaged("the folder with the devices"),
                _ => about(self.name, Kind::Devices.name())(error),
            })
    }

    /// Removes files that were never completed, in one of the folders.
    fn clean<I: RecordId>(&self) -> Result<()> {
        let directory = self.directory(I::KIND);
        for name in self.names::<I>()?.unfinished {
            disk::remove_if_there(self.disk, &directory, &name)?;
        }
        self.disk.sync(&directory).map_err(about(&directory, ROOT))
    }

    /// The same everywhere. None of it matters enough to stop. What is left is one of
    /// [`Self::problems`].
    pub fn clean_all(&self) {
        let checks = CHECKS.map(|name| {
            disk::remove_if_there(self.disk, self.name, &disk::temporary(name)).map(drop)
        });
        let folders = [
            self.clean::<DeviceId>(),
            self.clean::<CollectionId>(),
            self.clean::<ItemId>(),
            self.clean::<PushAddressId>(),
            self.remove_stray_addresses(),
        ];
        for error in checks.into_iter().chain(folders).filter_map(Result::err) {
            log::warn!("Could not tidy up: {error}");
        }
    }

    /// Deletes the whole folder if it is there, or what is left of it. Files that the store did not
    /// make are not deleted, and then this fails after it has deleted everything else.
    pub fn delete(&self) -> Result<()> {
        if !self.disk.exists(ROOT, self.name)? {
            return Ok(());
        }
        let folders = [
            self.empty::<DeviceId>(),
            self.empty::<CollectionId>(),
            self.empty::<ItemId>(),
            self.empty::<PushAddressId>(),
        ];
        let checks = CHECKS.map(disk::temporary);
        let names = [HOST_KEY].into_iter().chain(CHECKS);
        let files: Vec<_> = names
            .chain(checks.iter().map(String::as_str))
            .map(|name| disk::remove_if_there(self.disk, self.name, name).map(drop))
            .collect();
        folders.into_iter().chain(files).collect::<Result<()>>()?;
        self.disk
            .remove_directory(ROOT, self.name)
            .and_then(|()| self.disk.sync(ROOT))
            .map_err(about(ROOT, self.name))
    }

    fn empty<I: RecordId>(&self) -> Result<()> {
        // It may be missing if this was interrupted before.
        if !self.disk.exists(self.name, I::KIND.name())? {
            return Ok(());
        }
        let directory = self.directory(I::KIND);
        let names = self.names::<I>()?;
        // Each is tried, also after an error.
        let results: Vec<_> = names
            .files
            .into_iter()
            .chain(names.unfinished)
            .map(|name| disk::remove_if_there(self.disk, &directory, &name).map(drop))
            .collect();
        results.into_iter().collect::<Result<()>>()?;
        self.disk
            .remove_directory(self.name, I::KIND.name())
            .map_err(about(self.name, I::KIND.name()))
    }

    // Host key and check value

    pub fn host_key_record(&self) -> Result<Vec<u8>> {
        self.read_single(HOST_KEY, "the host key")
    }

    fn read_single(&self, name: &str, what: &'static str) -> Result<Vec<u8>> {
        self.disk
            .read(self.name, name)
            .map_err(|error| match error.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::InvalidData => StoreError::Damaged(what),
                _ => about(self.name, name)(error),
            })
    }

    /// Whether there never was a master key. If only the check value is missing, that is damage.
    pub fn is_uninitialised(&self) -> Result<bool> {
        for name in CHECKS {
            if self.disk.exists(self.name, name)? {
                return Ok(false);
            }
        }
        (self.ids::<DeviceId>()?.is_empty() && self.ids::<ItemId>()?.is_empty())
            .then_some(true)
            .ok_or(StoreError::Damaged(CHECK_VALUE))
    }

    /// What the two copies of the check value say. `None` if both are damaged.
    ///
    /// Both are under the local key, so a copy that opens is one that the store wrote. If the two
    /// differ, somebody restored one of them, and nothing can tell which.
    ///
    /// **Not detected**: two old copies, or an old one beside one that is damaged or missing.
    fn check_value(&self, keys: &HostKeys) -> Result<Option<CheckValue>> {
        let mut found: Option<CheckValue> = None;
        let mut damaged = vec![];
        for name in CHECKS {
            let record = self.read_single(name, CHECK_VALUE);
            let value = record.and_then(|record| Ok((keys.open_check(&record)?, record)));
            match (value, &found) {
                (Ok((value, _)), Some(other)) if other.value != value => {
                    return Err(StoreError::ConflictingCheckValues(self.check_conflict()));
                }
                (Ok(_), Some(_)) => {}
                (Ok((value, record)), None) => {
                    found = Some(CheckValue {
                        value,
                        record,
                        damaged: vec![],
                    });
                }
                (Err(StoreError::Damaged(_)), _) => damaged.push(name),
                // It may differ from the other one, so that one alone decides nothing.
                (Err(error), _) => return Err(error),
            }
        }
        Ok(found.map(|found| CheckValue { damaged, ..found }))
    }

    fn check_conflict(&self) -> CheckConflict {
        CheckConflict(CHECKS.map(|name| CheckCopy {
            path: format!("{}/{name}", self.name),
            modified: self.disk.modified(self.name, name).ok(),
        }))
    }

    /// Refuses a master key that is not the current one (5.3). No item can stand in for the check
    /// value: one may have been restored from before a rotation.
    pub fn require_current(&self, keys: &HostKeys, master: &MasterKey) -> Result<CheckValue> {
        match self.check_value(keys)? {
            Some(check) if master.opens_check(&check.value, keys.pin())? => Ok(check),
            _ => Err(StoreError::OutdatedKey),
        }
    }

    /// Writes a damaged or missing copy of the check value again, from the one that this master key
    /// opens. A copy that is intact is never overwritten.
    pub fn repair_checks(&self, keys: &HostKeys, master: &MasterKey) -> Result<()> {
        let check = self.require_current(keys, master)?;
        for name in &check.damaged {
            disk::write_atomically(self.disk, self.name, name, &check.record)?;
        }
        Ok(())
    }

    // Devices

    /// Refuses one that was replaced before it reads anything, and an outdated backup password
    /// ([`is_outdated`]).
    pub fn device(&self, keys: &HostKeys, id: &DeviceId) -> Result<Device> {
        if self.replacements()?.iter().any(|(_, old)| old == id) {
            return Err(StoreError::NotFound(DeviceId::NAME));
        }
        let device = self.device_record(keys, id)?;
        let device = (*id, device);
        if is_emergency(&device) {
            let others = self.each_device(keys)?.into_iter();
            let others: Vec<_> = others
                .filter_map(|(id, one)| Some((id, one.ok()?)))
                .collect();
            if is_outdated(&device, &outdated(&others)) {
                return Err(StoreError::NotFound(DeviceId::NAME));
            }
        }
        Ok(device.1)
    }

    fn device_record(&self, keys: &HostKeys, id: &DeviceId) -> Result<Device> {
        keys.open_device(id, &self.read_file::<DeviceId>(&self.device_file(id)?)?)
    }

    /// From then on it can approve nothing.
    pub fn remove_device(&self, id: &DeviceId) -> Result<()> {
        self.remove([*id])?;
        if let Err(error) = self.remove([PushAddressId(*id)]) {
            // It is of no use without the device, and the next start removes it.
            log::warn!("Could not delete a push address: {error}");
        }
        Ok(())
    }

    /// Those that a crash left without their device.
    fn remove_stray_addresses(&self) -> Result<()> {
        for id in self.ids::<PushAddressId>()? {
            if !self.device_exists(&id.0)? {
                self.remove([id])?;
            }
        }
        Ok(())
    }

    /// Takes a phone's address along to a new folder, if it can be read. Without it, the phone gets
    /// no push message until it has connected again.
    pub fn copy_address(&self, new: &Self, id: &DeviceId) -> Result<()> {
        let id = PushAddressId(*id);
        match self.read(&id) {
            Ok(address) => new.create(&id, &address),
            Err(StoreError::NotFound(_)) => Ok(()),
            Err(error) => {
                log::warn!("Left out a push address: {error}");
                Ok(())
            }
        }
    }

    /// Without the ones that were replaced, and without outdated backup passwords.
    pub fn devices(&self, keys: &HostKeys) -> Result<Readable<(DeviceId, Device)>> {
        let mut readable = self.read_each(|id| Ok((*id, self.device_record(keys, id)?)))?;
        let replacements = self.replacements()?;
        readable
            .records
            .retain(|(id, _)| !replacements.iter().any(|(_, old)| old == id));
        let outdated = outdated(&readable.records);
        readable.records.retain(|one| !is_outdated(one, &outdated));
        Ok(readable)
    }

    /// Every device that was not replaced, or why it cannot be read, with one read of each.
    pub fn each_device(&self, keys: &HostKeys) -> Result<Vec<(DeviceId, Result<Device>)>> {
        let replacements = self.replacements()?;
        let ids = self.ids::<DeviceId>()?.into_iter();
        let present = ids.filter(|id| !replacements.iter().any(|(_, old)| old == id));
        Ok(present
            .map(|id| (id, self.device_record(keys, &id)))
            .collect())
    }

    /// Deletes the backup passwords that another one outdates. A crash or an error can have left them,
    /// or somebody put them back.
    pub fn remove_outdated(&self, keys: &HostKeys) -> Result<()> {
        let devices = self.each_device(keys)?.into_iter();
        let devices: Vec<_> = devices
            .filter_map(|(id, one)| Some((id, one.ok()?)))
            .collect();
        let outdated = outdated(&devices);
        for (id, _) in devices.iter().filter(|one| is_outdated(one, &outdated)) {
            log::warn!("Deleting the old backup password {id}");
            self.remove_device(id)?;
        }
        Ok(())
    }

    /// The new and the old device of every replacement that is not finished.
    fn replacements(&self) -> Result<BTreeSet<(DeviceId, DeviceId)>> {
        self.names().map(|names| names.replacements)
    }

    /// The name of the file that a device has now, or would get.
    fn device_file(&self, id: &DeviceId) -> Result<String> {
        if !self.exists(id)? {
            if let Some((new, old)) = self.replacements()?.iter().find(|(new, _)| new == id) {
                return Ok(replacement_name(new, old));
            }
        }
        Ok(id.to_string())
    }

    pub fn device_exists(&self, id: &DeviceId) -> Result<bool> {
        self.ids::<DeviceId>().map(|ids| ids.contains(id))
    }

    /// Adds a device, or changes the record of one, whatever name its file has. **Nothing else may
    /// write a device's file**: under a second name, it would be in the way of the first.
    pub fn write_device(&self, keys: &HostKeys, id: &DeviceId, device: &Device) -> Result<()> {
        self.write_device_file(keys, id, device, &self.device_file(id)?)
    }

    /// Adds a device in the place of another one, which can approve nothing from then on.
    /// [`Self::finish_replacement`] has to follow.
    pub fn write_replacement(
        &self,
        keys: &HostKeys,
        new: &DeviceId,
        device: &Device,
        old: &DeviceId,
    ) -> Result<()> {
        self.write_device_file(keys, new, device, &replacement_name(new, old))
    }

    /// Without an error, it is certain to be there after a power cut. After one it does not count,
    /// neither now nor then, unless that is [`StoreError::DeviceUnconfirmed`].
    fn write_device_file(
        &self,
        keys: &HostKeys,
        id: &DeviceId,
        device: &Device,
        name: &str,
    ) -> Result<()> {
        let record = keys.seal_device(id, device)?;
        let directory = self.directory(Kind::Devices);
        let exists = self.disk.exists(&directory, name);
        let is_new = !exists.map_err(about(&directory, name))?;
        let Err(cause) = disk::write_atomically(self.disk, &directory, name, &record) else {
            return Ok(());
        };
        let is_there = match self.disk.read(&directory, name) {
            Ok(found) => found == record,
            Err(error) => error.kind() != io::ErrorKind::NotFound,
        };
        if !is_there {
            return Err(cause);
        }
        // Only the sync of its name failed. The first error is the one to report.
        let is_undone = is_new
            && self.disk.remove_file(&directory, name).is_ok()
            && self.disk.sync(&directory).is_ok();
        let cause = match cause {
            StoreError::MayBeDone(cause) => *cause,
            cause => cause,
        };
        Err(if is_undone {
            cause
        } else {
            StoreError::DeviceUnconfirmed {
                device: *id,
                cause: Box::new(cause),
            }
        })
    }

    /// Whether a device counts after [`StoreError::DeviceUnconfirmed`], now and after a power cut. An
    /// error means that the disk still does not tell.
    pub fn confirm_device(&self, keys: &HostKeys, id: &DeviceId) -> Result<bool> {
        let directory = self.directory(Kind::Devices);
        match self.device(keys, id) {
            Ok(_) => {}
            Err(StoreError::NotFound(_)) => {
                return self
                    .disk
                    .sync(&directory)
                    .map(|()| false)
                    .map_err(about(&directory, ROOT));
            }
            Err(error) => return Err(error),
        }
        // Written anew, because a second sync alone may succeed although the first one lost something.
        let name = self.device_file(id)?;
        let record = self.read_file::<DeviceId>(&name)?;
        disk::write_atomically(self.disk, &directory, &name, &record)?;
        if let Err(error) = self.settle_new(id) {
            // The old one is refused already, and the next start tries again.
            log::error!("Could not finish the replacement of a device: {error}");
        }
        Ok(true)
    }

    /// Deletes the old device's file, and then gives the new one its plain name. The other way round,
    /// the old one could approve in between.
    pub fn finish_replacement(&self, new: &DeviceId, old: &DeviceId) -> Result<()> {
        let directory = self.directory(Kind::Devices);
        let name = replacement_name(new, old);
        let error = about(&directory, &name);
        // The store never leaves either of these behind, so somebody put a file there. In the first
        // case, an intact file would be overwritten. In the second, the old device would come back.
        let is_old_a_replacement = self.replacements()?.iter().any(|(new, _)| new == old);
        if self.exists(new)? || is_old_a_replacement {
            return Err(error(io::ErrorKind::AlreadyExists.into()));
        }
        self.remove_device(old)?;
        self.disk
            .rename(&directory, &name, &new.to_string())
            .and_then(|()| self.disk.sync(&directory))
            .map_err(error)
    }

    /// Finishes every replacement whose new device can be read. If it cannot, the old one's file may
    /// still be of use to somebody, or the name may be a stray one, so both stay and are reported.
    pub fn finish_replacements(&self, keys: &HostKeys) -> Result<()> {
        loop {
            let mut finished = false;
            let mut result = Ok(());
            for (new, old) in self.replacements()? {
                if self.exists(&old)? && self.device_record(keys, &new).is_err() {
                    continue;
                }
                match self.finish_replacement(&new, &old) {
                    Ok(()) => finished = true,
                    error => result = error,
                }
            }
            // One may have been in the way of another.
            if !finished {
                return result;
            }
        }
    }

    /// Finishes the replacements in which this device is the new one, whatever its file says. The
    /// old one must not come back when somebody removes or replaces the new one.
    pub fn settle_new(&self, id: &DeviceId) -> Result<()> {
        self.settle(|new, _| new == id)
    }

    /// The same, and also the ones in which it was replaced, so that it can be added again.
    pub fn settle_both(&self, id: &DeviceId) -> Result<()> {
        self.settle(|new, old| new == id || old == id)
    }

    fn settle(&self, applies: impl Fn(&DeviceId, &DeviceId) -> bool) -> Result<()> {
        self.replacements()?
            .iter()
            .filter(|(new, old)| applies(new, old))
            .try_for_each(|(new, old)| self.finish_replacement(new, old))
    }

    /// Everything of one kind, without what cannot be read. That is logged each time.
    fn read_each<I: Reported, T>(&self, read: impl Fn(&I) -> Result<T>) -> Result<Readable<T>> {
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
        open_stored(keys, id, &self.read(id)?)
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

    // For a backup

    /// Everything but the items, by its path in this folder. What cannot be read is not in it, nor is a
    /// device that was replaced. Fails if nobody could open such a backup.
    pub fn without_items(&self, keys: &HostKeys) -> Result<Vec<(String, Vec<u8>)>> {
        if self.is_uninitialised()? {
            return Err(StoreError::NotSetUp);
        }
        let check = self.check_value(keys)?;
        let check = check.ok_or(StoreError::Damaged(CHECK_VALUE))?;
        let devices = self.devices(keys)?.records;
        if devices.is_empty() {
            return Err(StoreError::NothingOpens);
        }
        let mut files = vec![(
            HOST_KEY.to_owned(),
            keys.host_key.to_record(&keys.local_key)?,
        )];
        files.extend(CHECKS.map(|name| (name.to_owned(), check.record.clone())));
        for (id, device) in &devices {
            files.push((path_of(id), keys.seal_device(id, device)?));
            let address = PushAddressId(*id);
            // Without it, the phone gets no push message until it has connected again.
            if let Ok(record) = self.read(&address) {
                if keys.open_push_address(id, &record).is_ok() {
                    files.push((path_of(&address), record));
                }
            }
        }
        for Collection { id, .. } in self.collections(keys)?.records {
            files.push((path_of(&id), self.read(&id)?));
        }
        Ok(files)
    }

    /// An item's file as it is, with its path, if its label can be read.
    pub fn item_file(&self, keys: &HostKeys, id: &ItemId) -> Result<(String, Vec<u8>)> {
        let contents = self.read(id)?;
        parse_item(id, &open_stored(keys, id, &contents)?.0)?;
        Ok((path_of(id), contents))
    }

    // All of it

    /// Everything that is wrong, apart from secrets that only the master key can check: ones that
    /// are damaged, and ones that were restored from before a rotation. `items` is what could be
    /// read of them.
    pub fn problems(&self, keys: &HostKeys, items: &Items) -> Vec<Problem> {
        let expected = Kind::ALL.map(Kind::name);
        let expected = [&expected[..], &[HOST_KEY], &CHECKS].concat();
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
        let replacements = self.replacements().unwrap_or_default().into_iter();
        problems.extend(replacements.map(|(new, old)| Problem::UnfinishedReplacement { new, old }));
        if !matches!(self.is_uninitialised(), Ok(true)) {
            match self.check_value(keys) {
                Ok(Some(check)) if check.damaged.is_empty() => {}
                Ok(None) => problems.push(Problem::UnusableCheckValue),
                Err(StoreError::ConflictingCheckValues(conflict)) => {
                    problems.push(Problem::ConflictingCheckValues(conflict));
                }
                Ok(Some(_)) | Err(_) => problems.push(Problem::BadCheckValueCopy),
            }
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
                problems.extend(unreadable.map(Reported::unreadable));
            }
            Err(_) => problems.push(Problem::UnusableFolder(Kind::Items)),
        }

        problems.extend(self.unexpected::<DeviceId>());
        problems.extend(self.unexpected::<CollectionId>());
        problems.extend(self.unexpected::<ItemId>());
        problems.extend(self.unexpected::<PushAddressId>());
        problems
    }

    fn unexpected<I: RecordId>(&self) -> Vec<Problem> {
        // If it cannot be read, that is reported already.
        let names = self.names::<I>().map(|mut names| {
            // They are removed at the start and before a rotation. If one is still there, it is
            // something else, such as a directory.
            names.unexpected.append(&mut names.unfinished);
            names.unexpected
        });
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
        problems.retain(Problem::is_a_loss);
        problems
            .is_empty()
            .then_some(())
            .ok_or(StoreError::RotationBlocked(problems))
    }
}

fn path_of<I: RecordId>(id: &I) -> String {
    format!("{}/{id}", I::KIND.name())
}

/// Whether a file with this path in the folder is one that the store makes, and a complete one.
pub fn is_own_path(path: &str) -> bool {
    let Some((directory, name)) = path.split_once('/') else {
        return path == HOST_KEY || CHECKS.contains(&path);
    };
    let kind = Kind::ALL.into_iter().find(|kind| kind.name() == directory);
    kind.is_some_and(|kind| match kind {
        Kind::Devices => DeviceId::parse(name).is_some(),
        Kind::Collections => CollectionId::parse(name).is_some(),
        Kind::Items => ItemId::parse(name).is_some(),
        Kind::PushAddresses => PushAddressId::parse(name).is_some(),
    })
}

/// An item with its secret still encrypted, from its file.
fn open_stored(keys: &HostKeys, id: &ItemId, contents: &[u8]) -> Result<(ItemRecord, Vec<u8>)> {
    let stored: StoredItem = records::decode(contents, ItemId::DAMAGED)?;
    let collection = CollectionId::from_bytes(stored.collection);
    let record = keys.open_item(id, collection, &stored.metadata)?;
    Ok((record, stored.secret))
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
