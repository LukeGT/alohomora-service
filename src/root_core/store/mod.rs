//! The secret store: one file for each secret, collection and device (8).
//!
//! | In the store's directory | What it is |
//! | --- | --- |
//! | [`SEALED_LOCAL_KEY`] | The local key. A rotation leaves it alone |
//! | [`STORE`] | The folder with every record, see [`folder`] |
//! | [`NEW_STORE`] | A folder that is being written, or an old one that is being deleted |
//!
//! **A damaged file costs only what is in it.** It is skipped with an error in the log, it is
//! listed by [`Store::problems`], and nothing deletes it unless somebody asks for that. A store
//! opens as long as the local key, the host key and the folder with the devices are intact, so an
//! approval for sudo depends on no secret and no collection.
//!
//! Metadata is readable whenever the store is open, because a search has to work while secrets are
//! locked. Every function that reads or writes a secret, or wraps the master key, takes the master
//! key and first checks, under the same lock, that it is the current one.
//!
//! **What a crash can leave.** Each change replaces or removes one file in one step, and is on the
//! disk when a function returns `Ok`. These touch more than one:
//!
//! | Operation | How | After a crash |
//! | --- | --- | --- |
//! | [`Store::create`], [`Store::enrol_tried_phone`], [`Store::rotate`] | A complete new folder takes its place in one step | Before or after |
//! | [`Store::add_device`] that replaces one | Writes the new device under a name with both ids, removes the old one, then gives the new one its plain name | Before or after: the first name is enough to refuse the old device. The next start does the rest |
//! | [`Store::delete_collection`] | Removes the items, then the collection | Before, after, or the collection with fewer items. Never an item without its collection |
//!
//! So the check value, the host key and the device records always belong together.
//!
//! **Not detected** (8): someone who can write to the disk can put back an older file or the whole
//! older folder, or remove an item. An item from before a rotation shows its label, but its secret
//! cannot be read, and only an attempt to read it shows that.

pub(super) mod backup;
mod folder;
pub(super) mod records;
mod rotation;
pub(super) mod sealing;

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{RwLock, RwLockReadGuard, RwLockWriteGuard},
};

use zeroize::Zeroizing;

use super::{
    crypto::{label, DerivedKey},
    disk::{self, Disk, ROOT},
    ids::{CollectionId, DeviceId, ItemId},
    keys::{Argon2Cost, HostKey, InnerBlob, LocalKey, LocalKeySealer, MasterKey, Passphrase},
    Result, StoreError,
};
use folder::{is_emergency, Folder, Items, PushAddressId, RecordId};
use records::PushAddress;
use sealing::{HostKeys, ItemRecord};

use crate::boundary::FirebaseId;

pub use folder::{CheckConflict, CheckCopy, Kind, Problem};
pub use records::{
    Attestation, Collection, CollectionInfo, Device, Item, ItemMetadata, Label, Phone,
    SecurityLevel,
};
pub use rotation::RotatedPassphrase;

/// The folder with every record.
pub const STORE: &str = "store";
/// A complete new folder, before it changes places with [`STORE`], and the old one after that.
pub(super) const NEW_STORE: &str = "store.new";
/// The local key, as the [`LocalKeySealer`] sealed it.
pub const SEALED_LOCAL_KEY: &str = "local_key.cred";

/// A device to wrap the master key for.
pub enum NewDevice {
    Phone(Phone),
    Emergency {
        name: String,
        passphrase: Passphrase,
    },
}

/// A phone that is not stored yet, with the master key wrapped for it.
pub struct OnTrial {
    id: DeviceId,
    device: Device,
    /// The check value of a master key that was made for this phone, the store's first. It is stored
    /// nowhere, so what comes back from the phone has to be compared with this.
    first: Option<Vec<u8>>,
}

/// What became of the old backup password when a new one took its place.
#[derive(Debug, PartialEq, Eq)]
pub enum Replaced {
    Old,
    /// It could not be read, and is gone. That it was the old password follows from there being no
    /// other that cannot be read.
    Unreadable(DeviceId),
    /// None of these can be read, and one may be the old password. They are still there.
    OneOf(Vec<DeviceId>),
}

impl OnTrial {
    pub fn device(&self) -> (DeviceId, Device) {
        (self.id, self.device.clone())
    }
}

/// What is in memory while a store is open.
///
/// A search has to go through the labels and attributes of every item, and reading thousands of
/// files for each one would be too slow. So they are read once. Everything else is read from its
/// file each time.
///
/// The files stay the source of truth: [`Store::reload_item`] is the only thing that changes an
/// entry, and it takes it from the file, after every write, whether that succeeded or not.
struct State {
    items: Items,
    unread: Unread,
    /// Set if the disk did not confirm a new folder ([`StoreError::Unconfirmed`]).
    closed: bool,
}

/// What the disk could not give when it was asked, which is not the same as damage. It is asked again
/// the next time that anybody needs an item: otherwise a short failure would hide an intact item
/// until the next start.
enum Unread {
    Items(BTreeSet<ItemId>),
    /// Not even their names are known.
    Folder,
}

impl Unread {
    const NONE: Self = Self::Items(BTreeSet::new());

    fn is_none(&self) -> bool {
        matches!(self, Self::Items(ids) if ids.is_empty())
    }
}

/// Those that can be read, and the ids of the others.
pub type AllCollections = (Vec<Collection>, BTreeSet<CollectionId>);

/// An open store. The directory stays locked while it exists.
pub struct Store<D: Disk> {
    disk: D,
    keys: HostKeys,
    /// Held for the whole of every operation, so that it also keeps the files from changing between
    /// a check and what depends on it.
    state: RwLock<State>,
}

const fn current<D: Disk>(disk: &D) -> Folder<'_, D> {
    Folder { disk, name: STORE }
}

const fn next<D: Disk>(disk: &D) -> Folder<'_, D> {
    Folder {
        disk,
        name: NEW_STORE,
    }
}

impl<D: Disk> AsRef<HostKey> for Store<D> {
    fn as_ref(&self) -> &HostKey {
        self.host_key()
    }
}

impl<D: Disk> Store<D> {
    /// Makes a store with a new local key and host key. It has no master key until
    /// [`Self::enrol_tried_phone`].
    ///
    /// It can be repeated after a crash. A sealed local key that is there without a store is used
    /// and never replaced, in case its store was only moved away.
    pub fn create(disk: D, sealer: &impl LocalKeySealer) -> Result<Self> {
        Self::create_with_cost(disk, sealer, Argon2Cost::STANDARD)
    }

    pub(super) fn create_with_cost(
        disk: D,
        sealer: &impl LocalKeySealer,
        emergency_cost: Argon2Cost,
    ) -> Result<Self> {
        if disk.exists(ROOT, STORE)? {
            return Err(StoreError::AlreadyExists);
        }
        if !disk.exists(ROOT, SEALED_LOCAL_KEY)? {
            let sealed = sealer.seal(&LocalKey::generate()?)?;
            // Must open before anything depends on it.
            sealer.unseal(&sealed)?;
            disk::write_atomically(&disk, ROOT, SEALED_LOCAL_KEY, &sealed)?;
        }
        let keys = HostKeys {
            local_key: sealer.unseal(&disk.read(ROOT, SEALED_LOCAL_KEY)?)?,
            host_key: HostKey::generate()?,
            emergency_cost,
        };

        let new = next(&disk);
        new.delete()?;
        new.make(&keys.host_key.to_record(&keys.local_key)?)?;
        new.sync()?;
        disk.rename(ROOT, NEW_STORE, STORE)?;
        disk.sync(ROOT)?;
        Ok(Self::with_items(disk, keys, Unread::NONE))
    }

    /// Opens a store, and reads everything that the local key opens. What cannot be read is
    /// skipped and logged, see [`Self::problems`].
    pub fn open(disk: D, local_key: LocalKey) -> Result<Self> {
        Self::open_with_cost(disk, local_key, Argon2Cost::STANDARD)
    }

    pub(super) fn open_with_cost(
        disk: D,
        local_key: LocalKey,
        emergency_cost: Argon2Cost,
    ) -> Result<Self> {
        if !disk.exists(ROOT, STORE)? {
            return Err(StoreError::Missing);
        }
        // A rotation may have replaced the folder without this having worked, or a device may have
        // been removed. What is written or approved from now on must not depend on a name that a
        // power cut could still undo.
        disk.sync(ROOT)?;
        let folder = current(&disk);
        folder.sync_devices()?;
        let keys = HostKeys {
            host_key: HostKey::from_record(&folder.host_key_record()?, &local_key)?,
            local_key,
            emergency_cost,
        };

        // Nothing from here on may stop the store from opening.
        if let Err(error) = next(&disk).delete() {
            log::warn!("Could not delete {NEW_STORE}: {error}");
        }
        folder.clean_all();
        // Reading the names, and then each file, is what the first use does.
        let store = Self::with_items(disk, keys, Unread::Folder);
        store.finish_replacements();
        match store.problems() {
            Ok(problems) => {
                for problem in problems {
                    log::error!("The store is damaged: {problem}");
                }
            }
            Err(error) => log::error!("Could not look for damage: {error}"),
        }
        Ok(store)
    }

    fn with_items(disk: D, keys: HostKeys, unread: Unread) -> Self {
        Self {
            disk,
            keys,
            state: RwLock::new(State {
                items: Items::new(),
                unread,
                closed: false,
            }),
        }
    }

    /// Whatever cannot be finished is one of [`Self::problems`]. The old device stays refused.
    fn finish_replacements(&self) {
        let folder = self.folder();
        let finished = folder.finish_replacements(&self.keys);
        if let Err(error) = finished.and_then(|()| folder.remove_outdated(&self.keys)) {
            log::error!("Could not finish the replacement of a device: {error}");
        }
    }

    fn folder(&self) -> Folder<'_, D> {
        current(&self.disk)
    }

    /// Nothing is written while this is held.
    fn read(&self) -> Result<RwLockReadGuard<'_, State>> {
        // After a panic in the middle of a write, the memory may differ from the files.
        let state = self.state.read().map_err(|_| StoreError::Closed)?;
        (!state.closed).then_some(state).ok_or(StoreError::Closed)
    }

    /// The same, for whatever needs the items.
    fn read_items(&self) -> Result<RwLockReadGuard<'_, State>> {
        let state = self.read()?;
        if state.unread.is_none() {
            return Ok(state);
        }
        drop(state);
        drop(self.write()?);
        self.read()
    }

    /// Nobody else reads or writes while this is held.
    fn write(&self) -> Result<RwLockWriteGuard<'_, State>> {
        let mut state = self.state.write().map_err(|_| StoreError::Closed)?;
        if state.closed {
            return Err(StoreError::Closed);
        }
        self.retry_unread(&mut state);
        Ok(state)
    }

    fn retry_unread(&self, state: &mut State) {
        let ids = match std::mem::replace(&mut state.unread, Unread::NONE) {
            Unread::Items(ids) => ids,
            Unread::Folder => match self.folder().ids() {
                Ok(ids) => ids,
                Err(error) => {
                    log::error!("No item can be read: {error}");
                    state.unread = Unread::Folder;
                    return;
                }
            },
        };
        for id in &ids {
            self.reload_item(state, id);
        }
    }

    /// Whether an id of a request was made here (6.6). It stays the same across a rotation.
    pub(super) fn request_id_key(&self) -> Result<DerivedKey> {
        self.keys.local_key.derive(label::REQUEST_ID_KEY)
    }

    pub fn host_key(&self) -> &HostKey {
        &self.keys.host_key
    }

    /// Everything that is missing, damaged or unexpected, looked for again each time. A secret that
    /// is damaged while its label is not is only noticed when it is read, and so is an item that was
    /// restored from before a rotation.
    pub fn problems(&self) -> Result<Vec<Problem>> {
        let state = self.read_items()?;
        let own = [
            STORE.to_owned(),
            SEALED_LOCAL_KEY.to_owned(),
            disk::temporary(SEALED_LOCAL_KEY),
        ];
        let beside = self.disk.list(ROOT)?.into_iter();
        let unexpected =
            beside
                .filter(|name| !own.contains(name))
                .map(|name| Problem::UnexpectedName {
                    directory: ROOT.to_owned(),
                    name,
                });
        let mut problems = self.folder().problems(&self.keys, &state.items);
        problems.extend(unexpected);
        Ok(problems)
    }

    // Devices and the master key

    /// Makes the master key, for a store that has none yet, with one device that nobody tries.
    pub fn enrol_first_device(&self, device: NewDevice) -> Result<DeviceId> {
        let mut state = self.write()?;
        self.require_uninitialised()?;
        self.folder().clean_all();
        self.folder().require_complete(&self.keys, &state.items)?;
        let master = MasterKey::generate()?;
        let (id, device) = self.wrap_for(&master, device)?;
        self.replace_folder(&mut state, None, &master, &[(id, device)], &BTreeMap::new())?;
        Ok(id)
    }

    /// Makes a master key for a store that has none yet, and wraps it for its first phone, in memory
    /// only. [`Self::enrol_tried_phone`] stores it.
    pub fn wrap_first(&self, phone: Phone) -> Result<OnTrial> {
        let _state = self.read()?;
        self.require_uninitialised()?;
        let master = MasterKey::generate()?;
        let first = Some(master.make_check(self.keys.pin())?);
        let (id, device) = self.wrap_for(&master, NewDevice::Phone(phone))?;
        Ok(OnTrial { id, device, first })
    }

    /// Stores the first phone and the backup password, in one step: after a crash, there are both or
    /// neither. `blob` is what the phone returned. This takes some seconds.
    pub fn enrol_tried_phone(
        &self,
        phone: OnTrial,
        blob: &InnerBlob,
        name: String,
        password: Passphrase,
    ) -> Result<DeviceId> {
        let OnTrial { id, device, first } = phone;
        let master = blob.unwrap(&self.keys.local_key, self.keys.pin(), &id)?;
        let check = first.ok_or(StoreError::Refused)?;
        if !master.opens_check(&check, self.keys.pin())? {
            return Err(StoreError::Refused);
        }
        let emergency = DeviceId::generate()?;
        let record =
            self.keys
                .wrap_for_emergency(&master, &emergency, name, &password, BTreeSet::new())?;
        // In the order in which they are read.
        let devices: BTreeMap<_, _> = [(id, device), (emergency, record)].into();
        let devices: Vec<_> = devices.into_iter().collect();

        let mut state = self.write()?;
        self.require_uninitialised()?;
        self.folder().clean_all();
        self.folder().require_complete(&self.keys, &state.items)?;
        // This also opens the new folder with the password.
        let passwords = [(emergency, RotatedPassphrase::Keep(password))].into();
        self.replace_folder(&mut state, None, &master, &devices, &passwords)?;
        Ok(id)
    }

    fn require_uninitialised(&self) -> Result<()> {
        let is_new = self.folder().is_uninitialised()?;
        is_new.then_some(()).ok_or(StoreError::AlreadyInitialised)
    }

    /// Puts a new backup password in the place of the old one, in one step. That also works if the old
    /// one is damaged or missing. If the disk does not give a record, nothing is changed: it could be
    /// the old password, which would come back. The other errors are those of [`Self::add_device`].
    pub fn replace_emergency(
        &self,
        master: &MasterKey,
        name: String,
        password: &Passphrase,
    ) -> Result<Replaced> {
        let (old, damaged) = self.emergency_devices()?;
        let outdates = old.keys().chain(old.values().flatten()).chain(&damaged);
        let outdates = outdates.copied().collect();
        let id = DeviceId::generate()?;
        // Before the lock, because a password takes a second.
        let device = self
            .keys
            .wrap_for_emergency(master, &id, name, password, outdates)?;
        // One that is outdated already may be deleted before that.
        let mut current = old
            .keys()
            .filter(|id| !old.values().any(|outdates| outdates.contains(id)));
        let (replaces, replaced) = match (current.next(), &damaged[..]) {
            (Some(old), _) => (Some(*old), Replaced::Old),
            (None, [only]) => (Some(*only), Replaced::Unreadable(*only)),
            (None, _) => (None, Replaced::OneOf(damaged)),
        };
        self.store_device(master, id, &device, replaces.as_ref())?;
        // Any other is refused already, and the next start tries again. It is no error, because the new
        // one is stored.
        if let Ok(_state) = self.write() {
            self.finish_replacements();
        }
        Ok(replaced)
    }

    /// Whether a device counts that [`StoreError::DeviceUnconfirmed`] named. It is an error for as long
    /// as nobody can say.
    pub fn confirm_device(&self, id: &DeviceId) -> Result<bool> {
        let _state = self.write()?;
        self.folder().confirm_device(&self.keys, id)
    }

    /// The backup passwords, with those that each of them outdates, and the devices that are damaged.
    /// Each is read once, so that nothing changes in between.
    #[allow(clippy::type_complexity)]
    fn emergency_devices(&self) -> Result<(BTreeMap<DeviceId, BTreeSet<DeviceId>>, Vec<DeviceId>)> {
        let _state = self.read()?;
        let mut own = BTreeMap::new();
        let mut damaged = vec![];
        for (id, device) in self.folder().each_device(&self.keys)? {
            match device {
                Ok(Device::Emergency { outdates, .. }) => {
                    own.insert(id, outdates);
                }
                Ok(Device::Phone { .. }) => {}
                Err(error @ StoreError::File { .. }) => return Err(error),
                Err(_) => damaged.push(id),
            }
        }
        Ok((own, damaged))
    }

    /// Adds a device. If it replaces one, that one can approve nothing from the same moment, and its
    /// file is deleted right after (7.5). [`StoreError::NotReplaced`] means that only the deletion
    /// failed.
    pub fn add_device(
        &self,
        master: &MasterKey,
        device: NewDevice,
        replaces: Option<&DeviceId>,
    ) -> Result<DeviceId> {
        // Before the lock, because a password takes a second.
        let (id, device) = self.wrap_for(master, device)?;
        self.store_device(master, id, &device, replaces)
    }

    fn store_device(
        &self,
        master: &MasterKey,
        id: DeviceId,
        device: &Device,
        replaces: Option<&DeviceId>,
    ) -> Result<DeviceId> {
        let _state = self.write()?;
        let folder = self.folder();
        folder.require_current(&self.keys, master)?;
        self.finish_replacements();
        if let Some(old) = replaces {
            if !folder.device_exists(old)? {
                return Err(StoreError::NotFound("device"));
            }
        }
        if replaces != Some(&id) {
            match folder.device(&self.keys, &id) {
                Ok(_) => return Err(StoreError::DeviceExists),
                // It may be intact.
                Err(error @ StoreError::File { .. }) => return Err(error),
                Err(_) => {}
            }
        }
        folder.settle_both(&id)?;
        let Some(old) = replaces.filter(|old| **old != id) else {
            folder.write_device(&self.keys, &id, device)?;
            return Ok(id);
        };
        folder.settle_both(old)?;
        // At most a damaged one, which would be in the way.
        folder.remove([id])?;
        folder.write_replacement(&self.keys, &id, device, old)?;
        folder
            .finish_replacement(&id, old)
            .map_err(|cause| StoreError::NotReplaced {
                device: *old,
                cause: Box::new(cause),
            })?;
        Ok(id)
    }

    /// Wraps the master key for a phone, in memory only. The phone has to open it before
    /// [`Self::add_tried_phone`] stores anything (7.2, steps 6 to 8).
    pub fn wrap_for_trial(&self, master: &MasterKey, phone: Phone) -> Result<OnTrial> {
        let _state = self.read()?;
        self.folder().require_current(&self.keys, master)?;
        let (id, device) = self.wrap_for(master, NewDevice::Phone(phone))?;
        let first = None;
        Ok(OnTrial { id, device, first })
    }

    /// Stores a phone that has shown that it can open what is stored for it: `blob` is what it
    /// returned. The rest is as in [`Self::add_device`].
    pub fn add_tried_phone(
        &self,
        phone: OnTrial,
        blob: &InnerBlob,
        replaces: Option<&DeviceId>,
    ) -> Result<DeviceId> {
        let OnTrial { id, device, .. } = phone;
        let master = blob.unwrap(&self.keys.local_key, self.keys.pin(), &id)?;
        self.store_device(&master, id, &device, replaces)
    }

    fn wrap_for(&self, master: &MasterKey, device: NewDevice) -> Result<(DeviceId, Device)> {
        Ok(match device {
            NewDevice::Phone(phone) => (
                phone.fingerprint_key.device_id(),
                self.keys.wrap_for_phone(master, phone)?,
            ),
            NewDevice::Emergency { name, passphrase } => {
                let id = DeviceId::generate()?;
                let device = self.keys.wrap_for_emergency(
                    master,
                    &id,
                    name,
                    &passphrase,
                    BTreeSet::new(),
                )?;
                (id, device)
            }
        })
    }

    /// Notes by which ID Firebase finds a phone now (9.3). Nothing is written if it is the same.
    /// This never touches the device's own record, and does nothing for a device that is not there.
    pub fn set_push_address(&self, id: &DeviceId, firebase_id: &FirebaseId) -> Result<()> {
        let _state = self.write()?;
        let folder = self.folder();
        let Device::Phone { .. } = folder.device(&self.keys, id)? else {
            return Err(StoreError::NotFound("phone"));
        };
        if self
            .read_address(id)
            .is_ok_and(|address| address == *firebase_id)
        {
            return Ok(());
        }
        let address = records::encode(&PushAddress {
            firebase_id: firebase_id.as_str().to_owned(),
        });
        folder.write(
            &PushAddressId(*id),
            &self.keys.seal_push_address(id, &address)?,
        )
    }

    /// `NotFound` if the phone has not connected yet.
    pub fn push_address(&self, id: &DeviceId) -> Result<FirebaseId> {
        let _state = self.read()?;
        self.read_address(id)
    }

    fn read_address(&self, id: &DeviceId) -> Result<FirebaseId> {
        let file = PushAddressId(*id);
        let bytes = self
            .keys
            .open_push_address(id, &self.folder().read(&file)?)?;
        let address: PushAddress = records::decode(&bytes, PushAddressId::DAMAGED)?;
        FirebaseId::try_from(address.firebase_id)
            .map_err(|_| StoreError::Damaged(PushAddressId::DAMAGED))
    }

    /// Removes a phone at once, without the master key. The master key stays the same (7.6). The
    /// backup password can only be replaced (7.5). So a device whose record cannot be read is
    /// removed only if it cannot be the last backup password.
    pub fn revoke_device(&self, id: &DeviceId) -> Result<()> {
        let _state = self.write()?;
        let folder = self.folder();
        let exists = folder.device_exists(id)?;
        if exists {
            let devices = folder.devices(&self.keys)?.records.into_iter();
            let (own, others): (Vec<_>, Vec<_>) = devices.partition(|(other, _)| other == id);
            if !others.iter().any(is_emergency) {
                match own.first() {
                    None => return Err(StoreError::MayBePassphrase),
                    Some((_, Device::Emergency { .. })) => return Err(StoreError::OnlyReplaceable),
                    Some((_, Device::Phone { .. })) if others.is_empty() => {
                        return Err(StoreError::LastDevice);
                    }
                    Some((_, Device::Phone { .. })) => {}
                }
            }
        }
        // Without this one, the device that it replaced could approve again.
        folder.settle_new(id)?;
        folder.remove_device(id)?;
        exists.then_some(()).ok_or(StoreError::NotFound("device"))
    }

    /// Every device whose record can be read. The others are logged each time.
    pub fn devices(&self) -> Result<Vec<(DeviceId, Device)>> {
        let _state = self.read()?;
        Ok(self.folder().devices(&self.keys)?.records)
    }

    /// The device that the backup password opens.
    pub fn emergency_device(&self) -> Result<DeviceId> {
        let _state = self.read()?;
        let folder = self.folder();
        let devices = folder.devices(&self.keys)?.records;
        match devices.iter().find(|device| is_emergency(device)) {
            Some((id, _)) => Ok(*id),
            None if matches!(folder.is_uninitialised(), Ok(true)) => Err(StoreError::NotSetUp),
            None => Err(StoreError::UnreadablePassphrase),
        }
    }

    pub fn device(&self, id: &DeviceId) -> Result<Device> {
        let _state = self.read()?;
        self.folder().device(&self.keys, id)
    }

    /// The master key from what a phone returned. `device` is the one that is connected, never one
    /// that the message names.
    pub fn open_inner_blob(&self, device: &DeviceId, blob: &InnerBlob) -> Result<MasterKey> {
        let state = self.read()?;
        let folder = self.folder();
        // A device that was removed can approve nothing.
        folder.device(&self.keys, device)?;
        let master = blob.unwrap(&self.keys.local_key, self.keys.pin(), device)?;
        let check = folder.require_current(&self.keys, &master)?;
        if !check.damaged.is_empty() {
            drop(state);
            // The approval is valid either way.
            if let Err(error) = self.repair_checks(&master) {
                log::error!("Could not repair the check value: {error}");
            }
        }
        Ok(master)
    }

    fn repair_checks(&self, master: &MasterKey) -> Result<()> {
        let _state = self.write()?;
        self.folder().repair_checks(&self.keys, master)?;
        log::warn!("Wrote a bad copy of the check value again");
        Ok(())
    }

    /// The device that this backup password opens, and the master key from it. Every record is tried,
    /// in case there is more than one.
    pub fn open_with_password(&self, password: &Passphrase) -> Result<(DeviceId, MasterKey)> {
        let devices = {
            let _state = self.read()?;
            self.folder().each_device(&self.keys)?
        };
        let mut refusal = None;
        for (id, device) in devices {
            let opened = match device {
                Ok(Device::Emergency { .. }) => self.open_emergency(&id, password),
                // Of no interest, whatever it is.
                Ok(Device::Phone { .. }) => continue,
                // It could be the right one, so it is not the password that is wrong.
                Err(error @ StoreError::File { .. }) => Err(error),
                Err(_) => continue,
            };
            match opened {
                Ok(master) => return Ok((id, master)),
                // It is outdated.
                Err(StoreError::NotFound(_)) => {}
                Err(StoreError::Refused) => refusal = refusal.or(Some(StoreError::Refused)),
                Err(error) => refusal = Some(error),
            }
        }
        // Without any record, the reason is another one.
        Err(match refusal {
            Some(refusal) => refusal,
            None => self.emergency_device().err().unwrap_or(StoreError::Refused),
        })
    }

    /// The master key from the backup password. Success is also a full approval by that
    /// device (5.6).
    pub fn open_emergency(&self, device: &DeviceId, passphrase: &Passphrase) -> Result<MasterKey> {
        let Device::Emergency { record, .. } = self.device(device)? else {
            return Err(StoreError::NotAnEmergencyDevice(*device));
        };
        let blob = record.open(passphrase, &self.keys.local_key, self.keys.pin(), device)?;
        self.open_inner_blob(device, &blob)
    }

    // Collections

    /// Every collection that can be read. [`Self::items`] also has the items of the others.
    pub fn collections(&self) -> Result<Vec<Collection>> {
        let _state = self.read()?;
        Ok(self.folder().collections(&self.keys)?.records)
    }

    /// The same, and the ids of those that cannot be read, or that are missing while there are items of
    /// theirs.
    pub fn all_collections(&self) -> Result<AllCollections> {
        self.collections_with(&*self.read_items()?)
    }

    fn collections_with(&self, state: &State) -> Result<AllCollections> {
        let folder = self.folder();
        let records = folder.collections(&self.keys)?.records;
        let of_items = state.items.values().map(|item| item.collection);
        let mut unreadable: BTreeSet<_> = folder.ids()?.into_iter().chain(of_items).collect();
        for collection in &records {
            unreadable.remove(&collection.id);
        }
        Ok((records, unreadable))
    }

    pub fn create_collection(&self, info: &CollectionInfo) -> Result<CollectionId> {
        let _state = self.write()?;
        let id = CollectionId::generate()?;
        self.write_collection(&id, info)?;
        Ok(id)
    }

    /// Replaces the label, aliases and times. Moving an alias takes two steps: it has to be
    /// removed from its old collection first.
    ///
    /// This also repairs a collection whose file is damaged, or missing while there are items.
    pub fn update_collection(&self, id: &CollectionId, info: &CollectionInfo) -> Result<()> {
        let state = self.write()?;
        self.require_collection(&state, id)?;
        self.write_collection(id, info)
    }

    /// There is a file, or at least an item that says so.
    fn require_collection(&self, state: &State, id: &CollectionId) -> Result<()> {
        let exists =
            self.folder().exists(id)? || state.items.values().any(|item| item.collection == *id);
        exists
            .then_some(())
            .ok_or(StoreError::NotFound("collection"))
    }

    fn write_collection(&self, id: &CollectionId, info: &CollectionInfo) -> Result<()> {
        let folder = self.folder();
        let taken = folder
            .collections(&self.keys)?
            .records
            .iter()
            .any(|other| other.id != *id && !other.info.aliases.is_disjoint(&info.aliases));
        if taken {
            return Err(StoreError::AliasInUse);
        }
        folder.write(id, &self.keys.seal_collection(id, &records::encode(info))?)
    }

    #[cfg(test)]
    pub fn delete_collection(&self, id: &CollectionId) -> Result<()> {
        self.delete_collection_if(id, |_| Ok(()))
    }

    /// Deletes a collection with all its items. If that is interrupted, the collection is still
    /// there with the items that are left, and can be deleted again. An item that cannot be read
    /// stays, because nobody can tell where it belongs.
    ///
    /// `check` gets [`Self::all_collections`], and none can change between that and the deletion.
    pub fn delete_collection_if(
        &self,
        id: &CollectionId,
        check: impl FnOnce(&AllCollections) -> Result<()>,
    ) -> Result<()> {
        let mut state = self.write()?;
        self.require_collection(&state, id)?;
        check(&self.collections_with(&state)?)?;
        let inside = state.items.values().filter(|item| item.collection == *id);
        let inside: Vec<_> = inside.map(|item| item.id).collect();
        let folder = self.folder();
        // This ends with a sync, so no item can outlive its collection.
        let removed = folder.remove(inside.iter().copied());
        for item in &inside {
            self.reload_item(&mut state, item);
        }
        removed?;
        match folder.remove([*id]) {
            Err(error) if !inside.is_empty() => Err(error.may_be_done()),
            removed => removed.map(|_| ()),
        }
    }

    // Items

    /// Every item that can be read, also if its collection cannot.
    pub fn items(&self) -> Result<Vec<Item>> {
        self.search(&BTreeMap::new())
    }

    /// The same as [`Self::search`], in one collection or in all, for whoever would make a new secret if
    /// there was none. So **it finds nothing only if every item could be read**.
    pub fn find(
        &self,
        attributes: &BTreeMap<String, String>,
        within: Option<&CollectionId>,
    ) -> Result<Vec<Item>> {
        let mut found = self.search(attributes)?;
        found.retain(|item| within.is_none_or(|within| item.collection == *within));
        if found.is_empty() {
            let state = self.read_items()?;
            if self.folder().ids()? != state.items.keys().copied().collect() {
                return Err(StoreError::MayBeUnreadable);
            }
        }
        Ok(found)
    }

    pub fn item(&self, id: &ItemId) -> Result<Item> {
        self.find_item(&*self.read_items()?, id).cloned()
    }

    /// Whether there is a device that could approve something, or was.
    pub fn is_set_up(&self) -> Result<bool> {
        let _state = self.read()?;
        // Damage is no sign of a new store.
        Ok(!matches!(self.folder().is_uninitialised(), Ok(true)))
    }

    /// The items that have all of these attributes. No attributes match every item.
    pub fn search(&self, attributes: &BTreeMap<String, String>) -> Result<Vec<Item>> {
        Ok(self
            .read_items()?
            .items
            .values()
            .filter(|item| {
                attributes
                    .iter()
                    .all(|(name, value)| item.metadata.attributes.get(name) == Some(value))
            })
            .cloned()
            .collect())
    }

    pub fn read_secret(&self, master: &MasterKey, id: &ItemId) -> Result<Zeroizing<Vec<u8>>> {
        let state = self.read_items()?;
        let folder = self.folder();
        folder.require_current(&self.keys, master)?;
        let item = self.find_item(&state, id)?;
        Ok(folder.secret(&self.keys, master, item)?.1)
    }

    fn find_item<'a>(&self, state: &'a State, id: &ItemId) -> Result<&'a Item> {
        if let Some(item) = state.items.get(id) {
            return Ok(item);
        }
        // Why it is not among them.
        Err(self
            .folder()
            .item(&self.keys, id)
            .err()
            .unwrap_or(StoreError::Damaged("an item")))
    }

    pub fn create_item(
        &self,
        master: &MasterKey,
        collection: &CollectionId,
        metadata: &ItemMetadata,
        value: &[u8],
    ) -> Result<ItemId> {
        let id = ItemId::generate()?;
        let mut state = self.write()?;
        self.require_collection(&state, collection)?;
        self.write_item(&mut state, master, &id, *collection, metadata, value)?;
        Ok(id)
    }

    /// Replaces the value together with the metadata, whose `modified` time changes with it.
    pub fn replace_secret(
        &self,
        master: &MasterKey,
        id: &ItemId,
        metadata: &ItemMetadata,
        value: &[u8],
    ) -> Result<()> {
        let mut state = self.write()?;
        let collection = self.find_item(&state, id)?.collection;
        self.write_item(&mut state, master, id, collection, metadata, value)
    }

    /// Changes the label, attributes or type. It needs the master key because the secret is bound
    /// to them, and so has to be encrypted again.
    pub fn update_metadata(
        &self,
        master: &MasterKey,
        id: &ItemId,
        metadata: &ItemMetadata,
    ) -> Result<()> {
        let mut state = self.write()?;
        let folder = self.folder();
        folder.require_current(&self.keys, master)?;
        let old = self.find_item(&state, id)?;
        let collection = old.collection;
        let (_, value) = folder.secret(&self.keys, master, old)?;
        self.write_item(&mut state, master, id, collection, metadata, &value)
    }

    /// The only way that a secret gets onto the disk, apart from a rotation.
    fn write_item(
        &self,
        state: &mut State,
        master: &MasterKey,
        id: &ItemId,
        collection: CollectionId,
        metadata: &ItemMetadata,
        value: &[u8],
    ) -> Result<()> {
        let folder = self.folder();
        folder.require_current(&self.keys, master)?;
        let record = ItemRecord {
            collection,
            metadata: records::encode(metadata),
        };
        let contents = folder::seal_item(&self.keys, master, id, &record, value)?;
        let written = folder.write(id, &contents);
        self.reload_item(state, id);
        written
    }

    /// Makes the memory say what the file says.
    fn reload_item(&self, state: &mut State, id: &ItemId) {
        match self.folder().item(&self.keys, id) {
            Ok(item) => {
                state.items.insert(*id, item);
            }
            Err(error) => {
                state.items.remove(id);
                if matches!(error, StoreError::NotFound(_)) {
                    return;
                }
                log::error!("Skipped item {id}: {error}");
                if let (StoreError::File { .. }, Unread::Items(ids)) = (&error, &mut state.unread) {
                    ids.insert(*id);
                }
            }
        }
    }

    /// Also deletes an item that cannot be read.
    pub fn delete_item(&self, id: &ItemId) -> Result<()> {
        let mut state = self.write()?;
        let removed = self.folder().remove([*id]);
        self.reload_item(&mut state, id);
        match removed? {
            0 => Err(StoreError::NotFound("item")),
            _ => Ok(()),
        }
    }
}

/// Runs what takes a second and 256 MiB, as a password does, where it holds up nothing else.
pub async fn apart<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let done = tokio::task::spawn_blocking(work).await;
    done.map_err(|_| StoreError::Closed).and_then(|done| done)
}
