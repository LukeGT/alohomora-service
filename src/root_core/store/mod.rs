//! The secret store: one database, next to the sealed local key (8).
//!
//! Metadata is readable whenever the store is open, because a search has to work while secrets are
//! locked. Every function that reads or writes a secret, or wraps the master key, takes the master
//! key and first checks, in the same transaction, that it is the current one.
//!
//! **Not detected** (8): someone who can write to the disk can put back an older record, or the
//! whole older file.

pub(super) mod records;
mod rotation;
pub(super) mod tables;

use std::collections::BTreeMap;

use redb4::{
    Database, ReadTransaction, ReadableDatabase, ReadableTable, ReadableTableMetadata,
    StorageBackend, WriteTransaction,
};
use zeroize::Zeroizing;

use super::{
    disk::{self, Disk},
    ids::{CollectionId, DeviceId, ItemId},
    keys::{Argon2Cost, HostKey, InnerBlob, LocalKey, LocalKeySealer, MasterKey, Passphrase},
    Result, StoreError,
};
use tables::{
    HostKeys, ItemRecord, COLLECTIONS, DEVICES, HOST_KEY, ITEMS, MASTER_CHECK, SECRETS, SINGLE,
};

pub use records::{Collection, CollectionInfo, Device, Item, ItemMetadata, Label, Phone};
pub use rotation::RotatedPassphrase;

/// The database.
pub const STORE: &str = "store.redb";
/// A complete new database, before it takes the place of [`STORE`].
pub(super) const NEW_STORE: &str = "store.redb.new";
/// The local key, as the [`LocalKeySealer`] sealed it.
pub const SEALED_LOCAL_KEY: &str = "local_key.cred";
const NEW_SEALED_LOCAL_KEY: &str = "local_key.cred.new";

/// The database is small, and `redb` would take up to 1 GiB.
const CACHE_BYTES: usize = 8 * 1024 * 1024;

/// A device to wrap the master key for.
pub enum NewDevice {
    Phone(Phone),
    Emergency {
        name: String,
        passphrase: Passphrase,
    },
}

/// An open store. The directory stays locked while it exists.
pub struct Store<D: Disk> {
    disk: D,
    keys: HostKeys,
    /// `None` once a rotation ended in [`StoreError::Unconfirmed`].
    db: Option<Database>,
}

/// Opens a database, or makes a new one in an empty file. Every page that is in use is checked,
/// which `redb` only does by itself after a crash.
pub(super) fn open_database(file: impl StorageBackend) -> Result<Database> {
    Ok(Database::builder()
        .set_cache_size(CACHE_BYTES)
        .set_check_integrity_on_open(true)
        .create_with_backend(file)?)
}

fn open_existing(disk: &impl Disk, name: &str) -> Result<Database> {
    let file = disk.open(name)?;
    // `redb` would turn an empty file into a new database.
    if file.len()? == 0 {
        return Err(StoreError::Damaged("the database"));
    }
    open_database(file)
}

impl<D: Disk> AsRef<HostKey> for Store<D> {
    fn as_ref(&self) -> &HostKey {
        self.host_key()
    }
}

impl<D: Disk> Store<D> {
    /// Makes a store with a new local key and host key. It has no master key until
    /// [`Self::enrol_first_device`].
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
        if disk.exists(STORE)? {
            return Err(StoreError::AlreadyExists);
        }
        if !disk.exists(SEALED_LOCAL_KEY)? {
            let sealed = sealer.seal(&LocalKey::generate()?)?;
            // Must open before anything depends on it.
            sealer.unseal(&sealed)?;
            disk::write_atomically(&disk, SEALED_LOCAL_KEY, NEW_SEALED_LOCAL_KEY, &sealed)?;
        }
        let keys = HostKeys {
            local_key: sealer.unseal(&disk::read(&disk, SEALED_LOCAL_KEY)?)?,
            host_key: HostKey::generate()?,
            emergency_cost,
        };

        disk::remove_leftover(&disk, NEW_STORE)?;
        let db = open_database(disk.create(NEW_STORE)?)?;
        tables::write(&db, |tx| {
            tx.open_table(COLLECTIONS)?;
            tx.open_table(ITEMS)?;
            tx.open_table(SECRETS)?;
            tx.open_table(DEVICES)?;
            tx.open_table(SINGLE)?.insert(
                HOST_KEY,
                keys.host_key.to_record(&keys.local_key)?.as_slice(),
            )?;
            Ok(())
        })?;
        disk.rename(NEW_STORE, STORE)?;
        disk.sync()?;
        Ok(Self {
            disk,
            keys,
            db: Some(db),
        })
    }

    /// Opens a store, and reads and checks everything that the local key opens.
    pub fn open(disk: D, local_key: LocalKey) -> Result<Self> {
        Self::open_with_cost(disk, local_key, Argon2Cost::STANDARD)
    }

    pub(super) fn open_with_cost(
        disk: D,
        local_key: LocalKey,
        emergency_cost: Argon2Cost,
    ) -> Result<Self> {
        if !disk.exists(STORE)? {
            return Err(StoreError::Missing);
        }
        // A rotation may have replaced the store without this having worked. Whatever is written from
        // now on must not depend on a name that a power cut could still undo.
        disk.sync()?;
        disk::remove_leftover(&disk, NEW_STORE)?;
        let db = open_existing(&disk, STORE)?;
        let tx = db.begin_read()?;
        let host_key = tx
            .open_table(SINGLE)?
            .get(HOST_KEY)?
            .ok_or(StoreError::Damaged("the host key"))
            .and_then(|record| HostKey::from_record(record.value(), &local_key))?;
        let keys = HostKeys {
            local_key,
            host_key,
            emergency_cost,
        };
        tables::verify(&keys, &tx)?;
        drop(tx);
        Ok(Self {
            disk,
            keys,
            db: Some(db),
        })
    }

    fn db(&self) -> Result<&Database> {
        self.db.as_ref().ok_or(StoreError::Closed)
    }

    fn read(&self) -> Result<ReadTransaction> {
        Ok(self.db()?.begin_read()?)
    }

    fn write<R>(&self, change: impl FnOnce(&WriteTransaction) -> Result<R>) -> Result<R> {
        tables::write(self.db()?, change)
    }

    pub fn host_key(&self) -> &HostKey {
        &self.keys.host_key
    }

    // Devices and the master key

    /// Makes the master key, for a store that has none yet.
    pub fn enrol_first_device(&self, device: NewDevice) -> Result<DeviceId> {
        self.write(|tx| {
            let mut single = tx.open_table(SINGLE)?;
            if single.get(MASTER_CHECK)?.is_some() {
                return Err(StoreError::AlreadyInitialised);
            }
            let master = MasterKey::generate()?;
            single.insert(MASTER_CHECK, master.make_check(self.keys.pin())?.as_slice())?;
            self.insert_device(&mut tx.open_table(DEVICES)?, &master, device)
        })
    }

    /// Adds a device. If it replaces one, that one is removed in the same step, and the caller has
    /// to rotate next (7.5).
    pub fn add_device(
        &self,
        master: &MasterKey,
        device: NewDevice,
        replaces: Option<&DeviceId>,
    ) -> Result<DeviceId> {
        self.write(|tx| {
            tables::require_current(&self.keys, &tx.open_table(SINGLE)?, master)?;
            let mut devices = tx.open_table(DEVICES)?;
            if let Some(old) = replaces {
                devices
                    .remove(old.as_bytes())?
                    .ok_or(StoreError::NotFound("device"))?;
            }
            self.insert_device(&mut devices, master, device)
        })
    }

    fn insert_device(
        &self,
        devices: &mut redb4::Table<&'static [u8; 32], &'static [u8]>,
        master: &MasterKey,
        device: NewDevice,
    ) -> Result<DeviceId> {
        let (id, device) = match device {
            NewDevice::Phone(phone) => (
                phone.fingerprint_key.device_id(),
                self.keys.wrap_for_phone(master, phone)?,
            ),
            NewDevice::Emergency { name, passphrase } => {
                let id = DeviceId::generate()?;
                let device = self
                    .keys
                    .wrap_for_emergency(master, &id, name, &passphrase)?;
                (id, device)
            }
        };
        if devices.get(id.as_bytes())?.is_some() {
            return Err(StoreError::DeviceExists);
        }
        devices.insert(
            id.as_bytes(),
            self.keys.seal_device(&id, &device)?.as_slice(),
        )?;
        Ok(id)
    }

    /// Removes a device at once, without the master key. The caller has to rotate next (7.6).
    pub fn revoke_device(&self, id: &DeviceId) -> Result<()> {
        self.write(|tx| {
            let mut devices = tx.open_table(DEVICES)?;
            devices
                .remove(id.as_bytes())?
                .ok_or(StoreError::NotFound("device"))?;
            (!devices.is_empty()?)
                .then_some(())
                .ok_or(StoreError::LastDevice)
        })
    }

    /// Notes by which ID Firebase finds a phone now (9.3). Nothing is written if it is the same.
    pub fn set_firebase_id(&self, id: &DeviceId, firebase_id: &str) -> Result<()> {
        if matches!(self.device(id)?, Device::Phone { phone, .. } if phone.firebase_id == firebase_id)
        {
            return Ok(());
        }
        self.write(|tx| {
            let mut devices = tx.open_table(DEVICES)?;
            let Device::Phone {
                mut phone,
                sealed_master,
            } = tables::find_device(&self.keys, &devices, id)?
            else {
                return Err(StoreError::NotFound("phone"));
            };
            phone.firebase_id = firebase_id.to_owned();
            let device = Device::Phone {
                phone,
                sealed_master,
            };
            let record = self.keys.seal_device(id, &device)?;
            devices.insert(id.as_bytes(), record.as_slice())?;
            Ok(())
        })
    }

    pub fn devices(&self) -> Result<Vec<(DeviceId, Device)>> {
        tables::all_devices(&self.keys, &self.read()?.open_table(DEVICES)?)
    }

    pub fn device(&self, id: &DeviceId) -> Result<Device> {
        tables::find_device(&self.keys, &self.read()?.open_table(DEVICES)?, id)
    }

    /// The master key from what a phone returned. `device` is the one that is connected, never one
    /// that the message names.
    pub fn open_inner_blob(&self, device: &DeviceId, blob: &InnerBlob) -> Result<MasterKey> {
        let tx = self.read()?;
        // A device that was removed can approve nothing.
        tables::find_device(&self.keys, &tx.open_table(DEVICES)?, device)?;
        let master = blob.unwrap(&self.keys.local_key, self.keys.pin(), device)?;
        tables::require_current(&self.keys, &tx.open_table(SINGLE)?, &master)?;
        Ok(master)
    }

    /// The master key from the emergency passphrase. Success is also a full approval by that
    /// device (5.6).
    pub fn open_emergency(&self, device: &DeviceId, passphrase: &Passphrase) -> Result<MasterKey> {
        let Device::Emergency { record, .. } = self.device(device)? else {
            return Err(StoreError::NotAnEmergencyDevice(*device));
        };
        let blob = record.open(passphrase, &self.keys.local_key, self.keys.pin(), device)?;
        self.open_inner_blob(device, &blob)
    }

    // Collections

    pub fn collections(&self) -> Result<Vec<Collection>> {
        tables::all_collections(&self.keys, &self.read()?.open_table(COLLECTIONS)?)
    }

    pub fn create_collection(&self, info: &CollectionInfo) -> Result<CollectionId> {
        let id = CollectionId::generate()?;
        self.write_collection(&id, info, |exists| {
            // Cannot happen with 16 random bytes that are really random.
            (!exists).then_some(()).ok_or(StoreError::Random)
        })?;
        Ok(id)
    }

    /// Replaces the label, aliases and times. Moving an alias takes two steps: it has to be
    /// removed from its old collection first.
    pub fn update_collection(&self, id: &CollectionId, info: &CollectionInfo) -> Result<()> {
        self.write_collection(id, info, |exists| {
            exists
                .then_some(())
                .ok_or(StoreError::NotFound("collection"))
        })
    }

    fn write_collection(
        &self,
        id: &CollectionId,
        info: &CollectionInfo,
        check_existing: impl FnOnce(bool) -> Result<()>,
    ) -> Result<()> {
        self.write(|tx| {
            let mut table = tx.open_table(COLLECTIONS)?;
            let all = tables::all_collections(&self.keys, &table)?;
            check_existing(all.iter().any(|other| other.id == *id))?;
            let taken = all
                .iter()
                .any(|other| other.id != *id && !other.info.aliases.is_disjoint(&info.aliases));
            if taken {
                return Err(StoreError::AliasInUse);
            }
            let sealed = self.keys.seal_collection(id, &records::encode(info))?;
            table.insert(id.as_bytes(), sealed.as_slice())?;
            Ok(())
        })
    }

    /// Deletes a collection with all its items.
    pub fn delete_collection(&self, id: &CollectionId) -> Result<()> {
        self.write(|tx| {
            tx.open_table(COLLECTIONS)?
                .remove(id.as_bytes())?
                .ok_or(StoreError::NotFound("collection"))?;
            let mut secrets = tx.open_table(SECRETS)?;
            let mut items = tx.open_table(ITEMS)?;
            for item in tables::all_items(&self.keys, &items)? {
                if item.collection == *id {
                    items.remove(item.id.as_bytes())?;
                    secrets.remove(item.id.as_bytes())?;
                }
            }
            Ok(())
        })
    }

    // Items

    pub fn items(&self) -> Result<Vec<Item>> {
        tables::all_items(&self.keys, &self.read()?.open_table(ITEMS)?)
    }

    /// The items that have all of these attributes. No attributes match every item.
    pub fn search(&self, attributes: &BTreeMap<String, String>) -> Result<Vec<Item>> {
        Ok(self
            .items()?
            .into_iter()
            .filter(|item| {
                attributes
                    .iter()
                    .all(|(name, value)| item.metadata.attributes.get(name) == Some(value))
            })
            .collect())
    }

    pub fn read_secret(&self, master: &MasterKey, id: &ItemId) -> Result<Zeroizing<Vec<u8>>> {
        let tx = self.read()?;
        tables::require_current(&self.keys, &tx.open_table(SINGLE)?, master)?;
        let record = tables::find_item(&self.keys, &tx.open_table(ITEMS)?, id)?;
        tables::find_secret(&tx.open_table(SECRETS)?, master, id, &record)
    }

    pub fn create_item(
        &self,
        master: &MasterKey,
        collection: &CollectionId,
        metadata: &ItemMetadata,
        value: &[u8],
    ) -> Result<ItemId> {
        let id = ItemId::generate()?;
        self.write(|tx| {
            tx.open_table(COLLECTIONS)?
                .get(collection.as_bytes())?
                .ok_or(StoreError::NotFound("collection"))?;
            self.write_item(tx, master, &id, *collection, metadata, value)
        })?;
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
        self.write(|tx| {
            let old = tables::find_item(&self.keys, &tx.open_table(ITEMS)?, id)?;
            self.write_item(tx, master, id, old.collection, metadata, value)
        })
    }

    /// Changes the label, attributes or type. It needs the master key because the secret is bound
    /// to them, and so has to be encrypted again.
    pub fn update_metadata(
        &self,
        master: &MasterKey,
        id: &ItemId,
        metadata: &ItemMetadata,
    ) -> Result<()> {
        self.write(|tx| {
            tables::require_current(&self.keys, &tx.open_table(SINGLE)?, master)?;
            let old = tables::find_item(&self.keys, &tx.open_table(ITEMS)?, id)?;
            let value = tables::find_secret(&tx.open_table(SECRETS)?, master, id, &old)?;
            self.write_item(tx, master, id, old.collection, metadata, &value)
        })
    }

    /// The only way that a secret gets into the database, apart from a rotation.
    fn write_item(
        &self,
        tx: &WriteTransaction,
        master: &MasterKey,
        id: &ItemId,
        collection: CollectionId,
        metadata: &ItemMetadata,
        value: &[u8],
    ) -> Result<()> {
        tables::require_current(&self.keys, &tx.open_table(SINGLE)?, master)?;
        let record = ItemRecord {
            collection,
            metadata: records::encode(metadata),
        };
        let sealed = self.keys.seal_item(id, &record)?;
        tx.open_table(ITEMS)?
            .insert(id.as_bytes(), (collection.as_bytes(), sealed.as_slice()))?;
        let sealed = tables::seal_secret(master, id, &record, value)?;
        tx.open_table(SECRETS)?
            .insert(id.as_bytes(), sealed.as_slice())?;
        Ok(())
    }

    pub fn delete_item(&self, id: &ItemId) -> Result<()> {
        self.write(|tx| {
            tx.open_table(ITEMS)?
                .remove(id.as_bytes())?
                .ok_or(StoreError::NotFound("item"))?;
            tx.open_table(SECRETS)?.remove(id.as_bytes())?;
            Ok(())
        })
    }
}
