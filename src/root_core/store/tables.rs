//! The database's tables, and the encryption of each kind of record (8).

use redb::{
    Database, Durability, ReadTransaction, ReadableTable, TableDefinition, WriteTransaction,
};
use zeroize::Zeroizing;

use super::{
    super::{
        crypto::{self, label},
        ids::{CollectionId, DeviceId, HostPin, ItemId},
        keys::{
            Argon2Cost, EmergencyRecord, HostKey, InnerBlob, LocalKey, MasterKey, Passphrase,
            SealedMaster,
        },
        Result, StoreError,
    },
    records::{self, Collection, Device, Item, Phone},
};

pub type RecordTable<const N: usize> = TableDefinition<'static, &'static [u8; N], &'static [u8]>;
/// The collection's id is next to the encrypted metadata, which is bound to it.
pub type ItemTable =
    TableDefinition<'static, &'static [u8; 16], (&'static [u8; 16], &'static [u8])>;

pub const COLLECTIONS: RecordTable<16> = TableDefinition::new("collections");
pub const ITEMS: ItemTable = TableDefinition::new("items");
pub const SECRETS: RecordTable<16> = TableDefinition::new("secrets");
pub const DEVICES: RecordTable<32> = TableDefinition::new("devices");
/// The records of which there is one.
pub const SINGLE: TableDefinition<&str, &[u8]> = TableDefinition::new("single");
pub const HOST_KEY: &str = "host_key";
pub const MASTER_CHECK: &str = "master_check";

/// Runs `change` in one transaction, which is on the disk when this returns `Ok`, and has no
/// effect at all otherwise.
///
/// The one exception is an error of the final sync: then only the disk knows. After reopening, the
/// store is either as before or as after the change.
pub fn write<R>(db: &Database, change: impl FnOnce(&WriteTransaction) -> Result<R>) -> Result<R> {
    let mut tx = db.begin_write()?;
    // Two-phase commit: the data is synced before the switch to it.
    tx.set_durability(Durability::Paranoid);
    let result = change(&tx)?;
    tx.commit()?;
    Ok(result)
}

/// What stays the same for as long as a store is open, including across a rotation.
pub struct HostKeys {
    pub local_key: LocalKey,
    pub host_key: HostKey,
    /// For new emergency records, and the least that an existing one may have.
    pub emergency_cost: Argon2Cost,
}

pub struct ItemRecord {
    pub collection: CollectionId,
    /// Exactly the bytes that the secret is bound to.
    pub metadata: Zeroizing<Vec<u8>>,
}

fn item_aad<'a>(id: &'a ItemId, collection: &'a CollectionId) -> [&'a [u8]; 3] {
    [label::ITEM.as_bytes(), id.as_bytes(), collection.as_bytes()]
}

fn collection_aad(id: &CollectionId) -> [&[u8]; 2] {
    [label::COLLECTION.as_bytes(), id.as_bytes()]
}

fn device_aad(id: &DeviceId) -> [&[u8]; 2] {
    [label::DEVICE_RECORD.as_bytes(), id.as_bytes()]
}

fn with_secret_aad<R>(id: &ItemId, record: &ItemRecord, use_aad: impl FnOnce(&[&[u8]]) -> R) -> R {
    use_aad(&[
        label::SECRET.as_bytes(),
        id.as_bytes(),
        record.collection.as_bytes(),
        &crypto::hash(&record.metadata),
    ])
}

pub fn seal_secret(
    master: &MasterKey,
    id: &ItemId,
    record: &ItemRecord,
    value: &[u8],
) -> Result<Vec<u8>> {
    with_secret_aad(id, record, |aad| {
        master.derive(label::SECRET_KEY).seal(value, aad)
    })
}

pub fn open_secret(
    master: &MasterKey,
    id: &ItemId,
    record: &ItemRecord,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    with_secret_aad(id, record, |aad| {
        master.derive(label::SECRET_KEY).open(sealed, aad)
    })
    .ok_or(StoreError::Damaged("a secret"))
}

impl HostKeys {
    pub fn pin(&self) -> &HostPin {
        self.host_key.pin()
    }

    pub fn seal_item(&self, id: &ItemId, record: &ItemRecord) -> Result<Vec<u8>> {
        self.local_key
            .derive(label::METADATA_KEY)
            .seal(&record.metadata, &item_aad(id, &record.collection))
    }

    pub fn open_item(&self, id: &ItemId, stored: (&[u8; 16], &[u8])) -> Result<ItemRecord> {
        let collection = CollectionId::from_bytes(*stored.0);
        let metadata = self
            .local_key
            .derive(label::METADATA_KEY)
            .open(stored.1, &item_aad(id, &collection))
            .ok_or(StoreError::Damaged("an item"))?;
        Ok(ItemRecord {
            collection,
            metadata,
        })
    }

    pub fn seal_collection(&self, id: &CollectionId, bytes: &[u8]) -> Result<Vec<u8>> {
        self.local_key
            .derive(label::METADATA_KEY)
            .seal(bytes, &collection_aad(id))
    }

    pub fn open_collection(&self, id: &CollectionId, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.local_key
            .derive(label::METADATA_KEY)
            .open(sealed, &collection_aad(id))
            .ok_or(StoreError::Damaged("a collection"))
    }

    pub fn seal_device(&self, id: &DeviceId, device: &Device) -> Result<Vec<u8>> {
        self.local_key
            .derive(label::DEVICE_RECORD_KEY)
            .seal(&device.to_bytes(), &device_aad(id))
    }

    pub fn open_device(&self, id: &DeviceId, sealed: &[u8]) -> Result<Device> {
        let bytes = self
            .local_key
            .derive(label::DEVICE_RECORD_KEY)
            .open(sealed, &device_aad(id))
            .ok_or(StoreError::Damaged("a device record"))?;
        Device::from_bytes(&bytes, id, self.emergency_cost)
    }

    /// The double wrap for a phone, with a new inner layer.
    pub fn wrap_for_phone(&self, master: &MasterKey, phone: Phone) -> Result<Device> {
        let id = phone.fingerprint_key.device_id();
        let inner = InnerBlob::wrap(master, &self.local_key, self.pin(), &id)?;
        Ok(Device::Phone {
            sealed_master: SealedMaster::seal(&phone.fingerprint_key, &inner)?,
            phone,
        })
    }

    /// The double wrap for an emergency device, with a new inner layer and salt.
    pub fn wrap_for_emergency(
        &self,
        master: &MasterKey,
        id: &DeviceId,
        name: String,
        passphrase: &Passphrase,
    ) -> Result<Device> {
        let inner = InnerBlob::wrap(master, &self.local_key, self.pin(), id)?;
        let record = EmergencyRecord::seal(
            self.emergency_cost,
            passphrase,
            &inner,
            &self.local_key,
            self.pin(),
            id,
        )?;
        Ok(Device::Emergency { name, record })
    }
}

/// Refuses a master key that is not the current one (5.3), in the caller's transaction.
pub fn require_current(
    keys: &HostKeys,
    single: &impl ReadableTable<&'static str, &'static [u8]>,
    master: &MasterKey,
) -> Result<()> {
    let check = single
        .get(MASTER_CHECK)?
        .ok_or(StoreError::Damaged("the check value"))?;
    master
        .opens_check(check.value(), keys.pin())
        .then_some(())
        .ok_or(StoreError::OutdatedKey)
}

pub fn find_item(
    keys: &HostKeys,
    items: &impl ReadableTable<&'static [u8; 16], (&'static [u8; 16], &'static [u8])>,
    id: &ItemId,
) -> Result<ItemRecord> {
    let stored = items
        .get(id.as_bytes())?
        .ok_or(StoreError::NotFound("item"))?;
    keys.open_item(id, stored.value())
}

pub fn find_secret(
    secrets: &impl ReadableTable<&'static [u8; 16], &'static [u8]>,
    master: &MasterKey,
    id: &ItemId,
    record: &ItemRecord,
) -> Result<Zeroizing<Vec<u8>>> {
    let sealed = secrets
        .get(id.as_bytes())?
        .ok_or(StoreError::Damaged("a secret"))?;
    open_secret(master, id, record, sealed.value())
}

pub fn all_collections(
    keys: &HostKeys,
    table: &impl ReadableTable<&'static [u8; 16], &'static [u8]>,
) -> Result<Vec<Collection>> {
    table
        .iter()?
        .map(|row| {
            let (id, sealed) = row?;
            let id = CollectionId::from_bytes(*id.value());
            let bytes = keys.open_collection(&id, sealed.value())?;
            Ok(Collection {
                id,
                info: records::decode(&bytes, "a collection")?,
            })
        })
        .collect()
}

pub fn all_items(
    keys: &HostKeys,
    table: &impl ReadableTable<&'static [u8; 16], (&'static [u8; 16], &'static [u8])>,
) -> Result<Vec<Item>> {
    table
        .iter()?
        .map(|row| {
            let (id, stored) = row?;
            let id = ItemId::from_bytes(*id.value());
            let record = keys.open_item(&id, stored.value())?;
            Ok(Item {
                id,
                collection: record.collection,
                metadata: records::decode(&record.metadata, "an item")?,
            })
        })
        .collect()
}

pub fn all_devices(
    keys: &HostKeys,
    table: &impl ReadableTable<&'static [u8; 32], &'static [u8]>,
) -> Result<Vec<(DeviceId, Device)>> {
    table
        .iter()?
        .map(|row| {
            let (id, sealed) = row?;
            let id = DeviceId::from_bytes(*id.value());
            Ok((id, keys.open_device(&id, sealed.value())?))
        })
        .collect()
}

pub fn find_device(
    keys: &HostKeys,
    table: &impl ReadableTable<&'static [u8; 32], &'static [u8]>,
    id: &DeviceId,
) -> Result<Device> {
    let sealed = table
        .get(id.as_bytes())?
        .ok_or(StoreError::NotFound("device"))?;
    keys.open_device(id, sealed.value())
}

/// Reads everything that L opens, and checks that the records fit together: a record that is
/// missing on its own would otherwise go unnoticed.
pub fn verify(keys: &HostKeys, tx: &ReadTransaction) -> Result<()> {
    let damaged = |what| Err(StoreError::Damaged(what));

    let collections = all_collections(keys, &tx.open_table(COLLECTIONS)?)?;
    let mut aliases: Vec<_> = collections.iter().flat_map(|c| &c.info.aliases).collect();
    let count = aliases.len();
    aliases.sort_unstable();
    aliases.dedup();
    if aliases.len() != count {
        return damaged("the aliases");
    }

    let secrets = tx.open_table(SECRETS)?;
    let items = all_items(keys, &tx.open_table(ITEMS)?)?;
    for item in &items {
        if !collections.iter().any(|c| c.id == item.collection) {
            return damaged("a collection");
        }
        if secrets.get(item.id.as_bytes())?.is_none() {
            return damaged("a secret");
        }
    }
    if secrets.iter()?.count() != items.len() {
        return damaged("an item");
    }

    let devices = all_devices(keys, &tx.open_table(DEVICES)?)?;
    let has_check = tx.open_table(SINGLE)?.get(MASTER_CHECK)?.is_some();
    if has_check == devices.is_empty() {
        return damaged("the check value");
    }
    Ok(())
}
