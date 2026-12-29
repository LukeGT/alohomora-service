//! The encryption of each kind of record (8).

use std::collections::BTreeSet;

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
    records::{Device, Phone},
};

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

fn push_address_aad(id: &DeviceId) -> [&[u8]; 2] {
    [label::PUSH_ADDRESS.as_bytes(), id.as_bytes()]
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
        master.derive(label::SECRET_KEY)?.seal(value, aad)
    })
}

pub fn open_secret(
    master: &MasterKey,
    id: &ItemId,
    record: &ItemRecord,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let key = master.derive(label::SECRET_KEY)?;
    with_secret_aad(id, record, |aad| key.open(sealed, aad)).ok_or(StoreError::Damaged("a secret"))
}

impl HostKeys {
    pub fn pin(&self) -> &HostPin {
        self.host_key.pin()
    }

    pub fn seal_item(&self, id: &ItemId, record: &ItemRecord) -> Result<Vec<u8>> {
        self.local_key
            .derive(label::METADATA_KEY)?
            .seal(&record.metadata, &item_aad(id, &record.collection))
    }

    pub fn open_item(
        &self,
        id: &ItemId,
        collection: CollectionId,
        sealed: &[u8],
    ) -> Result<ItemRecord> {
        let metadata = self
            .local_key
            .derive(label::METADATA_KEY)?
            .open(sealed, &item_aad(id, &collection))
            .ok_or(StoreError::Damaged("an item"))?;
        Ok(ItemRecord {
            collection,
            metadata,
        })
    }

    pub fn seal_collection(&self, id: &CollectionId, bytes: &[u8]) -> Result<Vec<u8>> {
        self.local_key
            .derive(label::METADATA_KEY)?
            .seal(bytes, &collection_aad(id))
    }

    pub fn open_collection(&self, id: &CollectionId, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.local_key
            .derive(label::METADATA_KEY)?
            .open(sealed, &collection_aad(id))
            .ok_or(StoreError::Damaged("a collection"))
    }

    /// The local key's layer around the check value. It tells a damaged copy from an old one, which
    /// the master key alone could not.
    pub fn seal_check(&self, check: &[u8]) -> Result<Vec<u8>> {
        self.local_key
            .derive(label::MASTER_CHECK_RECORD_KEY)?
            .seal(check, &self.check_aad())
    }

    pub fn open_check(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.local_key
            .derive(label::MASTER_CHECK_RECORD_KEY)?
            .open(sealed, &self.check_aad())
            .ok_or(StoreError::Damaged("the check value"))
    }

    fn check_aad(&self) -> [&[u8]; 2] {
        [label::MASTER_CHECK_RECORD.as_bytes(), self.pin().as_bytes()]
    }

    pub fn seal_push_address(&self, id: &DeviceId, bytes: &[u8]) -> Result<Vec<u8>> {
        self.local_key
            .derive(label::METADATA_KEY)?
            .seal(bytes, &push_address_aad(id))
    }

    pub fn open_push_address(&self, id: &DeviceId, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.local_key
            .derive(label::METADATA_KEY)?
            .open(sealed, &push_address_aad(id))
            .ok_or(StoreError::Damaged("a push address"))
    }

    pub fn seal_device(&self, id: &DeviceId, device: &Device) -> Result<Vec<u8>> {
        self.local_key
            .derive(label::DEVICE_RECORD_KEY)?
            .seal(&device.to_bytes(), &device_aad(id))
    }

    pub fn open_device(&self, id: &DeviceId, sealed: &[u8]) -> Result<Device> {
        let bytes = self
            .local_key
            .derive(label::DEVICE_RECORD_KEY)?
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
        outdates: BTreeSet<DeviceId>,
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
        Ok(Device::Emergency {
            name,
            record,
            outdates,
        })
    }
}
