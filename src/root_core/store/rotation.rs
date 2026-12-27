//! Rotating the master key (5.5).

use std::collections::BTreeMap;

use redb4::{Database, ReadTransaction, ReadableDatabase, ReadableTable};

use super::{
    super::{
        disk::{self, Disk},
        ids::{DeviceId, ItemId},
        keys::{MasterKey, Passphrase},
        Result, StoreError,
    },
    open_database, open_existing,
    records::Device,
    tables::{self, COLLECTIONS, DEVICES, HOST_KEY, ITEMS, MASTER_CHECK, SECRETS, SINGLE},
    Store, NEW_STORE, STORE,
};

/// What an emergency device opens with after a rotation.
pub enum RotatedPassphrase {
    /// The one it has. It must open the old record, so that a typing error locks nobody out.
    Keep(Passphrase),
    /// A new one. The caller must have shown it, and had it typed back, before it rotates.
    Replace(Passphrase),
}

impl RotatedPassphrase {
    fn passphrase(&self) -> &Passphrase {
        match self {
            Self::Keep(passphrase) | Self::Replace(passphrase) => passphrase,
        }
    }
}

impl<D: Disk> Store<D> {
    /// Replaces the master key, encrypts every secret again and wraps the new key for every
    /// device. Each emergency device needs an entry in `passphrases`.
    ///
    /// A complete new database is written, read back and compared, and then takes the place of the
    /// old one in one step. A crash or an error at any point leaves one of the two, complete.
    ///
    /// The exclusive borrow means that no other operation is in progress. Before calling this, the
    /// daemon has to hold new requests, end every unlock grant and cancel pending releases. A
    /// grant that it missed is refused, because its key no longer opens the check value.
    pub fn rotate(
        &mut self,
        current: &MasterKey,
        passphrases: &BTreeMap<DeviceId, RotatedPassphrase>,
    ) -> Result<()> {
        self.check_passphrases(current, passphrases)?;
        disk::remove_leftover(&self.disk, NEW_STORE)?;
        let new = match self.write_rotated(current, passphrases) {
            Ok(new) => new,
            Err(error) => {
                // The first error is the one to report. If this fails too, the next rotation or
                // the next start removes the file.
                let _ = disk::remove_leftover(&self.disk, NEW_STORE);
                return Err(error);
            }
        };
        // Closed until the disk has confirmed the change. After an error here nobody can say which
        // of the two stores a power cut would leave, so nothing may be written to either.
        self.db = None;
        self.disk
            .rename(NEW_STORE, STORE)
            .and_then(|()| self.disk.sync())
            .map_err(StoreError::Unconfirmed)?;
        self.db = Some(new);
        Ok(())
    }

    /// Finds everything that is wrong with the request before anything is written.
    fn check_passphrases(
        &self,
        current: &MasterKey,
        passphrases: &BTreeMap<DeviceId, RotatedPassphrase>,
    ) -> Result<()> {
        let tx = self.read()?;
        tables::require_current(&self.keys, &tx.open_table(SINGLE)?, current)?;
        let devices: BTreeMap<_, _> = self.devices()?.into_iter().collect();
        for id in passphrases.keys() {
            if !matches!(devices.get(id), Some(Device::Emergency { .. })) {
                return Err(StoreError::NotAnEmergencyDevice(*id));
            }
        }
        for (id, device) in &devices {
            let Device::Emergency { record, .. } = device else {
                continue;
            };
            match passphrases.get(id) {
                None => return Err(StoreError::PassphraseNeeded(*id)),
                Some(RotatedPassphrase::Keep(passphrase)) => {
                    record.open(passphrase, &self.keys.local_key, self.keys.pin(), id)?;
                }
                Some(RotatedPassphrase::Replace(_)) => {}
            }
        }
        Ok(())
    }

    /// The new database, complete, synced and compared with the old one. The new master key is
    /// wiped here, and is in no other place than the devices' records.
    fn write_rotated(
        &self,
        current: &MasterKey,
        passphrases: &BTreeMap<DeviceId, RotatedPassphrase>,
    ) -> Result<Database> {
        let new_master = MasterKey::generate()?;
        let new = open_database(self.disk.create(NEW_STORE)?)?;
        self.copy_into(&new, current, &new_master, passphrases)?;
        // Read back through the disk's own copy and not through the writer's cache.
        new.close()?;
        let new = open_existing(&self.disk, NEW_STORE)?;
        self.compare_with(&new, current, &new_master, passphrases)?;
        Ok(new)
    }

    fn copy_into(
        &self,
        new: &Database,
        current: &MasterKey,
        new_master: &MasterKey,
        passphrases: &BTreeMap<DeviceId, RotatedPassphrase>,
    ) -> Result<()> {
        let old = self.read()?;
        tables::write(new, |tx| {
            // What only L protects stays as it is.
            let mut collections = tx.open_table(COLLECTIONS)?;
            for row in old.open_table(COLLECTIONS)?.iter()? {
                let (id, sealed) = row?;
                collections.insert(id.value(), sealed.value())?;
            }

            let mut items = tx.open_table(ITEMS)?;
            let mut secrets = tx.open_table(SECRETS)?;
            let old_secrets = old.open_table(SECRETS)?;
            for row in old.open_table(ITEMS)?.iter()? {
                let (id, stored) = row?;
                items.insert(id.value(), stored.value())?;
                let id = ItemId::from_bytes(*id.value());
                let record = self.keys.open_item(&id, stored.value())?;
                let value = tables::find_secret(&old_secrets, current, &id, &record)?;
                let sealed = tables::seal_secret(new_master, &id, &record, &value)?;
                secrets.insert(id.as_bytes(), sealed.as_slice())?;
            }

            let mut devices = tx.open_table(DEVICES)?;
            for (id, device) in tables::all_devices(&self.keys, &old.open_table(DEVICES)?)? {
                let device = match device {
                    Device::Phone { phone, .. } => self.keys.wrap_for_phone(new_master, phone)?,
                    Device::Emergency { name, .. } => {
                        let passphrase = passphrases
                            .get(&id)
                            .ok_or(StoreError::PassphraseNeeded(id))?
                            .passphrase();
                        self.keys
                            .wrap_for_emergency(new_master, &id, name, passphrase)?
                    }
                };
                devices.insert(
                    id.as_bytes(),
                    self.keys.seal_device(&id, &device)?.as_slice(),
                )?;
            }

            let mut single = tx.open_table(SINGLE)?;
            let old_single = old.open_table(SINGLE)?;
            let host_key = old_single
                .get(HOST_KEY)?
                .ok_or(StoreError::Damaged("the host key"))?;
            single.insert(HOST_KEY, host_key.value())?;
            single.insert(
                MASTER_CHECK,
                new_master.make_check(self.keys.pin())?.as_slice(),
            )?;
            Ok(())
        })
    }

    /// Everything must be there with its old content, and open with the new master key. What a
    /// phone's record holds cannot be read here, since only the phone can open it.
    fn compare_with(
        &self,
        new: &Database,
        current: &MasterKey,
        new_master: &MasterKey,
        passphrases: &BTreeMap<DeviceId, RotatedPassphrase>,
    ) -> Result<()> {
        let mismatch = || StoreError::Damaged("the new database");
        let (old, new) = (self.read()?, new.begin_read()?);
        tables::verify(&self.keys, &new)?;
        tables::require_current(&self.keys, &new.open_table(SINGLE)?, new_master)?;

        let host_key = |tx: &ReadTransaction| -> Result<_> {
            let record = tx.open_table(SINGLE)?.get(HOST_KEY)?;
            Ok(record.map(|record| record.value().to_vec()))
        };
        let same_collections = tables::all_collections(&self.keys, &old.open_table(COLLECTIONS)?)?
            == tables::all_collections(&self.keys, &new.open_table(COLLECTIONS)?)?;
        if host_key(&old)? != host_key(&new)? || !same_collections {
            return Err(mismatch());
        }

        let (old_items, new_items) = (old.open_table(ITEMS)?, new.open_table(ITEMS)?);
        let items = tables::all_items(&self.keys, &old_items)?;
        if items != tables::all_items(&self.keys, &new_items)? {
            return Err(mismatch());
        }
        let (old_secrets, new_secrets) = (old.open_table(SECRETS)?, new.open_table(SECRETS)?);
        for item in &items {
            let id = &item.id;
            let old_record = tables::find_item(&self.keys, &old_items, id)?;
            let new_record = tables::find_item(&self.keys, &new_items, id)?;
            if tables::find_secret(&old_secrets, current, id, &old_record)?
                != tables::find_secret(&new_secrets, new_master, id, &new_record)?
            {
                return Err(mismatch());
            }
        }

        let old_devices = tables::all_devices(&self.keys, &old.open_table(DEVICES)?)?;
        let new_devices = tables::all_devices(&self.keys, &new.open_table(DEVICES)?)?;
        if old_devices.len() != new_devices.len() {
            return Err(mismatch());
        }
        for ((old_id, old_device), (new_id, new_device)) in old_devices.iter().zip(&new_devices) {
            let same = old_id == new_id
                && match (old_device, new_device) {
                    (Device::Phone { phone: old, .. }, Device::Phone { phone: new, .. }) => {
                        old == new
                    }
                    (Device::Emergency { name: old, .. }, Device::Emergency { name, record }) => {
                        let passphrase = passphrases
                            .get(new_id)
                            .ok_or(StoreError::PassphraseNeeded(*new_id))?
                            .passphrase();
                        let (local_key, pin) = (&self.keys.local_key, self.keys.pin());
                        let master = record
                            .open(passphrase, local_key, pin, new_id)?
                            .unwrap(local_key, pin, new_id)?;
                        tables::require_current(&self.keys, &new.open_table(SINGLE)?, &master)?;
                        old == name
                    }
                    _ => false,
                };
            if !same {
                return Err(mismatch());
            }
        }
        Ok(())
    }
}
