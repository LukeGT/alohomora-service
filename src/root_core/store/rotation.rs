//! Writing a complete new folder and putting it in place, and rotating the master key (5.5).

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

use super::{
    super::{
        disk::{Disk, ROOT},
        ids::{CollectionId, DeviceId},
        keys::{MasterKey, Passphrase},
        Result, StoreError,
    },
    folder::{self, Folder, Items, Problem},
    next,
    records::Device,
    State, Store, NEW_STORE, STORE,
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
    /// The old folder is deleted at the end. So if there is anything in it that the new one would
    /// lack, such as a damaged file or one that does not belong there, this changes nothing and
    /// returns [`StoreError::RotationBlocked`] with the whole list.
    ///
    /// The exclusive borrow means that no other operation is in progress. Before calling this, the
    /// daemon has to hold new requests, end every unlock grant and cancel pending releases. A
    /// grant that it missed is refused, because its key no longer opens the check value.
    pub fn rotate(
        &mut self,
        current: &MasterKey,
        passphrases: &BTreeMap<DeviceId, RotatedPassphrase>,
    ) -> Result<()> {
        let mut state = self.write()?;
        let folder = self.folder();
        folder.require_current(&self.keys, current)?;
        folder.clean_all();
        self.finish_replacements();
        folder.require_complete(&self.keys, &state.items)?;
        let devices = folder.devices(&self.keys)?;
        // Asked again, in case one could be read a moment ago: it would be dropped without a word.
        if !devices.problems.is_empty() {
            return Err(StoreError::RotationBlocked(devices.problems));
        }
        let devices = devices.records.into_iter().collect();
        self.check_passphrases(&devices, passphrases)?;

        // Wiped at the end, and in no other place than the devices' records.
        let new_master = MasterKey::generate()?;
        let devices = devices
            .into_iter()
            .map(|(id, device)| {
                let device = match device {
                    Device::Phone { phone, .. } => self.keys.wrap_for_phone(&new_master, phone)?,
                    Device::Emergency { name, .. } => {
                        let passphrase = passphrases
                            .get(&id)
                            .ok_or(StoreError::PassphraseNeeded(id))?
                            .passphrase();
                        self.keys.wrap_for_emergency(
                            &new_master,
                            &id,
                            name,
                            passphrase,
                            BTreeSet::new(),
                        )?
                    }
                };
                Ok((id, device))
            })
            .collect::<Result<Vec<_>>>()?;
        self.replace_folder(
            &mut state,
            Some(current),
            &new_master,
            &devices,
            passphrases,
        )
    }

    /// Finds everything that is wrong with the passphrases before anything is written.
    fn check_passphrases(
        &self,
        devices: &BTreeMap<DeviceId, Device>,
        passphrases: &BTreeMap<DeviceId, RotatedPassphrase>,
    ) -> Result<()> {
        for id in passphrases.keys() {
            if !matches!(devices.get(id), Some(Device::Emergency { .. })) {
                return Err(StoreError::NotAnEmergencyDevice(*id));
            }
        }
        for (id, device) in devices {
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

    /// Every passphrase must open the new master key from the new folder. What a phone's record
    /// holds cannot be tried here, since only the phone can open it.
    fn try_passphrases(
        &self,
        new: &Folder<D>,
        passphrases: &BTreeMap<DeviceId, RotatedPassphrase>,
    ) -> Result<()> {
        let (local_key, pin) = (&self.keys.local_key, self.keys.pin());
        for (id, passphrase) in passphrases {
            let Device::Emergency { record, .. } = new.device(&self.keys, id)? else {
                return Err(StoreError::NotAnEmergencyDevice(*id));
            };
            let blob = record.open(passphrase.passphrase(), local_key, pin, id)?;
            new.require_current(&self.keys, &blob.unwrap(local_key, pin, id)?)?;
        }
        Ok(())
    }

    /// Writes a complete new folder with this master key and these devices, reads it back and
    /// compares it, and exchanges it with the present one in one step. A crash or an error at any
    /// point leaves one of the two, complete, in place.
    ///
    /// `old_master` is `None` if there was none, and then there are no items. The caller has checked
    /// that the present folder is complete ([`Folder::require_complete`]).
    pub(super) fn replace_folder(
        &self,
        state: &mut State,
        old_master: Option<&MasterKey>,
        new_master: &MasterKey,
        devices: &[(DeviceId, Device)],
        passphrases: &BTreeMap<DeviceId, RotatedPassphrase>,
    ) -> Result<()> {
        let new = next(&self.disk);
        new.delete()?;
        let written = self
            .write_new(&new, &state.items, old_master, new_master, devices)
            .and_then(|()| self.compare(&new, &state.items, old_master, new_master, devices))
            .and_then(|()| self.try_passphrases(&new, passphrases));
        if let Err(error) = written {
            // The first error is the one to report. If this fails too, the next rotation or the
            // next start deletes the folder.
            let _ = new.delete();
            return Err(error);
        }

        // Closed until the disk has confirmed the change. After an error here nobody can say which
        // of the two folders a power cut would leave, so nothing may be written to either.
        state.closed = true;
        match self.disk.exchange(ROOT, NEW_STORE, STORE) {
            Err(error) if error.kind() == io::ErrorKind::Unsupported => {
                state.closed = false;
                let _ = new.delete();
                return Err(StoreError::ExchangeUnsupported);
            }
            result => result
                .and_then(|()| self.disk.sync(ROOT))
                .map_err(StoreError::Unconfirmed)?,
        }
        state.closed = false;
        // The name now leads to the old folder. The change is made, so this is no error.
        if let Err(error) = new.delete() {
            log::warn!("Could not delete the old folder, {NEW_STORE}: {error}");
        }
        Ok(())
    }

    /// A new folder whose only device was wrapped with one passphrase and is tried with another.
    #[cfg(test)]
    pub(in super::super) fn try_new_folder(
        &self,
        id: &DeviceId,
        expected: &str,
        wrapped: &str,
    ) -> Result<()> {
        let passphrase = |text: &str| Passphrase::new(text.to_owned().into());
        let master = self.open_emergency(id, &passphrase(expected))?;
        let new_master = MasterKey::generate()?;
        let name = "Emergency".to_owned();
        let device = self.keys.wrap_for_emergency(
            &new_master,
            id,
            name,
            &passphrase(wrapped),
            BTreeSet::new(),
        )?;
        self.replace_folder(
            &mut *self.write()?,
            Some(&master),
            &new_master,
            &[(*id, device)],
            &[(*id, RotatedPassphrase::Keep(passphrase(expected)))].into(),
        )
    }

    fn write_new(
        &self,
        new: &Folder<D>,
        items: &Items,
        old_master: Option<&MasterKey>,
        new_master: &MasterKey,
        devices: &[(DeviceId, Device)],
    ) -> Result<()> {
        let old = self.folder();
        // What only L protects stays as it is.
        new.make(&old.host_key_record()?)?;
        for id in old.ids::<CollectionId>()? {
            new.create(&id, &old.read(&id)?)?;
        }

        let mut unreadable = vec![];
        for (id, item) in items {
            let old_master = old_master.ok_or(StoreError::Damaged("the check value"))?;
            match old.secret(&self.keys, old_master, item) {
                Ok((record, value)) => {
                    let sealed = folder::seal_item(&self.keys, new_master, id, &record, &value)?;
                    new.create(id, &sealed)?;
                }
                Err(StoreError::Damaged(_) | StoreError::NotFound(_)) => {
                    unreadable.push(Problem::UnreadableSecret(*id));
                }
                Err(error) => return Err(error),
            }
        }
        if !unreadable.is_empty() {
            return Err(StoreError::RotationBlocked(unreadable));
        }

        for (id, device) in devices {
            new.create(id, &self.keys.seal_device(id, device)?)?;
            old.copy_address(new, id)?;
        }
        new.create_check(&self.keys, &new_master.make_check(self.keys.pin())?)?;
        new.sync()
    }

    /// Everything must be there with its old content, and open with the new master key.
    fn compare(
        &self,
        new: &Folder<D>,
        items: &Items,
        old_master: Option<&MasterKey>,
        new_master: &MasterKey,
        devices: &[(DeviceId, Device)],
    ) -> Result<()> {
        let old = self.folder();
        let same = |same: bool| {
            same.then_some(())
                .ok_or(StoreError::Damaged("the new folder"))
        };
        // Any error here is about the new folder, which the user never sees.
        let check = new.require_current(&self.keys, new_master);
        same(check.is_ok_and(|check| check.damaged.is_empty()))?;
        same(old.host_key_record()? == new.host_key_record()?)?;
        same(new.devices(&self.keys)?.records == devices)?;

        let collections = old.ids::<CollectionId>()?;
        same(collections == new.ids()?)?;
        for id in &collections {
            same(old.read(id)? == new.read(id)?)?;
        }

        same(new.items(&self.keys)?.records.iter().eq(items.values()))?;
        for item in items.values() {
            let old_master = old_master.ok_or(StoreError::Damaged("the check value"))?;
            same(
                old.secret(&self.keys, old_master, item)?.1
                    == new.secret(&self.keys, new_master, item)?.1,
            )?;
        }
        new.require_complete(&self.keys, items)
    }
}
