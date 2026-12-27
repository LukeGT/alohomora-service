use std::collections::BTreeMap;

use super::{
    sim_disk::{Crash, SimDisk},
    support::*,
};
use crate::root_core::{
    ids::{CollectionId, DeviceId, ItemId},
    keys::{InnerBlob, LocalKey, LocalKeySealer},
    store::{records, ItemMetadata, Label, RotatedPassphrase, Store, NEW_STORE, STORE},
    StoreError,
};

#[test]
fn round_trip_through_a_reopened_store() {
    let sample = Sample::new();
    let before = contents(&sample.store, &PHONE.unlock(&sample.store).unwrap());
    drop(sample.store);

    let store = open(&sample.disk).unwrap();
    let master = PHONE.unlock(&store).unwrap();
    assert_eq!(contents(&store, &master), before);
    assert_eq!(before.items[&sample.items[2]].2, b"secret value three");

    // The passphrase opens the same key.
    let master = store
        .open_emergency(&sample.emergency, &passphrase(PASSPHRASE))
        .unwrap();
    assert_eq!(contents(&store, &master), before);
}

#[test]
fn searches_while_locked() {
    let sample = Sample::new();
    drop(sample.store);
    let store = open(&sample.disk).unwrap();
    let search = |pairs: &[(&str, &str)]| {
        let attributes: BTreeMap<_, _> = pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        store.search(&attributes).unwrap()
    };
    let found = search(&[("service", "two")]);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, sample.items[1]);
    assert_eq!(found[0].metadata, metadata("two"));
    assert!(search(&[("service", "two"), ("user", "x")]).is_empty());
    assert_eq!(search(&[]).len(), 3);
}

#[test]
fn items_can_be_replaced_relabelled_and_deleted() {
    let Sample { store, items, .. } = Sample::new();
    let master = PHONE.unlock(&store).unwrap();

    let newer = ItemMetadata {
        modified: 2,
        ..metadata("one")
    };
    store
        .replace_secret(&master, &items[0], &newer, b"new")
        .unwrap();
    assert_eq!(*store.read_secret(&master, &items[0]).unwrap(), b"new");

    let unnamed = ItemMetadata {
        label: None,
        ..metadata("two")
    };
    store.update_metadata(&master, &items[1], &unnamed).unwrap();
    assert_eq!(
        *store.read_secret(&master, &items[1]).unwrap(),
        b"secret value two"
    );
    assert_eq!(
        store.search(&unnamed.attributes).unwrap()[0].metadata,
        unnamed
    );

    store.delete_item(&items[1]).unwrap();
    assert!(matches!(
        store.read_secret(&master, &items[1]),
        Err(StoreError::NotFound(_))
    ));
    assert!(matches!(
        store.delete_item(&items[1]),
        Err(StoreError::NotFound(_))
    ));
    let nowhere = CollectionId::from_bytes([0; 16]);
    assert!(store
        .create_item(&master, &nowhere, &metadata("x"), b"")
        .is_err());
}

#[test]
fn collections() {
    let Sample {
        store,
        collections: [default, other],
        items,
        ..
    } = Sample::new();
    assert!(Label::try_from(String::new()).is_err());

    let taken = collection("Third", &["default"]);
    assert!(matches!(
        store.create_collection(&taken),
        Err(StoreError::AliasInUse)
    ));
    assert!(store.update_collection(&other, &taken).is_err());
    let renamed = collection("Renamed", &["default", "login"]);
    store.update_collection(&default, &renamed).unwrap();
    let missing = CollectionId::from_bytes([0; 16]);
    assert!(store
        .update_collection(&missing, &collection("x", &[]))
        .is_err());

    // Its items go with it, and nothing else.
    store.delete_collection(&default).unwrap();
    assert_eq!(store.collections().unwrap().len(), 1);
    let left = store.items().unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].id, items[2]);
    assert!(store.delete_collection(&default).is_err());
}

#[test]
fn unknown_fields_are_refused() {
    let json = br#"{"attributes":{},"created":1,"modified":1,"extra":1}"#;
    assert!(records::decode::<ItemMetadata>(json, "an item").is_err());
    let json = br#"{"label":"","attributes":{},"created":1,"modified":1}"#;
    assert!(records::decode::<ItemMetadata>(json, "an item").is_err());
}

#[test]
fn only_the_first_device_makes_the_master_key() {
    let disk = SimDisk::default();
    let store = create(&disk).unwrap();
    drop(store);
    // A phone can be the first device: the store exists, with its host key, before it is paired.
    let store = open(&disk).unwrap();
    let id = store.enrol_first_device(PHONE.new_device()).unwrap();
    assert_eq!(id, PHONE.id());
    assert!(PHONE.unlock(&store).is_ok());
    assert!(matches!(
        store.enrol_first_device(emergency("x")),
        Err(StoreError::AlreadyInitialised)
    ));
    assert!(matches!(
        store.revoke_device(&id),
        Err(StoreError::LastDevice)
    ));
    assert!(PHONE.unlock(&store).is_ok());
}

#[test]
fn a_blob_opens_only_for_its_own_device() {
    let Sample {
        store, emergency, ..
    } = Sample::new();
    let master = PHONE.unlock(&store).unwrap();
    store
        .add_device(&master, OTHER_PHONE.new_device(), None)
        .unwrap();
    assert!(matches!(
        store.add_device(&master, OTHER_PHONE.new_device(), None),
        Err(StoreError::DeviceExists)
    ));

    let blob = InnerBlob::from_answer(PHONE.raw_blob(&store)).unwrap();
    assert!(store.open_inner_blob(&PHONE.id(), &blob).is_ok());
    for device in [OTHER_PHONE.id(), emergency] {
        assert!(matches!(
            store.open_inner_blob(&device, &blob),
            Err(StoreError::Refused)
        ));
    }
    assert!(matches!(
        store.open_emergency(&emergency, &passphrase("wrong")),
        Err(StoreError::Refused)
    ));
    assert!(matches!(
        store.open_emergency(&PHONE.id(), &passphrase(PASSPHRASE)),
        Err(StoreError::NotAnEmergencyDevice(_))
    ));

    // A removed device can approve nothing, even with a blob that it kept.
    store.revoke_device(&PHONE.id()).unwrap();
    assert!(matches!(
        store.open_inner_blob(&PHONE.id(), &blob),
        Err(StoreError::NotFound(_))
    ));
}

#[test]
fn replacing_a_device_removes_the_old_one() {
    let Sample { store, .. } = Sample::new();
    let master = PHONE.unlock(&store).unwrap();
    let new = store
        .add_device(&master, OTHER_PHONE.new_device(), Some(&PHONE.id()))
        .unwrap();
    assert!(store.device(&PHONE.id()).is_err());
    assert!(store.device(&new).is_ok());
    // Nothing is added if the old one does not exist.
    assert!(store
        .add_device(&master, PHONE.new_device(), Some(&PHONE.id()))
        .is_err());
    assert!(store.device(&PHONE.id()).is_err());
}

#[test]
fn rotation_keeps_everything_and_refuses_every_old_key() {
    let mut sample = Sample::new();
    let store = &mut sample.store;
    let old = PHONE.unlock(store).unwrap();
    let old_blob = InnerBlob::from_answer(PHONE.raw_blob(store)).unwrap();
    let old_disk = sample.disk.copy();
    let before = contents(store, &old);

    store
        .rotate(&old, &keep(sample.emergency, PASSPHRASE))
        .unwrap();

    let new = PHONE.unlock(store).unwrap();
    assert_eq!(contents(store, &new), before);
    assert!(new.expose(|new| old.expose(|old| new != old)));
    let new = store
        .open_emergency(&sample.emergency, &passphrase(PASSPHRASE))
        .unwrap();
    assert_eq!(contents(store, &new), before);

    // A blob from before, and a grant from before, for every operation.
    let outdated = |result: Result<(), StoreError>| {
        assert!(matches!(result, Err(StoreError::OutdatedKey)), "{result:?}");
    };
    let [item, ..] = sample.items;
    let some = metadata("x");
    outdated(store.open_inner_blob(&PHONE.id(), &old_blob).map(drop));
    outdated(store.read_secret(&old, &item).map(drop));
    outdated(store.replace_secret(&old, &item, &some, b"x"));
    outdated(store.update_metadata(&old, &item, &some));
    outdated(
        store
            .create_item(&old, &sample.collections[0], &some, b"x")
            .map(drop),
    );
    outdated(
        store
            .add_device(&old, OTHER_PHONE.new_device(), None)
            .map(drop),
    );
    outdated(store.rotate(&old, &keep(sample.emergency, PASSPHRASE)));
    assert_eq!(contents(store, &new), before);

    // An old device record that was put back.
    for id in [PHONE.id(), sample.emergency] {
        let disk = sample.disk.copy();
        super::tampering::edit(&disk, |tx| {
            use crate::root_core::store::tables::DEVICES;
            let record = super::tampering::read_raw(&old_disk, DEVICES, id.as_bytes());
            tx.open_table(DEVICES)
                .unwrap()
                .insert(id.as_bytes(), record.as_slice())
                .unwrap();
        });
        let store = open(&disk).unwrap();
        outdated(if id == PHONE.id() {
            PHONE.unlock(&store).map(drop)
        } else {
            store.open_emergency(&id, &passphrase(PASSPHRASE)).map(drop)
        });
    }

    drop(sample.store);
    let store = open(&sample.disk).unwrap();
    assert_eq!(contents(&store, &PHONE.unlock(&store).unwrap()), before);
}

#[test]
fn rotation_never_drops_or_locks_out_an_emergency_device() {
    let mut sample = Sample::new();
    let store = &mut sample.store;
    let master = PHONE.unlock(store).unwrap();
    let before = sample.disk.contents(STORE);

    let result = store.rotate(&master, &BTreeMap::new());
    assert!(matches!(result, Err(StoreError::PassphraseNeeded(id)) if id == sample.emergency));
    let result = store.rotate(&master, &keep(sample.emergency, "typing error"));
    assert!(matches!(result, Err(StoreError::Refused)));
    let unknown = DeviceId::from_bytes([0; 32]);
    for id in [unknown, PHONE.id()] {
        let result = store.rotate(&master, &keep(id, PASSPHRASE));
        assert!(matches!(result, Err(StoreError::NotAnEmergencyDevice(_))));
    }
    assert_eq!(sample.disk.contents(STORE), before);

    let new = RotatedPassphrase::Replace(passphrase("new"));
    store
        .rotate(&master, &[(sample.emergency, new)].into())
        .unwrap();
    assert!(store
        .open_emergency(&sample.emergency, &passphrase(PASSPHRASE))
        .is_err());
    assert!(store
        .open_emergency(&sample.emergency, &passphrase("new"))
        .is_ok());
}

#[test]
fn an_empty_store_can_be_rotated() {
    let disk = SimDisk::default();
    let mut store = create(&disk).unwrap();
    store.enrol_first_device(PHONE.new_device()).unwrap();
    let master = PHONE.unlock(&store).unwrap();
    store.rotate(&master, &BTreeMap::new()).unwrap();
    assert!(PHONE.unlock(&store).is_ok());
}

#[test]
fn threads_can_share_a_store() {
    let sample = Sample::new();
    let master = PHONE.unlock(&sample.store).unwrap();
    std::thread::scope(|scope| {
        for item in sample.items.iter().cycle().take(8) {
            let (store, master) = (&sample.store, &master);
            scope.spawn(move || {
                for _ in 0..50 {
                    store.read_secret(master, item).unwrap();
                }
            });
        }
    });
}

#[test]
fn errors_say_nothing_secret() {
    let sample = Sample::new();
    let id: ItemId = sample.items[0];
    let master = PHONE.unlock(&sample.store).unwrap();
    sample.store.delete_item(&id).unwrap();
    let error = sample.store.read_secret(&master, &id).unwrap_err();
    assert_eq!(error.to_string(), "no such item");
    assert_eq!(
        StoreError::OutdatedKey.to_string(),
        "this device holds an outdated key; pair it again"
    );
}

/// Past the size that a new database file starts with.
#[test]
fn a_large_store_grows_reopens_and_rotates() {
    let big = vec![0x5a; 700_000];
    let check = |sample: Sample, id: ItemId, value: &[u8]| {
        let Sample {
            store,
            disk,
            emergency,
            ..
        } = sample;
        let before = contents(&store, &PHONE.unlock(&store).unwrap());
        // Killed while it was open, and closed cleanly.
        for found in [disk.after(Crash::PowerCut), {
            drop(store);
            disk.copy()
        }] {
            let mut store = open(&found).unwrap();
            for _ in 0..2 {
                let master = PHONE.unlock(&store).unwrap();
                assert_eq!(contents(&store, &master), before);
                store.rotate(&master, &keep(emergency, PASSPHRASE)).unwrap();
            }
            drop(store);
            let store = open(&found).unwrap();
            let master = PHONE.unlock(&store).unwrap();
            assert_eq!(*store.read_secret(&master, &id).unwrap(), value);
            assert_eq!(contents(&store, &master), before);
        }
    };

    let sample = Sample::new();
    let master = PHONE.unlock(&sample.store).unwrap();
    let add = |label: &str, value: &[u8]| {
        let place = &sample.collections[0];
        let store = &sample.store;
        store
            .create_item(&master, place, &metadata(label), value)
            .unwrap()
    };
    let id = add("big", &big);
    check(sample, id, &big);

    let sample = Sample::new();
    let master = PHONE.unlock(&sample.store).unwrap();
    let ids: Vec<_> = (0..1500)
        .map(|number| {
            let label = metadata(&format!("item {number}"));
            let place = &sample.collections[number % 2];
            sample
                .store
                .create_item(&master, place, &label, &[number as u8; 200])
                .unwrap()
        })
        .collect();
    check(sample, ids[1499], &[1499_usize as u8; 200]);
}

/// The new database is replaced by the old one while nobody looks. It is complete and opens with
/// the local key, so only the comparison can tell.
#[test]
fn a_rotation_notices_a_disk_that_returns_something_else() {
    let mut sample = Sample::new();
    let before = contents(&sample.store, &PHONE.unlock(&sample.store).unwrap());
    let old = sample.disk.contents(STORE);
    sample.disk.replace_when_opened(NEW_STORE, old);
    let master = PHONE.unlock(&sample.store).unwrap();
    let result = sample
        .store
        .rotate(&master, &keep(sample.emergency, PASSPHRASE));
    assert!(result.is_err());
    assert_eq!(contents(&sample.store, &master), before);
    assert_eq!(sample.disk.file_names().len(), 2);
}

/// If the change of name is not confirmed, a power cut could undo it, with all that was written
/// to the new store since.
#[test]
fn nothing_is_written_to_an_unconfirmed_store() {
    let mut sample = Sample::new();
    let master = PHONE.unlock(&sample.store).unwrap();
    sample.disk.fail_next_sync();
    let result = sample
        .store
        .rotate(&master, &keep(sample.emergency, PASSPHRASE));
    assert!(matches!(result, Err(StoreError::Unconfirmed(_))));
    let closed = |result: Result<(), StoreError>| {
        assert!(matches!(result, Err(StoreError::Closed)), "{result:?}");
    };
    let store = &mut sample.store;
    let info = collection("New", &[]);
    closed(store.items().map(drop));
    closed(store.read_secret(&master, &sample.items[0]).map(drop));
    closed(store.create_collection(&info).map(drop));
    closed(store.rotate(&master, &keep(sample.emergency, PASSPHRASE)));

    // While the disk still refuses, it cannot be opened again either.
    let (disk, _) = (sample.disk.clone(), drop(sample.store));
    disk.fail_next_sync();
    assert!(open(&disk).is_err());
    let store = open(&disk).unwrap();
    let id = store.create_collection(&info).unwrap();
    let found = open(&disk.after(Crash::PowerCut)).unwrap();
    assert!(found.collections().unwrap().iter().any(|c| c.id == id));
    assert!(PHONE.unlock(&found).is_ok());
}

/// Seals something that does not open again.
struct BrokenSealer;

impl LocalKeySealer for BrokenSealer {
    fn seal(&self, _: &LocalKey) -> Result<Vec<u8>, StoreError> {
        Ok(vec![1, 2, 3])
    }

    fn unseal(&self, sealed: &[u8]) -> Result<LocalKey, StoreError> {
        TestSealer.unseal(sealed)
    }
}

#[test]
fn a_local_key_that_does_not_unseal_is_never_stored() {
    let disk = SimDisk::default();
    assert!(Store::create_with_cost(disk.clone(), &BrokenSealer, CHEAP).is_err());
    assert!(disk.file_names().is_empty());
    assert!(disk.everything_written().is_empty());
}
