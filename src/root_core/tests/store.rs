use std::collections::BTreeMap;

use super::{sim_disk::SimDisk, support::*};
use crate::root_core::{
    ids::{CollectionId, DeviceId, ItemId},
    keys::InnerBlob,
    store::{records, ItemMetadata, Label, RotatedPassphrase},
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
    let before = sample.disk.contents(crate::root_core::store::STORE);

    let result = store.rotate(&master, &BTreeMap::new());
    assert!(matches!(result, Err(StoreError::PassphraseNeeded(id)) if id == sample.emergency));
    let result = store.rotate(&master, &keep(sample.emergency, "typing error"));
    assert!(matches!(result, Err(StoreError::Refused)));
    let unknown = DeviceId::from_bytes([0; 32]);
    for id in [unknown, PHONE.id()] {
        let result = store.rotate(&master, &keep(id, PASSPHRASE));
        assert!(matches!(result, Err(StoreError::NotAnEmergencyDevice(_))));
    }
    assert_eq!(sample.disk.contents(crate::root_core::store::STORE), before);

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
