//! A crash at every single step of every operation that writes.

use super::{
    sim_disk::{Crash, SimDisk},
    support::*,
};
use crate::root_core::{
    keys::MasterKey,
    store::{ItemMetadata, Store, SEALED_LOCAL_KEY, STORE},
    Result, StoreError,
};

const CRASHES: [Crash; 8] = [
    Crash::Process,
    Crash::PowerCut,
    Crash::PartlyWritten(1),
    Crash::PartlyWritten(2),
    Crash::PartlyWritten(3),
    Crash::PartlyWritten(4),
    Crash::PartlyWritten(5),
    Crash::PartlyWritten(6),
];

type Operation<'a> = &'a dyn Fn(&mut Store<SimDisk>, &MasterKey) -> Result<()>;

/// The contents and the master key, with whichever phone the store has.
fn read_all(store: &Store<SimDisk>) -> (Contents, Vec<u8>) {
    let phone = [&*PHONE, &*OTHER_PHONE]
        .into_iter()
        .find(|phone| store.device(&phone.id()).is_ok())
        .unwrap();
    let master = phone.unlock(store).unwrap();
    (contents(store, &master), master.expose(<[u8]>::to_vec))
}

/// Runs `operation` with a crash after 0, 1, 2, … steps until it completes. After each, the store
/// must open with everything as before or as after, or in one of the states in between that the
/// store's documentation names, and as after if success was reported.
fn crash_at_every_step(name: &str, sample: &Sample, operation: Operation) -> usize {
    let before = read_all(&open(&sample.disk.copy()).unwrap());
    for steps in 0.. {
        let disk = sample.disk.copy();
        let mut store = open(&disk).unwrap();
        let master = PHONE.unlock(&store).unwrap();
        disk.crash_after(steps);
        let result = operation(&mut store, &master);
        let crashed = disk.has_crashed();
        assert!(crashed || result.is_ok(), "{name}: {result:?}");

        // What the operation leads to has random ids, so take it from the store that did it.
        // Reading needs no disk step, so it works even after the crash if the store is usable.
        let after = result.is_ok().then(|| read_all(&store));
        for crash in CRASHES {
            let found = disk.after(crash);
            let reopened = open(&found)
                .unwrap_or_else(|error| panic!("{name}, step {steps}, {crash:?}: {error}"));
            let now = read_all(&reopened);
            match &after {
                Some(after) => assert_eq!(now, *after, "{name}, step {steps}, {crash:?}"),
                None => {
                    let same_key = now.1 == before.1;
                    let allowed = now == before
                        || same_key != (name == "rotate") && is_allowed(name, &before.0, &now.0);
                    assert!(allowed, "{name}, step {steps}, {crash:?}: {:#?}", now.0);
                }
            }
            // And it works: nothing is left behind, and it can be written to.
            assert_eq!(reopened.problems().unwrap(), []);
            assert!(!found.files().iter().any(|path| path.contains(".new")));
            reopened
                .create_collection(&collection("later", &[]))
                .unwrap();
        }
        // The running store never disagrees with its files, unless it is closed.
        match store.items() {
            Ok(items) => assert_eq!(items, open(&disk.copy()).unwrap().items().unwrap()),
            Err(StoreError::Closed) => assert_eq!(name, "rotate"),
            Err(error) => panic!("{name}, step {steps}: {error}"),
        }
        if !crashed {
            return steps;
        }
    }
    unreachable!()
}

/// Whether `now` may be there after an operation that did not report success: its whole effect, or
/// a safe part of it.
fn is_allowed(name: &str, before: &Contents, now: &Contents) -> bool {
    let sizes = |c: &Contents| (c.collections.len(), c.items.len(), c.devices.len());
    let (collections, items, devices) = sizes(before);
    let expected = match name {
        "create collection" => (collections + 1, items, devices),
        "update collection" => {
            return sizes(now) == sizes(before)
                && now.items == before.items
                && now
                    .collections
                    .iter()
                    .any(|c| c.info.label.as_str() == "changed")
        }
        "delete collection" => {
            // The collection goes last. Until then, any of its items may be gone.
            let is_other = |id: &_| before.items[id].0 != before.collections[0].id;
            let others = before.items.keys().filter(|id| is_other(id)).count();
            let others_now = now.items.keys().filter(|id| is_other(id)).count();
            let emptied = now.items.len() == others;
            return others_now == others
                && now.items.iter().all(|(id, item)| before.items[id] == *item)
                && devices == now.devices.len()
                && (now.collections == before.collections
                    || emptied && now.collections == before.collections[1..]);
        }
        "create item" => (collections, items + 1, devices),
        "replace secret" | "update metadata" => {
            let changed = |c: &&(_, ItemMetadata, Vec<u8>)| {
                c.1 == metadata("changed")
                    && c.2
                        == if name == "replace secret" {
                            &b"changed"[..]
                        } else {
                            b"secret value one"
                        }
            };
            return sizes(now) == sizes(before) && now.items.values().filter(changed).count() == 1;
        }
        "delete item" => (collections, items - 1, devices),
        "add device" => (collections, items, devices + 1),
        "replace device" => {
            // The new one alone, or both. `read_all` has shown that one of them opens.
            return now.collections == before.collections
                && now.items == before.items
                && [devices, devices + 1].contains(&now.devices.len());
        }
        "revoke device" => (collections, items, devices - 1),
        // The contents stay the same.
        "rotate" => return now == before,
        name => panic!("{name}"),
    };
    let kept = now.items.iter().all(|(id, item)| {
        before
            .items
            .get(id)
            .map_or(name == "create item", |old| old == item)
    });
    sizes(now) == expected && kept
}

#[test]
fn every_operation_survives_a_crash_at_every_step() {
    let sample = Sample::new();
    let master = PHONE.unlock(&sample.store).unwrap();
    // A second phone, so that one can be removed.
    let with_two = Sample::new();
    let other_master = PHONE.unlock(&with_two.store).unwrap();
    with_two
        .store
        .add_device(&other_master, OTHER_PHONE.new_device(), None)
        .unwrap();
    drop((master, other_master));

    let [collection_id, _] = sample.collections;
    let [item, ..] = sample.items;
    // Put the collection that is deleted first, as `is_allowed` expects.
    let first = sample.store.collections().unwrap()[0].id;
    let operations: [(&str, Operation); 9] = [
        ("create collection", &|store, _| {
            store.create_collection(&collection("new", &[])).map(drop)
        }),
        ("update collection", &|store, _| {
            store.update_collection(&collection_id, &collection("changed", &[]))
        }),
        ("delete collection", &|store, _| {
            store.delete_collection(&first)
        }),
        ("create item", &|store, master| {
            store
                .create_item(master, &collection_id, &metadata("new"), b"new")
                .map(drop)
        }),
        ("replace secret", &|store, master| {
            store.replace_secret(master, &item, &metadata("changed"), b"changed")
        }),
        ("update metadata", &|store, master| {
            store.update_metadata(master, &item, &metadata("changed"))
        }),
        ("delete item", &|store, _| store.delete_item(&item)),
        ("add device", &|store, master| {
            store
                .add_device(master, OTHER_PHONE.new_device(), None)
                .map(drop)
        }),
        ("replace device", &|store, master| {
            store
                .add_device(master, OTHER_PHONE.new_device(), Some(&PHONE.id()))
                .map(drop)
        }),
    ];
    for (name, operation) in operations {
        let steps = crash_at_every_step(name, &sample, operation);
        assert!(steps > 2, "{name} took {steps} steps");
    }
    crash_at_every_step("revoke device", &with_two, &|store, _| {
        store.revoke_device(&PHONE.id())
    });
}

#[test]
fn a_rotation_survives_a_crash_at_every_step() {
    let sample = Sample::new();
    let steps = crash_at_every_step("rotate", &sample, &|store, master| {
        store.rotate(master, &keep(sample.emergency, PASSPHRASE))
    });
    assert!(steps > 10, "{steps} steps");
}

/// While the process lives on after an error, it must not go on with a mixture either.
#[test]
fn a_rotation_that_fails_leaves_a_store_that_works() {
    let sample = Sample::new();
    let before = read_all(&sample.store).0;
    for steps in 0.. {
        let disk = sample.disk.copy();
        let mut store = open(&disk).unwrap();
        let master = PHONE.unlock(&store).unwrap();
        disk.crash_after(steps);
        let result = store.rotate(&master, &keep(sample.emergency, PASSPHRASE));
        let read = store.read_secret(&master, &sample.items[0]);
        if matches!(result, Err(StoreError::Unconfirmed(_))) {
            assert!(matches!(read, Err(StoreError::Closed)), "step {steps}");
        } else {
            assert_eq!(read_all(&store).0, before, "step {steps}");
            assert_ne!(read.is_ok(), result.is_ok(), "step {steps}: {result:?}");
        }
        if !disk.has_crashed() {
            break;
        }
    }
}

#[test]
fn creating_a_store_can_be_repeated_after_a_crash_at_every_step() {
    for steps in 0.. {
        let disk = SimDisk::default();
        disk.crash_after(steps);
        let result = create(&disk).and_then(|store| store.enrol_first_device(PHONE.new_device()));
        for crash in CRASHES {
            let found = disk.after(crash);
            let store = if found.files().iter().any(|name| name.starts_with("store/")) {
                open(&found)
            } else {
                assert!(result.is_err());
                create(&found)
            }
            .unwrap_or_else(|error| panic!("step {steps}, {crash:?}: {error}"));
            match store.enrol_first_device(PHONE.new_device()) {
                Ok(_) => assert!(result.is_err()),
                Err(StoreError::AlreadyInitialised) => {}
                Err(error) => panic!("step {steps}, {crash:?}: {error}"),
            }
            PHONE.unlock(&store).unwrap();
        }
        if !disk.has_crashed() {
            result.unwrap();
            break;
        }
    }
}

#[test]
fn a_sealed_local_key_without_a_store_is_never_replaced() {
    let sample = Sample::new();
    drop(sample.store);
    let sealed = sample.disk.contents(SEALED_LOCAL_KEY);
    sample.disk.take(STORE);
    create(&sample.disk).unwrap();
    assert_eq!(sample.disk.contents(SEALED_LOCAL_KEY), sealed);
    assert!(matches!(
        create(&sample.disk),
        Err(StoreError::AlreadyExists)
    ));
}

/// The new device is there and the old one is too, and the caller learns which one to remove.
#[test]
fn a_replaced_device_that_stays_is_named() {
    let sample = Sample::new();
    let master = PHONE.unlock(&sample.store).unwrap();
    let mut noticed = false;
    for steps in 0.. {
        let disk = sample.disk.copy();
        let store = open(&disk).unwrap();
        disk.crash_after(steps);
        let result = store.add_device(&master, OTHER_PHONE.new_device(), Some(&PHONE.id()));
        if let Err(StoreError::NotReplaced { device, .. }) = result {
            noticed = true;
            assert_eq!(device, PHONE.id());
            assert!(store.device(&OTHER_PHONE.id()).is_ok());
        }
        if !disk.has_crashed() {
            break;
        }
    }
    assert!(noticed);
}

/// A removal that was not confirmed must not be reported as done by the next attempt either,
/// unless that one was confirmed.
#[test]
fn a_removal_is_confirmed_by_the_next_attempt_or_start() {
    for restart in [false, true] {
        let mut sample = Sample::new();
        let disk = sample.disk.clone();
        disk.fail_syncs_of(Some("store/devices"));
        assert!(matches!(
            sample.store.revoke_device(&PHONE.id()),
            Err(StoreError::Io(_))
        ));
        assert!(open(&disk.after(Crash::PowerCut))
            .unwrap()
            .device(&PHONE.id())
            .is_ok());
        if restart {
            assert!(open(&disk).is_err());
        }
        disk.fail_syncs_of(None);
        if restart {
            sample.store = open(&disk).unwrap();
        } else {
            let result = sample.store.revoke_device(&PHONE.id());
            assert!(matches!(result, Err(StoreError::NotFound(_))));
        }
        let store = open(&disk.after(Crash::PowerCut)).unwrap();
        assert!(matches!(
            store.device(&PHONE.id()),
            Err(StoreError::NotFound(_))
        ));
    }
}
