//! A crash at every single step of every operation that writes.

use std::panic::{catch_unwind, AssertUnwindSafe};

use super::{
    sim_disk::{Crash, SimDisk},
    support::*,
};
use crate::root_core::{
    keys::MasterKey,
    store::{Store, STORE},
    Result, StoreError,
};

const CRASHES: [Crash; 5] = [
    Crash::Process,
    Crash::PowerCut,
    Crash::PartlyWritten(1),
    Crash::PartlyWritten(2),
    Crash::PartlyWritten(3),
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
/// must open with everything as before or as after, and as after if success was reported.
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
                    let complete = now == before
                        || same_key != (name == "rotate") && is_complete(name, &before.0, &now.0);
                    assert!(complete, "{name}, step {steps}, {crash:?}: {:#?}", now.0);
                }
            }
            // And it works: nothing is left behind, and it can be written to.
            assert_eq!(found.file_names().len(), 2);
            reopened
                .create_collection(&collection("later", &[]))
                .unwrap();
        }
        // A failed operation leaves the running store as it was, or unusable until it is reopened.
        drop(catch_unwind(AssertUnwindSafe(|| drop(store))));
        if !crashed {
            return steps;
        }
    }
    unreachable!()
}

/// Whether `now` is the whole effect of the operation, for one that did not report success.
fn is_complete(name: &str, before: &Contents, now: &Contents) -> bool {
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
        "delete collection" => (collections - 1, items - 2, devices),
        "create item" => (collections, items + 1, devices),
        "replace secret" | "update metadata" => {
            let changed = |c: &&(_, crate::root_core::store::ItemMetadata, Vec<u8>)| {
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
            return sizes(now) == sizes(before) && now.items == before.items;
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
    let operations: [(&str, Operation); 9] = [
        ("create collection", &|store, _| {
            store.create_collection(&collection("new", &[])).map(drop)
        }),
        ("update collection", &|store, _| {
            store.update_collection(&collection_id, &collection("changed", &[]))
        }),
        ("delete collection", &|store, _| {
            store.delete_collection(&collection_id)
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
        assert!(steps > 3, "{name} took {steps} steps");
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

/// The file has to grow for these, so the crash can come between its new length and the header.
#[test]
fn a_store_survives_a_crash_while_its_file_grows() {
    let sample = Sample::new();
    let place = sample.collections[0];
    let big = vec![0x5a; 700_000];
    let length = sample.disk.contents(STORE).len();
    assert!(length < big.len());
    crash_at_every_step("create item", &sample, &|store, master| {
        store
            .create_item(master, &place, &metadata("big"), &big)
            .map(drop)
    });

    let master = PHONE.unlock(&sample.store).unwrap();
    sample
        .store
        .create_item(&master, &place, &metadata("big"), &big)
        .unwrap();
    crash_at_every_step("rotate", &sample, &|store, master| {
        store.rotate(master, &keep(sample.emergency, PASSPHRASE))
    });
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
            let store = if found.file_names().iter().any(|name| name == STORE) {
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
    let sealed = sample
        .disk
        .contents(crate::root_core::store::SEALED_LOCAL_KEY);
    crate::root_core::disk::Disk::remove(&sample.disk, STORE).unwrap();
    create(&sample.disk).unwrap();
    let now = sample
        .disk
        .contents(crate::root_core::store::SEALED_LOCAL_KEY);
    assert_eq!(now, sealed);
    assert!(matches!(
        create(&sample.disk),
        Err(StoreError::AlreadyExists)
    ));
}
