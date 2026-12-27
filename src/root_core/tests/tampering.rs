//! What damage costs, and what someone who can write to the disk, but has no key, can do.

use std::collections::BTreeSet;

use super::{sim_disk::SimDisk, support::*};
use crate::root_core::{
    disk::{Disk, ROOT},
    ids::{CollectionId, DeviceId, ItemId},
    keys::InnerBlob,
    store::{records, CheckConflict, CheckCopy, Kind, Problem, Store, SEALED_LOCAL_KEY, STORE},
    StoreError,
};

fn assert_does_not_open(disk: &SimDisk, what: &str) {
    assert!(
        matches!(open(disk), Err(StoreError::Damaged(_))),
        "{what}: {:?}",
        open(disk).err()
    );
}

fn unexpected(directory: &str, name: &str) -> Problem {
    Problem::UnexpectedName {
        directory: directory.into(),
        name: name.into(),
    }
}

/// What damage of any kind leaves in place of a file.
fn damaged(contents: &[u8]) -> Vec<Vec<u8>> {
    let flipped = |at: usize| {
        let mut contents = contents.to_vec();
        contents[at] ^= 1;
        contents
    };
    vec![
        vec![],
        b"something else".to_vec(),
        contents[..contents.len() / 2].to_vec(),
        contents[..contents.len() - 1].to_vec(),
        [contents, b"x"].concat(),
        flipped(0),
        flipped(contents.len() / 2),
        flipped(contents.len() - 1),
    ]
}

/// What a sudo approval needs: a phone's keys and the host key.
fn assert_sudo_works(store: &Store<SimDisk>, sample: &Sample) {
    assert_eq!(store.host_key().pin(), sample.store.host_key().pin());
    assert!(store.device(&PHONE.id()).is_ok());
    let devices: BTreeSet<_> = store
        .devices()
        .unwrap()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(devices, [PHONE.id(), sample.emergency].into());
}

#[test]
fn a_damaged_item_costs_only_that_item() {
    let sample = Sample::new();
    let [bad, good, _] = sample.items;
    let path = item_path(&bad);
    for contents in damaged(&sample.disk.contents(&path)) {
        let disk = sample.disk.copy();
        disk.put(&path, contents.clone());
        let mut store = open(&disk).unwrap();
        assert_sudo_works(&store, &sample);
        assert_eq!(store.problems().unwrap(), [Problem::UnreadableItem(bad)]);
        assert_eq!(store.items().unwrap().len(), 2);
        let master = PHONE.unlock(&store).unwrap();
        assert!(store.read_secret(&master, &good).is_ok());
        // It is not reported as missing, and nothing replaces it.
        for result in [
            store.read_secret(&master, &bad).map(drop),
            store.replace_secret(&master, &bad, &metadata("x"), b"x"),
            store.update_metadata(&master, &bad, &metadata("x")),
        ] {
            assert!(matches!(result, Err(StoreError::Damaged(_))), "{result:?}");
        }
        // A rotation would lose it, so it is refused until somebody deletes it.
        let result = store.rotate(&master, &keep(sample.emergency, PASSPHRASE));
        assert!(
            matches!(&result, Err(StoreError::RotationBlocked(all)) if *all == [Problem::UnreadableItem(bad)])
        );
        assert_eq!(disk.contents(&path), contents);
        store.delete_item(&bad).unwrap();
        assert_eq!(store.problems().unwrap(), []);
        store
            .rotate(&master, &keep(sample.emergency, PASSPHRASE))
            .unwrap();
    }
}

/// Only M can tell, so it is noticed when it is there.
#[test]
fn a_damaged_secret_with_an_intact_label() {
    let sample = Sample::new();
    let [bad, good, _] = sample.items;
    let disk = sample.disk.copy();
    let file = disk.contents(&item_path(&bad));
    let mut stored: records::StoredItem = records::decode(&file, "").unwrap();
    stored.secret[20] ^= 1;
    disk.put(&item_path(&bad), records::encode(&stored).to_vec());

    let mut store = open(&disk).unwrap();
    assert_eq!(store.items().unwrap().len(), 3);
    let master = PHONE.unlock(&store).unwrap();
    assert!(matches!(
        store.read_secret(&master, &bad),
        Err(StoreError::Damaged(_))
    ));
    assert!(store.read_secret(&master, &good).is_ok());
    let files = disk.all_contents();
    let result = store.rotate(&master, &keep(sample.emergency, PASSPHRASE));
    assert!(
        matches!(&result, Err(StoreError::RotationBlocked(all)) if *all == [Problem::UnreadableSecret(bad)])
    );
    assert_eq!(disk.all_contents(), files);
}

#[test]
fn a_damaged_or_missing_collection_keeps_its_items() {
    let sample = Sample::new();
    let [bad, other] = sample.collections;
    let path = collection_path(&bad);
    let damages = damaged(&sample.disk.contents(&path)).into_iter();
    for contents in damages.map(Some).chain([None]) {
        let disk = sample.disk.copy();
        let problem = match &contents {
            Some(contents) => {
                disk.put(&path, contents.clone());
                Problem::UnreadableCollection(bad)
            }
            None => {
                disk.take(&path);
                Problem::MissingCollection(bad)
            }
        };
        let mut store = open(&disk).unwrap();
        assert_sudo_works(&store, &sample);
        assert_eq!(store.problems().unwrap(), [problem]);
        let ids: Vec<_> = store.collections().unwrap().iter().map(|c| c.id).collect();
        assert_eq!(ids, [other]);

        // Its items can still be found, read and carried over, and say where they belong.
        let master = PHONE.unlock(&store).unwrap();
        let items = store.items().unwrap();
        assert_eq!(items.iter().filter(|i| i.collection == bad).count(), 2);
        for item in &items {
            store.read_secret(&master, &item.id).unwrap();
        }
        let rotated = store.rotate(&master, &keep(sample.emergency, PASSPHRASE));
        assert_eq!(rotated.is_ok(), contents.is_none(), "{rotated:?}");

        // A new label repairs it.
        store
            .update_collection(&bad, &collection("Repaired", &["default"]))
            .unwrap();
        assert_eq!(store.problems().unwrap(), []);
        assert_eq!(store.collections().unwrap().len(), 2);
        // And it can be deleted as a whole.
        disk.put(&path, "damaged");
        store.delete_collection(&bad).unwrap();
        assert_eq!(store.items().unwrap().len(), 1);
        assert_eq!(store.problems().unwrap(), []);
    }
}

#[test]
fn a_damaged_device_costs_only_that_device() {
    let sample = Sample::new();
    let blob = crate::root_core::keys::InnerBlob::from_answer(PHONE.raw_blob(&sample.store));
    let blob = blob.unwrap();
    let path = device_path(&PHONE.id());
    for contents in damaged(&sample.disk.contents(&path)) {
        let disk = sample.disk.copy();
        disk.put(&path, contents.clone());
        let mut store = open(&disk).unwrap();
        assert_eq!(
            store.problems().unwrap(),
            [Problem::UnreadableDevice(PHONE.id())]
        );
        let ids: Vec<_> = store.devices().unwrap().iter().map(|(id, _)| *id).collect();
        assert_eq!(ids, [sample.emergency]);
        // It can approve nothing.
        for result in [
            store.device(&PHONE.id()).map(drop),
            store.open_inner_blob(&PHONE.id(), &blob).map(drop),
        ] {
            assert!(matches!(result, Err(StoreError::Damaged(_))), "{result:?}");
        }
        let master = store
            .open_emergency(&sample.emergency, &passphrase(PASSPHRASE))
            .unwrap();
        assert_eq!(super::support::contents(&store, &master).items.len(), 3);
        assert!(matches!(
            store.rotate(&master, &keep(sample.emergency, PASSPHRASE)),
            Err(StoreError::RotationBlocked(_))
        ));
        assert_eq!(disk.contents(&path), contents);

        // Pairing it again, with the same key or a new one, and removing it, all work. But it does
        // not count as a device that is left.
        assert!(matches!(
            store.revoke_device(&sample.emergency),
            Err(StoreError::LastDevice)
        ));
        store.add_device(&master, PHONE.new_device(), None).unwrap();
        assert!(PHONE.unlock(&store).is_ok());
        disk.put(&path, contents);
        store
            .add_device(&master, OTHER_PHONE.new_device(), Some(&PHONE.id()))
            .unwrap();
        assert_eq!(store.problems().unwrap(), []);
        assert!(OTHER_PHONE.unlock(&store).is_ok());
    }
}

/// Phone approval for sudo must not depend on the secrets at all.
#[test]
fn sudo_works_without_any_secret_or_collection() {
    let sample = Sample::new();
    let paths: Vec<_> = sample
        .items
        .iter()
        .map(item_path)
        .chain(sample.collections.iter().map(collection_path))
        .collect();

    let disk = sample.disk.copy();
    for path in &paths {
        disk.put(path, "damaged");
    }
    let store = open(&disk).unwrap();
    assert_sudo_works(&store, &sample);
    assert_eq!(store.problems().unwrap().len(), 5);
    assert!(store.items().unwrap().is_empty());

    let disk = sample.disk.copy();
    for path in &paths {
        disk.take(path);
    }
    assert_sudo_works(&open(&disk).unwrap(), &sample);

    // Even the folders, and the check value.
    let disk = sample.disk.copy();
    for name in ["items", "collections", "master_check", "master_check_copy"] {
        disk.take(&format!("{STORE}/{name}"));
    }
    let mut store = open(&disk).unwrap();
    assert_sudo_works(&store, &sample);
    assert_eq!(
        store.problems().unwrap(),
        [
            Problem::UnusableCheckValue,
            Problem::UnusableFolder(Kind::Collections),
            Problem::UnusableFolder(Kind::Items),
        ]
    );
    let master = PHONE.unlock(&sample.store).unwrap();
    assert!(store.create_collection(&collection("x", &[])).is_err());
    assert!(store
        .rotate(&master, &keep(sample.emergency, PASSPHRASE))
        .is_err());

    // A disk that reads but cannot confirm anything in them.
    for directory in ["store/items", "store/collections"] {
        let disk = sample.disk.copy();
        disk.fail_syncs_of(Some(directory));
        assert_sudo_works(&open(&disk).unwrap(), &sample);
    }
}

#[test]
fn without_the_host_key_or_the_devices_it_does_not_open() {
    let sample = Sample::new();
    for contents in damaged(&sample.disk.contents(HOST_KEY)) {
        let disk = sample.disk.copy();
        disk.put(HOST_KEY, contents);
        assert_does_not_open(&disk, "host key");
    }
    for path in [HOST_KEY, "store/devices"] {
        let disk = sample.disk.copy();
        disk.take(path);
        assert_does_not_open(&disk, path);
    }

    let other = Sample::new();
    let disk = sample.disk.copy();
    disk.put(SEALED_LOCAL_KEY, other.disk.contents(SEALED_LOCAL_KEY));
    assert_does_not_open(&disk, "local key");
}

/// Every single changed bit, and every other kind of damage, in either copy.
#[test]
fn one_bad_copy_of_the_check_value_is_reported_and_repaired() {
    let sample = Sample::new();
    let good = sample.disk.contents(MASTER_CHECK);
    assert_eq!(sample.disk.contents(MASTER_CHECK_COPY), good);
    let bits = (0..good.len() * 8).map(|bit| {
        let mut contents = good.clone();
        contents[bit / 8] ^= 1 << (bit % 8);
        contents
    });
    let damages: Vec<_> = bits.chain(damaged(&good)).map(Some).chain([None]).collect();
    for path in [MASTER_CHECK, MASTER_CHECK_COPY] {
        for damage in &damages {
            let disk = sample.disk.copy();
            match damage {
                Some(contents) => disk.put(path, contents.clone()),
                None => disk.take(path),
            }
            let store = open(&disk).unwrap();
            assert_eq!(store.problems().unwrap(), [Problem::BadCheckValueCopy]);
            assert!(store.enrol_first_device(OTHER_PHONE.new_device()).is_err());
            let master = PHONE.unlock(&store).unwrap();
            assert_eq!(store.problems().unwrap(), []);
            assert_eq!(disk.all_contents(), sample.disk.all_contents());
            assert!(store.read_secret(&master, &sample.items[0]).is_ok());
        }
        // It does not block a rotation, by somebody who has opened the key already.
        let disk = sample.disk.copy();
        let mut store = open(&disk).unwrap();
        let master = PHONE.unlock(&store).unwrap();
        disk.put(path, "bad");
        store
            .rotate(&master, &keep(sample.emergency, PASSPHRASE))
            .unwrap();
        assert_eq!(store.problems().unwrap(), []);
    }
}

/// One copy comes from before a rotation. Both are intact, so nothing can tell which is current.
#[test]
fn a_restored_copy_of_the_check_value_stops_secrets_and_changes_nothing() {
    let mut sample = Sample::new();
    let old_disk = sample.disk.copy();
    let old_blob = InnerBlob::from_answer(PHONE.raw_blob(&sample.store)).unwrap();
    let old = PHONE.unlock(&sample.store).unwrap();
    let passphrases = keep(sample.emergency, PASSPHRASE);
    sample.store.rotate(&old, &passphrases).unwrap();
    let new = PHONE.unlock(&sample.store).unwrap();
    let id = sample.items[0];

    for (path, other) in [
        (MASTER_CHECK, MASTER_CHECK_COPY),
        (MASTER_CHECK_COPY, MASTER_CHECK),
    ] {
        let disk = sample.disk.copy();
        disk.put(path, old_disk.contents(path));
        let files = disk.all_contents();
        let mut store = open(&disk).unwrap();
        assert_sudo_works(&store, &sample);
        let conflict = CheckConflict([MASTER_CHECK, MASTER_CHECK_COPY].map(|path| {
            let modified = disk.modified(ROOT, path).unwrap();
            CheckCopy {
                path: path.to_owned(),
                modified: Some(modified),
            }
        }));
        let text = conflict.to_string();
        for part in [
            MASTER_CHECK,
            MASTER_CHECK_COPY,
            "1970-01-01T00:0",
            "Move the restored copy out of the store; don't delete it.",
        ] {
            assert!(text.contains(part), "{text}");
        }
        assert_eq!(
            store.problems().unwrap(),
            [Problem::ConflictingCheckValues(conflict.clone())]
        );

        // Neither key is accepted for anything.
        let mut results = vec![
            store.open_inner_blob(&PHONE.id(), &old_blob).map(drop),
            PHONE.unlock(&store).map(drop),
        ];
        for master in [&old, &new] {
            let place = &sample.collections[0];
            results.extend([
                store.read_secret(master, &id).map(drop),
                store.replace_secret(master, &id, &metadata("x"), b"x"),
                store.update_metadata(master, &id, &metadata("x")),
                store
                    .create_item(master, place, &metadata("x"), b"x")
                    .map(drop),
                store
                    .add_device(master, OTHER_PHONE.new_device(), None)
                    .map(drop),
                store.rotate(master, &passphrases),
            ]);
        }
        for result in results {
            assert!(
                matches!(&result, Err(StoreError::ConflictingCheckValues(of)) if *of == conflict),
                "{result:?}"
            );
        }
        assert_eq!(disk.all_contents(), files);

        // The restored copy is moved away, and the next unlock writes it again.
        disk.take(path);
        assert_eq!(store.problems().unwrap(), [Problem::BadCheckValueCopy]);
        assert!(matches!(
            store.open_inner_blob(&PHONE.id(), &old_blob),
            Err(StoreError::OutdatedKey)
        ));
        PHONE.unlock(&store).unwrap();
        assert_eq!(store.problems().unwrap(), []);
        assert_eq!(disk.contents(path), disk.contents(other));
        assert_eq!(disk.all_contents(), sample.disk.all_contents());
    }
}

#[test]
fn without_both_check_values_no_secret_is_released() {
    let sample = Sample::new();
    let changes = damaged(&sample.disk.contents(MASTER_CHECK)).into_iter();
    for change in changes.map(Some).chain([None]) {
        let disk = sample.disk.copy();
        for path in [MASTER_CHECK, MASTER_CHECK_COPY] {
            match &change {
                Some(contents) => disk.put(path, contents.clone()),
                None => disk.take(path),
            }
        }
        let store = open(&disk).unwrap();
        assert_sudo_works(&store, &sample);
        assert!(matches!(PHONE.unlock(&store), Err(StoreError::OutdatedKey)));
        // It must not look like a new store: that would lose every secret.
        let files = disk.all_contents();
        assert!(store.enrol_first_device(OTHER_PHONE.new_device()).is_err());
        assert_eq!(disk.all_contents(), files);
    }

    // Without items either, it still has devices to lose.
    let disk = SimDisk::default();
    let store = create(&disk).unwrap();
    store.enrol_first_device(PHONE.new_device()).unwrap();
    disk.take(MASTER_CHECK);
    disk.take(MASTER_CHECK_COPY);
    let files = disk.all_contents();
    assert!(store.enrol_first_device(OTHER_PHONE.new_device()).is_err());
    assert_eq!(disk.all_contents(), files);

    // One copy is enough to tell, also if nothing else is left.
    let disk = SimDisk::default();
    let store = create(&disk).unwrap();
    let id = store.enrol_first_device(PHONE.new_device()).unwrap();
    disk.take(MASTER_CHECK);
    disk.take(&device_path(&id));
    assert!(matches!(
        store.enrol_first_device(PHONE.new_device()),
        Err(StoreError::AlreadyInitialised)
    ));

    // The same if every device is gone.
    let disk = sample.disk.copy();
    for id in [PHONE.id(), sample.emergency] {
        disk.take(&device_path(&id));
    }
    let store = open(&disk).unwrap();
    assert_eq!(store.problems().unwrap(), [Problem::NoDevice]);
    assert!(matches!(
        store.enrol_first_device(PHONE.new_device()),
        Err(StoreError::AlreadyInitialised)
    ));
    disk.take(MASTER_CHECK);
    disk.take(MASTER_CHECK_COPY);
    assert!(matches!(
        open(&disk).unwrap().enrol_first_device(PHONE.new_device()),
        Err(StoreError::Damaged(_))
    ));
}

#[test]
fn unexpected_files_are_left_alone() {
    let sample = Sample::new();
    let id = sample.items[0].to_string();
    let strays = [
        ("store", "notes"),
        ("store/items", "notes.txt"),
        // Almost our names.
        ("store/items", &id[1..]),
        ("store/items", &id.to_uppercase()),
        ("store/items", &format!("{id}.new.new")),
        ("store/items", &format!("{id}.bak")),
        ("store/collections", "x.new"),
        ("store/devices", &id),
        (".", "store.redb"),
    ];
    for (directory, name) in strays {
        let disk = sample.disk.copy();
        let path = match directory {
            "." => name.to_owned(),
            _ => format!("{directory}/{name}"),
        };
        disk.put(&path, "a stray file");
        let mut store = open(&disk).unwrap();
        assert_eq!(store.problems().unwrap(), [unexpected(directory, name)]);
        assert_eq!(store.items().unwrap().len(), 3);
        assert_sudo_works(&store, &sample);
        let master = PHONE.unlock(&store).unwrap();
        // The folder is replaced as a whole, so nothing in it may be forgotten.
        let result = store.rotate(&master, &keep(sample.emergency, PASSPHRASE));
        assert_eq!(result.is_ok(), directory == ".", "{path}: {result:?}");
        assert_eq!(disk.contents(&path), b"a stray file");
    }

    // One that turned up in a folder that was being deleted is not deleted either.
    let disk = sample.disk.copy();
    disk.create_directory(ROOT, "store.new").unwrap();
    disk.create_directory("store.new", "items").unwrap();
    disk.put("store.new/items/notes", "a stray file");
    disk.put(&format!("store.new/items/{id}"), "an old item");
    open(&disk).unwrap();
    assert_eq!(disk.contents("store.new/items/notes"), b"a stray file");
    assert_eq!(disk.files().len(), sample.disk.files().len() + 1);

    // Nor one in place of that folder.
    let disk = sample.disk.copy();
    disk.put("store.new", "a stray file");
    let mut store = open(&disk).unwrap();
    assert_eq!(store.problems().unwrap(), [unexpected(".", "store.new")]);
    let master = PHONE.unlock(&store).unwrap();
    assert!(store
        .rotate(&master, &keep(sample.emergency, PASSPHRASE))
        .is_err());
    assert_eq!(disk.contents("store.new"), b"a stray file");
}

/// It has the name of an unfinished file, but it is none, and could never be deleted.
#[test]
fn a_directory_in_place_of_an_unfinished_file_blocks_a_rotation() {
    let sample = Sample::new();
    let id = sample.items[0];
    let paths = [
        ("store/items", id.to_string()),
        ("store/collections", id.to_string()),
        ("store/devices", PHONE.id().to_string()),
        ("store", "master_check".to_owned()),
    ];
    for (directory, name) in paths {
        let name = format!("{name}.new");
        let disk = sample.disk.copy();
        let mut store = open(&disk).unwrap();
        let master = PHONE.unlock(&store).unwrap();
        disk.create_directory(directory, &name).unwrap();
        disk.put(&format!("{directory}/{name}/inside"), "something");
        assert_eq!(store.problems().unwrap(), [unexpected(directory, &name)]);
        let files = disk.all_contents();
        let everything_written = disk.everything_written().len();
        let result = store.rotate(&master, &keep(sample.emergency, PASSPHRASE));
        assert!(
            matches!(&result, Err(StoreError::RotationBlocked(all)) if *all == [unexpected(directory, &name)])
        );
        assert_eq!(disk.all_contents(), files);
        assert_eq!(disk.everything_written().len(), everything_written);
        assert!(!disk.exists(ROOT, "store.new").unwrap());
    }

    // What is left of a new folder is deleted as far as possible, and named if anything remains.
    let disk = sample.disk.copy();
    let mut store = open(&disk).unwrap();
    let master = PHONE.unlock(&store).unwrap();
    disk.create_directory(ROOT, "store.new").unwrap();
    disk.create_directory("store.new", "items").unwrap();
    disk.create_directory("store.new", "devices").unwrap();
    disk.create_directory("store.new/items", &format!("{id}.new"))
        .unwrap();
    disk.put(&format!("store.new/devices/{}", PHONE.id()), "old");
    disk.put("store.new/host_key", "old");
    assert_eq!(store.problems().unwrap(), [unexpected(".", "store.new")]);
    let result = store.rotate(&master, &keep(sample.emergency, PASSPHRASE));
    let path = format!("store.new/items/{id}.new");
    assert!(matches!(&result, Err(StoreError::File { path: of, .. }) if *of == path));
    assert_eq!(disk.files().len(), sample.disk.files().len());
}

#[test]
fn unfinished_files_are_removed() {
    let sample = Sample::new();
    let before = sample.disk.all_contents();
    let paths = [
        item_path(&sample.items[0]),
        collection_path(&CollectionId::from_bytes([1; 16])),
        device_path(&PHONE.id()),
    ];
    for path in &paths {
        sample.disk.put(&format!("{path}.new"), "half a fi");
    }
    sample.disk.put("store/master_check.new", "half a fi");
    // Also by the next write, without a restart.
    let master = PHONE.unlock(&sample.store).unwrap();
    let [item, ..] = sample.items;
    let value = sample.store.read_secret(&master, &item).unwrap();
    let store = &sample.store;
    store
        .replace_secret(&master, &item, &metadata("one"), &value)
        .unwrap();
    assert_eq!(sample.disk.files().len(), before.len() + 3);
    open(&sample.disk).unwrap();
    assert!(sample.disk.files().iter().eq(before.keys()));
}

/// Every record is bound to the name of its file, and to the kind of its folder.
#[test]
fn swapped_files_are_noticed() {
    let sample = Sample::new();
    let [one, two, three] = sample.items;
    let [a, b] = sample.collections;
    let (phone, emergency) = (PHONE.id(), sample.emergency);

    // In the same collection, and across two.
    for other in [two, three] {
        let disk = sample.disk.copy();
        disk.swap(&item_path(&one), &item_path(&other));
        let problems = open(&disk).unwrap().problems().unwrap();
        let expected: BTreeSet<ItemId> = [one, other].into();
        let expected: Vec<_> = expected.into_iter().map(Problem::UnreadableItem).collect();
        assert_eq!(problems, expected);
    }

    let disk = sample.disk.copy();
    disk.swap(&collection_path(&a), &collection_path(&b));
    let store = open(&disk).unwrap();
    assert!(store.collections().unwrap().is_empty());
    assert_eq!(store.problems().unwrap().len(), 2);

    let disk = sample.disk.copy();
    disk.swap(&device_path(&phone), &device_path(&emergency));
    let store = open(&disk).unwrap();
    assert!(store.devices().unwrap().is_empty());
    assert!(store.problems().unwrap().contains(&Problem::NoDevice));

    // Between folders, under a name that is right there.
    let disk = sample.disk.copy();
    let as_item = ItemId::from_bytes(*a.as_bytes());
    let as_collection = CollectionId::from_bytes(*one.as_bytes());
    disk.put(&item_path(&as_item), disk.contents(&collection_path(&a)));
    disk.put(
        &collection_path(&as_collection),
        disk.contents(&item_path(&one)),
    );
    let store = open(&disk).unwrap();
    assert_eq!(
        store.problems().unwrap(),
        [
            Problem::UnreadableCollection(as_collection),
            Problem::UnreadableItem(as_item),
        ]
    );

    // From one store to another with the same ids.
    let other = Sample::new();
    let disk = sample.disk.copy();
    disk.put(
        &device_path(&phone),
        other.disk.contents(&device_path(&phone)),
    );
    assert_eq!(
        open(&disk).unwrap().problems().unwrap(),
        [Problem::UnreadableDevice(phone)]
    );
}

/// The parts of one item's file belong together, and to no other item.
#[test]
fn swapped_parts_of_files_are_noticed() {
    let sample = Sample::new();
    let [one, two, _] = sample.items;
    let read = |id| -> records::StoredItem {
        records::decode(&sample.disk.contents(&item_path(id)), "").unwrap()
    };
    let assert_refused = |stored: records::StoredItem, label_opens: bool| {
        let disk = sample.disk.copy();
        disk.put(&item_path(&one), records::encode(&stored).to_vec());
        let store = open(&disk).unwrap();
        let master = PHONE.unlock(&store).unwrap();
        assert_eq!(store.items().unwrap().len(), 2 + usize::from(label_opens));
        assert!(matches!(
            store.read_secret(&master, &one),
            Err(StoreError::Damaged(_))
        ));
        assert!(store.read_secret(&master, &two).is_ok());
    };
    // Another's secret, another's label, and a move to another collection.
    let mut stored = read(&one);
    stored.secret = read(&two).secret;
    assert_refused(stored, true);
    let mut stored = read(&one);
    stored.metadata = read(&two).metadata;
    assert_refused(stored, false);
    let mut stored = read(&one);
    stored.collection = *sample.collections[1].as_bytes();
    assert_refused(stored, false);

    // An earlier label with the present secret.
    let mut old = read(&one);
    let master = PHONE.unlock(&sample.store).unwrap();
    sample
        .store
        .update_metadata(&master, &one, &metadata("new label"))
        .unwrap();
    old.secret = read(&one).secret;
    assert_refused(old, true);
}

/// The user approved what the memory says. If the file says something else by now, its secret is
/// not what they approved.
#[test]
fn a_file_that_changes_behind_the_store_is_refused() {
    let sample = Sample::new();
    let [id, ..] = sample.items;
    let old = sample.disk.contents(&item_path(&id));
    let master = PHONE.unlock(&sample.store).unwrap();
    let store = &sample.store;
    store
        .replace_secret(&master, &id, &metadata("new label"), b"new")
        .unwrap();
    sample.disk.put(&item_path(&id), old);
    assert!(matches!(
        store.read_secret(&master, &id),
        Err(StoreError::Damaged(_))
    ));
    assert!(store
        .update_metadata(&master, &id, &metadata("other"))
        .is_err());
    // It is a complete older item, so after a restart nothing can tell (8).
    let store = open(&sample.disk).unwrap();
    assert_eq!(
        *store.read_secret(&master, &id).unwrap(),
        b"secret value one"
    );
}

/// Its label is under L, which stays, and its secret under the old M. Only reading it tells.
#[test]
fn an_item_from_before_a_rotation_shows_its_label_only() {
    let mut sample = Sample::new();
    let [id, ..] = sample.items;
    let old = sample.disk.contents(&item_path(&id));
    let master = PHONE.unlock(&sample.store).unwrap();
    let passphrases = keep(sample.emergency, PASSPHRASE);
    sample.store.rotate(&master, &passphrases).unwrap();
    sample.disk.put(&item_path(&id), old);

    let mut store = open(&sample.disk).unwrap();
    assert_eq!(store.problems().unwrap(), []);
    assert_eq!(store.items().unwrap().len(), 3);
    let master = PHONE.unlock(&store).unwrap();
    assert!(matches!(
        store.read_secret(&master, &id),
        Err(StoreError::Damaged(_))
    ));
    assert!(matches!(
        store.rotate(&master, &passphrases),
        Err(StoreError::RotationBlocked(all)) if all == [Problem::UnreadableSecret(id)]
    ));
}

/// Two collections with one alias, each correctly encrypted, as after restoring one file.
#[test]
fn an_alias_of_two_collections_belongs_to_one() {
    let sample = Sample::new();
    let keys = host_keys_of(&sample.disk);
    let mut ids = sample.collections;
    ids.sort();
    for id in ids {
        let info = collection("Same", &["default"]);
        let sealed = keys.seal_collection(&id, &records::encode(&info)).unwrap();
        sample.disk.put(&collection_path(&id), sealed);
    }
    let store = open(&sample.disk).unwrap();
    assert_eq!(store.collections().unwrap()[0].id, ids[0]);
    assert_eq!(
        store.problems().unwrap(),
        [Problem::UnreadableCollection(ids[1])]
    );
    store
        .update_collection(&ids[1], &collection("Other", &[]))
        .unwrap();
    assert_eq!(store.problems().unwrap(), []);
}

#[test]
fn names_are_parsed_strictly() {
    use crate::root_core::ids::parse_hex;
    let id = DeviceId::from_bytes([0xa9; 32]);
    assert_eq!(parse_hex(&id.to_string()), Some([0xa9; 32]));
    for name in [
        "", "a", "a9", "A9A9", "a9a9 ", "+9a9", "a9g9", "a9a9a9", "é9a",
    ] {
        assert_eq!(parse_hex::<2>(name), None, "{name}");
    }
}
