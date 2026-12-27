//! What someone who can write to the disk, but has no key, can do.

use redb4::{ReadableDatabase, ReadableTable, WriteTransaction};

use super::{sim_disk::SimDisk, support::*};
use crate::root_core::{
    disk::Disk,
    store::{
        open_database, records,
        tables::{
            self, RecordTable, COLLECTIONS, DEVICES, HOST_KEY, ITEMS, MASTER_CHECK, SECRETS, SINGLE,
        },
        STORE,
    },
    StoreError,
};

/// Changes the database directly, past the store.
pub fn edit(disk: &SimDisk, change: impl FnOnce(&WriteTransaction)) {
    let db = open_database(disk.open(STORE).unwrap()).unwrap();
    tables::write(&db, |tx| {
        change(tx);
        Ok(())
    })
    .unwrap();
}

pub fn read_raw<const N: usize>(disk: &SimDisk, table: RecordTable<N>, id: &[u8; N]) -> Vec<u8> {
    let db = open_database(disk.copy().open(STORE).unwrap()).unwrap();
    let tx = db.begin_read().unwrap();
    let record = tx.open_table(table).unwrap().get(id).unwrap().unwrap();
    record.value().to_vec()
}

fn assert_does_not_open(disk: &SimDisk, what: &str) {
    assert!(
        matches!(open(disk), Err(StoreError::Damaged(_))),
        "{what}: {:?}",
        open(disk).err()
    );
}

/// Exchanges two records of a table.
fn swap<const N: usize>(disk: &SimDisk, table: RecordTable<N>, a: &[u8; N], b: &[u8; N]) {
    let (of_a, of_b) = (read_raw(disk, table, a), read_raw(disk, table, b));
    edit(disk, |tx| {
        let mut table = tx.open_table(table).unwrap();
        table.insert(a, of_b.as_slice()).unwrap();
        table.insert(b, of_a.as_slice()).unwrap();
    });
}

fn remove<const N: usize>(disk: &SimDisk, table: RecordTable<N>, id: &[u8; N]) {
    edit(disk, |tx| {
        tx.open_table(table).unwrap().remove(id).unwrap();
    });
}

#[test]
fn a_changed_record_is_noticed() {
    let sample = Sample::new();
    let flip = |bytes: &[u8]| {
        let mut bytes = bytes.to_vec();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        bytes
    };

    let changed = sample.disk.copy();
    let id = sample.collections[0].as_bytes();
    let record = flip(&read_raw(&changed, COLLECTIONS, id));
    edit(&changed, |tx| {
        let mut table = tx.open_table(COLLECTIONS).unwrap();
        table.insert(id, record.as_slice()).unwrap();
    });
    assert_does_not_open(&changed, "collection");

    let changed = sample.disk.copy();
    let id = PHONE.id();
    let record = flip(&read_raw(&changed, DEVICES, id.as_bytes()));
    edit(&changed, |tx| {
        let mut table = tx.open_table(DEVICES).unwrap();
        table.insert(id.as_bytes(), record.as_slice()).unwrap();
    });
    assert_does_not_open(&changed, "device");

    // An item's metadata, and its move to another collection.
    let id = sample.items[0].as_bytes();
    for move_it in [false, true] {
        let changed = sample.disk.copy();
        edit(&changed, |tx| {
            let mut table = tx.open_table(ITEMS).unwrap();
            let (collection, record) = {
                let stored = table.get(id).unwrap().unwrap();
                let (collection, record) = stored.value();
                (*collection, record.to_vec())
            };
            let (collection, record) = if move_it {
                (*sample.collections[1].as_bytes(), record)
            } else {
                (collection, flip(&record))
            };
            table.insert(id, (&collection, record.as_slice())).unwrap();
        });
        assert_does_not_open(&changed, "item");
    }

    // Only M opens these two, so they are noticed when it is there.
    let changed = sample.disk.copy();
    let record = flip(&read_raw(&changed, SECRETS, id));
    edit(&changed, |tx| {
        let mut table = tx.open_table(SECRETS).unwrap();
        table.insert(id, record.as_slice()).unwrap();
    });
    let store = open(&changed).unwrap();
    let master = PHONE.unlock(&store).unwrap();
    assert!(matches!(
        store.read_secret(&master, &sample.items[0]),
        Err(StoreError::Damaged(_))
    ));
    assert!(store.read_secret(&master, &sample.items[1]).is_ok());

    for name in [HOST_KEY, MASTER_CHECK] {
        let changed = sample.disk.copy();
        edit(&changed, |tx| {
            let mut table = tx.open_table(SINGLE).unwrap();
            let record = flip(table.get(name).unwrap().unwrap().value());
            table.insert(name, record.as_slice()).unwrap();
        });
        if name == HOST_KEY {
            assert_does_not_open(&changed, name);
        } else {
            let store = open(&changed).unwrap();
            assert!(matches!(PHONE.unlock(&store), Err(StoreError::OutdatedKey)));
        }
    }
}

#[test]
fn swapped_records_are_noticed() {
    let sample = Sample::new();
    let [one, two, three] = sample.items.map(|id| *id.as_bytes());

    // In the same collection, and across two.
    for other in [two, three] {
        let swapped = sample.disk.copy();
        swap(&swapped, SECRETS, &one, &other);
        let store = open(&swapped).unwrap();
        let master = PHONE.unlock(&store).unwrap();
        assert!(matches!(
            store.read_secret(&master, &sample.items[0]),
            Err(StoreError::Damaged(_))
        ));

        let swapped = sample.disk.copy();
        edit(&swapped, |tx| {
            let mut table = tx.open_table(ITEMS).unwrap();
            let mut read = |id: &[u8; 16]| {
                let stored = table.remove(id).unwrap().unwrap();
                let (collection, record) = stored.value();
                (*collection, record.to_vec())
            };
            let (of_one, of_other) = (read(&one), read(&other));
            table
                .insert(&one, (&of_other.0, of_other.1.as_slice()))
                .unwrap();
            table
                .insert(&other, (&of_one.0, of_one.1.as_slice()))
                .unwrap();
        });
        assert_does_not_open(&swapped, "items");
    }

    let swapped = sample.disk.copy();
    let [a, b] = sample.collections.map(|id| *id.as_bytes());
    swap(&swapped, COLLECTIONS, &a, &b);
    assert_does_not_open(&swapped, "collections");

    let swapped = sample.disk.copy();
    let (phone, emergency) = (PHONE.id(), sample.emergency);
    swap(&swapped, DEVICES, phone.as_bytes(), emergency.as_bytes());
    assert_does_not_open(&swapped, "devices");
}

#[test]
fn an_old_label_put_back_makes_the_secret_unreadable() {
    let sample = Sample::new();
    let old = sample.disk.copy();
    let master = PHONE.unlock(&sample.store).unwrap();
    let [id, ..] = sample.items;
    sample
        .store
        .update_metadata(&master, &id, &metadata("new label"))
        .unwrap();
    drop(sample.store);

    let mixed = sample.disk.copy();
    let db = open_database(old.open(STORE).unwrap()).unwrap();
    let old_items = db.begin_read().unwrap().open_table(ITEMS).unwrap();
    edit(&mixed, |tx| {
        let stored = old_items.get(id.as_bytes()).unwrap().unwrap();
        let mut table = tx.open_table(ITEMS).unwrap();
        table.insert(id.as_bytes(), stored.value()).unwrap();
    });
    let store = open(&mixed).unwrap();
    let master = PHONE.unlock(&store).unwrap();
    assert!(matches!(
        store.read_secret(&master, &id),
        Err(StoreError::Damaged(_))
    ));
}

#[test]
fn a_missing_record_is_noticed() {
    let sample = Sample::new();
    let item = *sample.items[0].as_bytes();
    let disk = sample.disk.copy();
    remove(&disk, SECRETS, &item);
    assert_does_not_open(&disk, "secret");

    let disk = sample.disk.copy();
    edit(&disk, |tx| {
        tx.open_table(ITEMS).unwrap().remove(&item).unwrap();
    });
    assert_does_not_open(&disk, "item");

    let disk = sample.disk.copy();
    remove(&disk, COLLECTIONS, sample.collections[0].as_bytes());
    assert_does_not_open(&disk, "collection");

    let disk = sample.disk.copy();
    remove(&disk, DEVICES, PHONE.id().as_bytes());
    remove(&disk, DEVICES, sample.emergency.as_bytes());
    assert_does_not_open(&disk, "devices");

    for name in [HOST_KEY, MASTER_CHECK] {
        let disk = sample.disk.copy();
        edit(&disk, |tx| {
            tx.open_table(SINGLE).unwrap().remove(name).unwrap();
        });
        assert_does_not_open(&disk, name);
    }
}

#[test]
fn another_local_key_opens_nothing() {
    let sample = Sample::new();
    let other = Sample::new();
    drop((sample.store, other.store));
    sample.disk.replace(
        crate::root_core::store::SEALED_LOCAL_KEY,
        other
            .disk
            .contents(crate::root_core::store::SEALED_LOCAL_KEY),
    );
    assert_does_not_open(&sample.disk, "local key");
}

/// Damage anywhere in the file is an error or has no effect. It never gives other contents.
#[test]
fn a_damaged_file_never_gives_other_contents() {
    let sample = Sample::new();
    let before = contents(&sample.store, &PHONE.unlock(&sample.store).unwrap());
    drop(sample.store);
    let file = sample.disk.contents(STORE);
    let is_noticed = |file: Vec<u8>| {
        let disk = sample.disk.copy();
        disk.replace(STORE, file);
        let Ok(store) = open(&disk) else { return true };
        let Ok(master) = PHONE.unlock(&store) else {
            return true;
        };
        assert_eq!(contents(&store, &master), before);
        false
    };

    for file in [
        &[][..],
        b"not a database",
        &file[..file.len() / 2],
        &file[..4096],
    ] {
        assert!(is_noticed(file.to_vec()));
    }
    // Every bit of the header, and several bytes of each page after it that is in use: records,
    // trees and lists of free pages.
    let header = (0..512 * 8).map(|bit| (bit / 8, 1 << (bit % 8)));
    let used = (512..file.len()).filter(|at| file[*at] != 0).step_by(97);
    let noticed = header
        .chain(used.map(|at| (at, 0x10)))
        .filter(|(at, change)| {
            let mut file = file.clone();
            file[*at] ^= change;
            is_noticed(file)
        })
        .count();
    assert!(noticed > 100, "only {noticed} were noticed");
}

/// Two collections with one alias, each correctly encrypted.
#[test]
fn an_alias_of_two_collections_is_noticed() {
    let sample = Sample::new();
    drop(sample.store);
    let keys = host_keys_of(&sample.disk);
    let id = sample.collections[1];
    let info = collection("Other", &["default"]);
    let sealed = keys.seal_collection(&id, &records::encode(&info)).unwrap();
    edit(&sample.disk, |tx| {
        let mut table = tx.open_table(COLLECTIONS).unwrap();
        table.insert(id.as_bytes(), sealed.as_slice()).unwrap();
    });
    assert_does_not_open(&sample.disk, "alias");
}
