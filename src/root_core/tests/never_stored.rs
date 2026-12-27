//! The invariant of 5.3: the opened inner blob, and the master key, never reach the disk.

use std::collections::BTreeSet;

use base64::{engine::general_purpose::STANDARD, Engine};
use redb4::{ReadableDatabase, ReadableTable, TableDefinition};

use super::{sim_disk::SimDisk, support::*, tampering};
use crate::root_core::{
    crypto::{self, label},
    disk::Disk,
    ids::DeviceId,
    store::{
        open_database,
        tables::{COLLECTIONS, DEVICES, ITEMS, SECRETS, SINGLE},
        Store, STORE,
    },
};

/// The forms in which bytes could turn up: raw, in hexadecimal, and in base64 at each of the three
/// positions that they can have in a longer text.
pub fn forms(secret: &[u8]) -> Vec<Vec<u8>> {
    let base64 = (0..3).map(|shift| {
        let text = STANDARD.encode([&vec![0; shift][..], secret].concat());
        // Leave out the characters that also depend on what is before or after.
        text.as_bytes()[(shift * 8).div_ceil(6)..(shift + secret.len()) * 8 / 6].to_vec()
    });
    [
        secret.to_vec(),
        hex::encode(secret).into_bytes(),
        hex::encode_upper(secret).into_bytes(),
    ]
    .into_iter()
    .chain(base64)
    .collect()
}

pub fn contains(data: &[u8], wanted: &[u8]) -> bool {
    data.windows(wanted.len()).any(|window| window == wanted)
}

fn assert_never_written(disk: &SimDisk, secrets: &BTreeSet<Vec<u8>>) {
    let written = disk.everything_written();
    assert!(!written.is_empty());
    for form in secrets.iter().flat_map(|secret| forms(secret)) {
        assert!(!written.iter().any(|data| contains(data, &form)));
    }
}

/// The master key and the phone's inner blob, as they are now.
fn collect(store: &Store<SimDisk>, phone: &TestPhone, secrets: &mut BTreeSet<Vec<u8>>) {
    secrets.insert(phone.raw_blob(store).to_vec());
    let master = phone.unlock(store).unwrap();
    secrets.insert(master.expose(<[u8]>::to_vec));
}

#[test]
fn the_search_finds_every_form() {
    let secret = [0xfb; 32];
    for shift in 0..3 {
        let text = STANDARD.encode([&vec![9; shift][..], &secret, &[1, 2, 3]].concat());
        assert!(forms(&secret)
            .iter()
            .any(|form| contains(text.as_bytes(), form)));
    }
}

#[test]
fn neither_key_nor_blob_is_ever_written() {
    let mut sample = Sample::new();
    let mut secrets = BTreeSet::new();
    collect(&sample.store, &PHONE, &mut secrets);
    let store = &mut sample.store;
    let master = PHONE.unlock(store).unwrap();
    let [item, ..] = sample.items;
    store
        .replace_secret(&master, &item, &metadata("x"), b"a new secret value")
        .unwrap();
    store
        .update_metadata(&master, &item, &metadata("y"))
        .unwrap();
    store
        .rotate(&master, &keep(sample.emergency, PASSPHRASE))
        .unwrap();
    collect(store, &PHONE, &mut secrets);
    let master = PHONE.unlock(store).unwrap();
    store
        .add_device(&master, OTHER_PHONE.new_device(), Some(&PHONE.id()))
        .unwrap();
    collect(store, &OTHER_PHONE, &mut secrets);
    store.add_device(&master, PHONE.new_device(), None).unwrap();
    collect(store, &PHONE, &mut secrets);
    store.revoke_device(&OTHER_PHONE.id()).unwrap();
    let master = PHONE.unlock(store).unwrap();
    store
        .rotate(&master, &keep(sample.emergency, PASSPHRASE))
        .unwrap();
    collect(store, &PHONE, &mut secrets);
    drop(sample.store);
    collect(&open(&sample.disk).unwrap(), &PHONE, &mut secrets);
    // Three master keys, and a blob for each time that one was wrapped for a phone.
    assert_eq!(secrets.len(), 3 + 5);

    for text in [PASSPHRASE, "secret value one", "a new secret value"] {
        secrets.insert(text.into());
    }
    assert_never_written(&sample.disk, &secrets);
}

#[test]
fn a_rotation_that_crashes_writes_neither() {
    let sample = Sample::new();
    for steps in 0.. {
        let disk = sample.disk.copy();
        let mut store = open(&disk).unwrap();
        let mut secrets = BTreeSet::new();
        collect(&store, &PHONE, &mut secrets);
        let master = PHONE.unlock(&store).unwrap();
        disk.crash_after(steps);
        let _ = store.rotate(&master, &keep(sample.emergency, PASSPHRASE));
        drop(store);
        collect(&open(&disk.copy()).unwrap(), &PHONE, &mut secrets);
        assert_never_written(&disk, &secrets);
        if !disk.has_crashed() {
            break;
        }
    }
}

/// Every key that can be made from L alone.
const KEYS_FROM_LOCAL: [&str; 4] = [
    label::HOST_KEY,
    label::MASTER_WRAP_KEY,
    label::METADATA_KEY,
    label::DEVICE_RECORD_KEY,
];

/// Plays someone who has the whole store and L, but no phone and no passphrase: opens all that L
/// opens, and tries every key from L on every 60 bytes in it, for every device. Returns the keys
/// that come out.
fn attack(disk: &SimDisk, single: TableDefinition<&str, &[u8]>) -> Vec<Vec<u8>> {
    let store = open(&disk.copy()).unwrap();
    let host = *store.host_key().pin();
    let local_key = TestSealer
        .unseal(&disk.contents(crate::root_core::store::SEALED_LOCAL_KEY))
        .unwrap();
    let keys =
        KEYS_FROM_LOCAL.map(|info| local_key.expose(|key| crypto::derive(key, info)).unwrap());

    let db = open_database(disk.copy().open(STORE).unwrap()).unwrap();
    let tx = db.begin_read().unwrap();
    let mut found: Vec<Vec<u8>> = vec![];
    let mut devices: Vec<DeviceId> = vec![];
    for row in tx.open_table(DEVICES).unwrap().iter().unwrap() {
        let (id, record) = row.unwrap();
        let id = DeviceId::from_bytes(*id.value());
        let aad = [label::DEVICE_RECORD.as_bytes(), id.as_bytes()];
        let opened = keys[3].open(record.value(), &aad).unwrap();
        // The binary fields are base64 inside the text.
        let fields = opened.split(|byte| *byte == b'"');
        found.extend(fields.filter_map(|field| STANDARD.decode(field).ok()));
        found.push(opened.to_vec());
        found.push(record.value().to_vec());
        devices.push(id);
    }
    for table in [COLLECTIONS, SECRETS] {
        for row in tx.open_table(table).unwrap().iter().unwrap() {
            found.push(row.unwrap().1.value().to_vec());
        }
    }
    for row in tx.open_table(ITEMS).unwrap().iter().unwrap() {
        found.push(row.unwrap().1.value().1.to_vec());
    }
    for table in [SINGLE, single] {
        if let Ok(table) = tx.open_table(table) {
            for row in table.iter().unwrap() {
                found.push(row.unwrap().1.value().to_vec());
            }
        }
    }

    let mut results = vec![];
    for window in found.iter().flat_map(|bytes| bytes.windows(60)) {
        for key in &keys {
            for device in &devices {
                let aad = [
                    label::MASTER_WRAP.as_bytes(),
                    host.as_bytes(),
                    device.as_bytes(),
                ];
                results.extend(key.open(window, &aad).map(|key| key.to_vec()));
            }
            results.extend(key.open(window, &[]).map(|key| key.to_vec()));
        }
    }
    results
}

use crate::root_core::keys::LocalKeySealer;

/// Where the test puts a blob that must not be there.
const MISTAKE: TableDefinition<&str, &[u8]> = TableDefinition::new("mistake");

#[test]
fn the_store_and_the_local_key_do_not_give_the_master_key() {
    let sample = Sample::new();
    assert!(attack(&sample.disk, MISTAKE).is_empty());

    // The same attack works on a store that keeps the inner blob, so it would notice one.
    let blob = PHONE.raw_blob(&sample.store);
    let master = PHONE.unlock(&sample.store).unwrap();
    drop(sample.store);
    tampering::edit(&sample.disk, |tx| {
        let mut table = tx.open_table(MISTAKE).unwrap();
        table.insert("blob", blob.as_slice()).unwrap();
    });
    let found = attack(&sample.disk, MISTAKE);
    assert_eq!(found, [master.expose(<[u8]>::to_vec)]);
    let mut secrets = BTreeSet::new();
    secrets.insert(blob.to_vec());
    let written = sample.disk.everything_written();
    assert!(written.iter().any(|data| contains(data, &blob)));
}
