//! Where a phone gets its push messages. It is written whenever the phone says something new, so
//! nothing that goes wrong with it may touch the device itself.

use super::{sim_disk::Crash, support::*};
use crate::{
    boundary::FirebaseId,
    root_core::{ids::DeviceId, StoreError},
};

fn another() -> FirebaseId {
    "dAnotherInstallation-_".to_owned().try_into().unwrap()
}

fn addresses(files: &[String]) -> usize {
    let inside = files.iter();
    inside
        .filter(|path| path.contains("push_addresses/"))
        .count()
}

#[test]
fn it_is_kept_apart_from_the_device() {
    let mut sample = Sample::new();
    let id = PHONE.id();
    let before = sample.disk.all_contents();
    sample.store.set_push_address(&id, &another()).unwrap();
    let after = sample.disk.all_contents();
    let changed: Vec<_> = after
        .iter()
        .filter(|(path, contents)| before.get(*path) != Some(contents))
        .map(|(path, _)| path.as_str())
        .collect();
    assert_eq!(changed, [push_address_path(&id)]);
    // The same again writes nothing.
    sample.store.set_push_address(&id, &another()).unwrap();
    assert_eq!(sample.disk.all_contents(), after);

    let master = PHONE.unlock(&sample.store).unwrap();
    sample
        .store
        .rotate(&master, &keep(sample.emergency, PASSPHRASE))
        .unwrap();
    for store in [&sample.store, &open(&sample.disk.copy()).unwrap()] {
        assert_eq!(store.push_address(&id).unwrap(), another());
        assert_eq!(store.problems().unwrap(), []);
    }
}

#[test]
fn it_goes_with_the_device_and_never_brings_it_back() {
    let revoked = Sample::new();
    revoked.store.revoke_device(&PHONE.id()).unwrap();
    let replaced = Sample::new();
    let master = PHONE.unlock(&replaced.store).unwrap();
    replaced
        .store
        .add_device(&master, OTHER_PHONE.new_device(), Some(&PHONE.id()))
        .unwrap();
    for sample in [revoked, replaced] {
        let files = sample.disk.files();
        assert_eq!(addresses(&files), 0);
        // Its connection may still be there, and say something.
        let result = sample.store.set_push_address(&PHONE.id(), &another());
        assert!(matches!(result, Err(StoreError::NotFound(_))));
        assert_eq!(sample.disk.files(), files);
        assert!(sample.store.device(&PHONE.id()).is_err());
        let result = sample.store.push_address(&PHONE.id());
        assert!(matches!(result, Err(StoreError::NotFound(_))));
    }
    // Nor does one appear for what is no phone, or was never there.
    let sample = Sample::new();
    for id in [sample.emergency, DeviceId::from_bytes([9; 32])] {
        assert!(sample.store.set_push_address(&id, &another()).is_err());
        assert_eq!(addresses(&sample.disk.files()), 1);
    }
}

/// One that was replaced, but whose file is still there, is gone as well.
#[test]
fn a_replaced_device_gets_none_even_if_its_file_is_left() {
    let sample = Sample::new();
    let master = PHONE.unlock(&sample.store).unwrap();
    sample.disk.fail_removal_of(Some(&device_path(&PHONE.id())));
    let result = sample
        .store
        .add_device(&master, OTHER_PHONE.new_device(), Some(&PHONE.id()));
    assert!(matches!(result, Err(StoreError::NotReplaced { .. })));
    let before = sample.disk.all_contents();
    let result = sample.store.set_push_address(&PHONE.id(), &another());
    assert!(matches!(result, Err(StoreError::NotFound(_))));
    assert_eq!(sample.disk.all_contents(), before);

    // The new one has its own, although its file does not have its plain name yet.
    let id = OTHER_PHONE.id();
    sample.store.set_push_address(&id, &another()).unwrap();
    let store = open(&sample.disk).unwrap();
    assert!(!sample.disk.files().contains(&device_path(&id)));
    assert_eq!(store.push_address(&id).unwrap(), another());
    sample.disk.fail_removal_of(None);
    for disk in [&sample.disk, &sample.disk.copy()] {
        let store = open(disk).unwrap();
        assert!(disk.files().contains(&device_path(&id)));
        assert_eq!(store.push_address(&id).unwrap(), another());
        assert_eq!(addresses(&disk.files()), 1);
    }
}

#[test]
fn without_it_everything_else_works_until_the_phone_says_it_again() {
    let sample = Sample::new();
    let id = PHONE.id();
    let path = push_address_path(&id);
    let good = sample.disk.contents(&path);
    let mut flipped = good.clone();
    flipped[20] ^= 1;
    // One that belongs to another device is no use either.
    let keys = host_keys_of(&sample.disk);
    let text = br#"{"firebase_id":"cExampleInstallation01"}"#;
    let of_another = keys.seal_push_address(&sample.emergency, text).unwrap();
    // The relay would close the host's connection over this.
    let not_an_id = keys
        .seal_push_address(&id, br#"{"firebase_id":"x"}"#)
        .unwrap();
    let damaged = [vec![], good[..5].to_vec(), flipped, of_another, not_an_id];
    for contents in damaged.into_iter().map(Some).chain([None]) {
        let disk = sample.disk.copy();
        match contents {
            Some(contents) => disk.put(&path, contents),
            None => disk.take(&path),
        }
        let mut store = open(&disk).unwrap();
        assert!(store.push_address(&id).is_err());
        assert_eq!(store.problems().unwrap(), []);
        let master = PHONE.unlock(&store).unwrap();
        store
            .rotate(&master, &keep(sample.emergency, PASSPHRASE))
            .unwrap();
        assert!(store.push_address(&id).is_err());
        store.set_push_address(&id, &another()).unwrap();
        assert_eq!(store.push_address(&id).unwrap(), another());
    }
}

#[test]
fn a_crash_leaves_the_old_or_the_new_one_and_the_device_as_it_was() {
    let sample = Sample::new();
    let id = PHONE.id();
    let device = sample.disk.contents(&device_path(&id));
    let crashes = [Crash::Process, Crash::PowerCut].into_iter();
    let crashes: Vec<_> = crashes.chain((1..=6).map(Crash::PartlyWritten)).collect();
    for steps in 0.. {
        let disk = sample.disk.copy();
        let store = open(&disk).unwrap();
        disk.crash_after(steps);
        let result = store.set_push_address(&id, &another());
        for crash in &crashes {
            let found = disk.after(*crash);
            assert_eq!(found.contents(&device_path(&id)), device);
            let address = open(&found).unwrap().push_address(&id).unwrap();
            assert!(address == another() || result.is_err() && address == PHONE.firebase_id);
        }
        if !disk.has_crashed() {
            assert!(steps >= 3);
            break;
        }
    }

    // Removing the device leaves no address behind for good, wherever it stops.
    for steps in 0.. {
        let disk = sample.disk.copy();
        let store = open(&disk).unwrap();
        disk.crash_after(steps);
        let _ = store.revoke_device(&id);
        for crash in &crashes {
            let found = disk.after(*crash);
            let store = open(&found).unwrap();
            assert_eq!(
                addresses(&found.files()),
                usize::from(store.device(&id).is_ok()),
                "{steps}"
            );
        }
        if !disk.has_crashed() {
            return;
        }
    }
}
