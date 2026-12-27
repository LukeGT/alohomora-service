//! A disk that fails without a crash: reads that fail once, a full disk, a read-only file system,
//! and a replacement of a device that cannot be finished.

use super::{
    crash::{for_each_operation, is_allowed, read_all},
    sim_disk::{Crash, Fault},
    support::*,
};
use crate::root_core::{
    keys::InnerBlob,
    store::{Problem, Store},
    StoreError,
};

/// Each single read of a rotation fails once. Whatever it was, nothing is left out of the new
/// folder, and the old one stays if there is no new one.
#[test]
fn a_read_error_in_a_rotation_drops_nothing_and_names_the_file() {
    let sample = Sample::new();
    let before = read_all(&sample.store).0;
    let mut named = 0;
    for after in 0.. {
        let disk = sample.disk.copy();
        let mut store = open(&disk).unwrap();
        let master = PHONE.unlock(&store).unwrap();
        let files = disk.all_contents();
        disk.fail_reads(None, after, 1);
        let result = store.rotate(&master, &keep(sample.emergency, PASSPHRASE));
        if !disk.reads_have_failed() {
            result.unwrap();
            assert!(after > 50, "{after} reads");
            break;
        }
        match result {
            Ok(()) => {}
            Err(error) => {
                assert_eq!(disk.all_contents(), files, "read {after}: {error}");
                match error {
                    StoreError::File { path, .. } => {
                        named += 1;
                        assert!(path.starts_with("store"), "{path}");
                    }
                    StoreError::RotationBlocked(problems) => assert!(!problems.is_empty()),
                    StoreError::Damaged("the new folder") => {}
                    error => panic!("read {after}: {error}"),
                }
            }
        }
        assert_eq!(read_all(&store).0, before, "read {after}");
        assert_eq!(read_all(&open(&disk).unwrap()).0, before, "read {after}");
    }
    assert!(named > 10, "{named} errors with a name");
}

#[test]
fn an_item_that_could_not_be_read_once_comes_back() {
    let sample = Sample::new();
    let [id, ..] = sample.items;
    let path = item_path(&id);
    let master = PHONE.unlock(&sample.store).unwrap();

    // At the start, and after a write.
    let at_start = || {
        let disk = sample.disk.copy();
        disk.fail_reads(Some(&path), 0, 1);
        (open(&disk).unwrap(), disk)
    };
    let after_write = || {
        let disk = sample.disk.copy();
        let store = open(&disk).unwrap();
        disk.fail_reads(Some(&path), 0, 2);
        store
            .replace_secret(&master, &id, &metadata("one"), b"secret value one")
            .unwrap();
        assert_eq!(store.items().unwrap().len(), 2);
        (store, disk)
    };
    for make in [&at_start as &dyn Fn() -> _, &after_write] {
        let (store, disk) = make();
        assert!(disk.reads_have_failed());
        assert_eq!(store.items().unwrap().len(), 3);
        let (store, _) = make();
        assert_eq!(
            *store.read_secret(&master, &id).unwrap(),
            b"secret value one"
        );
        // It is not left behind when its collection goes, or by a rotation.
        let (store, disk) = make();
        store.delete_collection(&sample.collections[0]).unwrap();
        assert!(!disk.files().contains(&path));
        let (mut store, _) = make();
        store
            .rotate(&master, &keep(sample.emergency, PASSPHRASE))
            .unwrap();
        assert_eq!(store.items().unwrap().len(), 3);
    }

    // While it lasts, the error says what is wrong.
    let disk = sample.disk.copy();
    disk.fail_reads(Some(&path), 0, usize::MAX);
    let store = open(&disk).unwrap();
    assert_eq!(store.problems().unwrap(), [Problem::UnreadableItem(id)]);
    let result = store.read_secret(&master, &id);
    assert!(matches!(result, Err(StoreError::File { path: of, .. }) if of == path));

    // Not even a look at the store's directory may stop it from opening.
    let disk = sample.disk.copy();
    disk.fail_reads(Some("."), 0, 1);
    open(&disk).unwrap();
    assert!(disk.reads_have_failed());

    // The same if the names could not be read.
    let disk = sample.disk.copy();
    disk.fail_reads(Some("store/items"), 0, 100);
    let store = open(&disk).unwrap();
    assert!(store.items().unwrap().is_empty());
    disk.fail_reads(None, 0, 0);
    assert_eq!(store.items().unwrap().len(), 3);
}

/// If the good copy cannot be read right now, nobody may be told that their key is outdated.
#[test]
fn a_read_error_is_not_an_outdated_key() {
    let sample = Sample::new();
    sample.disk.put(MASTER_CHECK_COPY, "bad");
    let store = open(&sample.disk).unwrap();
    sample.disk.fail_reads(Some(MASTER_CHECK), 0, 1);
    let result = PHONE.unlock(&store);
    assert!(matches!(result, Err(StoreError::File { path, .. }) if path == MASTER_CHECK));
    assert!(PHONE.unlock(&store).is_ok());
}

#[test]
fn a_full_disk_changes_nothing_or_everything() {
    for_each_operation(|name, sample, operation| {
        let before = read_all(&sample.store);
        for steps in 0.. {
            let disk = sample.disk.copy();
            let mut store = open(&disk).unwrap();
            let master = PHONE.unlock(&store).unwrap();
            disk.fail_after(steps, Fault::Full);
            let result = operation(&mut store, &master);
            let reached = disk.has_crashed();
            let now = read_all(&store);
            if result.is_err() {
                assert!(
                    now == before || is_allowed(name, &before.0, &now.0),
                    "{name}, step {steps}"
                );
                assert!(
                    !disk.files().iter().any(|path| path.contains(".new")),
                    "{name}, step {steps}: {:?}",
                    disk.files()
                );
            }
            // A start works while the disk is full, and finds the same.
            assert_eq!(read_all(&open(&disk.copy()).unwrap()), now);
            assert_eq!(read_all(&open(&disk).unwrap()), now);
            // With space again, the same store goes on.
            disk.repair();
            store.create_collection(&collection("later", &[])).unwrap();
            assert_eq!(store.problems().unwrap(), [], "{name}, step {steps}");
            if !reached {
                result.unwrap();
                break;
            }
        }
    });
}

#[test]
fn a_read_only_file_system_still_serves_everything() {
    for_each_operation(|name, sample, operation| {
        let disk = sample.disk.copy();
        // Things that a start or an unlock would like to repair.
        disk.put(&format!("{}.new", item_path(&sample.items[0])), "half");
        disk.put(MASTER_CHECK_COPY, "bad");
        disk.fail_after(0, Fault::ReadOnly);
        let files = disk.all_contents();
        let before = read_all(&sample.store);

        let mut store = open(&disk).unwrap();
        assert_eq!(read_all(&store), before);
        let master = PHONE.unlock(&store).unwrap();
        let result = operation(&mut store, &master);
        assert!(result.is_err(), "{name}");
        assert!(!matches!(result, Err(StoreError::Unconfirmed(_))), "{name}");
        assert_eq!(read_all(&store), before, "{name}");
        assert_eq!(disk.all_contents(), files, "{name}");
    });
}

/// `PHONE` was replaced by `OTHER_PHONE`, but its file could not be deleted.
fn unfinished_replacement() -> (Sample, InnerBlob) {
    let sample = Sample::new();
    let blob = InnerBlob::from_answer(PHONE.raw_blob(&sample.store)).unwrap();
    let master = PHONE.unlock(&sample.store).unwrap();
    for steps in 0.. {
        let disk = sample.disk.copy();
        let store = open(&disk).unwrap();
        disk.fail_after(steps, Fault::ReadOnly);
        let result = store.add_device(&master, OTHER_PHONE.new_device(), Some(&PHONE.id()));
        if let Err(StoreError::NotReplaced { device, .. }) = result {
            assert_eq!(device, PHONE.id());
            assert!(disk.files().contains(&device_path(&PHONE.id())));
            return (
                Sample {
                    disk,
                    store,
                    ..sample
                },
                blob,
            );
        }
        assert!(disk.has_crashed(), "it never happened");
    }
    unreachable!()
}

fn assert_only_the_new_one_approves(store: &Store<super::sim_disk::SimDisk>, old: &InnerBlob) {
    assert!(OTHER_PHONE.unlock(store).is_ok());
    assert!(matches!(
        store.open_inner_blob(&PHONE.id(), old),
        Err(StoreError::NotFound(_))
    ));
    assert!(store.device(&PHONE.id()).is_err());
    assert!(store
        .devices()
        .unwrap()
        .iter()
        .all(|(id, _)| *id != PHONE.id()));
}

#[test]
fn a_replaced_device_approves_nothing_while_its_file_is_still_there() {
    let (sample, old) = unfinished_replacement();
    let disk = &sample.disk;
    let unfinished = [Problem::UnfinishedReplacement(PHONE.id())];

    // In the running store, and in one that starts while the disk still refuses.
    assert_only_the_new_one_approves(&sample.store, &old);
    assert_eq!(sample.store.problems().unwrap(), unfinished);
    let store = open(disk).unwrap();
    assert_only_the_new_one_approves(&store, &old);
    assert_eq!(store.problems().unwrap(), unfinished);
    // Removing the new one would let the old one approve again.
    assert!(store.revoke_device(&OTHER_PHONE.id()).is_err());
    assert_only_the_new_one_approves(&store, &old);

    // The next start finishes it, after a power cut too.
    for crash in [Crash::Process, Crash::PowerCut] {
        let disk = disk.after(crash);
        let store = open(&disk).unwrap();
        assert_only_the_new_one_approves(&store, &old);
        assert_eq!(store.problems().unwrap(), []);
        assert!(!disk.files().contains(&device_path(&PHONE.id())));
        // The device may come back later, and the next start must not delete it then.
        let master = OTHER_PHONE.unlock(&store).unwrap();
        store.add_device(&master, PHONE.new_device(), None).unwrap();
        assert!(PHONE.unlock(&open(&disk).unwrap()).is_ok());
    }

    // So does the next change of a device, without a start.
    disk.repair();
    sample.store.revoke_device(&OTHER_PHONE.id()).unwrap();
    assert!(!disk.files().contains(&device_path(&PHONE.id())));
    assert_eq!(sample.store.devices().unwrap().len(), 1);
}

/// Whether the unread record names another device is not known, so no other may approve.
#[test]
fn an_unread_new_record_does_not_let_the_old_device_approve() {
    let (sample, old) = unfinished_replacement();
    let new = device_path(&OTHER_PHONE.id());
    let store = open(&sample.disk).unwrap();
    let is_named =
        |error: StoreError| matches!(error, StoreError::File { path, .. } if path == new);
    let unread = || sample.disk.fail_reads(Some(&new), 0, 1);
    for store in [&sample.store, &store] {
        unread();
        assert!(is_named(store.device(&PHONE.id()).err().unwrap()));
        unread();
        let result = store.open_inner_blob(&PHONE.id(), &old);
        assert!(is_named(result.err().unwrap()));
        unread();
        assert!(is_named(store.devices().err().unwrap()));
        // Nor may the new one be removed, or the old one be added again.
        sample.disk.fail_reads(Some(&new), 0, 2);
        let files = sample.disk.all_contents();
        assert!(store.revoke_device(&OTHER_PHONE.id()).is_err());
        assert_eq!(sample.disk.all_contents(), files);
        sample.disk.fail_reads(None, 0, 0);
        assert_only_the_new_one_approves(store, &old);
    }
    sample.disk.repair();
    let master = OTHER_PHONE.unlock(&store).unwrap();
    unread();
    let result = store.add_device(&master, PHONE.new_device(), None);
    assert!(is_named(result.err().unwrap()));
}

/// A sync fails, and Linux makes the file system read-only. What was not synced may be lost.
#[test]
fn a_failed_sync_that_leaves_a_read_only_file_system() {
    for_each_operation(|name, sample, operation| {
        let before = read_all(&sample.store);
        for steps in 0.. {
            let disk = sample.disk.copy();
            let mut store = open(&disk).unwrap();
            let master = PHONE.unlock(&store).unwrap();
            disk.fail_after(steps, Fault::BrokenSync);
            let result = operation(&mut store, &master);
            if !disk.sync_broke() {
                result.unwrap();
                break;
            }
            let files = disk.all_contents();
            match &result {
                Err(StoreError::Unconfirmed(_)) => {
                    assert!(matches!(store.items(), Err(StoreError::Closed)));
                }
                // Without an error, only deleting the old folder after a rotation can fail, or
                // deleting a push address after its device.
                result => {
                    let may_be_quiet = ["rotate", "revoke device"].contains(&name);
                    assert!(result.is_err() || may_be_quiet, "{name}, step {steps}");
                    let now = read_all(&store);
                    assert!(now == before || result.is_ok() || is_allowed(name, &before.0, &now.0));
                    assert_eq!(read_all(&open(&disk.copy()).unwrap()), now);
                }
            }
            // Nothing more is changed, and a start does not trust what may still be lost.
            let _ = store.create_collection(&collection("later", &[]));
            assert_eq!(disk.all_contents(), files, "{name}, step {steps}");
            assert!(open(&disk).is_err());

            for crash in [Crash::Process, Crash::PowerCut, Crash::PartlyWritten(1)] {
                let store = open(&disk.after(crash)).unwrap();
                assert_eq!(store.problems().unwrap(), []);
                let now = read_all(&store);
                let rotated = name == "rotate" && now.0 == before.0;
                let is_done = now != before;
                assert!(is_done || name != "revoke device" || result.is_err());
                assert!(
                    now == before || rotated || is_allowed(name, &before.0, &now.0),
                    "{name}, step {steps}, {crash:?}"
                );
            }
        }
    });
}

/// The disk works again, except that this one file cannot be deleted.
#[test]
fn the_new_device_stays_until_the_old_one_is_gone() {
    let (sample, old) = unfinished_replacement();
    let path = device_path(&PHONE.id());
    sample.disk.repair();
    sample.disk.fail_removal_of(Some(&path));
    let files = sample.disk.all_contents();
    let result = sample.store.revoke_device(&OTHER_PHONE.id());
    assert!(matches!(result, Err(StoreError::File { path: of, .. }) if of == path));
    assert_eq!(sample.disk.all_contents(), files);
    assert_only_the_new_one_approves(&sample.store, &old);
}

/// Paired again before anything else, the replaced device is a new one, and stays.
#[test]
fn a_replaced_device_can_be_added_again_at_once() {
    let (sample, _) = unfinished_replacement();
    sample.disk.repair();
    let master = OTHER_PHONE.unlock(&sample.store).unwrap();
    let store = &sample.store;
    store.add_device(&master, PHONE.new_device(), None).unwrap();
    assert!(PHONE.unlock(store).is_ok());
    assert!(PHONE.unlock(&open(&sample.disk).unwrap()).is_ok());
}

/// A rotation carries over neither the replaced device nor the note about it, also if it is the
/// first thing that happens.
#[test]
fn a_rotation_finishes_a_replacement() {
    let (mut sample, old) = unfinished_replacement();
    sample.disk.repair();
    let master = OTHER_PHONE.unlock(&sample.store).unwrap();
    sample
        .store
        .rotate(&master, &keep(sample.emergency, PASSPHRASE))
        .unwrap();
    assert_only_the_new_one_approves(&sample.store, &old);
    assert_eq!(sample.store.problems().unwrap(), []);
    let master = OTHER_PHONE.unlock(&sample.store).unwrap();
    sample
        .store
        .add_device(&master, PHONE.new_device(), None)
        .unwrap();
    assert!(PHONE.unlock(&open(&sample.disk).unwrap()).is_ok());
}

/// A record that the new passphrase does not open would lock its owner out.
#[test]
fn a_new_folder_is_tried_with_every_passphrase() {
    let sample = Sample::new();
    let files = sample.disk.all_contents();
    let result = sample
        .store
        .try_new_folder(&sample.emergency, PASSPHRASE, "another");
    assert!(matches!(result, Err(StoreError::Refused)));
    assert_eq!(sample.disk.all_contents(), files);
    sample
        .store
        .try_new_folder(&sample.emergency, PASSPHRASE, PASSPHRASE)
        .unwrap();
}
