//! A disk that fails without a crash: reads that fail once, a full disk, a read-only file system,
//! and a replacement of a device that cannot be finished.

use super::{
    crash::{for_each_operation, is_allowed, read_all, CRASHES},
    sim_disk::{Crash, Fault, SimDisk},
    support::*,
};
use crate::root_core::{
    ids::DeviceId,
    keys::InnerBlob,
    store::{Device, Problem, Store},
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

fn assert_only_the_new_one_approves(store: &Store<SimDisk>, old: &InnerBlob) {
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
    let unfinished = [Problem::UnfinishedReplacement {
        new: OTHER_PHONE.id(),
        old: PHONE.id(),
    }];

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

/// Whatever is wrong with the new file, its name says enough.
#[test]
fn an_unreadable_new_record_does_not_let_the_old_device_approve() {
    let (sample, old) = unfinished_replacement();
    sample.disk.repair();
    let new = replacement_path(&OTHER_PHONE.id(), &PHONE.id());
    let old_path = device_path(&PHONE.id());
    assert!(sample.disk.files().contains(&new));
    for is_damaged in [true, false] {
        let disk = sample.disk.copy();
        if is_damaged {
            disk.put(&new, "damaged");
        } else {
            disk.fail_reads(Some(&new), 0, usize::MAX);
        }
        let files = disk.all_contents();
        let store = open(&disk).unwrap();
        let old_is_refused = |store: &Store<_>| {
            let result = store.open_inner_blob(&PHONE.id(), &old);
            assert!(matches!(result, Err(StoreError::NotFound(_))));
            assert!(store.device(&PHONE.id()).is_err());
            // Everybody else goes on.
            let ids: Vec<_> = store.devices().unwrap().iter().map(|(id, _)| *id).collect();
            assert_eq!(ids, [sample.emergency]);
        };
        old_is_refused(&store);
        let problems = store.problems().unwrap();
        assert_eq!(
            problems,
            [
                Problem::UnreadableDevice(OTHER_PHONE.id()),
                Problem::UnfinishedReplacement {
                    new: OTHER_PHONE.id(),
                    old: PHONE.id()
                },
            ]
        );
        // Nothing is deleted by itself, and a rotation waits.
        let master = store
            .open_emergency(&sample.emergency, &passphrase(PASSPHRASE))
            .unwrap();
        let mut store = store;
        let result = store.rotate(&master, &keep(sample.emergency, PASSPHRASE));
        assert!(matches!(result, Err(StoreError::RotationBlocked(_))));
        assert_eq!(disk.all_contents(), files);

        // Each way out, on a disk of its own. The old one never comes back by itself.
        let copy = || {
            let copy = disk.copy();
            if !is_damaged {
                copy.fail_reads(Some(&new), 0, usize::MAX);
            }
            copy
        };
        let on_copy = |act: &dyn Fn(&Store<_>)| {
            let disk = copy();
            let store = open(&disk).unwrap();
            act(&store);
            for store in [store, open(&disk).unwrap()] {
                let result = store.open_inner_blob(&PHONE.id(), &old);
                assert!(result.is_err());
            }
            open(&disk).unwrap()
        };
        let store = on_copy(&|store| store.revoke_device(&OTHER_PHONE.id()).unwrap());
        assert_eq!(store.devices().unwrap().len(), 1);
        on_copy(&|store| store.revoke_device(&PHONE.id()).unwrap());
        let store = on_copy(&|store| {
            let result = store.add_device(&master, OTHER_PHONE.new_device(), Some(&PHONE.id()));
            // One that is only unread may be intact, and is not overwritten.
            assert_eq!(result.is_ok(), is_damaged, "{result:?}");
        });
        assert_eq!(store.device(&OTHER_PHONE.id()).is_ok(), is_damaged);

        // Added again, the old device is a new one, and stays.
        let disk = copy();
        let store = open(&disk).unwrap();
        store.add_device(&master, PHONE.new_device(), None).unwrap();
        for store in [store, open(&disk).unwrap()] {
            assert!(PHONE.unlock(&store).is_ok());
        }
        assert!(!disk.files().contains(&new));
        assert!(disk.files().contains(&old_path));
    }
}

/// One unreadable device file costs only that device, whatever is wrong with it.
#[test]
fn a_device_file_that_the_disk_cannot_read_costs_only_that_device() {
    let sample = Sample::new();
    let master = PHONE.unlock(&sample.store).unwrap();
    let phone = OTHER_PHONE.new_device();
    sample.store.add_device(&master, phone, None).unwrap();
    let bad = device_path(&OTHER_PHONE.id());
    sample.disk.fail_reads(Some(&bad), 0, usize::MAX);
    for store in [&sample.store, &open(&sample.disk).unwrap()] {
        assert_eq!(store.devices().unwrap().len(), 2);
        assert!(PHONE.unlock(store).is_ok());
        assert!(store
            .open_emergency(&sample.emergency, &passphrase(PASSPHRASE))
            .is_ok());
        assert_eq!(
            store.problems().unwrap(),
            [Problem::UnreadableDevice(OTHER_PHONE.id())]
        );
        // Adding it now could overwrite an intact record.
        let result = store.add_device(&master, OTHER_PHONE.new_device(), None);
        assert!(matches!(result, Err(StoreError::File { path, .. }) if path == bad));
    }
    // Neither it nor another one needs to be readable to be removed.
    sample.store.revoke_device(&OTHER_PHONE.id()).unwrap();
    assert_eq!(sample.store.problems().unwrap(), []);
}

/// Renames a file past the store.
fn rename(disk: &SimDisk, from: &str, to: &str) {
    disk.put(to, disk.contents(from));
    disk.take(from);
}

/// Two at once, and a crash at every step of finishing them, by a start and by a rotation.
#[test]
fn unfinished_replacements_survive_a_crash_at_every_step() {
    let sample = Sample::new();
    let master = PHONE.unlock(&sample.store).unwrap();
    let old_blob = InnerBlob::from_answer(PHONE.raw_blob(&sample.store)).unwrap();
    let new_emergency = {
        let device = emergency(PASSPHRASE);
        sample.store.add_device(&master, device, None).unwrap()
    };
    let store = &sample.store;
    store
        .add_device(&master, OTHER_PHONE.new_device(), None)
        .unwrap();
    // As they are after the first write of each.
    for (new, old) in [
        (OTHER_PHONE.id(), PHONE.id()),
        (new_emergency, sample.emergency),
    ] {
        let path = replacement_path(&new, &old);
        rename(&sample.disk, &device_path(&new), &path);
    }

    let check = |store: &Store<SimDisk>, what: &str| {
        let ids: Vec<_> = store.devices().unwrap().iter().map(|(id, _)| *id).collect();
        let mut expected = [OTHER_PHONE.id(), new_emergency];
        expected.sort();
        assert_eq!(ids, expected, "{what}");
        assert!(store.open_inner_blob(&PHONE.id(), &old_blob).is_err());
        assert!(OTHER_PHONE.unlock(store).is_ok(), "{what}");
    };
    check(&sample.store, "before");
    for rotates in [false, true] {
        for steps in 0.. {
            let what = format!("rotates: {rotates}, step {steps}");
            let disk = sample.disk.copy();
            if rotates {
                // Opened while nothing can be changed, so that the rotation has to finish them.
                disk.fail_after(0, Fault::ReadOnly);
            } else {
                disk.crash_after(steps);
            }
            let result = open(&disk).and_then(|mut store| {
                if rotates {
                    disk.repair();
                    disk.crash_after(steps);
                    store.rotate(&master, &keep(new_emergency, PASSPHRASE))?;
                }
                check(&store, &what);
                Ok(())
            });
            for crash in CRASHES {
                let found = disk.after(crash);
                let store = open(&found).unwrap();
                check(&store, &what);
                assert_eq!(store.problems().unwrap(), [], "{what}");
                let [phone, emergency] = [PHONE.id(), sample.emergency].map(|id| device_path(&id));
                assert!(!found.files().contains(&phone));
                assert!(!found.files().contains(&emergency));
            }
            if !disk.has_crashed() {
                result.unwrap();
                break;
            }
        }
    }
}

/// Somebody who can make such a name can delete files as well. The name does less: it is reported,
/// nothing is deleted, and it can be undone.
#[test]
fn stray_replacement_names_delete_nothing() {
    let sample = Sample::new();
    let nobody = DeviceId::from_bytes([0xab; 32]);
    let (phone, emergency) = (PHONE.id(), sample.emergency);
    let record_of_phone = sample.disk.contents(&device_path(&phone));
    // Junk from nobody, and a copy of a real record beside the original.
    for (new, contents) in [(nobody, b"junk".to_vec()), (phone, record_of_phone)] {
        let path = replacement_path(&new, &emergency);
        let disk = sample.disk.copy();
        disk.put(&path, contents);
        let files = disk.all_contents();
        let mut store = open(&disk).unwrap();
        assert!(store.device(&emergency).is_err());
        let master = PHONE.unlock(&store).unwrap();
        let unfinished = Problem::UnfinishedReplacement {
            new,
            old: emergency,
        };
        assert!(store.problems().unwrap().contains(&unfinished));
        assert!(matches!(
            store.rotate(&master, &[].into()),
            Err(StoreError::RotationBlocked(_))
        ));
        assert_eq!(disk.all_contents(), files);
        // Moved away, it leaves no trace.
        disk.take(&path);
        assert!(store.device(&emergency).is_ok());
        assert_eq!(store.problems().unwrap(), []);
    }

    // Two that name each other, and a chain: nobody comes back, and nothing is deleted.
    let disk = sample.disk.copy();
    let paths = [(phone, emergency), (emergency, phone)].map(|(a, b)| replacement_path(&a, &b));
    rename(&disk, &device_path(&phone), &paths[0]);
    rename(&disk, &device_path(&emergency), &paths[1]);
    let files = disk.all_contents();
    let store = open(&disk).unwrap();
    assert!(store.devices().unwrap().is_empty());
    assert_eq!(disk.all_contents(), files);

    // Not quite our names say nothing.
    for name in [
        format!("{phone}.replaces.{phone}"),
        format!("{phone}.replaces."),
        format!(".replaces.{phone}"),
        format!("{phone}.replaces.{emergency}.replaces.{emergency}"),
        format!("{nobody}.REPLACES.{phone}"),
        format!("{}.replaces.{phone}", nobody.to_string().to_uppercase()),
    ] {
        let disk = sample.disk.copy();
        disk.put(&format!("store/devices/{name}"), "stray");
        let store = open(&disk).unwrap();
        assert_eq!(store.devices().unwrap().len(), 2, "{name}");
        let stray = Problem::UnexpectedName {
            directory: "store/devices".into(),
            name,
        };
        assert_eq!(store.problems().unwrap(), [stray]);
    }
    // An item can have no such name.
    let path = replacement_path(&nobody, &phone).replace("devices", "items");
    sample.disk.put(&path, "stray");
    assert_eq!(sample.store.problems().unwrap().len(), 1);
}

/// The first of a chain is finished before the second, so that no middle one comes back.
#[test]
fn a_chain_of_replacements_is_finished_in_order() {
    let sample = Sample::new();
    let master = PHONE.unlock(&sample.store).unwrap();
    let phone = OTHER_PHONE.new_device();
    sample.store.add_device(&master, phone, None).unwrap();
    let (first, second, third) = (sample.emergency, PHONE.id(), OTHER_PHONE.id());
    for (new, old) in [(second, first), (third, second)] {
        rename(
            &sample.disk,
            &device_path(&new),
            &replacement_path(&new, &old),
        );
    }
    let store = open(&sample.disk).unwrap();
    let devices = store.devices().unwrap();
    assert!(matches!(&devices[..], [(id, Device::Phone { .. })] if *id == third));
    assert_eq!(store.problems().unwrap(), []);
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

/// A rotation does not carry over the replaced device, also if it is the first thing that happens.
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
