//! The invariant of 5.3: the opened inner blob, and the master key, never reach the disk or logs.

use std::{
    collections::BTreeSet,
    sync::{Mutex, Once},
};

use base64::{engine::general_purpose::STANDARD, Engine};
use log::{LevelFilter, Log, Metadata, Record};

use super::{sim_disk::SimDisk, support::*};
use crate::root_core::{
    backup::{self, install, About, Backup, RecoveryCode},
    crypto::{self, label},
    keys::{InnerBlob, LocalKeySealer},
    store::{Device, Store, SEALED_LOCAL_KEY},
};

struct LogCapture(Mutex<Vec<u8>>);

static LOG_CAPTURE: LogCapture = LogCapture(Mutex::new(Vec::new()));
static LOG_INIT: Once = Once::new();

impl Log for LogCapture {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &Record<'_>) {
        if let Ok(mut buf) = self.0.lock() {
            use std::io::Write;
            let _ = writeln!(
                buf,
                "{} {} {}",
                record.level(),
                record.target(),
                record.args()
            );
        }
    }

    fn flush(&self) {}
}

fn begin_log_capture() -> usize {
    LOG_INIT.call_once(|| {
        let _ = log::set_logger(&LOG_CAPTURE);
        log::set_max_level(LevelFilter::Trace);
    });
    let start = LOG_CAPTURE
        .0
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .len();
    log::info!("never_stored log capture marker");
    start
}

fn assert_never_logged(start: usize, secrets: &BTreeSet<Vec<u8>>) {
    let logs = LOG_CAPTURE.0.lock().unwrap_or_else(|e| e.into_inner());
    let slice = &logs[start..];
    assert!(
        contains(slice, b"never_stored log capture marker"),
        "log capture did not record emitted log output"
    );
    for form in secrets.iter().flat_map(|secret| forms(secret)) {
        assert!(
            !contains(slice, &form),
            "secret material appeared in captured log output"
        );
    }
}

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
    let log_start = begin_log_capture();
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
    assert_never_logged(log_start, &secrets);
}

#[test]
fn pairing_unlocking_and_revoking_never_write_or_log_secrets() {
    let log_start = begin_log_capture();
    let disk = SimDisk::default();
    let store = create(&disk).unwrap();
    let mut secrets = BTreeSet::new();

    // 1. Initial enrolment and emergency unlock.
    let emergency_id = store.enrol_first_device(emergency(PASSPHRASE)).unwrap();
    let master = store
        .open_emergency(&emergency_id, &passphrase(PASSPHRASE))
        .unwrap();
    secrets.insert(master.expose(<[u8]>::to_vec));
    let (_, same_master) = store.open_with_password(&passphrase(PASSPHRASE)).unwrap();
    secrets.insert(same_master.expose(<[u8]>::to_vec));

    // 2. Trial pairing (wrap_for_trial -> phone opens sealed_master -> add_tried_phone -> confirm).
    let trial = store.wrap_for_trial(&master, PHONE.phone.clone()).unwrap();
    let (_, Device::Phone { sealed_master, .. }) = trial.device() else {
        panic!("not a phone");
    };
    let trial_raw = PHONE.open(sealed_master.as_bytes());
    secrets.insert(trial_raw.to_vec());
    let trial_blob = InnerBlob::from_answer(trial_raw).unwrap();
    store.add_tried_phone(trial, &trial_blob, None).unwrap();
    store.confirm_device(&PHONE.id()).unwrap();
    collect(&store, &PHONE, &mut secrets);

    // 3. Unlocking via phone inner_blob, reading secrets, and failed unlock paths.
    let col = store
        .create_collection(&collection("Default", &["default"]))
        .unwrap();
    let item = store
        .create_item(&master, &col, &metadata("token"), b"super-secret-token")
        .unwrap();
    let unlocked = PHONE.unlock(&store).unwrap();
    secrets.insert(unlocked.expose(<[u8]>::to_vec));
    assert_eq!(
        store.read_secret(&unlocked, &item).unwrap().as_slice(),
        b"super-secret-token"
    );
    let wrong_blob = InnerBlob::from_answer(zeroize::Zeroizing::new(vec![0xab; 60])).unwrap();
    assert!(store.open_inner_blob(&PHONE.id(), &wrong_blob).is_err());
    assert!(store
        .open_with_password(&passphrase("wrong passphrase"))
        .is_err());

    // 4. Pairing a second phone, replacing emergency password, and revoking a phone.
    store
        .add_device(&unlocked, OTHER_PHONE.new_device(), None)
        .unwrap();
    collect(&store, &OTHER_PHONE, &mut secrets);
    store
        .replace_emergency(&unlocked, "Emergency".into(), &passphrase(NEW_PASSWORD))
        .unwrap();
    store.revoke_device(&OTHER_PHONE.id()).unwrap();
    drop(store);
    collect(&open(&disk).unwrap(), &PHONE, &mut secrets);

    for text in [PASSPHRASE, NEW_PASSWORD, "super-secret-token"] {
        secrets.insert(text.into());
    }
    assert_never_written(&disk, &secrets);
    assert_never_logged(log_start, &secrets);

    // 5. Crash-stepped pairing and revocation never leak either.
    for steps in 0.. {
        let crash_disk = disk.copy();
        let crash_store = open(&crash_disk).unwrap();
        let mut crash_secrets = BTreeSet::new();
        collect(&crash_store, &PHONE, &mut crash_secrets);
        let master = PHONE.unlock(&crash_store).unwrap();
        crash_disk.crash_after(steps);
        let _ = crash_store.add_device(&master, OTHER_PHONE.new_device(), None);
        drop(crash_store);
        assert_never_written(&crash_disk, &crash_secrets);
        if !crash_disk.has_crashed() {
            break;
        }
    }
    let with_two = disk.copy();
    {
        let s = open(&with_two).unwrap();
        let m = PHONE.unlock(&s).unwrap();
        s.add_device(&m, OTHER_PHONE.new_device(), None).unwrap();
    }
    for steps in 0.. {
        let crash_disk = with_two.copy();
        let crash_store = open(&crash_disk).unwrap();
        let mut crash_secrets = BTreeSet::new();
        collect(&crash_store, &PHONE, &mut crash_secrets);
        collect(&crash_store, &OTHER_PHONE, &mut crash_secrets);
        crash_disk.crash_after(steps);
        let _ = crash_store.revoke_device(&OTHER_PHONE.id());
        drop(crash_store);
        assert_never_written(&crash_disk, &crash_secrets);
        if !crash_disk.has_crashed() {
            break;
        }
    }
}

#[test]
fn migration_via_backup_never_writes_or_logs_secrets() {
    let log_start = begin_log_capture();
    let sample = Sample::new();
    let mut secrets = BTreeSet::new();
    collect(&sample.store, &PHONE, &mut secrets);
    let master = PHONE.unlock(&sample.store).unwrap();
    sample
        .store
        .add_device(&master, OTHER_PHONE.new_device(), None)
        .unwrap();
    collect(&sample.store, &OTHER_PHONE, &mut secrets);

    // Export backup (migration source).
    let code = RecoveryCode::generate().unwrap();
    let code_text = code.to_text();
    let about = About {
        host: "old-machine".to_owned(),
        created: 1_800_000_000,
        relay: "relay.example".to_owned().try_into().unwrap(),
    };
    let mut archive = Vec::new();
    let left_out = backup::write(&sample.store, &about, &code, |part| {
        archive.extend(part);
        Ok(())
    })
    .unwrap();
    assert!(left_out.is_empty());

    // Restore, revoke one phone, renew keys, and install on destination disk.
    let restored_backup = Backup::read_with_cost(archive.as_slice(), &code, CHEAP).unwrap();
    let mut restored = restored_backup.open().unwrap();
    restored.revoke_device(&OTHER_PHONE.id()).unwrap();
    let (_, restored_master) = restored
        .open_with_password(&passphrase(PASSPHRASE))
        .unwrap();
    secrets.insert(restored_master.expose(<[u8]>::to_vec));
    backup::renew(&mut restored, &restored_master, passphrase(PASSPHRASE)).unwrap();

    let dest_disk = SimDisk::default();
    install(&dest_disk, &restored, &TestSealer).unwrap();
    let dest_store = open(&dest_disk.below("current")).unwrap();
    collect(&dest_store, &PHONE, &mut secrets);

    for text in [PASSPHRASE, code_text.as_str(), "secret value one"] {
        secrets.insert(text.into());
    }
    assert_never_written(&sample.disk, &secrets);
    assert_never_written(&dest_disk, &secrets);
    for form in secrets.iter().flat_map(|secret| forms(secret)) {
        assert!(
            !contains(&archive, &form),
            "secret material appeared in migration backup archive"
        );
    }
    assert_never_logged(log_start, &secrets);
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
const KEYS_FROM_LOCAL: [&str; 5] = [
    label::HOST_KEY,
    label::MASTER_WRAP_KEY,
    label::METADATA_KEY,
    label::DEVICE_RECORD_KEY,
    label::MASTER_CHECK_RECORD_KEY,
];

/// Every text in a JSON record that is base64.
fn binary_fields(json: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
    json.split(|byte| *byte == b'"')
        .filter_map(|field| STANDARD.decode(field).ok())
}

/// Plays someone who has the whole store and L, but no phone and no passphrase: opens all that L
/// opens, and tries every key from L on every 60 bytes in it, for every device. Returns the keys
/// that come out.
fn attack(disk: &SimDisk) -> Vec<Vec<u8>> {
    let store = open(&disk.copy()).unwrap();
    let host = *store.host_key().pin();
    let local_key = TestSealer.unseal(&disk.contents(SEALED_LOCAL_KEY)).unwrap();
    let keys =
        KEYS_FROM_LOCAL.map(|info| local_key.expose(|key| crypto::derive(key, info)).unwrap());

    let devices: Vec<_> = store.devices().unwrap().into_iter().collect();
    let mut found: Vec<Vec<u8>> = vec![];
    for (id, _) in &devices {
        let aad = [label::DEVICE_RECORD.as_bytes(), id.as_bytes()];
        let record = disk.contents(&device_path(id));
        let opened = keys[3].open(&record, &aad).unwrap();
        found.extend(binary_fields(&opened));
        found.push(opened.to_vec());
    }
    // Whatever else there is, also files that the store knows nothing of.
    for contents in disk.all_contents().into_values() {
        found.extend(binary_fields(&contents));
        found.push(contents);
    }

    let mut results = vec![];
    for window in found.iter().flat_map(|bytes| bytes.windows(60)) {
        for key in &keys {
            for (device, _) in &devices {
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

#[test]
fn the_store_and_the_local_key_do_not_give_the_master_key() {
    let sample = Sample::new();
    assert!(attack(&sample.disk).is_empty());

    // The same attack works on a store that keeps the inner blob, so it would notice one.
    let blob = PHONE.raw_blob(&sample.store);
    let master = PHONE.unlock(&sample.store).unwrap();
    drop(sample.store);
    sample.disk.put("store/mistake", blob.to_vec());
    let found = attack(&sample.disk);
    assert_eq!(found, [master.expose(<[u8]>::to_vec)]);
    let written = sample.disk.everything_written();
    assert!(written.iter().any(|data| contains(data, &blob)));
}
