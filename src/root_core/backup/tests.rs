use super::{install::*, *};
use crate::root_core::{
    disk,
    ids::{DeviceId, ItemId},
    keys::{InnerBlob, LocalKeySealer},
    tests::{
        crash::{read_all, CRASHES},
        never_stored::{contains, forms},
        sim_disk::{Fault, SimDisk},
        support::{
            contents, device_path, item_path, open as open_disk, passphrase, Sample, TestSealer,
            CHEAP, OTHER_PHONE, PASSPHRASE, PHONE,
        },
    },
};

/// A store with two phones, and a backup of it.
pub struct BackedUp {
    pub sample: Sample,
    code: RecoveryCode,
    file: Vec<u8>,
    left_out: Vec<Problem>,
}

fn about() -> About {
    About {
        host: "old-machine".to_owned(),
        created: 1_800_000_000,
        relay: "relay.example".to_owned().try_into().unwrap(),
    }
}

pub fn two_phones() -> Sample {
    let sample = Sample::new();
    let master = PHONE.unlock(&sample.store).unwrap();
    let phone = OTHER_PHONE.new_device();
    sample.store.add_device(&master, phone, None).unwrap();
    sample
}

impl Default for BackedUp {
    fn default() -> Self {
        Self::new()
    }
}

impl BackedUp {
    pub fn new() -> Self {
        Self::of(two_phones())
    }

    pub fn of(sample: Sample) -> Self {
        let code = RecoveryCode::generate().unwrap();
        let mut file = vec![];
        let left_out = write(&sample.store, &about(), &code, |part| {
            file.extend(part);
            Ok(())
        });
        Self {
            left_out: left_out.unwrap(),
            sample,
            code,
            file,
        }
    }

    pub fn read(&self) -> Backup {
        read(&self.file, &self.code).unwrap()
    }

    /// As a restore with the backup password does it, without this phone.
    fn restored_without(&self, phone: Option<&DeviceId>) -> Store<MemoryDisk> {
        let mut store = self.read().open().unwrap();
        if let Some(id) = phone {
            store.revoke_device(id).unwrap();
        }
        let (_, master) = store.open_with_password(&passphrase(PASSPHRASE)).unwrap();
        renew(&mut store, &master, passphrase(PASSPHRASE)).unwrap();
        store
    }
}

fn read(file: &[u8], code: &RecoveryCode) -> std::result::Result<Backup, BackupError> {
    Backup::read_with_cost(file, code, CHEAP)
}

/// Where the parts of a backup begin, and where the last one ends.
fn borders(file: &[u8]) -> Vec<usize> {
    let mut borders = vec![START.len()];
    while *borders.last().unwrap() < file.len() {
        let at = *borders.last().unwrap();
        let length = u32::from_be_bytes(file[at..at + 4].try_into().unwrap());
        borders.push(at + 4 + length as usize);
    }
    borders
}

fn installed(store: &Store<MemoryDisk>) -> SimDisk {
    let disk = SimDisk::default();
    install(&disk, store, &TestSealer).unwrap();
    disk
}

#[test]
fn everything_is_on_another_machine_and_every_device_still_opens_it() {
    let backed_up = BackedUp::new();
    assert_eq!(backed_up.left_out, []);
    let store = &backed_up.sample.store;
    let master = PHONE.unlock(store).unwrap();
    let expected = contents(store, &master);

    let backup = backed_up.read();
    assert_eq!(backup.about, about());
    let (_, same) = backup
        .open()
        .unwrap()
        .open_with_password(&passphrase(PASSPHRASE))
        .unwrap();
    assert!(master.expose(|key| same.expose(|other| key == other)));

    let disk = installed(&backed_up.restored_without(None));
    assert!(disk.files().iter().all(|path| path.starts_with("current/")));
    let restored = open_disk(&disk.below("current")).unwrap();
    assert_eq!(restored.problems().unwrap(), []);
    let of_the_password = restored
        .open_with_password(&passphrase(PASSPHRASE))
        .unwrap()
        .1;
    for master in [
        PHONE.unlock(&restored).unwrap(),
        OTHER_PHONE.unlock(&restored).unwrap(),
        of_the_password,
    ] {
        let found = contents(&restored, &master);
        assert_eq!(found.host, expected.host);
        assert_eq!(found.items, expected.items);
        assert_eq!(found.collections, expected.collections);
        assert_eq!(found.devices.len(), 3);
    }
    let address = restored.push_address(&PHONE.id()).unwrap();
    assert_eq!(address, PHONE.firebase_id);
}

#[test]
fn a_phone_that_was_removed_opens_nothing_after_a_restore() {
    let backed_up = BackedUp::new();
    let gone = OTHER_PHONE.id();
    let old_store = backed_up.read().open().unwrap();
    let old_master = OTHER_PHONE.unlock(&old_store).unwrap();
    let blob = || InnerBlob::from_answer(OTHER_PHONE.raw_blob(&old_store)).unwrap();

    let disk = installed(&backed_up.restored_without(Some(&gone)));
    let id = gone.to_string();
    assert!(!disk.files().iter().any(|path| path.contains(&id)));
    let store = open_disk(&disk.below("current")).unwrap();
    assert!(store.device(&gone).is_err());
    // Neither what it has, nor the master key that it may have seen.
    for (device, _) in store.devices().unwrap() {
        assert!(store.open_inner_blob(&device, &blob()).is_err());
    }
    assert!(store.open_inner_blob(&gone, &blob()).is_err());
    for item in backed_up.sample.items {
        assert!(store.read_secret(&old_master, &item).is_err());
    }
    let master = PHONE.unlock(&store).unwrap();
    assert_eq!(contents(&store, &master).items.len(), 3);
}

#[test]
fn a_recovery_code_can_be_typed_in_any_way() {
    let code = RecoveryCode::generate().unwrap();
    let text = code.to_text();
    let groups: Vec<_> = text.split('-').collect();
    assert_eq!(groups.len(), 8);
    assert!(groups.iter().all(|group| group.len() == 4));
    let same = |typed: &str| {
        let typed = RecoveryCode::parse(typed).unwrap();
        typed.is_some_and(|typed| typed.0.expose(|a| code.0.expose(|b| a == b)))
    };
    assert!(same(&text));
    assert!(same(&text.to_uppercase()));
    assert!(same(&text.replace('-', "")));
    assert!(same(&format!("  {} \n", text.replace('-', " "))));
    assert!(!same(&RecoveryCode::generate().unwrap().to_text()));
    for typed in [
        "",
        "1234",
        &text[1..],
        &format!("{}0", *text),
        &text.replace('-', "_"),
    ] {
        assert!(RecoveryCode::parse(typed).unwrap().is_none(), "{typed}");
    }
}

#[test]
fn another_code_or_file_is_refused_and_named() {
    let backed_up = BackedUp::new();
    let other = RecoveryCode::generate().unwrap();
    let wrong = read(&backed_up.file, &other);
    assert!(matches!(wrong, Err(BackupError::WrongCode)));
    for file in [&b""[..], b"short", b"a text that is longer than the start"] {
        let other = read(file, &backed_up.code);
        assert!(matches!(other, Err(BackupError::NotABackup)));
    }
}

#[test]
fn a_changed_or_incomplete_file_is_refused() {
    let BackedUp { file, code, .. } = BackedUp::new();
    let refused = |file: &[u8], what: &str| {
        assert!(read(file, &code).is_err(), "{what}");
    };
    for at in 0..file.len() {
        let mut changed = file.clone();
        changed[at] ^= 1;
        refused(&changed, &format!("byte {at} is another one"));
        refused(&file[..at], &format!("cut off after {at} bytes"));
    }
    refused(&[&file[..], b"x"].concat(), "something after it");

    let borders = borders(&file);
    let part = |number: usize| &file[borders[number]..borders[number + 1]];
    let count = borders.len() - 1;
    assert!(count > 10);
    for left_out in 0..count {
        let parts = (0..count).filter(|number| *number != left_out).map(part);
        let parts: Vec<u8> = parts.flatten().copied().collect();
        refused(&[START, &parts].concat(), "a part is missing");
    }
    let mut swapped: Vec<_> = (0..count).map(part).collect();
    swapped.swap(3, 4);
    refused(
        &[START, &swapped.concat()].concat(),
        "two parts are swapped",
    );
}

#[test]
fn a_backup_cannot_write_anywhere_else() {
    let files = MemoryDisk::default();
    make_folder(&files).unwrap();
    let id = PHONE.id();
    for path in [
        "",
        "/",
        "local_key.cred",
        "../local_key.cred",
        "/etc/passwd",
        "items",
        "items/",
        "items/..",
        "items/../../x",
        "other/file",
        &format!("devices/{id}/x"),
        &format!("devices/{}", id.to_string().to_uppercase()),
        &format!("devices/{id}.replaces.{id}"),
        "host_key.new",
    ] {
        assert!(put_back(&files, path, b"x").is_err(), "{path}");
    }
    put_back(&files, &format!("devices/{id}"), b"x").unwrap();
    assert!(put_back(&files, &format!("devices/{id}"), b"y").is_err());
}

#[test]
fn a_crash_leaves_nothing_or_the_whole_store() {
    let store = BackedUp::new().restored_without(None);
    let expected = read_all(&open_disk(&installed(&store).below("current")).unwrap());
    let is_whole = |disk: &SimDisk| {
        let store = open_disk(&disk.below("current")).unwrap();
        assert_eq!(store.problems().unwrap(), []);
        read_all(&store) == expected
    };
    let (mut nothing, mut whole) = (0, 0);
    for steps in 0.. {
        let disk = SimDisk::default();
        disk.crash_after(steps);
        let result = install(&disk, &store, &TestSealer);
        for crash in CRASHES {
            let found = disk.after(crash);
            if require_no_store(&found).is_ok() {
                assert!(result.is_err(), "step {steps}, {crash:?}");
                nothing += 1;
                install(&found, &store, &TestSealer).unwrap();
            } else {
                whole += 1;
            }
            assert!(is_whole(&found), "step {steps}, {crash:?}");
            let files = found.files();
            assert!(files.iter().all(|path| path.starts_with("current/")));
        }
        if !disk.has_crashed() {
            result.unwrap();
            break;
        }
    }
    assert!(nothing > 100 && whole > CRASHES.len(), "{nothing}, {whole}");
}

#[test]
fn a_disk_that_fails_leaves_nothing_or_says_that_it_may_be_done() {
    let store = BackedUp::new().restored_without(None);
    for fault in [
        Fault::Full,
        Fault::ReadOnly,
        Fault::BrokenSync,
        Fault::OneSync,
    ] {
        for steps in 0.. {
            let disk = SimDisk::default();
            disk.fail_after(steps, fault);
            match install(&disk, &store, &TestSealer) {
                Ok(()) => break,
                Err(StoreError::MayBeDone(_)) => {
                    open_disk(&disk.below("current")).unwrap();
                }
                Err(_) => {
                    disk.repair();
                    require_no_store(&disk).unwrap();
                    install(&disk, &store, &TestSealer).unwrap();
                }
            }
        }
    }

    let disk = SimDisk::default();
    disk.replace_when_read("next/store/host_key", b"something else".to_vec());
    install(&disk, &store, &TestSealer).unwrap_err();
    assert_eq!(disk.files(), [""; 0]);
}

/// As a `systemd-creds` that does not give back what it was given.
struct Forgetful;

impl LocalKeySealer for Forgetful {
    fn seal(&self, local_key: &LocalKey) -> Result<Vec<u8>> {
        TestSealer.seal(local_key)
    }

    fn unseal(&self, _: &[u8]) -> Result<LocalKey> {
        LocalKey::generate()
    }
}

#[test]
fn a_local_key_that_does_not_come_back_is_not_relied_on() {
    let disk = SimDisk::default();
    let store = BackedUp::new().restored_without(None);
    install(&disk, &store, &Forgetful).unwrap_err();
    assert_eq!(disk.files(), [""; 0]);
}

#[test]
fn a_store_that_is_there_is_never_replaced() {
    let store = BackedUp::new().restored_without(None);
    let disk = installed(&BackedUp::new().restored_without(None));
    let before = disk.all_contents();
    let again = install(&disk, &store, &TestSealer);
    assert!(matches!(again, Err(StoreError::AlreadyExists)));
    assert_eq!(disk.all_contents(), before);

    let disk = SimDisk::default();
    disk.create_directory(disk::ROOT, "current").unwrap();
    disk.put("current/unknown", b"x");
    assert!(install(&disk, &store, &TestSealer).is_err());
    assert_eq!(disk.files(), ["current/unknown"]);
    disk.take("current/unknown");
    install(&disk, &store, &TestSealer).unwrap();
}

#[test]
fn neither_the_file_nor_the_disk_has_a_secret() {
    let backed_up = BackedUp::new();
    let store = backed_up.restored_without(None);
    let disk = installed(&store);
    let old = &backed_up.sample.store;
    let key = |key: MasterKey| key.expose(<[u8]>::to_vec);
    let mut secrets = vec![
        store.local_key().expose(<[u8]>::to_vec),
        backed_up.code.0.expose(<[u8]>::to_vec),
        backed_up.code.to_text().as_bytes().to_vec(),
        PASSPHRASE.into(),
        b"secret value one".to_vec(),
        PHONE.raw_blob(old).to_vec(),
        PHONE.raw_blob(&store).to_vec(),
        key(PHONE.unlock(old).unwrap()),
        key(PHONE.unlock(&store).unwrap()),
    ];
    for form in secrets.iter().flat_map(|secret| forms(secret)) {
        assert!(!contains(&backed_up.file, &form));
        let written = disk.everything_written();
        assert!(!written.iter().any(|data| contains(data, &form)));
    }
    // Nor does the file show what it is about.
    secrets = vec![
        b"old-machine".to_vec(),
        b"relay.example".to_vec(),
        b"items/".to_vec(),
    ];
    assert!(!secrets.iter().any(|text| contains(&backed_up.file, text)));
}

#[test]
fn what_cannot_be_read_is_left_out_and_named() {
    let sample = two_phones();
    let [damaged, ..] = sample.items;
    sample.disk.put(&item_path(&damaged), b"damaged");
    sample.disk.put(&device_path(&sample.emergency), b"damaged");
    let emergency = sample.emergency;
    let backed_up = BackedUp::of(sample);
    assert!(backed_up
        .left_out
        .contains(&Problem::UnreadableItem(damaged)));
    assert!(backed_up
        .left_out
        .contains(&Problem::UnreadableDevice(emergency)));
    assert_eq!(backed_up.left_out.len(), 2);

    // A phone opens it, and there is a backup password again.
    let mut store = backed_up.read().open().unwrap();
    let master = PHONE.unlock(&store).unwrap();
    renew(&mut store, &master, passphrase("another password")).unwrap();
    let store = open_disk(&installed(&store).below("current")).unwrap();
    assert_eq!(store.problems().unwrap(), []);
    let (_, master) = store
        .open_with_password(&passphrase("another password"))
        .unwrap();
    assert_eq!(contents(&store, &master).items.len(), 2);
}

/// Gives two items each other's secret, which only the master key can tell.
pub fn exchange_secrets(sample: &Sample, a: &ItemId, b: &ItemId) {
    let paths = [item_path(a), item_path(b)];
    let mut records = paths.each_ref().map(|path| {
        let record: serde_json::Value =
            serde_json::from_slice(&sample.disk.contents(path)).unwrap();
        record
    });
    let secrets = records.each_ref().map(|record| record["secret"].clone());
    assert!(secrets.iter().all(serde_json::Value::is_string));
    let [first, second] = secrets;
    records[0]["secret"] = second;
    records[1]["secret"] = first;
    for (path, record) in paths.iter().zip(records) {
        sample.disk.put(path, serde_json::to_vec(&record).unwrap());
    }
}

#[test]
fn a_damaged_secret_is_found_with_the_master_key() {
    let sample = two_phones();
    let [a, b, _] = sample.items;
    exchange_secrets(&sample, &a, &b);
    let backed_up = BackedUp::of(sample);
    let mut store = backed_up.read().open().unwrap();
    let master = PHONE.unlock(&store).unwrap();
    let damaged = unreadable_secrets(&store, &master).unwrap();
    let mut ids: Vec<_> = damaged.iter().map(|item| item.id).collect();
    ids.sort();
    let mut expected = [a, b];
    expected.sort();
    assert_eq!(ids, expected);
    renew(&mut store, &master, passphrase(PASSPHRASE)).unwrap_err();

    let mut store = backed_up.read().open().unwrap();
    for id in ids {
        store.delete_item(&id).unwrap();
    }
    renew(&mut store, &master, passphrase(PASSPHRASE)).unwrap();
    assert_eq!(store.items().unwrap().len(), 1);
}

#[test]
fn a_backup_stays_as_it_is_whatever_is_done_to_its_store() {
    let backed_up = BackedUp::new();
    let backup = backed_up.read();
    let store = backup.open().unwrap();
    store.revoke_device(&PHONE.id()).unwrap();
    assert!(backup.copy(&store).unwrap().device(&PHONE.id()).is_err());
    assert!(backup.open().unwrap().device(&PHONE.id()).is_ok());
}
