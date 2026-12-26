//! Key rotation, with throwaway keys, a private gpg home and a stand-in for
//! systemd-creds. Interruptions are panics at a checkpoint: like a crash, they
//! run no clean-up code of the rotation.

mod common;
#[path = "common/disk.rs"]
mod disk;

use std::{
    collections::BTreeMap,
    os::unix::fs::{MetadataExt, PermissionsExt},
    panic::AssertUnwindSafe,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::{Duration, SystemTime},
};

use disk::DiskEvent;
use futures_util::FutureExt;
use pass_secret_service::{
    auth_gate::AuthGate,
    config::AppConfig,
    error::{Error, Result},
    http_server,
    key_rotation::{use_keys, Outcome, Rotation, Step},
    key_store::{self, DeviceKind, SecureKey},
    local_device,
    pass::PasswordStore,
};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

/// The tests share this process's environment.
static ENVIRONMENT: Mutex<()> = Mutex::const_new(());

type Secrets = &'static [(&'static str, &'static [u8])];

const SECRETS: Secrets = &[
    ("secret-service/default/login_a1B2", b"first secret"),
    (
        "secret-service/default/binary",
        b"\n\0\xff second\nsecret\n",
    ),
    // The service ignores a name like this, but losing it would still be a loss.
    ("secret-service/other/odd name", b""),
];
const PHONE: &str = "phone-1";
const REGISTRATION: &str = "enc_device_registration.json";

type Snapshot = BTreeMap<PathBuf, Vec<u8>>;

/// A key directory and a store, as the service leaves them.
struct Host {
    root: PathBuf,
    secrets: Secrets,
    device: common::RegisteredDevice,
}

impl Drop for Host {
    fn drop(&mut self) {
        common::remove_gpg_root(&self.root);
    }
}

fn config() -> AppConfig {
    AppConfig {
        domain: "test.example.com".into(),
        external_port: 443,
        internal_port: 0,
        web_service_url: "http://127.0.0.1:9".into(),
        use_relay: false,
        bind_address: std::net::Ipv4Addr::LOCALHOST.into(),
        authorization_timeout: Duration::from_secs(60),
    }
}

/// `systemd-creds` needs root or a TPM. This one only marks the key as sealed.
fn install_fake_systemd_creds(root: &Path) {
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let tool = bin.join("systemd-creds");
    std::fs::write(
        &tool,
        "#!/bin/sh\n\
         case \"$1\" in\n\
         encrypt) printf SEALED; cat ;;\n\
         decrypt) [ \"$(head -c 6 \"$3\")\" = SEALED ] || exit 1; tail -c +7 \"$3\" ;;\n\
         esac\n",
    )
    .unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    static REAL_PATH: std::sync::OnceLock<std::ffi::OsString> = std::sync::OnceLock::new();
    let real = REAL_PATH.get_or_init(|| std::env::var_os("PATH").unwrap());
    let paths = std::iter::once(bin).chain(std::env::split_paths(real));
    std::env::set_var("PATH", std::env::join_paths(paths).unwrap());
}

impl Host {
    async fn new() -> Self {
        Self::with_secrets(SECRETS).await
    }

    async fn with_secrets(secrets: Secrets) -> Self {
        let root = std::env::temp_dir().join(format!("alhm-rotate-{}", nanoid::nanoid!(8)));
        common::create_gpg_home(&root);
        install_fake_systemd_creds(&root);
        let keys = root.join("keys");
        std::fs::create_dir(&keys).unwrap();
        std::env::set_var("ALOHOMORA_KEY_DIR", &keys);
        std::env::set_var("PASSWORD_STORE_DIR", root.join("store"));
        // The real iteration count only makes the tests slow.
        std::env::set_var("PASSWORD_STORE_GPG_OPTS", "--s2k-count 1024");

        let device = common::register_local_device(&keys, &config()).await;
        std::fs::write(
            keys.join("local_key.bin"),
            key_store::seal_local_key(&device.local_key).unwrap(),
        )
        .unwrap();
        let host = Self {
            root,
            secrets,
            device,
        };
        host.register_phone().await;
        std::fs::write(host.password_key(), "encrypted with a password").unwrap();
        std::fs::create_dir_all(keys.join("temp-pairing-keys/stale")).unwrap();
        std::fs::write(keys.join("temp-pairing-keys/stale/enc_secret_key.bin"), "x").unwrap();

        let store = open_store(&host.device.local_key);
        for (path, value) in secrets {
            store
                .write_password_with_key(path, value.to_vec(), &host.device.secret_key)
                .await
                .unwrap();
        }
        std::fs::write(host.store().join("collections.redb"), "database").unwrap();
        std::fs::write(host.root.join("store/unrelated.gpg"), "from pass").unwrap();
        let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        std::fs::File::options()
            .write(true)
            .open(host.first_secret())
            .unwrap()
            .set_modified(old)
            .unwrap();
        host
    }

    async fn register_phone(&self) {
        let local = &self.device.local_key;
        let registration =
            key_store::encrypt_aes256_gcm(local, br#"{"fcm":{"token":"t"}}"#).unwrap();
        let master = self
            .device
            .secret_key
            .unlock(|key| key_store::encrypt_aes256_gcm(local, key))
            .unwrap();
        key_store::store_device_registration(DeviceKind::Android, PHONE, &registration, &master)
            .await
            .unwrap();
    }

    fn keys(&self) -> PathBuf {
        self.root.join("keys")
    }

    fn store(&self) -> PathBuf {
        self.root.join("store/secret-service")
    }

    fn first_secret(&self) -> PathBuf {
        self.root
            .join("store")
            .join(format!("{}.gpg", SECRETS[0].0))
    }

    fn local_device_dir(&self) -> PathBuf {
        let uuid = self.device.device_uuid.to_string();
        key_store::device_dir(&self.keys(), DeviceKind::Local, &uuid)
    }

    fn password_key(&self) -> PathBuf {
        self.local_device_dir().join("private_key.enc.json")
    }

    fn rotation<'a>(&self, checkpoint: &'a (dyn Fn(Step) + Sync)) -> Rotation<'a> {
        Rotation {
            key_dir: self.keys(),
            upgrade_dir: self.upgrades(),
            checkpoint,
        }
    }

    fn upgrades(&self) -> PathBuf {
        self.root.join("upgrades")
    }

    fn new_backup(&self) -> PathBuf {
        self.root.join(format!("backup-{}.tar", nanoid::nanoid!(8)))
    }

    /// Replace the keys and the store by a copy made with `save`.
    fn restore(&self, saved: &Path) {
        for part in ["keys", "store"] {
            std::fs::remove_dir_all(self.root.join(part)).unwrap();
            copy(&saved.join(part), &self.root);
        }
    }

    fn save(&self) -> PathBuf {
        let saved = self.root.join("saved");
        std::fs::create_dir(&saved).unwrap();
        for part in ["keys", "store"] {
            copy(&self.root.join(part), &saved);
        }
        saved
    }

    /// Every file, except for gpg's own.
    fn snapshot(&self) -> Snapshot {
        let mut files = Snapshot::new();
        add_files(&self.keys(), &mut files);
        add_files(&self.root.join("store"), &mut files);
        files
    }

    async fn rotate_with(&self, checkpoint: &(dyn Fn(Step) + Sync)) -> Result<Outcome> {
        self.rotation(checkpoint)
            .rotate(&self.new_backup(), approve)
            .await
    }

    async fn rotate(&self) -> Result<Outcome> {
        self.rotate_with(&|_| {}).await
    }

    /// Everything the service needs works with the keys that are now live,
    /// and nothing of a rotation is left.
    async fn assert_usable(&self) -> (SecureKey, SecureKey) {
        let local = key_store::unseal_local_key(&self.keys().join("local_key.bin")).unwrap();
        let blobs = key_store::list_android_device_auth_blobs().await.unwrap();
        assert_eq!(blobs.len(), 2);
        let masters: Vec<SecureKey> = blobs
            .iter()
            .map(|blob| {
                blob.encrypted_secret_key.unlock_slice(|encrypted| {
                    assert_eq!(encrypted.len(), 84, "the protocol has a fixed length");
                    let key = key_store::decrypt_aes256_gcm(&local, encrypted).unwrap();
                    SecureKey::try_from(key).unwrap()
                })
            })
            .collect();
        assert!(same(&masters[0], &masters[1]));
        for blob in &blobs {
            key_store::read_device_registration(blob.kind, &blob.device_uuid, &local)
                .await
                .unwrap();
        }
        let store = open_store(&local);
        for (path, value) in self.secrets {
            let read = store.read_password_with_key(path, &masters[0]).await;
            assert_eq!(read.unwrap(), *value, "{path}");
        }
        let mode = std::fs::metadata(self.first_secret()).unwrap();
        assert_eq!((mode.mtime(), mode.mode() & 0o777), (1_600_000_000, 0o600));
        for path in self.snapshot().keys() {
            let path = path.to_str().unwrap();
            assert!(!path.contains("rotati"), "left behind: {path}");
        }
        (local, masters.into_iter().next().unwrap())
    }

    async fn assert_rotated(&self) {
        let (local, master) = self.assert_usable().await;
        assert!(!same(&local, &self.device.local_key));
        assert!(!same(&master, &self.device.secret_key));
        assert!(!self.keys().join("temp-pairing-keys").exists());
        assert_eq!(
            std::fs::read(self.password_key()).unwrap(),
            b"encrypted with a password"
        );
    }
}

fn add_files(dir: &Path, files: &mut Snapshot) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            add_files(&path, files);
        } else {
            files.insert(path.clone(), std::fs::read(path).unwrap());
        }
    }
}

fn copy(from: &Path, into: &Path) {
    let status = std::process::Command::new("cp")
        .arg("-a")
        .args([from, into])
        .status();
    assert!(status.unwrap().success());
}

fn sha256(contents: &[u8]) -> String {
    format!("{:x}", Sha256::digest(contents))
}

fn open_store(local_key: &SecureKey) -> PasswordStore {
    PasswordStore::from_env(None, key_store::key_to_passphrase(local_key)).unwrap()
}

fn same(a: &SecureKey, b: &SecureKey) -> bool {
    a.unlock(|a| b.unlock(|b| a == b))
}

/// Stands in for a device: returns the master key wrapped for the phone.
async fn approve(local_key: SecureKey) -> Result<SecureKey> {
    let blobs = key_store::list_android_device_auth_blobs().await?;
    let key = blobs[0]
        .encrypted_secret_key
        .unlock_slice(|encrypted| key_store::decrypt_aes256_gcm(&local_key, encrypted))?;
    Ok(SecureKey::try_from(key).unwrap())
}

async fn must_not_ask(_: SecureKey) -> Result<SecureKey> {
    panic!("asked for approval");
}

#[tokio::test]
async fn rotates_everything_and_keeps_devices_paired() {
    let _environment = ENVIRONMENT.lock().await;
    let host = Host::new().await;
    let before = host.snapshot();

    let Outcome::Rotated(files) = host.rotate().await.unwrap() else {
        panic!("nothing was rotated");
    };
    assert_eq!(files.len(), SECRETS.len() + 2 * 2 + 1);
    host.assert_rotated().await;

    // Exactly the listed files changed; stale pairing material is gone.
    let after = host.snapshot();
    for (path, contents) in &before {
        if path.starts_with(host.keys().join("temp-pairing-keys")) {
            continue;
        }
        assert_eq!(after[path] != *contents, files.contains(path), "{path:?}");
    }
    let retired = &after[&host.keys().join("retired-local-keys")];
    let old_sealed = sha256(&before[&host.keys().join("local_key.bin")]);
    assert_eq!(*retired, format!("{old_sealed}\n").into_bytes());
    // One gone, one new.
    assert_eq!(after.len(), before.len());

    // The old keys open nothing any more.
    let old = &host.device;
    assert!(open_store(&old.local_key)
        .read_password_with_key(SECRETS[0].0, &old.secret_key)
        .await
        .is_err());
    assert!(
        key_store::read_device_registration(DeviceKind::Android, PHONE, &old.local_key)
            .await
            .is_err()
    );

    // The emergency device approves with the same RSA key as before.
    let (local, master) = host.assert_usable().await;
    let gate = AuthGate::new(&config(), local);
    let requester = tokio::spawn({
        let gate = gate.clone();
        async move { gate.request_secret_key(None, &[]).await }
    });
    let challenge = loop {
        if let Some(challenge) = gate.pending_local_challenges().await.pop() {
            break challenge;
        }
        assert!(!requester.is_finished(), "the request failed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let response = local_device::answer_challenge(&host.device.device_key, &challenge).unwrap();
    http_server::process_authenticate_request(&gate, response)
        .await
        .unwrap();
    assert!(same(&requester.await.unwrap().unwrap(), &master));

    // And it can be done again.
    host.rotate().await.unwrap();
    assert!(!same(&host.assert_usable().await.0, gate.local_key()));
    let retired = host.snapshot()[&host.keys().join("retired-local-keys")].clone();
    let sealed = sha256(&after[&host.keys().join("local_key.bin")]);
    assert_eq!(
        String::from_utf8(retired).unwrap(),
        format!("{old_sealed}\n{sealed}\n")
    );
}

#[tokio::test]
async fn an_interruption_at_any_step_can_be_recovered() {
    let _environment = ENVIRONMENT.lock().await;
    let mut interrupted_at = vec![];
    for crash_at in 0.. {
        // One secret keeps this fast: each of its uses starts gpg.
        let host = Host::with_secrets(&SECRETS[..1]).await;
        let before = host.snapshot();
        let steps = AtomicUsize::new(0);
        let reached = std::sync::Mutex::new(None);
        let result = AssertUnwindSafe(host.rotate_with(&|step| {
            if steps.fetch_add(1, Ordering::SeqCst) == crash_at {
                *reached.lock().unwrap() = Some(step);
                panic!("simulated crash");
            }
        }))
        .catch_unwind()
        .await;
        if let Ok(outcome) = result {
            assert!(matches!(outcome.unwrap(), Outcome::Rotated(_)));
            break;
        }
        let step = reached.into_inner().unwrap().unwrap();
        interrupted_at.push(step);

        let mut after = host.snapshot();
        let started = use_keys(&host.keys());
        let rotation = host.rotation(&|_| {});
        match step {
            Step::Encrypt | Step::Verify | Step::Commit => {
                // The old state is untouched, and the service runs on it.
                started.unwrap();
                after.retain(|path, _| {
                    !path.starts_with(host.keys().join("key-rotation.preparing"))
                });
                assert!(after == before, "{step:?} changed a live file");
                assert!(matches!(host.rotate().await.unwrap(), Outcome::Rotated(_)));
            }
            Step::Switch | Step::Replace | Step::Finish => {
                // Files are exchanged whole, and older backups are marked as stale by now.
                let marker = host.keys().join("retired-local-keys");
                assert!(step == Step::Switch || marker.exists());
                for (path, contents) in &before {
                    let staged = path
                        .strip_prefix(host.keys())
                        .map(|path| Path::new("keys").join(path))
                        .or_else(|_| path.strip_prefix(&host.root).map(Path::to_path_buf))
                        .unwrap();
                    let new = host.keys().join("key-rotation.switching/new").join(staged);
                    if step == Step::Finish && path.to_str().unwrap().contains("temp-pairing") {
                        assert!(!path.exists());
                    } else {
                        let live = std::fs::read(path).unwrap();
                        assert!(
                            live == *contents || live == std::fs::read(new).unwrap(),
                            "{path:?}"
                        );
                    }
                }
                let error = started.unwrap_err().to_string();
                assert!(error.contains("--rotate-keys"), "{error}");
                // The service itself refuses too, before it does anything else.
                let args = argh::FromArgs::from_args(&["service"], &[]).unwrap();
                let refused = pass_secret_service::run(args).await;
                assert_eq!(refused.unwrap_err().to_string(), error);
                assert!(rotation.check(must_not_ask).await.is_err());
                let outcome = rotation.rotate(&host.new_backup(), must_not_ask).await;
                assert!(matches!(outcome.unwrap(), Outcome::Rotated(_)));
            }
            Step::Erase => {
                started.unwrap();
                let outcome = rotation.rotate(&host.new_backup(), must_not_ask).await;
                assert_eq!(outcome.unwrap(), Outcome::Erased);
            }
        }
        use_keys(&host.keys()).unwrap();
        host.assert_rotated().await;
    }
    for step in [
        Step::Encrypt,
        Step::Verify,
        Step::Commit,
        Step::Switch,
        Step::Replace,
        Step::Finish,
        Step::Erase,
    ] {
        assert!(interrupted_at.contains(&step), "{step:?} was not tested");
    }
}

#[tokio::test]
async fn a_bad_copy_stops_the_rotation_before_anything_changes() {
    let _environment = ENVIRONMENT.lock().await;
    let host = Host::new().await;
    let before = host.snapshot();
    let copies = host.keys().join("key-rotation.preparing/new");
    for damaged in [
        format!("store/{}.gpg", SECRETS[2].0),
        format!("keys/device-keys/android/{PHONE}/enc_secret_key.bin"),
        format!("keys/device-keys/android/{PHONE}/{REGISTRATION}"),
        "keys/local_key.bin".to_string(),
    ] {
        let copy = copies.join(&damaged);
        let hit = AtomicBool::new(false);
        let result = host
            .rotate_with(&|step| {
                if step == Step::Verify && copy.exists() && !hit.swap(true, Ordering::SeqCst) {
                    let mut contents = std::fs::read(&copy).unwrap();
                    let middle = contents.len() / 2;
                    contents[middle] ^= 1;
                    std::fs::write(&copy, contents).unwrap();
                }
            })
            .await;
        assert!(result.is_err(), "{damaged}");
        assert!(hit.into_inner(), "{damaged}");
        assert!(host.snapshot() == before, "{damaged} changed something");
        use_keys(&host.keys()).unwrap();
    }
}

#[tokio::test]
async fn a_copy_with_another_value_stops_the_rotation() {
    let _environment = ENVIRONMENT.lock().await;
    let host = Host::new().await;
    let before = host.snapshot();
    let copies = host.keys().join("key-rotation.preparing/new/store");
    // In the order in which they are rotated.
    let [first, second] = [1, 0].map(|index| copies.join(format!("{}.gpg", SECRETS[index].0)));
    let result = host
        .rotate_with(&|step| {
            // Decrypts with the new keys, but it is not this secret.
            if step == Step::Verify && first.exists() && second.exists() {
                std::fs::copy(&first, &second).unwrap();
            }
        })
        .await;
    assert!(result.unwrap_err().to_string().contains("not correct"));
    assert!(host.snapshot() == before);
}

#[tokio::test]
async fn a_change_during_the_preparation_stops_the_rotation() {
    let _environment = ENVIRONMENT.lock().await;
    let host = Host::new().await;
    let added = host.store().join("default/added.gpg");
    let first = host.first_secret();
    for path in [&added, &first] {
        let result = host
            .rotate_with(&|step| {
                if step == Step::Verify {
                    std::fs::write(path, "changed").unwrap();
                }
            })
            .await;
        let error = result.unwrap_err().to_string();
        assert!(error.contains("something else is changing"), "{error}");
        assert_eq!(std::fs::read(path).unwrap(), b"changed");
        use_keys(&host.keys()).unwrap();
        let _ = std::fs::remove_file(&added);
    }
}

#[tokio::test]
async fn a_change_after_the_switch_keeps_the_old_copies() {
    let _environment = ENVIRONMENT.lock().await;
    let host = Host::new().await;
    let switched = AtomicUsize::new(0);
    let result = host
        .rotate_with(&|step| {
            if step == Step::Switch && switched.fetch_add(1, Ordering::SeqCst) == SECRETS.len() {
                // Every secret has been exchanged by now.
                std::fs::write(host.first_secret(), "changed").unwrap();
            }
        })
        .await;
    let error = result.unwrap_err().to_string();
    assert!(error.contains("changed during the switch"), "{error}");
    assert!(error.contains("run this command again"), "{error}");
    assert!(host.keys().join("key-rotation.switching/old").exists());
    std::fs::remove_file(host.first_secret()).unwrap();
    let rotation = host.rotation(&|_| {});
    rotation
        .rotate(&host.new_backup(), must_not_ask)
        .await
        .unwrap();
    host.assert_rotated().await;
}

#[tokio::test]
async fn a_damaged_new_copy_is_never_put_in_place() {
    let _environment = ENVIRONMENT.lock().await;
    let host = Host::new().await;
    let before = host.snapshot();
    let name = format!("{}.gpg", SECRETS[0].0);
    let copy = host
        .keys()
        .join("key-rotation.switching/new/store")
        .join(name);
    let result = host
        .rotate_with(&|step| {
            if step == Step::Switch {
                std::fs::write(&copy, "damaged").unwrap();
            }
        })
        .await;
    assert!(result.unwrap_err().to_string().contains("damaged"));
    let live = std::fs::read(host.first_secret()).unwrap();
    assert!(live == before[&host.first_secret()]);
}

/// The result, and the events in the key directory and the store.
fn observe_rotation(
    host: &Host,
    ask: bool,
    fail: impl FnMut(&DiskEvent) -> bool,
) -> (Result<Outcome>, Vec<DiskEvent>) {
    let run = || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let rotation = host.rotation(&|_| {});
            let backup = host.root.join("observed.tar");
            if ask {
                rotation.rotate(&backup, approve).await
            } else {
                rotation.rotate(&backup, must_not_ask).await
            }
        })
    };
    disk::observe(run, fail)
}

fn position(events: &[DiskEvent], matches: impl Fn(&DiskEvent) -> bool) -> usize {
    events.iter().position(matches).expect("no such event")
}

#[tokio::test]
async fn everything_is_on_disk_before_it_is_relied_on() {
    let _environment = ENVIRONMENT.lock().await;
    let host = Host::new().await;
    // As the kernel names it.
    let keys = std::fs::canonicalize(host.keys()).unwrap();
    let root = keys.parent().unwrap();
    let inode = |path: &Path| std::fs::metadata(path).unwrap().ino();
    let first_inode = inode(&host.first_secret());

    let (outcome, events) = observe_rotation(&host, true, |_| false);
    let Outcome::Rotated(files) = outcome.unwrap() else {
        panic!("nothing was rotated");
    };
    assert_ne!(inode(&host.first_secret()), first_inode);

    let sync = |path: &Path| DiskEvent::Sync(path.into());
    let renamed_to = |target: &Path| {
        position(
            &events,
            |event| matches!(event, DiskEvent::Rename { to, .. } if to == target),
        )
    };
    let commit = renamed_to(&keys.join("key-rotation.switching"));
    let erasing = keys.join("key-rotation.erasing");
    let finish = renamed_to(&erasing);

    // The backup, and its name.
    let backup = position(&events, |event| *event == sync(&root.join("observed.tar")));
    assert!(events[backup..commit].contains(&sync(root)));

    // Every copy, then every directory that names it, then the commit. What was
    // committed is what gets erased in the end.
    let committed: Vec<PathBuf> = events[finish..]
        .iter()
        .filter_map(|event| match event {
            DiskEvent::Remove(path) => path.strip_prefix(&erasing).ok(),
            _ => None,
        })
        .map(|path| {
            keys.join("key-rotation.preparing")
                .components()
                .chain(path.components())
                .collect()
        })
        .collect();
    assert!(committed.len() > 2 * files.len());
    let last_sync = |path: &Path| {
        events[..commit]
            .iter()
            .rposition(|event| *event == sync(path))
            .unwrap_or_else(|| panic!("{path:?} was not synced before the commit"))
    };
    for path in &committed {
        if path.file_name().unwrap() != "key-rotation.preparing" {
            assert!(
                last_sync(path) < last_sync(path.parent().unwrap()),
                "{path:?}"
            );
        }
    }
    assert_eq!(events[commit + 1], sync(&keys));

    // The marker comes before any exchange, and each exchange is complete before the next.
    let temp = |target: &Path| target.with_file_name(".alohomora-rotating");
    let marker = keys.join("retired-local-keys");
    let marked = renamed_to(&marker);
    assert_eq!(events[marked - 1], sync(&temp(&marker)));
    assert_eq!(events[marked + 1], sync(&keys));
    for file in &files {
        let target = std::fs::canonicalize(file).unwrap();
        let at = renamed_to(&target);
        assert!(commit < marked && marked < at && at < finish);
        assert_eq!(events[at - 1], sync(&temp(&target)));
        assert_eq!(events[at + 1], sync(target.parent().unwrap()));
        // The old contents are overwritten.
        let replaced = format!("{} (deleted)", target.display());
        assert_eq!(events[at + 2], sync(Path::new(&replaced)));
    }

    // Nothing old is erased before it is certain that it is no longer needed.
    assert_eq!(events[finish + 1], sync(&keys));
    for (index, event) in events.iter().enumerate().skip(commit) {
        if let DiskEvent::Remove(path) = event {
            let is_temp = path.ends_with(".alohomora-rotating");
            let is_pairing = path.starts_with(keys.join("temp-pairing-keys"));
            assert!(index > finish || is_temp || is_pairing, "{path:?}");
            if path.extension().is_some() && !is_temp && !path.ends_with("key-rotation.erasing") {
                assert_eq!(events[index - 1], sync(path), "not overwritten");
            }
        }
    }
    assert_eq!(*events.last().unwrap(), sync(&keys));
    host.assert_rotated().await;
}

#[tokio::test]
async fn an_exchange_that_may_not_be_on_disk_is_synced_again() {
    let _environment = ENVIRONMENT.lock().await;
    let host = Host::with_secrets(&SECRETS[..1]).await;
    interrupt(&host, |step, earlier| step == Step::Switch && earlier == 1).await;
    let dir = std::fs::canonicalize(host.first_secret().parent().unwrap()).unwrap();
    let (outcome, events) = observe_rotation(&host, false, |_| false);
    outcome.unwrap();
    let finish = position(
        &events,
        |event| matches!(event, DiskEvent::Rename { to, .. } if to.ends_with("key-rotation.erasing")),
    );
    assert!(events[..finish].contains(&DiskEvent::Sync(dir)));
}

/// Interrupt a rotation at the first step for which `when` holds, given how
/// often that step was reached before.
async fn interrupt(host: &Host, when: impl Fn(Step, usize) -> bool + Sync) {
    let seen = std::sync::Mutex::new(vec![]);
    let result = AssertUnwindSafe(host.rotate_with(&|step| {
        let earlier = {
            let mut seen = seen.lock().unwrap();
            seen.push(step);
            seen.iter().filter(|other| **other == step).count() - 1
        };
        if when(step, earlier) {
            panic!("simulated crash");
        }
    }))
    .catch_unwind()
    .await;
    assert!(result.is_err(), "the step was not reached");
}

#[tokio::test]
async fn an_io_error_after_the_commit_says_how_to_continue() {
    let _environment = ENVIRONMENT.lock().await;
    let host = Host::with_secrets(&SECRETS[..1]).await;
    let assert_can_continue = |result: Result<Outcome>| {
        let error = result.unwrap_err().to_string();
        assert!(error.contains("run this command again"), "{error}");
        assert!(error.contains("no approval needed"), "{error}");
    };

    // The commit takes effect, but cannot be made durable.
    let mut committed = false;
    let (result, _) = observe_rotation(&host, true, |event| {
        let after_commit = std::mem::take(&mut committed);
        committed =
            matches!(event, DiskEvent::Rename { to, .. } if to.ends_with("key-rotation.switching"));
        after_commit
    });
    assert_can_continue(result);
    assert!(use_keys(&host.keys()).is_err());

    // From there, let every operation fail once.
    let saved = host.save();
    for failing in 0.. {
        host.restore(&saved);
        let mut count = 0;
        let (result, _) = observe_rotation(&host, false, |_| {
            count += 1;
            count == failing + 1
        });
        if count <= failing {
            result.unwrap();
            assert!(failing > 20, "only {failing} operations");
            break;
        }
        assert_can_continue(result);
        let rotation = host.rotation(&|_| {});
        // Only the last sync comes after everything is done.
        if std::fs::read_dir(host.keys()).unwrap().any(|entry| {
            let name = entry.unwrap().file_name();
            name.to_str().unwrap().starts_with("key-rotation.")
        }) {
            rotation
                .rotate(&host.new_backup(), must_not_ask)
                .await
                .unwrap();
        }
        use_keys(&host.keys()).unwrap();
    }
    host.assert_rotated().await;
}

#[tokio::test]
async fn the_backup_restores_the_old_state_as_a_whole() {
    let _environment = ENVIRONMENT.lock().await;
    let host = Host::new().await;
    // One backup covers a store that is inside the key directory, too.
    for inside in [false, true] {
        if inside {
            std::fs::rename(host.root.join("store"), host.keys().join("store")).unwrap();
            std::env::set_var("PASSWORD_STORE_DIR", host.keys().join("store"));
        }
        let store = std::path::PathBuf::from(std::env::var_os("PASSWORD_STORE_DIR").unwrap());
        let contents = |files: &mut Snapshot| {
            for dir in [host.keys(), store.join("secret-service")] {
                add_files(&dir, files);
            }
        };
        let mut before = Snapshot::new();
        contents(&mut before);

        let backup = host.new_backup();
        let rotation = host.rotation(&|_| {});
        rotation.rotate(&backup, approve).await.unwrap();
        let mode = std::fs::metadata(&backup).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // It is not overwritten, and nothing happens without a backup.
        let mut rotated = Snapshot::new();
        contents(&mut rotated);
        for unusable in [backup.clone(), host.keys().join("b.tar"), "b.tar".into()] {
            let error = rotation.rotate(&unusable, approve).await.unwrap_err();
            assert!(error.to_string().contains("nothing was changed"), "{error}");
        }
        let mut still = Snapshot::new();
        contents(&mut still);
        assert!(still == rotated);

        // As in the README.
        let aside = host.root.join(format!("aside-{inside}"));
        std::fs::create_dir(&aside).unwrap();
        std::fs::rename(host.keys(), aside.join("keys")).unwrap();
        if !inside {
            std::fs::rename(store.join("secret-service"), aside.join("store")).unwrap();
        }
        let status = std::process::Command::new("tar")
            .args(["-C", "/", "-xpf"])
            .arg(&backup)
            .status();
        assert!(status.unwrap().success());
        let mut restored = Snapshot::new();
        contents(&mut restored);
        assert!(restored == before);
    }
}

#[tokio::test]
async fn refuses_during_an_upgrade() {
    let _environment = ENVIRONMENT.lock().await;
    let host = Host::with_secrets(&SECRETS[..1]).await;
    let before = host.snapshot();
    let rotation = host.rotation(&|_| {});
    let refusal = || async {
        let checked = rotation.check(must_not_ask).await.unwrap_err().to_string();
        let backup = host.new_backup();
        let rotated = rotation.rotate(&backup, must_not_ask).await.unwrap_err();
        assert!(host.snapshot() == before);
        assert_eq!(checked, rotated.to_string());
        checked
    };
    std::fs::create_dir(host.upgrades()).unwrap();
    std::fs::write(host.upgrades().join("phase"), "swapped\n").unwrap();
    assert!(refusal().await.contains("rollback.sh"));
    std::fs::remove_file(host.upgrades().join("phase")).unwrap();

    // The scripts hold this lock with flock(1) while they run.
    let mut script = std::process::Command::new("flock")
        .arg(host.upgrades().join(".lock"))
        .args(["sh", "-c", "echo locked; read -r _"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let mut output = std::io::BufReader::new(script.stdout.take().unwrap());
    std::io::BufRead::read_line(&mut output, &mut line).unwrap();
    assert_eq!(line, "locked\n");
    assert!(refusal().await.contains("is running"));
    drop(script.stdin.take());
    script.wait().unwrap();

    // Nor can one start during a rotation.
    host.rotate_with(&|_| {
        let free = std::process::Command::new("flock")
            .args(["--nonblock"])
            .arg(host.upgrades().join(".lock"))
            .arg("true")
            .status();
        assert!(!free.unwrap().success());
    })
    .await
    .unwrap();
    host.assert_rotated().await;
}

#[tokio::test]
async fn secrets_in_the_old_format_are_explained() {
    let _environment = ENVIRONMENT.lock().await;
    let host = Host::new().await;
    let before = host.snapshot();
    // Only the local key's layer, as versions before the second layer wrote them.
    let passphrase = key_store::key_to_passphrase(&host.device.local_key);
    for (name, value) in [("old_one", "value"), ("old_two", "\u{c3}\u{a9}t\u{e9}")] {
        let mut gpg = std::process::Command::new("gpg")
            .args(["--batch", "--pinentry-mode", "loopback"])
            .args(["--passphrase-fd", "0", "--symmetric", "-o"])
            .arg(host.store().join(format!("default/{name}.gpg")))
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let input = passphrase.unlock_str(|passphrase| format!("{passphrase}\n{value}"));
        std::io::Write::write_all(&mut gpg.stdin.take().unwrap(), input.as_bytes()).unwrap();
        assert!(gpg.wait().unwrap().success());
    }
    std::fs::write(host.store().join("default/broken.gpg"), "broken").unwrap();

    let error = host.rotation(&|_| {}).check(approve).await.unwrap_err();
    let error = error.to_string();
    let line = |name: &str| error.lines().find(|line| line.contains(name)).unwrap();
    assert!(line("default/old_one.gpg").contains("old single-layer format"));
    assert!(line("default/old_two.gpg").contains("old single-layer format"));
    assert!(!line("default/broken.gpg").contains("single-layer"));
    assert!(host.rotate().await.is_err());
    for (path, contents) in before {
        assert!(std::fs::read(path).unwrap() == contents);
    }
}

#[tokio::test]
async fn refuses_what_it_cannot_rotate_completely() {
    let _environment = ENVIRONMENT.lock().await;
    let host = Host::new().await;
    let stray = host.store().join("other/deeper/stray.gpg");
    let check = || async {
        let before = host.snapshot();
        let rotation = host.rotation(&|_| {});
        let checked = rotation.check(approve).await.map(drop);
        let rotated = host.rotate().await.map(drop);
        assert!(host.snapshot() == before);
        assert_eq!(checked.is_err(), rotated.is_err());
        checked.map_err(|err| err.to_string())
    };

    // A file that the current keys do not open would be lost for good.
    std::fs::create_dir(stray.parent().unwrap()).unwrap();
    std::fs::write(&stray, "not ours").unwrap();
    assert!(check().await.unwrap_err().contains("stray.gpg"));
    std::fs::remove_file(&stray).unwrap();
    std::os::unix::fs::symlink("/dev/null", &stray).unwrap();
    assert!(check().await.unwrap_err().contains("symlink"));
    std::fs::remove_file(&stray).unwrap();

    // An approval that did not come from this host's master key.
    let rotation = host.rotation(&|_| {});
    let forged = |_| async { key_store::generate_random_secret_key() };
    assert!(rotation.rotate(&host.new_backup(), forged).await.is_err());
    let denied = |_| async { Err(Error::PermissionDenied) };
    assert!(rotation.rotate(&host.new_backup(), denied).await.is_err());

    // The wrong store.
    std::env::set_var("PASSWORD_STORE_DIR", host.root.join("elsewhere"));
    assert!(check().await.unwrap_err().contains("wrong store"));
    assert!(!host.root.join("elsewhere").exists());
}

#[tokio::test]
async fn a_dry_run_changes_nothing_and_lists_what_a_rotation_replaces() {
    let _environment = ENVIRONMENT.lock().await;
    let host = Host::new().await;
    let before = host.snapshot();
    let rotation = host.rotation(&|_| {});
    // As while the service runs.
    let in_use = use_keys(&host.keys()).unwrap();
    let files = rotation.check(approve).await.unwrap();
    assert!(host.snapshot() == before);
    let error = rotation
        .rotate(&host.new_backup(), must_not_ask)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("in use"), "{error}");
    drop(in_use);

    assert_eq!(host.rotate().await.unwrap(), Outcome::Rotated(files));
}

#[tokio::test]
async fn the_keys_cannot_be_used_during_a_rotation() {
    let _environment = ENVIRONMENT.lock().await;
    let host = Host::new().await;
    host.rotate_with(&|_| assert!(use_keys(&host.keys()).is_err()))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_file_changed_during_the_switch_is_not_overwritten() {
    let _environment = ENVIRONMENT.lock().await;
    let host = Host::new().await;
    let secret = host.first_secret();
    let changed = AtomicBool::new(false);
    let result = host
        .rotate_with(&|step| {
            if step == Step::Switch && !changed.swap(true, Ordering::SeqCst) {
                std::fs::write(&secret, "someone else's").unwrap();
                std::fs::write(host.store().join("other/odd name.gpg"), "also").unwrap();
            }
        })
        .await;
    assert!(result.is_err());
    assert!(use_keys(&host.keys()).is_err());

    // Following the advice in the message completes it.
    let rotation = host.rotation(&|_| {});
    for path in [host.store().join("other/odd name.gpg"), secret] {
        assert!(rotation
            .rotate(&host.new_backup(), must_not_ask)
            .await
            .is_err());
        std::fs::rename(&path, host.root.join("moved")).unwrap();
    }
    rotation
        .rotate(&host.new_backup(), must_not_ask)
        .await
        .unwrap();
    host.assert_rotated().await;
}
