//! Key rotation, with throwaway keys, a private gpg home and a stand-in for
//! systemd-creds. Interruptions are panics at a checkpoint: like a crash, they
//! run no clean-up code of the rotation.

mod common;

use std::{
    collections::BTreeMap,
    os::unix::fs::{MetadataExt, PermissionsExt},
    panic::AssertUnwindSafe,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::{Duration, SystemTime},
};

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

    /// Every file, except for gpg's own.
    fn snapshot(&self) -> Snapshot {
        fn add(dir: &Path, files: &mut Snapshot) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    add(&path, files);
                } else {
                    files.insert(path.clone(), std::fs::read(path).unwrap());
                }
            }
        }
        let mut files = Snapshot::new();
        add(&self.keys(), &mut files);
        add(&self.root.join("store"), &mut files);
        files
    }

    async fn rotate_with(&self, checkpoint: &(dyn Fn(Step) + Sync)) -> Result<Outcome> {
        let rotation = Rotation {
            key_dir: self.keys(),
            checkpoint,
        };
        rotation.rotate(approve).await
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
    assert_eq!(after.len(), before.len() - 1);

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
        let rotation = Rotation {
            key_dir: host.keys(),
            checkpoint: &|_| {},
        };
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
                let error = started.unwrap_err().to_string();
                assert!(error.contains("--rotate-keys"), "{error}");
                // The service itself refuses too, before it does anything else.
                let args = argh::FromArgs::from_args(&["service"], &[]).unwrap();
                let refused = pass_secret_service::run(args).await;
                assert_eq!(refused.unwrap_err().to_string(), error);
                assert!(rotation.check(must_not_ask).await.is_err());
                let outcome = rotation.rotate(must_not_ask).await;
                assert!(matches!(outcome.unwrap(), Outcome::Rotated(_)));
            }
            Step::Erase => {
                started.unwrap();
                let outcome = rotation.rotate(must_not_ask).await;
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
async fn refuses_what_it_cannot_rotate_completely() {
    let _environment = ENVIRONMENT.lock().await;
    let host = Host::new().await;
    let stray = host.store().join("other/deeper/stray.gpg");
    let check = || async {
        let before = host.snapshot();
        let rotation = Rotation {
            key_dir: host.keys(),
            checkpoint: &|_| {},
        };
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
    let rotation = Rotation {
        key_dir: host.keys(),
        checkpoint: &|_| {},
    };
    let forged = |_| async { key_store::generate_random_secret_key() };
    assert!(rotation.rotate(forged).await.is_err());
    let denied = |_| async { Err(Error::PermissionDenied) };
    assert!(rotation.rotate(denied).await.is_err());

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
    let rotation = Rotation {
        key_dir: host.keys(),
        checkpoint: &|_| {},
    };
    // As while the service runs.
    let in_use = use_keys(&host.keys()).unwrap();
    let files = rotation.check(approve).await.unwrap();
    assert!(host.snapshot() == before);
    let error = rotation.rotate(must_not_ask).await.unwrap_err().to_string();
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
    let rotation = Rotation {
        key_dir: host.keys(),
        checkpoint: &|_| {},
    };
    for path in [host.store().join("other/odd name.gpg"), secret] {
        assert!(rotation.rotate(must_not_ask).await.is_err());
        std::fs::rename(&path, host.root.join("moved")).unwrap();
    }
    rotation.rotate(must_not_ask).await.unwrap();
    host.assert_rotated().await;
}
