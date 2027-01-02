//! The whole migration, on a machine that is only a directory, with an old store that the old daemon's own code
//! made. **All secrets are dummies.**

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, HashMap},
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    panic::{catch_unwind, panic_any, AssertUnwindSafe},
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, LazyLock},
};

use zeroize::Zeroizing;

use super::{
    copies::Tree,
    journal::{last_set_aside, open_directory, CutOver, Journal, Phase},
    old_store::{OldKeys, OldStore, LOCAL_KEY},
    old_system::{self, FILES, PAM, PASSWORD_STORE, SOCKET, STATE, UNIT_FILE},
    switch,
    system::Machine,
    transfer, Migrate, Standing, CURRENT, DIRECTORY,
};
use crate::{
    key_store::{encrypt_aes256_gcm, generate_random_secret_key, key_to_passphrase, SecureKey},
    pass::PasswordStore,
    root_core::{
        disk::PrivateDirectory,
        keys::{Argon2Cost, LocalKeySealer, Passphrase},
        store::{Label, Store},
        tests::support::{TestSealer, CHEAP, NEW_PASSWORD},
    },
    secret_store::{redb::RedbSecretStore, SecretStore},
    test_support::TempDir,
    tool::{failed, sudo_rules::LinuxPassword, ToolError},
};

const OLD_PAM: &str = include_str!("../../../pam/pam-sudo");
const NEW_LINES: &str = "# what `alohomora sudo on` adds\n";
const ZZ: &str = "/etc/sudoers.d/zz-alohomora";
const START: u64 = 1_800_000_000_000;

/// A machine with the old daemon, made once.
struct Old {
    root: TempDir,
    master: SecureKey,
}

/// Label, attributes and value.
const SECRETS: [(&str, &str, &[u8]); 3] = [
    ("mail", "imap", b"dummy-value-one"),
    (
        "with \u{1F511} and \"quotes\"",
        "x",
        b"dummy\0value\xfftwo\n",
    ),
    // It is called nothing, and holds nothing.
    ("", "nothing", b""),
];

fn put(path: &Path, text: impl AsRef<[u8]>, mode: u32) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

static OLD: LazyLock<Old> = LazyLock::new(|| {
    let root = TempDir::new();
    let at = |path: &str| root.path().join(path.trim_start_matches('/'));
    let [master, local] = [(); 2].map(|()| generate_random_secret_key().unwrap());
    let store = at(PASSWORD_STORE);
    fs::create_dir_all(&store).unwrap();
    let sealed = local.unlock(|key| key.iter().map(|byte| !byte).collect::<Vec<u8>>());
    put(&at(STATE).join(LOCAL_KEY), sealed, 0o600);
    for device in ["android/one", "local/two"] {
        let sealed = master
            .unlock(|key| encrypt_aes256_gcm(&local, key))
            .unwrap();
        let path = at(STATE)
            .join("device-keys")
            .join(device)
            .join("enc_secret_key.bin");
        sealed.unlock_slice(|sealed| put(&path, sealed, 0o600));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    runtime.unwrap().block_on(async {
        let pass = PasswordStore::from_env(Some(store.clone()), key_to_passphrase(&local)).unwrap();
        let store = RedbSecretStore::new(&pass).await.unwrap();
        let alias = Some("default".to_owned());
        let first = store
            .create_collection(Some("Login".into()), alias)
            .await
            .unwrap();
        let second = store
            .create_collection(Some("to be unnamed".into()), None)
            .await
            .unwrap();
        store
            .set_label(second.clone(), String::new())
            .await
            .unwrap();
        for (number, (label, service, value)) in SECRETS.into_iter().enumerate() {
            let attributes = HashMap::from([("service".to_owned(), service.to_owned())]);
            let collection = if number == 2 { &second } else { &first };
            let label = Some(label.to_owned());
            let attributes = Arc::new(attributes);
            let made = store.create_secret(
                collection.clone(),
                label,
                value.to_vec(),
                attributes,
                &master,
            );
            made.await.unwrap();
        }
        // It leaves its label behind.
        let gone = store.create_secret(
            first.clone(),
            Some("gone".into()),
            b"x".to_vec(),
            Arc::default(),
            &master,
        );
        let gone = gone.await.unwrap();
        store.delete_secret(first, gone).await.unwrap();
    });
    for (path, text, mode) in [
        (
            "/usr/local/lib/alohomora/pass-secret-service",
            "the old daemon",
            0o755,
        ),
        (UNIT_FILE, "the old unit", 0o644),
        (PAM, OLD_PAM, 0o644),
        ("/etc/pam.d/sudo-i", "@include common-auth\n", 0o644),
        (
            "/etc/sudoers.d/90-cloud-init-users",
            "ubuntu ALL=(ALL) ALL\n",
            0o440,
        ),
        ("/usr/bin/alohomora", "the new command", 0o755),
        (
            "/usr/lib/systemd/system/alohomora-core.service",
            "the new unit",
            0o644,
        ),
        (SOCKET, "", 0o600),
    ] {
        put(&at(path), text, mode);
    }
    fs::create_dir_all(at("/var/lib")).unwrap();
    Old { root, master }
});

/// The same machine, but for what a power cut makes of it.
struct Fake {
    root: TempDir,
    is_enabled: Cell<bool>,
    old_runs: Cell<bool>,
    /// The new daemon has its store locked while it runs.
    core: RefCell<Option<PrivateDirectory>>,
    programs: RefCell<Option<String>>,
    now: Cell<u64>,
    steps: RefCell<Vec<String>>,
    /// Before the step of this number.
    at_step: Cell<Option<(usize, Disturb)>>,
    /// Before the step of this name, once.
    #[allow(clippy::type_complexity)]
    hook: RefCell<Option<(&'static str, Box<dyn FnOnce(&Fake)>)>>,
    broken: Cell<Option<&'static str>>,
    linux_password: Cell<LinuxPassword>,
    said: RefCell<String>,
    agrees: Cell<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Disturb {
    Error,
    Crash,
    PowerCut,
}

struct Crash;

impl Fake {
    fn new() -> Self {
        let root = TempDir::new();
        let mut from = OLD.root.path().as_os_str().to_owned();
        from.push("/.");
        let copied = Command::new("cp")
            .arg("-a")
            .arg(from)
            .arg(root.path())
            .status();
        assert!(copied.unwrap().success());
        Self {
            root,
            is_enabled: Cell::new(true),
            old_runs: Cell::new(true),
            core: RefCell::default(),
            programs: RefCell::default(),
            now: Cell::new(START),
            steps: RefCell::default(),
            at_step: Cell::default(),
            hook: RefCell::default(),
            broken: Cell::default(),
            linux_password: Cell::new(LinuxPassword::Usable),
            said: RefCell::default(),
            agrees: Cell::new(true),
        }
    }

    fn start_old(&self) -> Result<(), ToolError> {
        assert!(!self.at(CURRENT).exists(), "the new daemon could start too");
        if !self.at(UNIT_FILE).exists() {
            return Err(failed("no unit"));
        }
        self.old_runs.set(true);
        put(&self.at(SOCKET), "", 0o600);
        Ok(())
    }

    fn start_core(&self) -> Result<(), ToolError> {
        if self.at(CURRENT).join("store").exists() && self.core.borrow().is_none() {
            assert!(
                !self.old_runs.get() && !self.is_enabled.get(),
                "the old daemon could run too"
            );
            *self.core.borrow_mut() = Some(open_directory(&self.at(CURRENT)).unwrap());
        }
        Ok(())
    }

    fn reboot(&self) {
        self.old_runs.set(false);
        self.core.take();
        let _ = fs::remove_file(self.at(SOCKET));
        if self.is_enabled.get() {
            self.start_old().unwrap();
        }
        self.start_core().unwrap();
    }

    /// What `alohomora sudo on` does.
    fn sudo_on(&self) {
        let pam = self.at(PAM);
        put(
            &pam,
            format!("{NEW_LINES}{}", fs::read_to_string(&pam).unwrap()),
            0o644,
        );
        put(&self.at(ZZ), "Defaults timestamp_timeout=0\n", 0o440);
    }

    fn breaks_before(&self, name: &'static str, what: impl FnOnce(&Self) + 'static) {
        *self.hook.borrow_mut() = Some((name, Box::new(what)));
    }

    /// Of the whole old system.
    fn old_files(&self) -> BTreeMap<String, Tree> {
        let paths = FILES.into_iter().chain([STATE]);
        paths
            .map(|path| (path.to_owned(), Tree::of(&self.at(path)).unwrap()))
            .collect()
    }

    fn phase(&self) -> Option<Phase> {
        let now: Option<CutOver> = Journal::read_in(&self.at(DIRECTORY)).unwrap();
        now.map(|cut_over| cut_over.phase)
    }

    fn migrate_with(&self, more: &[&str]) -> Result<String, ToolError> {
        let arguments = [&["migrate"], more].concat();
        let options: Migrate =
            argh::FromArgs::from_args(&["alohomora-migrate"], &arguments[1..]).unwrap();
        let password = || async { Ok(Zeroizing::new(NEW_PASSWORD.to_owned())) };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(super::migrate(self, &options, password))
    }

    fn migrate(&self) -> Result<String, ToolError> {
        self.migrate_with(&[])
    }

    fn rollback(&self) -> Result<String, ToolError> {
        super::rollback(self, false)
    }

    /// Runs it until the disturbance. Whether that came before the end.
    fn crashes(
        &self,
        number: usize,
        how: Disturb,
        run: impl FnOnce(&Self) -> Result<String, ToolError>,
    ) -> bool {
        self.steps.take();
        self.at_step.set(Some((number, how)));
        let end = catch_unwind(AssertUnwindSafe(|| run(self)));
        let came = self.at_step.take().is_none();
        match end {
            Err(crash) => assert!(
                crash.is::<Crash>(),
                "another panic: {:?}",
                crash.downcast_ref::<String>()
            ),
            Ok(end) => assert_eq!(end.is_err(), came, "{end:?}"),
        }
        if came && how == Disturb::PowerCut {
            self.reboot();
        }
        came
    }

    fn is_old(&self) {
        assert_eq!(self.phase(), None);
        assert!(
            self.old_runs.get() && self.is_enabled.get(),
            "the old daemon has to run"
        );
        assert!(self.core.borrow().is_none() && !self.at(CURRENT).exists());
        assert!(!self.at(ZZ).exists());
        assert_eq!(*self.programs.borrow(), None);
        for (path, tree) in Fake::new().old_files() {
            assert_eq!(Tree::of(&self.at(&path)).unwrap(), tree, "{path}");
        }
    }

    fn is_new(&self) {
        assert!(
            matches!(self.phase(), Some(Phase::Open { .. })),
            "{:?}",
            self.phase()
        );
        assert!(!self.old_runs.get() && !self.is_enabled.get());
        assert!(self.core.borrow().is_some(), "the new daemon has to run");
        assert_eq!(self.programs.borrow().as_deref(), Some("1000"));
        let pam = fs::read_to_string(self.at(PAM)).unwrap();
        assert!(!pam.contains("sudo-alohomora-auth") && pam.contains("@include common-auth"));
        let mut expected = Fake::new().old_files();
        expected.insert(PAM.to_owned(), Tree::of(&self.at(PAM)).unwrap());
        assert_eq!(
            self.old_files(),
            expected,
            "nothing else of the old system is changed"
        );
        self.with_store(has_all);
    }

    /// As the new daemon would use it.
    fn with_store<T>(&self, use_it: impl FnOnce(&Store<PrivateDirectory>) -> T) -> T {
        let core = self.core.take();
        let was_running = core.is_some();
        drop(core);
        let result = use_it(&transfer::open(self, &self.at(CURRENT)).unwrap());
        if was_running {
            self.start_core().unwrap();
        }
        result
    }
}

impl Machine for Fake {
    const COST: Argon2Cost = CHEAP;

    fn at(&self, path: &str) -> PathBuf {
        self.root.path().join(path.trim_start_matches('/'))
    }

    fn run(&self, program: &str, arguments: &[&str]) -> Result<String, ToolError> {
        let line = format!("{program} {}", arguments.join(" "));
        if self
            .broken
            .get()
            .is_some_and(|broken| line.starts_with(broken))
        {
            return Err(failed(format!("{line}: broken on purpose")));
        }
        let old = old_system::UNIT;
        match (program, arguments) {
            ("systemctl", ["show", ..]) => {
                return Ok(format!(
                    "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus PASSWORD_STORE_DIR={PASSWORD_STORE}"
                ))
            }
            ("systemctl", ["disable", unit]) if *unit == old => self.is_enabled.set(false),
            ("systemctl", ["enable", unit]) if *unit == old => self.is_enabled.set(true),
            ("systemctl", ["stop", unit]) if *unit == old => {
                self.old_runs.set(false);
                let _ = fs::remove_file(self.at(SOCKET));
            }
            ("systemctl", ["start", unit]) if *unit == old => self.start_old()?,
            ("systemctl", ["is-active", _, unit]) if *unit == old => {
                return self.old_runs.get().then(String::new).ok_or_else(|| failed("inactive"))
            }
            ("systemctl", ["stop", units @ ..]) if units.contains(&"alohomora-core.service") => {
                self.core.take();
            }
            ("systemctl", ["start", "alohomora-core.service"]) => {
                self.start_core()?;
                assert!(self.core.borrow().is_some(), "there is no store");
            }
            ("/usr/bin/alohomora", ["programs", "on", "--user", user]) => {
                *self.programs.borrow_mut() = Some((*user).to_owned());
            }
            ("/usr/bin/alohomora", ["programs", "off"]) => *self.programs.borrow_mut() = None,
            ("/usr/bin/alohomora", ["sudo", "off"]) => {
                let pam = fs::read_to_string(self.at(PAM)).unwrap();
                put(&self.at(PAM), pam.replace(NEW_LINES, ""), 0o644);
                let _ = fs::remove_file(self.at(ZZ));
            }
            ("systemctl", ["daemon-reload"] | ["start", "alohomora-network.service"])
            | ("visudo", ["-c"])
            | ("gpg", ["--version"]) => {}
            _ => panic!("{line}"),
        }
        Ok(String::new())
    }

    fn sealer(&self) -> Result<impl LocalKeySealer, ToolError> {
        Ok(TestSealer)
    }

    fn unseal_old(&self, file: &Path) -> Result<Zeroizing<Vec<u8>>, ToolError> {
        Ok(Zeroizing::new(
            fs::read(file)?.iter().map(|byte| !byte).collect(),
        ))
    }

    fn linux_password(&self) -> Result<Option<(String, LinuxPassword)>, ToolError> {
        Ok(Some(("tester".to_owned(), self.linux_password.get())))
    }

    fn wait_until(&self, is_so: impl Fn() -> bool) -> bool {
        is_so()
    }

    fn now(&self) -> u64 {
        // Each cut-over has a directory of its own.
        self.now.set(self.now.get() + 1);
        self.now.get()
    }

    fn say(&self, text: &str) {
        *self.said.borrow_mut() += &format!("{text}\n");
    }

    fn agrees(&self, _: &str) -> Result<bool, ToolError> {
        self.step("the question")?;
        Ok(self.agrees.get())
    }

    fn step(&self, name: &str) -> Result<(), ToolError> {
        self.steps.borrow_mut().push(name.to_owned());
        if self
            .hook
            .borrow()
            .as_ref()
            .is_some_and(|(at, _)| *at == name)
        {
            let (_, hook) = self.hook.take().unwrap();
            hook(self);
        }
        match self.at_step.get() {
            Some((number, how)) if self.steps.borrow().len() == number => {
                self.at_step.set(None);
                match how {
                    Disturb::Error => Err(failed(format!("an error on purpose before \"{name}\""))),
                    _ => panic_any(Crash),
                }
            }
            _ => Ok(()),
        }
    }
}

fn password() -> Passphrase {
    Passphrase::new(Zeroizing::new(NEW_PASSWORD.to_owned()))
}

/// Every secret of the old store, as the test made it.
fn has_all(store: &Store<PrivateDirectory>) {
    let (_, master) = store.open_with_password(&password()).unwrap();
    let collections: BTreeMap<_, _> = store
        .collections()
        .unwrap()
        .into_iter()
        .map(|one| (one.id, one.info))
        .collect();
    assert_eq!(collections.len(), 2);
    let mut left = store.items().unwrap();
    for (label, service, value) in SECRETS {
        let at = left
            .iter()
            .position(|item| item.metadata.attributes["service"] == service);
        let item = left.remove(at.unwrap_or_else(|| panic!("{service} is missing")));
        let found = item.metadata.label.as_ref().map_or("", Label::as_str);
        assert_eq!(found, label);
        assert_eq!(**store.read_secret(&master, &item.id).unwrap(), *value);
        let collection = &collections[&item.collection];
        let is_named = !label.is_empty();
        assert_eq!(collection.label.as_str() == "Login", is_named);
        assert_eq!(collection.aliases.contains("default"), is_named);
        assert!(
            is_named
                || collection
                    .label
                    .as_str()
                    .starts_with("Unnamed collection (")
        );
    }
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn every_secret_arrives_and_nothing_old_is_changed() {
    let machine = Fake::new();
    let said = machine.migrate().unwrap();
    machine.is_new();
    assert!(
        said.contains("3 secrets were moved and compared."),
        "{said}"
    );
    assert!(
        said.contains("A collection had no name. It is now called \"Unnamed collection ("),
        "{said}"
    );
    assert!(said.contains("You can go back until"), "{said}");
    let again = machine.migrate().unwrap_err().to_string();
    assert!(again.contains("in use already"), "{again}");
    machine.is_new();
}

/// All keys are new, and neither these nor a value are anywhere on the disk.
#[test]
fn no_key_is_used_again_or_written_down() {
    let machine = Fake::new();
    machine.migrate().unwrap();
    let mut wanted: Vec<Vec<u8>> = SECRETS[..2]
        .iter()
        .map(|(.., value)| value.to_vec())
        .collect();
    wanted.push(NEW_PASSWORD.into());
    machine.with_store(|store| {
        let (_, master) = store.open_with_password(&password()).unwrap();
        master.expose(|new| {
            OLD.master.unlock(|old| assert_ne!(old, new));
            wanted.push(new.to_vec());
        });
    });
    OLD.master.unlock(|old| wanted.push(old.to_vec()));
    let in_hex: Vec<_> = wanted
        .iter()
        .map(|one| hex::encode(one).into_bytes())
        .collect();
    wanted.extend(in_hex);
    let sealed = |directory: &str, name: &str| fs::read(machine.at(directory).join(name)).unwrap();
    assert_ne!(sealed(STATE, LOCAL_KEY), sealed(CURRENT, "local_key.cred"));
    let mut left = vec![machine.root.path().to_owned()];
    let mut files = 0;
    while let Some(path) = left.pop() {
        if path.is_dir() {
            left.extend(
                fs::read_dir(path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
            continue;
        }
        files += 1;
        let text = fs::read(&path).unwrap();
        for one in &wanted {
            let is_there = text.windows(one.len()).any(|part| part == one);
            assert!(
                !is_there,
                "{} has {:?}",
                path.display(),
                String::from_utf8_lossy(one)
            );
        }
    }
    assert!(files > 30, "{files}");
}

/// Each is found, and leaves the old daemon as it was.
#[test]
fn any_mismatch_stops_it_with_the_old_store_untouched() {
    fn first_file(directory: &Path) -> PathBuf {
        let mut files: Vec<_> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        files.sort();
        files.remove(0)
    }
    fn in_the_making(machine: &Fake, what: &str) -> PathBuf {
        first_file(
            &first_file(&machine.at(DIRECTORY))
                .join("new/store")
                .join(what),
        )
    }
    type Fault = (&'static str, fn(&Fake), &'static str);
    let faults: [Fault; 5] = [
        (
            "check the new store",
            |machine| fs::remove_file(in_the_making(machine, "items")).unwrap(),
            "is missing in",
        ),
        (
            "check the new store",
            |machine| {
                let path = in_the_making(machine, "items");
                let mut text = fs::read(&path).unwrap();
                *text.last_mut().unwrap() ^= 1;
                fs::write(&path, text).unwrap();
            },
            "The new store is damaged",
        ),
        (
            "check the new store",
            |machine| fs::remove_file(in_the_making(machine, "collections")).unwrap(),
            "The new store is damaged",
        ),
        (
            "check the new store",
            |machine| {
                // Another item than the old store has.
                let new = first_file(&machine.at(DIRECTORY)).join("new");
                let store = transfer::open(machine, &new).unwrap();
                let (_, master) = store.open_with_password(&password()).unwrap();
                let item = store.items().unwrap().remove(0);
                store
                    .create_item(&master, &item.collection, &item.metadata, b"more")
                    .unwrap();
            },
            "has secrets that the old one does not",
        ),
        (
            "check the new store",
            |machine| {
                let new = first_file(&machine.at(DIRECTORY)).join("new");
                let store = transfer::open(machine, &new).unwrap();
                let (_, master) = store.open_with_password(&password()).unwrap();
                let item = store.items().unwrap().remove(0);
                store
                    .replace_secret(&master, &item.id, &item.metadata, b"another")
                    .unwrap();
            },
            "has another value",
        ),
    ];
    for (step, fault, expected) in faults {
        let machine = Fake::new();
        machine.breaks_before(step, fault);
        let error = machine.migrate().unwrap_err().to_string();
        assert!(error.contains(expected), "{expected}: {error}");
        assert!(
            error.contains("Nothing was moved. The old Alohomora runs as before."),
            "{error}"
        );
        assert!(machine.hook.borrow().is_none());
        machine.is_old();
        assert_eq!(
            fs::read_dir(machine.at(DIRECTORY)).unwrap().count(),
            0,
            "{expected}"
        );
    }
}

fn an_old_secret(machine: &Fake) -> PathBuf {
    let store = OldStore::read(&machine.at(PASSWORD_STORE)).unwrap();
    let (collection, item) = store.items().next().unwrap();
    let name = format!("secret-service/{}/{}.gpg", collection.id, item.id);
    machine.at(PASSWORD_STORE).join(name)
}

#[test]
fn a_damaged_old_store_is_not_moved() {
    type Fault = (fn(&Fake), &'static str);
    let faults: [Fault; 7] = [
        (
            |machine| {
                let path = an_old_secret(machine);
                let mut text = fs::read(&path).unwrap();
                *text.last_mut().unwrap() ^= 1;
                fs::write(path, text).unwrap();
            },
            "cannot be read from the old store",
        ),
        (
            |machine| fs::remove_file(an_old_secret(machine)).unwrap(),
            "knows this secret, but it is missing",
        ),
        (
            |machine| fs::remove_dir_all(an_old_secret(machine).parent().unwrap()).unwrap(),
            "this collection is missing",
        ),
        (
            |machine| {
                put(
                    &machine
                        .at(PASSWORD_STORE)
                        .join("secret-service/collections.redb"),
                    "",
                    0o600,
                )
            },
            "it is not a redb file",
        ),
        (
            |machine| fs::create_dir(machine.at(STATE).join("key-rotation.switching")).unwrap(),
            "a change of the old keys was cut short",
        ),
        (
            |machine| {
                let path = machine
                    .at(STATE)
                    .join("device-keys/local/two/enc_secret_key.bin");
                let mut text = fs::read(&path).unwrap();
                text[40] ^= 1;
                fs::write(path, text).unwrap();
            },
            "the old local key does not open it",
        ),
        (
            |machine| fs::remove_dir_all(machine.at(STATE).join("device-keys")).unwrap(),
            "device-keys",
        ),
    ];
    for (fault, expected) in faults {
        let machine = Fake::new();
        fault(&machine);
        let before = machine.old_files();
        let error = machine.migrate().unwrap_err().to_string();
        assert!(error.contains(expected), "{expected}: {error}");
        assert_eq!(machine.old_files(), before, "{expected}");
        assert!(machine.old_runs.get() && machine.is_enabled.get() && machine.phase().is_none());
    }
}

#[test]
fn devices_with_different_keys_are_refused() {
    let machine = Fake::new();
    let local = machine
        .unseal_old(&machine.at(STATE).join(LOCAL_KEY))
        .unwrap();
    let local_bytes: [u8; 32] = local.as_slice().try_into().unwrap();
    let key = SecureKey::from_slice(&local_bytes).unwrap();
    let other = generate_random_secret_key().unwrap();
    let sealed = other
        .unlock(|other| encrypt_aes256_gcm(&key, other))
        .unwrap();
    let path = machine
        .at(STATE)
        .join("device-keys/local/two/enc_secret_key.bin");
    sealed.unlock_slice(|sealed| put(&path, sealed, 0o600));
    let error = OldKeys::open(&machine.at(STATE), &local)
        .err()
        .unwrap()
        .to_string();
    assert!(
        error.contains("another key than the other devices"),
        "{error}"
    );
}

#[test]
fn what_is_missing_is_said_before_anything_is_stopped() {
    type Fault = (fn(&Fake), &'static str);
    let faults: [Fault; 7] = [
        (
            |machine| fs::remove_file(machine.at(UNIT_FILE)).unwrap(),
            "no old Alohomora",
        ),
        (
            |machine| fs::remove_file(machine.at("/usr/bin/alohomora")).unwrap(),
            "Install the new Alohomora first",
        ),
        (
            |machine| fs::create_dir_all(machine.at(CURRENT)).unwrap(),
            "is set up here already",
        ),
        (
            |machine| put(&machine.at("/opt/alohomora-upgrade/phase"), "", 0o600),
            "An upgrade of the old",
        ),
        (
            |machine| {
                put(
                    &machine.at(PAM),
                    "auth pam_exec.so /opt/sudo-alohomora-auth\n",
                    0o644,
                )
            },
            "has lines of an unknown version",
        ),
        (
            |machine| machine.linux_password.set(LinuxPassword::Locked),
            "tester has no Linux password that works",
        ),
        (
            |machine| machine.broken.set(Some("gpg")),
            "broken on purpose",
        ),
    ];
    for (fault, expected) in faults {
        let machine = Fake::new();
        fault(&machine);
        let error = machine.migrate().unwrap_err().to_string();
        assert!(error.contains(expected), "{expected}: {error}");
        assert!(
            machine.steps.borrow().is_empty()
                && machine.old_runs.get()
                && machine.phase().is_none()
        );
    }
}

/// Neither of the two is ever left without the other.
#[test]
fn an_error_at_any_step_leaves_the_old_daemon_in_use() {
    for number in 1.. {
        let machine = Fake::new();
        if !machine.crashes(number, Disturb::Error, Fake::migrate) {
            machine.is_new();
            assert!(number > 10);
            break;
        }
        machine.is_old();
    }
    for broken in ["systemctl start alohomora-core", "systemctl daemon-reload"] {
        let machine = Fake::new();
        machine.broken.set(Some(broken));
        let error = machine.migrate().unwrap_err().to_string();
        assert!(error.contains("broken on purpose"), "{error}");
        machine.broken.set(None);
        if machine.phase().is_some() {
            machine.rollback().unwrap();
        }
        machine.is_old();
    }
}

#[test]
fn a_crash_at_any_step_of_the_migration_can_be_finished_or_undone() {
    for how in [Disturb::Crash, Disturb::PowerCut] {
        for number in 1.. {
            let machine = Fake::new();
            if !machine.crashes(number, how, Fake::migrate) {
                machine.is_new();
                break;
            }
            machine.migrate().unwrap();
            machine.is_new();

            let machine = Fake::new();
            assert!(machine.crashes(number, how, Fake::migrate));
            if machine.phase().is_some() {
                machine.rollback().unwrap();
            }
            machine.is_old();
        }
    }
}

/// One secret is added, one changed and one deleted, and sudo asks the phone.
fn use_it(machine: &Fake) {
    machine.sudo_on();
    machine.with_store(|store| {
        let (_, master) = store.open_with_password(&password()).unwrap();
        let items = store.items().unwrap();
        let of = |service: &str| {
            let mut all = items.iter();
            all.find(|item| item.metadata.attributes["service"] == service)
                .unwrap()
        };
        let mut metadata = of("imap").metadata.clone();
        metadata.modified = START + 5;
        store
            .replace_secret(&master, &of("imap").id, &metadata, b"changed later")
            .unwrap();
        metadata.label = Some(Label::try_from("added later".to_owned()).unwrap());
        metadata.attributes = [("service".to_owned(), "later".to_owned())].into();
        store
            .create_item(&master, &of("imap").collection, &metadata, b"a later value")
            .unwrap();
        store.delete_item(&of("x").id).unwrap();
    });
}

fn was_used(store: &Store<PrivateDirectory>) {
    let (_, master) = store.open_with_password(&password()).unwrap();
    let mut values: Vec<_> = store
        .items()
        .unwrap()
        .iter()
        .map(|item| store.read_secret(&master, &item.id).unwrap())
        .collect();
    values.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
    let expected: [&[u8]; 3] = [b"", b"a later value", b"changed later"];
    assert!(values.iter().map(|value| &***value).eq(expected));
}

#[test]
fn a_rollback_says_what_it_costs_and_sets_the_new_store_aside() {
    let machine = Fake::new();
    machine.migrate().unwrap();
    use_it(&machine);

    machine.agrees.set(false);
    assert!(machine.rollback().is_err());
    assert!(
        machine.core.borrow().is_some() && machine.at(ZZ).exists(),
        "nothing was done"
    );
    machine.agrees.set(true);
    machine.said.take();

    let end = machine.rollback().unwrap();
    machine.is_old();
    assert_eq!(
        machine.said.take(),
        "Added since the cut-over. They will be out of sight:\n  \"added later\" in \"Login\"\n\
         Changed since the cut-over. They will have their old value again:\n  \"mail\" in \"Login\"\n\
         Deleted since the cut-over. They will be back:\n  \"with \\u{1f511} and \"quotes\"\" in \"Login\"\n\
         All of it stays in the new store, which is set aside and not deleted.\n"
            .replace("\\u{1f511}", "\u{1F511}")
    );
    let aside = last_set_aside(&machine.at(DIRECTORY))
        .unwrap()
        .unwrap()
        .set_aside();
    assert!(end.contains(aside.to_str().unwrap()), "{end}");
    was_used(&transfer::open(&machine, &aside).unwrap());
    assert!(machine
        .rollback()
        .unwrap_err()
        .to_string()
        .contains("no migration is under way"));
}

#[test]
fn a_crash_at_any_step_of_a_rollback_can_be_finished() {
    let prepared = || {
        let machine = Fake::new();
        machine.migrate().unwrap();
        use_it(&machine);
        machine
    };
    for how in [Disturb::Error, Disturb::Crash, Disturb::PowerCut] {
        for number in 1.. {
            let machine = prepared();
            let came = machine.crashes(number, how, Fake::rollback);
            if came {
                machine.rollback().unwrap();
            }
            machine.is_old();
            let aside = last_set_aside(&machine.at(DIRECTORY))
                .unwrap()
                .unwrap()
                .set_aside();
            was_used(&transfer::open(&machine, &aside).unwrap());
            if !came {
                assert!(number > 7);
                break;
            }
        }
    }
}

#[test]
fn what_changes_during_the_question_is_not_lost_unseen() {
    let machine = Fake::new();
    machine.migrate().unwrap();
    machine.breaks_before("the question", use_it);
    let error = machine.rollback().unwrap_err().to_string();
    assert!(
        error.contains("changed in the new store meanwhile"),
        "{error}"
    );
    assert!(machine.core.borrow().is_some(), "the new daemon runs again");
    machine.with_store(was_used);
    machine.rollback().unwrap();
    machine.is_old();
}

#[test]
fn a_damaged_new_store_does_not_keep_anybody_from_going_back() {
    let machine = Fake::new();
    machine.migrate().unwrap();
    machine.core.take();
    fs::remove_file(machine.at(CURRENT).join("store/host_key")).unwrap();
    machine.rollback().unwrap();
    let said = machine.said.take();
    assert!(
        said.contains("Cannot be read, so nobody can say:\n  the whole store"),
        "{said}"
    );
    machine.is_old();
}

#[test]
fn a_damaged_copy_is_not_put_back() {
    let machine = Fake::new();
    machine.migrate().unwrap();
    let place = fs::read_dir(machine.at(DIRECTORY))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.is_dir());
    put(
        &place.unwrap().join("old/etc/pam.d/sudo"),
        "auth sufficient pam_permit.so\n",
        0o644,
    );
    let error = machine.rollback().unwrap_err().to_string();
    assert!(
        error.contains("is not as it was when it was copied"),
        "{error}"
    );
    machine.is_new();
}

#[test]
fn files_that_were_changed_or_lost_are_put_back() {
    let machine = Fake::new();
    machine.migrate().unwrap();
    fs::remove_dir_all(machine.at("/usr/local/lib/alohomora")).unwrap();
    fs::remove_dir_all(machine.at(STATE)).unwrap();
    put(&machine.at(UNIT_FILE), "another unit", 0o600);
    machine.broken.set(Some("/usr/bin/alohomora sudo off"));
    use_it_with_sudo_only(&machine);
    machine.rollback().unwrap();
    machine.broken.set(None);
    machine.is_old();
}

fn use_it_with_sudo_only(machine: &Fake) {
    machine.sudo_on();
}

#[test]
fn going_forward_again_is_a_choice_and_never_a_merge() {
    let after_a_rollback = || {
        let machine = Fake::new();
        machine.migrate().unwrap();
        use_it(&machine);
        machine.rollback().unwrap();
        machine
    };
    let machine = after_a_rollback();
    // The old daemon is used again meanwhile.
    fs::remove_file(an_old_secret(&machine)).unwrap();
    let index = an_old_collection_without_its_secrets(&machine);
    let choice = machine.migrate().unwrap_err().to_string();
    assert!(
        choice.contains(
            "The store that was set aside, since the cut-over:\nAdded:\n  \"added later\""
        ),
        "{choice}"
    );
    assert!(
        choice.contains(&format!("The old store, since the cut-over:\n{index}")),
        "{choice}"
    );
    assert!(machine.old_runs.get());

    let machine = after_a_rollback();
    let choice = machine.migrate().unwrap_err().to_string();
    assert!(
        choice.contains("The old store is as it was at the cut-over."),
        "{choice}"
    );
    machine.is_old();
    assert!(machine
        .migrate_with(&["--use-set-aside", "--from-old-store"])
        .is_err());

    machine.migrate_with(&["--use-set-aside"]).unwrap();
    assert!(matches!(machine.phase(), Some(Phase::Open { .. })));
    machine.with_store(was_used);
    // And back, where the same is still missing.
    machine.said.take();
    machine.rollback().unwrap();
    assert!(machine.said.take().contains("\"added later\" in \"Login\""));
    machine.is_old();

    machine.migrate_with(&["--from-old-store"]).unwrap();
    machine.is_new();
    machine.rollback().unwrap();
    machine.is_old();
}

/// The old daemon's own code would change its index too. Here the whole collection goes.
fn an_old_collection_without_its_secrets(machine: &Fake) -> &'static str {
    let store = machine.at(PASSWORD_STORE).join("secret-service");
    let _ = fs::remove_dir_all(&store);
    fs::DirBuilder::new().mode(0o700).create(&store).unwrap();
    let pass = PasswordStore::from_env(Some(machine.at(PASSWORD_STORE)), "x".into()).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    runtime
        .unwrap()
        .block_on(async { drop(RedbSecretStore::new(&pass).await.unwrap()) });
    "Deleted:\n  \""
}

#[test]
fn a_crash_while_going_forward_again_can_be_finished_or_undone() {
    for number in 1.. {
        let crashed = || {
            let machine = Fake::new();
            machine.migrate().unwrap();
            use_it(&machine);
            machine.rollback().unwrap();
            let came = machine.crashes(number, Disturb::PowerCut, |one| {
                one.migrate_with(&["--use-set-aside"])
            });
            (machine, came)
        };
        let (machine, came) = crashed();
        if !matches!(machine.phase(), Some(Phase::Open { .. })) {
            machine.migrate_with(&["--use-set-aside"]).unwrap();
        }
        machine.with_store(was_used);
        if !came {
            break;
        }
        let (machine, _) = crashed();
        if machine.phase().is_some() {
            machine.rollback().unwrap();
        }
        machine.is_old();
        let aside = last_set_aside(&machine.at(DIRECTORY))
            .unwrap()
            .unwrap()
            .set_aside();
        was_used(&transfer::open(&machine, &aside).unwrap());
    }
}

#[test]
fn the_window_can_be_seen() {
    let machine = Fake::new();
    let status = || switch::status(&machine).unwrap();
    assert_eq!(
        status(),
        Standing::None("No migration is under way.".to_owned())
    );
    machine.migrate_with(&["--days", "3"]).unwrap();
    let Some(Phase::Open { until }) = machine.phase() else {
        panic!("it is open");
    };
    assert!((0..100).contains(&(until - START - 3 * 86_400_000)));
    let Standing::Open(text) = status() else {
        panic!("it is open");
    };
    assert!(
        text.starts_with(&format!(
            "The rollback window is open until {}.",
            switch::day(until)
        )),
        "{text}"
    );
    machine.now.set(until);
    let Standing::Open(text) = status() else {
        panic!("it never closes by itself");
    };
    assert!(
        text.contains("It stays open until you delete the old files."),
        "{text}"
    );
    machine.rollback().unwrap();
    let Standing::None(text) = status() else {
        panic!("it is closed");
    };
    assert!(text.contains("A rollback set a store aside"), "{text}");
}
