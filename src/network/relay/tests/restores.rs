//! `alohomora backup` with the real core, and a phone that answers a restore on another machine.

use std::{
    future::Future,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Arc, LazyLock},
    time::Duration,
};

use alohomora_protocol::{approval_request::Action, Outcome};
use rustix::process::geteuid;
use tokio::{
    task::JoinSet,
    time::{sleep, timeout},
};

use super::{
    phone::{Session, Way},
    relays::Relay,
    settings, with_each_relay, Directory, Kind, RelayTransport, World,
};
use crate::{
    network,
    root_core::{
        backup::{Backup, RecoveryCode},
        ids::ItemId,
        keys::Argon2Cost,
        store::Store,
        tests::{sim_disk::SimDisk, support::*},
    },
    tool::{
        backup::{restore_to, Approver},
        network::Network,
        tests::{answering, runs_with},
    },
};

async fn within_time(scenario: impl Future<Output = ()>) {
    timeout(Duration::from_secs(180), scenario)
        .await
        .expect("it took too long");
}

with_each_relay!(
    a_backup_is_a_file_for_root_and_its_code_is_shown_once,
    a_large_backup_arrives_whole,
    a_phone_opens_a_backup_on_another_machine,
    a_phone_hears_if_a_restore_fails,
);

/// `OTHER_PHONE` has the same key for TLS as `PHONE`.
static LOST: LazyLock<TestPhone> = LazyLock::new(|| OTHER_PHONE.with_another_transport_key());

/// A store with two phones, whose backup password is as in a real one.
fn two_phones() -> Sample {
    let sample = Sample::with_cost(Argon2Cost::STANDARD);
    let master = PHONE.unlock(&sample.store).unwrap();
    let phone = LOST.new_device();
    sample.store.add_device(&master, phone, None).unwrap();
    sample
}

fn code_in(text: &str) -> String {
    let codes: Vec<_> = text
        .lines()
        .filter(|line| RecoveryCode::parse(line).unwrap().is_some())
        .collect();
    let [code] = codes[..] else {
        panic!("not one code: {text}");
    };
    code.trim().to_owned()
}

fn read(file: &Path, code: &str) -> Backup {
    let code = RecoveryCode::parse(code).unwrap().unwrap();
    let file = std::fs::File::open(file).unwrap();
    Backup::read(std::io::BufReader::new(file), &code).unwrap()
}

async fn a_backup_is_a_file_for_root_and_its_code_is_shown_once(kind: Kind) {
    let world = World::with(kind, two_phones().store, settings(), None).await;
    let path = world.directory.0.join("backup");
    let file = path.to_str().unwrap();
    let text = world.says(&["backup", file]).await;
    println!("$ sudo alohomora backup <file>\n{text}\n");
    assert!(text.contains("(3 secrets, 2 phones). It was read back."));
    let code = code_in(&text);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o600);
    let before = std::fs::read(&path).unwrap();
    for form in [code.clone(), code.replace('-', "")] {
        let form = form.as_bytes();
        assert!(!before.windows(form.len()).any(|found| found == form));
    }

    world
        .fails(&["backup", file], "is there already. Choose another name.")
        .await;
    let check = ["restore", "--check", file];
    let said = runs_with(&format!("{code}\n{PASSPHRASE}\n"), &check, &world.commands).await;
    let said = said.unwrap().text;
    assert!(said.contains("every secret opens"), "{said}");
    let other = "0123-4567-89ab-cdef-0123-4567-89ab-cdef\n";
    let error = runs_with(other, &check, &world.commands).await;
    let error = error.unwrap_err().to_string();
    assert!(error.contains("does not open the backup"), "{error}");
    assert!(error.ends_with("Nothing was changed."), "{error}");
    assert_eq!(std::fs::read(&path).unwrap(), before);

    // Each backup has a code of its own.
    let second = world.directory.0.join("second");
    let text = world.says(&["backup", second.to_str().unwrap()]).await;
    assert_ne!(code_in(&text), code);
    world
        .fails(&["backup", "/nonexistent/backup"], "Cannot write")
        .await;
}

/// More than fits into one message.
async fn a_large_backup_arrives_whole(kind: Kind) {
    let sample = two_phones();
    let master = PHONE.unlock(&sample.store).unwrap();
    let value: Vec<u8> = (0..20 * 1024 * 1024_u32)
        .map(|at| (at >> 3) as u8)
        .collect();
    let item: ItemId = sample
        .store
        .create_item(&master, &sample.collections[0], &metadata("big"), &value)
        .unwrap();
    let world = World::with(kind, sample.store, settings(), None).await;
    let path = world.directory.0.join("backup");
    let text = world.says(&["backup", path.to_str().unwrap()]).await;
    let store = read(&path, &code_in(&text)).open().unwrap();
    let master = PHONE.unlock(&store).unwrap();
    assert!(store.read_secret(&master, &item).unwrap()[..] == value[..]);
}

/// Where the backup is restored: a relay and a network process, and no core.
struct NewMachine {
    directory: Directory,
    way: Way,
    _relay: Relay,
    _network: JoinSet<()>,
}

impl NewMachine {
    async fn new(kind: Kind, host: Vec<u8>) -> Self {
        let relay = Relay::start(kind, None).await;
        let name = format!("alohomora-restore-{}", uuid::Uuid::new_v4());
        let directory = Directory(std::env::temp_dir().join(name));
        std::fs::create_dir(&directory.0).unwrap();
        let (socket, address) = (directory.0.join("socket"), relay.address);
        let mut network = JoinSet::new();
        network.spawn(async move {
            loop {
                let transport = RelayTransport::local(address);
                let user = geteuid().as_raw();
                let _ = network::run(&socket, user, transport, std::future::pending()).await;
                sleep(Duration::from_millis(100)).await;
            }
        });
        Self {
            directory,
            way: Way {
                host,
                relay: address,
            },
            _relay: relay,
            _network: network,
        }
    }

    /// The command, as far as it can run here. It keeps only `PHONE`.
    async fn restores(&self, backup: Backup, disk: &SimDisk) -> Result<(String, String), String> {
        let mut phones = [PHONE.id(), LOST.id()];
        phones.sort();
        let answers = phones.map(|id| if id == PHONE.id() { "y\n" } else { "n\n" });
        let (console, heard) = answering(&answers.concat());
        let socket = self.directory.0.join("socket");
        let start = || Network::at(&socket, geteuid().as_raw(), settings(), || {});
        let end = restore_to(
            disk.clone(),
            &TestSealer,
            backup,
            Approver::Phone(start),
            &console,
        );
        let end = end.await.map_err(|error| error.to_string())?;
        Ok((heard.text(), end.lines.join("\n")))
    }

    /// The network process may still be on its way.
    async fn phone(&self) -> Session<'static> {
        loop {
            match self.way.connect(&PHONE).await {
                Ok(session) => return session,
                Err(_) => sleep(Duration::from_millis(200)).await,
            }
        }
    }
}

/// The backup of a machine that is off now.
async fn backed_up(kind: Kind) -> (Backup, Vec<u8>) {
    let world = World::with(kind, two_phones().store, settings(), None).await;
    let path = world.directory.0.join("backup");
    let text = world.says(&["backup", path.to_str().unwrap()]).await;
    (read(&path, &code_in(&text)), world.way.host.clone())
}

async fn a_phone_opens_a_backup_on_another_machine(kind: Kind) {
    let (backup, host) = backed_up(kind).await;
    let machine = NewMachine::new(kind, host).await;
    let disk = SimDisk::default();
    let (end, ()) = tokio::join!(machine.restores(backup, &disk), async {
        let mut session = machine.phone().await;
        let shows = session.fetch().await;
        assert!(matches!(
            shows.request.action,
            Some(Action::SetBackupPassword(_))
        ));
        // The one that was removed is unknown.
        let mut other = machine.way.connect(&LOST).await;
        if let Ok(other) = &mut other {
            assert!(other.next().await.is_none());
        }
        assert_eq!(disk.files(), [""; 0]);
        let answer = shows.approve_with(&PHONE, NEW_PASSWORD);
        assert_eq!(session.answer(answer).await, Outcome::Approved);
        // It hears that only once everything is there.
        assert!(disk.files().contains(&"current/local_key.cred".to_owned()));
    });
    let (heard, text) = end.unwrap();
    println!("$ sudo alohomora restore --new-backup-password <file>\n{heard}{text}\n");
    assert!(text.contains("Restored: 3 secrets, 1 phone."));

    let store = open_with_cost(&disk.below("current"), Argon2Cost::STANDARD).unwrap();
    assert_eq!(store.problems().unwrap(), []);
    let store: Arc<Store<SimDisk>> = Arc::new(store);
    assert!(store.open_with_password(&passphrase(PASSPHRASE)).is_err());
    let (_, by_password) = store.open_with_password(&passphrase(NEW_PASSWORD)).unwrap();
    for master in [by_password, PHONE.unlock(&store).unwrap()] {
        assert_eq!(contents(&store, &master).items.len(), 3);
    }
    assert!(store.device(&LOST.id()).is_err());
}

async fn a_phone_hears_if_a_restore_fails(kind: Kind) {
    let (backup, host) = backed_up(kind).await;
    let machine = NewMachine::new(kind, host).await;
    let disk = SimDisk::default();
    disk.crash_after(5);
    let (end, ()) = tokio::join!(machine.restores(backup, &disk), async {
        let mut session = machine.phone().await;
        let shows = session.fetch().await;
        let answer = shows.approve_with(&PHONE, NEW_PASSWORD);
        let outcome = session.answer(answer).await;
        assert_ne!(outcome, Outcome::Approved);
    });
    let error = end.unwrap_err();
    assert!(error.contains("Nothing was changed."), "{error}");

    let (backup, host) = backed_up(kind).await;
    let machine = NewMachine::new(kind, host).await;
    let disk = SimDisk::default();
    let (end, ()) = tokio::join!(machine.restores(backup, &disk), async {
        let mut session = machine.phone().await;
        let shows = session.fetch().await;
        assert_eq!(session.answer(shows.deny()).await, Outcome::Denied);
    });
    let error = end.unwrap_err();
    assert!(error.contains("denied. Nothing was changed."), "{error}");
    assert_eq!(disk.everything_written(), [[0; 0]; 0]);
}
