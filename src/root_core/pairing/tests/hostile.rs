//! Pairing behind a hostile network process, which sees and may change everything between host and
//! phone, but has not seen the QR code.

use std::{sync::Arc, time::Duration};

use alohomora_protocol::{
    approval_request::Action, host_message::Body, PairCommit, PairDevice, PairReveal, PairTrial,
};
use tokio::{
    net::{UnixListener, UnixStream},
    sync::mpsc,
    task::JoinHandle,
    time::timeout,
};

use super::{
    super::{
        attestation::tests::Maker, Paired, Pairing, PairingError, Progress, Typed, Wanted, WINDOW,
    },
    phone::{NewPhone, Sent},
    settings,
};
use crate::{
    boundary::{Command, ConnectionId, FromNetwork, PhonePin, ToNetwork},
    control::{self, Ask, Reply},
    root_core::{
        commands,
        keys::MasterKey,
        requests::{
            tests::{hostile::Hostile, phone::check, questions::sudo},
            Settlement,
        },
        store::Store,
        tests::{
            crash::CRASHES,
            never_stored::{contains, forms},
            sim_disk::SimDisk,
            support::*,
        },
        StoreError,
    },
};

const NEW: ConnectionId = ConnectionId(10);
const APPROVER: ConnectionId = ConnectionId(15);
const STRANGER: ConnectionId = ConnectionId(20);

struct Host {
    network: Hostile,
    pairing: Arc<Pairing<SimDisk>>,
    disk: SimDisk,
}

/// A pairing in progress, from the side of whoever ran the command.
struct Running {
    result: JoinHandle<Result<Paired, PairingError>>,
    told: mpsc::Receiver<Progress>,
    typed: mpsc::Sender<Typed>,
    link: String,
}

impl Host {
    /// With `PHONE` paired, and an emergency passphrase.
    async fn new(maker: &Maker) -> Self {
        let sample = Sample::new();
        Self::with(sample.store, sample.disk, maker).await
    }

    async fn with(store: Store<SimDisk>, disk: SimDisk, maker: &Maker) -> Self {
        let network = Hostile::with(Arc::new(store)).await;
        let pairing = Pairing {
            store: network.store.clone(),
            requests: network.requests.clone(),
            settings: settings("relay.example", maker, WINDOW),
        };
        Self {
            network,
            pairing: Arc::new(pairing),
            disk,
        }
    }

    async fn pair(&self, replaces: Option<crate::root_core::ids::DeviceId>) -> Running {
        let (tell, mut told) = mpsc::channel(8);
        let (typed, typing) = mpsc::channel(1);
        let pairing = self.pairing.clone();
        let wanted = Wanted {
            host_name: "host".into(),
            replaces,
            command: rustix::process::getpid(),
        };
        let result = tokio::spawn(async move { pairing.run(wanted, tell, typing).await });
        let Some(Progress::Link(link)) = told.recv().await else {
            panic!("no link: {:?}", result.await.unwrap().err());
        };
        Running {
            result,
            told,
            typed,
            link,
        }
    }

    /// The new phone connects and proves that it has seen the QR code.
    async fn claim(&mut self, new: &NewPhone<'_>, connection: ConnectionId) -> (Sent, PairReveal) {
        let commit = self.commitment(new, connection).await;
        let sent = new.request(&commit);
        self.network.say(connection, sent.request.clone()).await;
        let Body::PairReveal(reveal) = self.network.message().await else {
            panic!("no reveal");
        };
        (sent, reveal)
    }

    async fn commitment(&mut self, new: &NewPhone<'_>, connection: ConnectionId) -> PairCommit {
        self.network.connect(connection, new.phone).await;
        let Body::PairCommit(commit) = self.network.message().await else {
            panic!("no commitment");
        };
        commit
    }

    async fn trial(&mut self) -> PairTrial {
        loop {
            if let Body::PairTrial(trial) = self.network.message().await {
                return trial;
            }
        }
    }

    async fn closes(&mut self, connection: ConnectionId) {
        let closed = ToNetwork::Command(Command::ClosePhone { connection });
        while self.network.next().await != closed {}
    }

    /// `PHONE` is there, is asked, and approves if the code is the one that it is told.
    async fn approve(&mut self, code: &str) {
        self.network.connect(APPROVER, &PHONE).await;
        let pending = self.network.pending().await;
        let shows = check(&PHONE, &self.network.host, pending).unwrap();
        let Some(Action::PairDevice(asked)) = &shows.request.action else {
            panic!("something else");
        };
        let answer = if asked.code == code {
            shows.approve(&PHONE)
        } else {
            shows.deny(false)
        };
        self.network.say(APPROVER, answer).await;
    }

    /// `phone` is there, and this is what it is asked.
    async fn asked(&mut self, phone: &TestPhone) -> PairDevice {
        self.network.connect(APPROVER, phone).await;
        let pending = self.network.pending().await;
        assert!(matches!(
            self.network.message().await,
            Body::AllPendingSent(_)
        ));
        let shows = check(phone, &self.network.host, pending).unwrap();
        match shows.request.action {
            Some(Action::PairDevice(asked)) => asked,
            other => panic!("{other:?}"),
        }
    }

    fn phones(&self) -> usize {
        self.pairing.store.devices().unwrap().len() - 1
    }
}

impl Running {
    async fn found(&mut self) -> super::super::Found {
        loop {
            if let Progress::Found(found) = self.told.recv().await.expect("it ended") {
                return found;
            }
        }
    }

    async fn end(self) -> Result<Paired, PairingError> {
        let Self { result, .. } = self;
        let end = timeout(Duration::from_secs(20), result).await;
        end.expect("it goes on").unwrap()
    }

    async fn type_in(&self, code: &str, words: &str) {
        let typed = Typed {
            code: code.to_owned(),
            passphrase: passphrase(words),
        };
        assert!(self.typed.send(typed).await.is_ok());
    }
}

fn new_phone() -> TestPhone {
    OTHER_PHONE.with_another_transport_key()
}

#[tokio::test]
async fn nothing_secret_reaches_the_network_process_or_the_disk() {
    let (maker, other) = (Maker::new(), new_phone());
    let mut host = Host::new(&maker).await;
    let mut running = host.pair(None).await;
    let new = NewPhone::new(&other, &maker, &running.link);
    let (sent, reveal) = host.claim(&new, NEW).await;
    let found = running.found().await;
    assert_eq!(
        (found.asked, found.attestation.warnings()),
        (vec!["Phone".into()], &[][..])
    );
    let code = new.code(&sent, &reveal).unwrap();
    host.approve(&code).await;
    let trial = host.trial().await;
    // Not before the phone has shown that it can open it.
    assert_eq!(host.phones(), 1);
    let answer = new.confirm(&host.network.host, &trial);
    host.network.say(NEW, answer).await;
    assert_eq!(running.end().await.unwrap().id, other.id());
    assert_eq!(host.phones(), 2);

    let store = &host.pairing.store;
    let master = other.unlock(store).unwrap();
    let secrets = [
        new.offer.pairing_secret.clone(),
        master.expose(<[u8]>::to_vec),
        other.raw_blob(store).to_vec(),
        PHONE.raw_blob(store).to_vec(),
    ];
    let on_disk = host.disk.everything_written().concat();
    for secret in secrets.iter().flat_map(|secret| forms(secret)) {
        assert!(!contains(&host.network.received, &secret));
        assert!(!contains(&on_disk, &secret));
    }
    // The six digits do reach it, inside the request for the other phone. They are no secret.
    let address = store.push_address(&other.id()).unwrap();
    assert_eq!(address, other.firebase_id);
}

/// Whoever carries the messages has a phone of its own, and would like it to be paired.
#[tokio::test]
async fn whoever_has_not_seen_the_qr_code_cannot_take_part() {
    let (maker, other) = (Maker::new(), new_phone());
    let mut host = Host::new(&maker).await;
    let running = host.pair(None).await;
    let new = NewPhone::new(&other, &maker, &running.link);
    let commit = host.commitment(&new, NEW).await;
    let genuine = new.request(&commit).request;

    // With the proof of the real phone, from a connection with another key.
    let mine = OTHER_PHONE.with_another_transport_key();
    host.network.connect(STRANGER, &mine).await;
    host.network.message().await;
    host.network.say(STRANGER, genuine.clone()).await;
    host.closes(STRANGER).await;
    // With its own keys in place of the real phone's.
    let mut swapped = genuine.clone();
    let own = NewPhone::new(&mine, &maker, &running.link);
    swapped.registration = own.request(&commit).request.registration;
    host.network.say(NEW, swapped).await;
    host.closes(NEW).await;
    assert_eq!(host.phones(), 1);

    // The third wrong proof ends it, and then the real phone comes too late.
    let third = ConnectionId(21);
    host.commitment(&new, third).await;
    let mut wrong = genuine;
    wrong.proof = vec![0; 32];
    host.network.say(third, wrong).await;
    let end = running.end().await;
    assert!(matches!(end, Err(PairingError::WrongProofs)));
    let late = ConnectionId(22);
    host.network.connect(late, &other).await;
    host.closes(late).await;
    assert_eq!(host.phones(), 1);
}

#[tokio::test]
async fn what_was_said_in_one_pairing_is_worth_nothing_in_the_next() {
    let (maker, other) = (Maker::new(), new_phone());
    let mut host = Host::new(&maker).await;
    let running = host.pair(None).await;
    let first = NewPhone::new(&other, &maker, &running.link);
    let (sent, _) = host.claim(&first, NEW).await;
    let connection = NEW;
    host.network
        .send(FromNetwork::PhoneGone { connection })
        .await;
    assert!(matches!(running.end().await, Err(PairingError::Lost)));

    let running = host.pair(None).await;
    let connection = ConnectionId(11);
    host.commitment(&first, connection).await;
    host.network.say(connection, sent.request).await;
    host.closes(connection).await;
    assert_ne!(running.link, "");
    assert_eq!(host.phones(), 1);
}

#[tokio::test]
async fn an_answer_that_does_not_open_the_right_thing_pairs_nothing() {
    let maker = Maker::new();
    for change in 0..4 {
        let other = new_phone();
        let mut host = Host::new(&maker).await;
        let running = host.pair(None).await;
        let new = NewPhone::new(&other, &maker, &running.link);
        let (sent, reveal) = host.claim(&new, NEW).await;
        running
            .type_in(&new.code(&sent, &reveal).unwrap(), PASSPHRASE)
            .await;
        let trial = host.trial().await;
        let shows = new.trial(&host.network.host, &trial);
        let mut blob = shows.open(&other);
        let answer = match change {
            0 => {
                blob[20] ^= 1;
                shows.seal(&blob)
            }
            // What another phone would return.
            1 => shows.seal(&[&[1], &PHONE.raw_blob(&host.pairing.store)[..]].concat()),
            2 => shows.deny(false),
            _ => {
                let mut answer = shows.approve(&other);
                answer.request_hash[0] ^= 1;
                answer
            }
        };
        host.network.say(NEW, answer).await;
        let end = running.end().await;
        assert!(matches!(end, Err(PairingError::TrialFailed)), "{change}");
        assert_eq!(host.phones(), 1);
    }
}

#[tokio::test]
async fn an_answer_before_the_approval_ends_it() {
    let (maker, other) = (Maker::new(), new_phone());
    let mut host = Host::new(&maker).await;
    let mut running = host.pair(None).await;
    let new = NewPhone::new(&other, &maker, &running.link);
    let (sent, _) = host.claim(&new, NEW).await;
    running.found().await;
    host.network.say(NEW, sent.request).await;
    assert!(matches!(running.end().await, Err(PairingError::OutOfPlace)));
    // The phone that was asked is told that it is over.
    host.network.connect(ConnectionId(30), &PHONE).await;
    assert!(matches!(
        host.network.message().await,
        Body::AllPendingSent(_)
    ));
}

#[tokio::test]
async fn a_phone_that_does_not_say_properly_what_it_is_is_refused() {
    use alohomora_protocol::Registration;
    type Change = fn(&mut Registration, &Maker);
    let changes: [(Change, &str); 9] = [
        (|registration, _| registration.device_name.clear(), "name"),
        (
            |registration, _| registration.model = "a\x1b[2Jb".into(),
            "name",
        ),
        (
            |registration, _| registration.device_name = "x".repeat(257),
            "name",
        ),
        (
            |registration, _| registration.firebase_id = "nonsense".into(),
            "push",
        ),
        (
            |registration, _| registration.transport_chain.clear(),
            "keys",
        ),
        (
            |registration, _| registration.fingerprint_key_chain[0].truncate(99),
            "keys",
        ),
        // A key for connections in place of the one for approvals.
        (
            |registration, _| {
                registration.fingerprint_key_chain = registration.transport_chain.clone();
            },
            "keys",
        ),
        (
            |registration, maker| {
                let other = OTHER_PHONE.with_another_transport_key();
                let claims = super::super::attestation::tests::Claims::transport([0; 32]);
                registration.transport_chain =
                    maker.chain(other.phone.transport_key.spki(), &claims);
            },
            "another key",
        ),
        (
            |registration, maker| {
                let key = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 1024).unwrap();
                let key = key.to_public_key();
                let key = rsa::pkcs8::EncodePublicKey::to_public_key_der(&key).unwrap();
                let claims = super::super::attestation::tests::Claims::fingerprint([0; 32]);
                registration.fingerprint_key_chain = maker.chain(key.as_bytes(), &claims);
            },
            "keys",
        ),
    ];
    let maker = Maker::new();
    for (change, expected) in changes {
        let other = new_phone();
        let mut host = Host::new(&maker).await;
        let running = host.pair(None).await;
        let mut new = NewPhone::new(&other, &maker, &running.link);
        change(&mut new.registration, &maker);
        let commit = host.commitment(&new, NEW).await;
        host.network.say(NEW, new.request(&commit).request).await;
        let end = running.end().await.err().unwrap();
        assert!(matches!(end, PairingError::Unsuitable(_)), "{end:?}");
        assert!(end.to_string().contains(expected), "{end}");
        assert_eq!(host.phones(), 1);
    }
}

/// It only warns, and the warning stays with the phone.
#[tokio::test]
async fn hardware_that_nobody_vouches_for_can_be_paired_with_a_warning() {
    let (maker, stranger, other) = (Maker::new(), Maker::new(), new_phone());
    let mut host = Host::new(&maker).await;
    let mut running = host.pair(None).await;
    let mut new = NewPhone::new(&other, &stranger, &running.link);
    // Without Google's services there is no address for push messages either.
    new.registration.firebase_id.clear();
    let (sent, reveal) = host.claim(&new, NEW).await;
    let warnings = running.found().await.attestation.warnings().to_vec();
    assert_eq!(warnings.len(), 2);
    running
        .type_in(&new.code(&sent, &reveal).unwrap(), PASSPHRASE)
        .await;
    let trial = host.trial().await;
    let answer = new.confirm(&host.network.host, &trial);
    host.network.say(NEW, answer).await;
    running.end().await.unwrap();
    let store = &host.pairing.store;
    let crate::root_core::store::Device::Phone { phone, .. } = store.device(&other.id()).unwrap()
    else {
        panic!("not a phone");
    };
    assert_eq!(phone.attestation.warnings(), warnings);
    assert!(store.push_address(&other.id()).is_err());
}

/// More than the core takes at once, and nobody to read it.
#[tokio::test]
async fn a_flood_of_connections_ends_the_pairing_and_nothing_else() {
    let maker = Maker::new();
    let mut host = Host::new(&maker).await;
    let running = host.pair(None).await;
    for number in 100..130 {
        let connection = ConnectionId(number);
        let pin = PhonePin([7; 32]);
        host.network
            .send(FromNetwork::PhoneConnected { connection, pin })
            .await;
    }
    drop(running);
    // The core still works.
    let question = sudo();
    host.network.requests.ask(question).await.unwrap();
}

/// The replaced phone is not asked, is thrown out at once, and approves nothing from then on.
#[tokio::test]
async fn a_replaced_phone_has_no_part_in_it() {
    let (maker, other) = (Maker::new(), new_phone());
    let mut host = Host::new(&maker).await;
    host.network.connect(ConnectionId(1), &PHONE).await;
    let mut running = host.pair(Some(PHONE.id())).await;
    let new = NewPhone::new(&other, &maker, &running.link);
    // `Hostile::message` would return a request for the old phone here.
    host.network.connect(NEW, &other).await;
    let commit = loop {
        match host.network.message().await {
            Body::PairCommit(commit) => break commit,
            // Also closed: it is only let in while something waits for it.
            Body::AllPendingSent(_) => {}
            other => panic!("{other:?}"),
        }
    };
    let sent = new.request(&commit);
    host.network.say(NEW, sent.request.clone()).await;
    let Body::PairReveal(reveal) = host.network.message().await else {
        panic!("no reveal");
    };
    assert!(running.found().await.asked.is_empty());
    running
        .type_in(&new.code(&sent, &reveal).unwrap(), PASSPHRASE)
        .await;
    let trial = host.trial().await;
    let answer = new.confirm(&host.network.host, &trial);
    host.network.say(NEW, answer).await;
    running.end().await.unwrap();
    host.closes(ConnectionId(1)).await;
    assert_eq!(host.phones(), 1);
    assert!(other.unlock(&host.pairing.store).is_ok());
    assert!(host.pairing.store.device(&PHONE.id()).is_err());
}

/// The one step that writes, with a crash or an error at every point of it.
#[test]
fn a_crash_while_the_phone_is_stored_leaves_it_paired_or_not() {
    use crate::root_core::keys::InnerBlob;
    for replaces in [None, Some(PHONE.id())] {
        let sample = Sample::new();
        for steps in 0.. {
            let disk = sample.disk.copy();
            let store = open(&disk).unwrap();
            let master = PHONE.unlock(&store).unwrap();
            let on_trial = store
                .wrap_for_trial(&master, OTHER_PHONE.phone.clone())
                .unwrap();
            let (_, device) = on_trial.device();
            let crate::root_core::store::Device::Phone { sealed_master, .. } = device else {
                panic!("not a phone");
            };
            let blob = InnerBlob::from_answer(OTHER_PHONE.open(sealed_master.as_bytes())).unwrap();
            disk.crash_after(steps);
            let result = store.add_tried_phone(on_trial, &blob, replaces.as_ref());
            let _ = store.set_push_address(&OTHER_PHONE.id(), &OTHER_PHONE.firebase_id);
            for crash in CRASHES {
                let store = open(&disk.after(crash)).unwrap();
                let is_paired = store.device(&OTHER_PHONE.id()).is_ok();
                assert!(is_paired || result.is_err(), "step {steps}, {crash:?}");
                // The other one is gone exactly if it was replaced.
                let has_old = store.device(&PHONE.id()).is_ok();
                assert_eq!(has_old, replaces.is_none() || !is_paired);
                let phone = if is_paired { &*OTHER_PHONE } else { &*PHONE };
                phone.unlock(&store).unwrap();
                assert!(store
                    .open_emergency(&sample.emergency, &passphrase(PASSPHRASE))
                    .is_ok());
                assert_eq!(store.problems().unwrap(), []);
            }
            if !disk.has_crashed() {
                break;
            }
        }
    }
}

/// The type system lets nothing else store a phone that was not tried, and this shows that the trial
/// counts for that very phone.
#[test]
fn a_phone_is_stored_only_with_its_own_blob() {
    use crate::root_core::keys::InnerBlob;
    let sample = Sample::new();
    let master = PHONE.unlock(&sample.store).unwrap();
    let on_trial = sample
        .store
        .wrap_for_trial(&master, OTHER_PHONE.phone.clone())
        .unwrap();
    let blob = InnerBlob::from_answer(PHONE.raw_blob(&sample.store)).unwrap();
    let result = sample.store.add_tried_phone(on_trial, &blob, None);
    assert!(matches!(result, Err(StoreError::Refused)));
    assert!(sample.store.device(&OTHER_PHONE.id()).is_err());
}

/// The phone that approves learns whose it is, what is wrong with it, and which one goes for it. The
/// one that goes learns nothing.
#[tokio::test]
async fn another_phone_is_asked_with_everything_that_it_has_to_show() {
    let (maker, stranger) = (Maker::new(), Maker::new());
    let approver = OTHER_PHONE.with_another_transport_key();
    let mut other = PHONE.with_new_keys();
    other.phone.name = "New phone".into();
    other.phone.model = "Example 12".into();
    let sample = Sample::new();
    let master = PHONE.unlock(&sample.store).unwrap();
    let store = &sample.store;
    store
        .add_device(&master, approver.new_device(), None)
        .unwrap();
    for replaces in [None, Some(PHONE.id())] {
        let disk = sample.disk.copy();
        let mut host = Host::with(open(&disk).unwrap(), disk, &maker).await;
        let mut running = host.pair(replaces).await;
        // Nobody vouches for its hardware.
        let new = NewPhone::new(&other, &stranger, &running.link);
        let (sent, reveal) = host.claim(&new, NEW).await;
        let found = running.found().await;
        let asked = host.asked(&approver).await;
        assert_eq!(
            asked,
            PairDevice {
                name: "New phone".into(),
                model: "Example 12".into(),
                device_id: other.id().as_bytes().to_vec(),
                code: new.code(&sent, &reveal).unwrap(),
                replaces: replaces.map(|_| "Phone".into()),
                warnings: found.attestation.warnings().to_vec(),
            }
        );
        assert_eq!(asked.warnings.len(), 2);
        assert_eq!(found.asked.len(), if replaces.is_none() { 2 } else { 1 });
        // What the first phone gets.
        host.network.connect(ConnectionId(16), &PHONE).await;
        let first = host.network.message().await;
        let is_asked = matches!(first, Body::Pending(_));
        assert_eq!(is_asked, replaces.is_none(), "{first:?}");
    }
}

/// It takes the code as well, so knowing the request's number is not enough.
#[tokio::test]
async fn the_passphrase_does_not_approve_a_pairing_like_another_request() {
    let (maker, other) = (Maker::new(), new_phone());
    let mut host = Host::new(&maker).await;
    let mut running = host.pair(None).await;
    let new = NewPhone::new(&other, &maker, &running.link);
    host.claim(&new, NEW).await;
    running.found().await;
    let store = &host.pairing.store;
    let requests = &host.network.requests;
    let approve = |number: &str| {
        let device = store.emergency_device().unwrap();
        let master = store
            .open_emergency(&device, &passphrase(PASSPHRASE))
            .unwrap();
        requests.approve_here(serde_json::from_str(number).unwrap(), device, master)
    };
    assert_eq!(requests.list().await, []);
    assert_eq!(approve("1").await, Settlement::NotWaiting);
    // The number is right: the next one is the second.
    let _ticket = requests.ask(sudo()).await.unwrap();
    assert!(matches!(approve("2").await, Settlement::Settled(_)));
    assert!(!running.result.is_finished());
    assert_eq!(host.phones(), 1);
}

/// It came before the window was taken, and speaks afterwards.
#[tokio::test]
async fn what_another_connection_says_does_not_count_for_the_new_phone() {
    let (maker, other, mine) = (Maker::new(), new_phone(), new_phone());
    let mut host = Host::new(&maker).await;
    let mut running = host.pair(None).await;
    let new = NewPhone::new(&other, &maker, &running.link);
    let [stranger, third] = [ConnectionId(5), ConnectionId(6)];
    let another = NewPhone::new(&mine, &maker, &running.link);
    host.commitment(&another, stranger).await;
    host.commitment(&another, third).await;
    let (sent, reveal) = host.claim(&new, NEW).await;
    running.found().await;
    // Before the approval, and during the trial.
    host.network.say(stranger, sent.request.clone()).await;
    host.closes(stranger).await;
    running
        .type_in(&new.code(&sent, &reveal).unwrap(), PASSPHRASE)
        .await;
    let trial = host.trial().await;
    host.network.say(third, sent.request).await;
    host.closes(third).await;
    let answer = new.confirm(&host.network.host, &trial);
    host.network.say(NEW, answer).await;
    running.end().await.unwrap();
    assert_eq!(host.phones(), 2);
}

#[tokio::test]
async fn it_ends_with_the_network_process() {
    let (maker, other) = (Maker::new(), new_phone());
    for is_approved in [false, true] {
        let mut host = Host::new(&maker).await;
        let mut running = host.pair(None).await;
        let new = NewPhone::new(&other, &maker, &running.link);
        let (sent, reveal) = host.claim(&new, NEW).await;
        running.found().await;
        if is_approved {
            let code = new.code(&sent, &reveal).unwrap();
            running.type_in(&code, PASSPHRASE).await;
            host.trial().await;
        }
        host.network.vanish();
        assert!(matches!(running.end().await, Err(PairingError::Lost)));
        assert_eq!(host.phones(), 1);
    }
}

/// A key from before a rotation would make the new phone useless, and it would look fine.
#[test]
fn no_phone_is_tried_with_a_master_key_that_is_not_the_current_one() {
    let store = Sample::new().store;
    let old = MasterKey::generate().unwrap();
    let on_trial = store.wrap_for_trial(&old, OTHER_PHONE.phone.clone());
    assert!(matches!(on_trial, Err(StoreError::OutdatedKey)));
}

#[tokio::test]
async fn only_the_user_that_the_core_runs_as_can_run_commands() {
    let host = Host::new(&Maker::new()).await;
    let own = rustix::process::geteuid().as_raw();
    for user in [own, own + 1] {
        let path = std::env::temp_dir().join(format!("alohomora-peer-{}", uuid::Uuid::new_v4()));
        let listener = UnixListener::bind(&path).unwrap();
        let stream = UnixStream::connect(&path).await;
        std::fs::remove_file(&path).unwrap();
        let pairing = host.pairing.clone();
        let core = tokio::spawn(async move { commands::serve(&listener, user, pairing).await });
        let (mut reader, mut writer) = stream.unwrap().into_split();
        let _ = control::write(&mut writer, &Ask::Devices).await;
        let reply = timeout(Duration::from_secs(10), control::read::<Reply>(&mut reader)).await;
        let is_served = matches!(reply.unwrap(), Ok(Some(Reply::Devices(_))));
        assert_eq!(is_served, user == own);
        core.abort();
    }
}

#[tokio::test]
async fn it_stops_when_nobody_listens_any_more() {
    let (maker, other) = (Maker::new(), new_phone());
    let mut host = Host::new(&maker).await;
    let mut running = host.pair(None).await;
    let new = NewPhone::new(&other, &maker, &running.link);
    host.claim(&new, NEW).await;
    running.found().await;
    running.told.close();
    assert!(matches!(running.end().await, Err(PairingError::Stopped)));
    // Its window is closed, so there can be another.
    host.pair(None).await;
    assert_eq!(host.phones(), 1);
}
