//! Pairing behind a hostile network process, which sees and may change everything between host and
//! phone, but has not seen the QR code.

use std::{sync::Arc, time::Duration};

use alohomora_protocol::{
    answer, approval_request::Action, host_message::Body, Answer, Deny, Outcome, PairCancel,
    PairCommit, PairDevice, PairReveal, PairTrial, SetBackupPassword,
};
use tokio::{
    net::{UnixListener, UnixStream},
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
    time::timeout,
};

use super::{
    super::{attestation::tests::Maker, Approver, Pairing, PairingError, Wanted, WINDOW},
    phone::{NewPhone, Sent},
    settings,
};
use crate::{
    boundary::{Command, ConnectionId, FromNetwork, PhonePin, ToNetwork},
    control::{self, Ask, Reply},
    root_core::{
        commands,
        ids::DeviceId,
        keys::{MasterKey, Passphrase},
        requests::{
            tests::{hostile::Hostile, phone::check, questions::sudo},
            Question, Settlement,
        },
        store::{Device, NewDevice, OnTrial, Store},
        tasks::{CodeAnswer, GivenCode, NewPhone as Shown, Progress, Step, Tasks},
        tests::{
            crash::CRASHES,
            never_stored::{contains, forms},
            sim_disk::{Crash, Fault, SimDisk},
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
    result: JoinHandle<Result<Step, PairingError>>,
    progress: watch::Receiver<Progress>,
    codes: mpsc::Sender<GivenCode>,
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

    /// Another phone is to approve it.
    async fn pair(&self, replaces: Option<DeviceId>) -> Running {
        self.pair_by(Approver::Phone, replaces).await
    }

    /// The code is typed on the host.
    async fn pair_by_password(&self, replaces: Option<DeviceId>) -> Running {
        self.pair_by(Approver::BackupPassword, replaces).await
    }

    async fn pair_by(&self, approver: Approver, replaces: Option<DeviceId>) -> Running {
        let (codes, given) = mpsc::channel(1);
        let pairing = self.pairing.clone();
        let wanted = Wanted {
            host_name: "host".into(),
            replaces,
            requester: sudo().requester,
        };
        let opened = pairing.open().await.unwrap();
        let link = opened.link.clone();
        let (step, until) = (Step::Phone, None);
        let (tell, progress) = watch::channel(Progress { step, until });
        let run = async move { pairing.run(opened, wanted, approver, &tell, given).await };
        Running {
            result: tokio::spawn(run),
            progress,
            codes,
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
            shows.deny()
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
    /// The new phone, once it has shown its proof, and the phones that can approve it.
    async fn found(&mut self) -> (Shown, Vec<String>) {
        loop {
            match self.progress.borrow_and_update().step.clone() {
                Step::Phone => {}
                Step::Code(phone) => return (phone, vec![]),
                Step::Approval { phone, asked, .. } => return (phone, asked),
                other => panic!("{other:?}"),
            }
            self.progress.changed().await.expect("it ended");
        }
    }

    async fn end(self) -> Result<Step, PairingError> {
        // What holds the rest stays until it has ended.
        let Self {
            result,
            progress: _progress,
            codes: _codes,
            ..
        } = self;
        let end = timeout(Duration::from_secs(20), result).await;
        end.expect("it goes on").unwrap()
    }

    /// With the right backup password, whether it is asked for or not.
    async fn type_in(&self, code: &str) -> CodeAnswer {
        self.gives(code, Some(PASSPHRASE)).await
    }

    async fn gives(&self, code: &str, password: Option<&str>) -> CodeAnswer {
        let (reply, answer) = oneshot::channel();
        let given = GivenCode {
            code: code.to_owned(),
            password: password.map(passphrase),
            reply,
        };
        self.codes.send(given).await.unwrap();
        answer.await.unwrap()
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
    let (shown, asked) = running.found().await;
    assert_eq!(
        (asked, shown.attestation.warnings()),
        (vec!["Phone".into()], &[][..])
    );
    let code = new.code(&sent, &reveal).unwrap();
    host.approve(&code).await;
    let trial = host.trial().await;
    // Not before the phone has shown that it can open it.
    assert_eq!(host.phones(), 1);
    let answer = new.confirm(&host.network.host, &trial);
    host.network.say(NEW, answer).await;
    running.end().await.unwrap();
    assert!(host.pairing.store.device(&other.id()).is_ok());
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
    drop(running);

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
    for change in 0..5 {
        let other = new_phone();
        let mut host = Host::new(&maker).await;
        let running = host.pair_by_password(None).await;
        let new = NewPhone::new(&other, &maker, &running.link);
        let (sent, reveal) = host.claim(&new, NEW).await;
        running.type_in(&new.code(&sent, &reveal).unwrap()).await;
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
            2 => shows.deny(),
            // It was not asked for a password.
            3 => shows.approve_with(&other, NEW_PASSWORD),
            _ => {
                let mut answer = shows.approve(&other);
                answer.request_hash[0] ^= 1;
                answer
            }
        };
        host.network.say(NEW, answer).await;
        let end = running.end().await;
        let error = end.expect_err("it was paired");
        assert!(matches!(error, PairingError::TrialFailed), "{change}");
        // The app says so in another way (7.2).
        assert!(!error.to_string().contains("cancel"), "{error}");
        assert_eq!(host.phones(), 1);
    }
}

#[tokio::test]
async fn an_answer_before_the_approval_ends_it() {
    let (maker, other) = (Maker::new(), new_phone());
    let mut host = Host::new(&maker).await;
    let mut running = host.pair(None).await;
    let new = NewPhone::new(&other, &maker, &running.link);
    host.claim(&new, NEW).await;
    running.found().await;
    let answer = Answer {
        request_hash: vec![0; 32],
        answer: Some(answer::Answer::Deny(Deny {})),
    };
    host.network.say(NEW, answer).await;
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
    let mut running = host.pair_by_password(None).await;
    let mut new = NewPhone::new(&other, &stranger, &running.link);
    // Without Google's services there is no address for push messages either.
    new.registration.firebase_id.clear();
    let (sent, reveal) = host.claim(&new, NEW).await;
    let warnings = running.found().await.0.attestation.warnings().to_vec();
    assert_eq!(warnings.len(), 2);
    running.type_in(&new.code(&sent, &reveal).unwrap()).await;
    let trial = host.trial().await;
    let answer = new.confirm(&host.network.host, &trial);
    host.network.say(NEW, answer).await;
    running.end().await.unwrap();
    let store = &host.pairing.store;
    let Device::Phone { phone, .. } = store.device(&other.id()).unwrap() else {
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
    let mut running = host.pair_by_password(Some(PHONE.id())).await;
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
    assert!(running.found().await.1.is_empty());
    running.type_in(&new.code(&sent, &reveal).unwrap()).await;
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
            let Device::Phone { sealed_master, .. } = device else {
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
        let (shown, may_approve) = running.found().await;
        let asked = host.asked(&approver).await;
        assert_eq!(
            asked,
            PairDevice {
                name: "New phone".into(),
                model: "Example 12".into(),
                device_id: other.id().as_bytes().to_vec(),
                code: new.code(&sent, &reveal).unwrap(),
                replaces: replaces.map(|_| "Phone".into()),
                warnings: shown.attestation.warnings().to_vec(),
            }
        );
        assert_eq!(asked.warnings.len(), 2);
        assert_eq!(may_approve.len(), if replaces.is_none() { 2 } else { 1 });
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
    assert_eq!(requests.list().await, Ok(vec![]));
    assert_eq!(approve("1").await, Ok(Settlement::NotWaiting));
    // The number is right: the next one is the second.
    let _ticket = requests.ask(sudo()).await.unwrap();
    assert!(matches!(approve("2").await, Ok(Settlement::Settled(_))));
    assert!(!running.result.is_finished());
    assert_eq!(host.phones(), 1);
    // Nor does it ask for its own successor.
    let action = Action::SetBackupPassword(SetBackupPassword {});
    let question = Question::by_root(sudo().requester, action, None).unwrap();
    let _ticket = requests.ask(question).await.unwrap();
    assert_eq!(requests.list().await, Ok(vec![]));
    assert_eq!(approve("3").await, Ok(Settlement::NotWaiting));
}

/// It came before the window was taken, and speaks afterwards.
#[tokio::test]
async fn what_another_connection_says_does_not_count_for_the_new_phone() {
    let (maker, other, mine) = (Maker::new(), new_phone(), new_phone());
    let mut host = Host::new(&maker).await;
    let mut running = host.pair_by_password(None).await;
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
    running.type_in(&new.code(&sent, &reveal).unwrap()).await;
    let trial = host.trial().await;
    host.network.say(third, sent.request).await;
    host.closes(third).await;
    let answer = new.confirm(&host.network.host, &trial);
    host.network.say(NEW, answer).await;
    running.end().await.unwrap();
    assert_eq!(host.phones(), 2);
}

/// It has not seen the code, so what it may do is to say the same as before, or nothing.
#[tokio::test]
async fn a_phone_that_comes_back_gets_no_second_guess() {
    let (maker, other, mine) = (Maker::new(), new_phone(), new_phone());
    let mut host = Host::new(&maker).await;
    let mut running = host.pair_by_password(None).await;
    let new = NewPhone::new(&other, &maker, &running.link);
    let (sent, reveal) = host.claim(&new, NEW).await;
    running.found().await;
    let code = new.code(&sent, &reveal).unwrap();

    // The same key, with another nonce.
    let [second, third, fourth] = [11, 12, 13].map(ConnectionId);
    let again = NewPhone::new(&other, &maker, &running.link);
    let commit = host.commitment(&again, second).await;
    host.network
        .say(second, again.request(&commit).request)
        .await;
    host.closes(second).await;
    // The same words, with another key.
    host.network.connect(third, &mine).await;
    host.closes(third).await;
    // The same of both: the same number, so the same code.
    let commit = host.commitment(&new, fourth).await;
    assert_eq!(new.request(&commit).request, sent.request);
    host.network.say(fourth, sent.request.clone()).await;
    let Body::PairReveal(same) = host.network.message().await else {
        panic!("no reveal");
    };
    assert_eq!(same, reveal);
    assert!(matches!(
        running.type_in(&code).await,
        CodeAnswer::Right { .. }
    ));
    let trial = host.trial().await;

    // Even if the network process had to start again.
    let answer = new.confirm(&host.network.host, &trial);
    host.network.say(fourth, answer).await;
    running.end().await.unwrap();
    assert_eq!(host.phones(), 2);
}

/// Before anything is stored, the phone that took the window can end it, also while it comes back.
#[tokio::test]
async fn the_new_phone_can_cancel_at_every_step() {
    let maker = Maker::new();
    for (approver, is_on_trial, comes_back) in [
        (Approver::Phone, false, false),
        (Approver::Phone, false, true),
        (Approver::BackupPassword, false, false),
        (Approver::BackupPassword, false, true),
        (Approver::BackupPassword, true, false),
        (Approver::BackupPassword, true, true),
    ] {
        let other = new_phone();
        let mut host = Host::new(&maker).await;
        let mut running = host.pair_by(approver, None).await;
        let new = NewPhone::new(&other, &maker, &running.link);
        let (sent, reveal) = host.claim(&new, NEW).await;
        running.found().await;
        if is_on_trial {
            running.type_in(&new.code(&sent, &reveal).unwrap()).await;
            host.trial().await;
        }
        let connection = if comes_back { ConnectionId(11) } else { NEW };
        if comes_back {
            host.commitment(&new, connection).await;
        }
        host.network.say(connection, PairCancel {}).await;
        let end = running.end().await;
        assert!(matches!(end, Err(PairingError::Cancelled)), "{end:?}");
        assert_eq!(host.phones(), 1);
        // A phone that was asked is asked no more.
        host.network.connect(ConnectionId(30), &PHONE).await;
        assert!(matches!(
            host.network.message().await,
            Body::AllPendingSent(_)
        ));
    }
}

/// Whoever only has the link ends nothing, neither before the window is taken nor after.
#[tokio::test]
async fn another_phone_cannot_cancel() {
    let (maker, other, mine) = (Maker::new(), new_phone(), new_phone());
    let mut host = Host::new(&maker).await;
    let mut running = host.pair_by_password(None).await;
    let new = NewPhone::new(&other, &maker, &running.link);
    let stranger = NewPhone::new(&mine, &maker, &running.link);
    let [waiting, late] = [6, 11].map(ConnectionId);
    // As many wrong proofs would end it.
    for early in (1..=3).map(ConnectionId) {
        host.commitment(&stranger, early).await;
        host.network.say(early, PairCancel {}).await;
        host.closes(early).await;
    }
    host.commitment(&stranger, waiting).await;
    let (sent, reveal) = host.claim(&new, NEW).await;
    running.found().await;
    host.network.say(waiting, PairCancel {}).await;
    host.closes(waiting).await;
    running.type_in(&new.code(&sent, &reveal).unwrap()).await;
    let trial = host.trial().await;
    host.network.connect(late, &mine).await;
    host.network.say(late, PairCancel {}).await;
    host.closes(late).await;
    let answer = new.confirm(&host.network.host, &trial);
    host.network.say(NEW, answer).await;
    running.end().await.unwrap();
    assert_eq!(host.phones(), 2);
}

/// What is being stored is not cancelled, and the phone hears how it ended.
#[tokio::test]
async fn a_phone_cancels_too_late_once_it_has_confirmed() {
    for fails in [false, true] {
        let (maker, other) = (Maker::new(), new_phone());
        let mut host = Host::new(&maker).await;
        let mut running = host.pair_by_password(None).await;
        let new = NewPhone::new(&other, &maker, &running.link);
        let (sent, reveal) = host.claim(&new, NEW).await;
        running.found().await;
        running.type_in(&new.code(&sent, &reveal).unwrap()).await;
        let trial = host.trial().await;
        if fails {
            host.disk.fail_after(0, Fault::Full);
        }
        let answer = new.confirm(&host.network.host, &trial);
        host.network.say(NEW, answer).await;
        host.network.say(NEW, PairCancel {}).await;
        let end = running.end().await;
        let heard = host.network.message().await;
        if fails {
            assert!(matches!(end, Err(PairingError::Store(_))), "{end:?}");
            assert!(matches!(heard, Body::Settled(_)), "{heard:?}");
        } else {
            assert!(matches!(end, Ok(Step::Paired { .. })), "{end:?}");
            assert!(matches!(heard, Body::PairComplete(_)), "{heard:?}");
            assert_eq!(host.phones(), 2);
        }
    }
}

/// Whoever carries the messages may leave, and the phone may come back. The pairing waits for both.
#[tokio::test]
async fn it_does_not_end_with_the_network_process() {
    let (maker, other) = (Maker::new(), new_phone());
    let mut host = Host::new(&maker).await;
    let mut running = host.pair_by_password(None).await;
    let new = NewPhone::new(&other, &maker, &running.link);
    let (sent, reveal) = host.claim(&new, NEW).await;
    running.found().await;
    host.network.vanish();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let answer = running.type_in(&new.code(&sent, &reveal).unwrap()).await;
    assert!(matches!(answer, CodeAnswer::Right { .. }));
    assert!(!running.result.is_finished());
    assert_eq!(host.phones(), 1);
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
        let core = tokio::spawn(async move {
            commands::serve(&listener, user, pairing, Default::default()).await
        });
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
    let Running {
        result, progress, ..
    } = running;
    drop(progress);
    let end = timeout(Duration::from_secs(20), result).await;
    assert!(matches!(end.unwrap().unwrap(), Err(PairingError::Stopped)));
    // Its window is closed, so there can be another.
    host.pair(None).await;
    assert_eq!(host.phones(), 1);
}

/// There is a phone exactly if there is a backup password, and both work.
#[test]
fn a_crash_while_the_first_phone_is_stored_leaves_all_or_nothing() {
    use crate::root_core::keys::InnerBlob;
    let new = SimDisk::default();
    drop(create(&new).unwrap());
    for steps in 0.. {
        let disk = new.copy();
        let store = open(&disk).unwrap();
        let on_trial = store.wrap_first(PHONE.phone.clone()).unwrap();
        let (_, device) = on_trial.device();
        let Device::Phone { sealed_master, .. } = device else {
            panic!("not a phone");
        };
        let blob = InnerBlob::from_answer(PHONE.open(sealed_master.as_bytes())).unwrap();
        disk.crash_after(steps);
        let name = "Backup password".to_owned();
        let result = store.enrol_tried_phone(on_trial, &blob, name, passphrase(NEW_PASSWORD));
        for crash in CRASHES {
            let store = open(&disk.after(crash)).unwrap();
            assert_eq!(store.problems().unwrap(), []);
            if let Ok(device) = store.emergency_device() {
                PHONE.unlock(&store).unwrap();
                store
                    .open_emergency(&device, &passphrase(NEW_PASSWORD))
                    .unwrap();
                assert_eq!(store.devices().unwrap().len(), 2);
                continue;
            }
            assert!(result.is_err(), "step {steps}, {crash:?}");
            assert!(store.devices().unwrap().is_empty());
            // The next setup starts from the beginning.
            assert!(store.wrap_first(PHONE.phone.clone()).is_ok());
        }
        if !disk.has_crashed() {
            break;
        }
    }
}

/// There is always a password that works, or the damage from before.
#[test]
fn a_crash_while_the_backup_password_is_replaced_leaves_one() {
    for is_damaged in [false, true] {
        let sample = Sample::new();
        if is_damaged {
            let path = device_path(&sample.emergency);
            sample.disk.put(&path, "damaged");
        }
        for steps in 0.. {
            let disk = sample.disk.copy();
            let store = open(&disk).unwrap();
            let master = PHONE.unlock(&store).unwrap();
            disk.crash_after(steps);
            let result = store.replace_emergency(&master, "New".into(), &passphrase(NEW_PASSWORD));
            for crash in CRASHES {
                let store = open(&disk.after(crash)).unwrap();
                PHONE.unlock(&store).unwrap();
                let Ok(device) = store.emergency_device() else {
                    assert!(is_damaged && result.is_err());
                    continue;
                };
                let opens = |text| store.open_emergency(&device, &passphrase(text)).is_ok();
                // Never both.
                assert_ne!(opens(PASSPHRASE), opens(NEW_PASSWORD));
                assert!(opens(NEW_PASSWORD) || result.is_err());
                assert_eq!(store.devices().unwrap().len(), 2);
            }
            if !disk.has_crashed() {
                break;
            }
        }
    }
}

/// With two that cannot be read, nobody can tell which one is the password.
#[test]
fn a_new_backup_password_leaves_alone_what_may_be_a_phone() {
    // The ids are random, and which of them comes first must not matter.
    for _ in 0..12 {
        replace_among_what_cannot_be_read();
    }
}

fn replace_among_what_cannot_be_read() {
    use crate::root_core::store::Replaced;
    let Sample {
        store,
        disk,
        emergency,
        ..
    } = Sample::new();
    let master = PHONE.unlock(&store).unwrap();
    store
        .add_device(&master, OTHER_PHONE.new_device(), None)
        .unwrap();
    let both = [emergency, OTHER_PHONE.id()];
    let intact = disk.contents(&device_path(&emergency));
    for id in &both {
        disk.put(&device_path(id), "damaged");
    }
    let new = |text| store.replace_emergency(&master, "New".into(), &passphrase(text));
    let Replaced::OneOf(mut left) = new(NEW_PASSWORD).unwrap() else {
        panic!("it chose one");
    };
    left.sort();
    let mut expected = both.to_vec();
    expected.sort();
    assert_eq!(left, expected);
    store.revoke_device(&OTHER_PHONE.id()).unwrap();
    // The old one comes back, for example because the disk works again. The next new one ends both.
    disk.put(&device_path(&emergency), intact);
    assert_eq!(new("another one").unwrap(), Replaced::Old);
    assert_eq!(store.devices().unwrap().len(), 2);
    assert!(store.device(&emergency).is_err());

    // Without any file of it there is nothing to replace.
    disk.take(&device_path(&store.emergency_device().unwrap()));
    assert_eq!(new(NEW_PASSWORD).unwrap(), Replaced::OneOf(vec![]));
    assert!(store.emergency_device().is_ok());
}

/// What the same phone opened in a setup that was given up has another master key in it.
#[test]
fn the_first_phone_is_stored_only_with_the_key_that_was_made_for_it() {
    use crate::root_core::keys::InnerBlob;
    let store = create(&SimDisk::default()).unwrap();
    let blob = |on_trial: &OnTrial| {
        let Device::Phone { sealed_master, .. } = on_trial.device().1 else {
            panic!("not a phone");
        };
        InnerBlob::from_answer(PHONE.open(sealed_master.as_bytes())).unwrap()
    };
    let given_up = store.wrap_first(PHONE.phone.clone()).unwrap();
    let on_trial = store.wrap_first(PHONE.phone.clone()).unwrap();
    let (old, own) = (blob(&given_up), blob(&on_trial));
    let enrol = |on_trial, blob| {
        store.enrol_tried_phone(on_trial, blob, "Password".into(), passphrase(NEW_PASSWORD))
    };
    assert!(matches!(enrol(on_trial, &old), Err(StoreError::Refused)));
    assert!(store.devices().unwrap().is_empty());
    assert!(matches!(enrol(given_up, &own), Err(StoreError::Refused)));
    let on_trial = store.wrap_first(PHONE.phone.clone()).unwrap();
    let own = blob(&on_trial);
    enrol(on_trial, &own).unwrap();
    // There is a master key now, so there is no other first phone.
    let another = store.wrap_first(OTHER_PHONE.phone.clone());
    assert!(matches!(another, Err(StoreError::AlreadyInitialised)));
}

/// The code comes first, so that nobody learns anything about the password without it.
#[tokio::test]
async fn the_backup_password_is_asked_for_only_with_the_right_code() {
    let (maker, other) = (Maker::new(), new_phone());
    let mut host = Host::new(&maker).await;
    for is_known in [true, false] {
        let mut running = host.pair_by_password(None).await;
        let new = NewPhone::new(&other, &maker, &running.link);
        let connection = ConnectionId(if is_known { 40 } else { 41 });
        let (sent, reveal) = host.claim(&new, connection).await;
        running.found().await;
        let code = new.code(&sent, &reveal).unwrap();
        assert_eq!(running.gives(&code, None).await, CodeAnswer::NeedsPassword);
        for tries_left in (1..5).rev() {
            let answer = running.gives(&code, Some("wrong")).await;
            assert_eq!(answer, CodeAnswer::WrongPassword { tries_left });
        }
        if is_known {
            // A wrong code ends it, even with the right password.
            let wrong = if code == "000000" { "000001" } else { "000000" };
            assert_eq!(running.type_in(wrong).await, CodeAnswer::Wrong);
            let end = running.end().await;
            assert!(matches!(end, Err(PairingError::WrongCode)));
        } else {
            let answer = running.gives(&code, Some("wrong")).await;
            assert_eq!(answer, CodeAnswer::WrongPassword { tries_left: 0 });
            let end = running.end().await;
            assert!(matches!(end, Err(PairingError::WrongPasswords)));
        }
        assert_eq!(host.phones(), 1);
    }
}

/// Otherwise both would be stored, although the user is told that the old one is gone.
#[test]
fn one_failed_read_does_not_leave_two_backup_passwords() {
    let sample = Sample::new();
    let path = device_path(&sample.emergency);
    let (old, new) = (passphrase(PASSPHRASE), passphrase(NEW_PASSWORD));
    for after in 0..6 {
        let disk = sample.disk.copy();
        let store = open(&disk).unwrap();
        let master = PHONE.unlock(&store).unwrap();
        disk.fail_reads(Some(&path), after, 1);
        let is_replaced = store.replace_emergency(&master, "New".into(), &new).is_ok();
        disk.fail_reads(None, 0, 0);
        assert_eq!(
            store.open_with_password(&new).is_ok(),
            is_replaced,
            "{after}"
        );
        assert_eq!(
            store.open_with_password(&old).is_ok(),
            !is_replaced,
            "{after}"
        );
        assert_eq!(store.devices().unwrap().len(), 2, "{after}");
        // The first read decides, and nothing is changed without it.
        assert_eq!(is_replaced, after > 0, "{after}");
    }
}

/// Somebody puts the file back, from a backup or by accident.
#[test]
fn an_old_backup_password_that_comes_back_does_not_count_and_goes_at_the_next_start() {
    let sample = Sample::new();
    let (disk, path) = (&sample.disk, device_path(&sample.emergency));
    let old = disk.contents(&path);
    let master = PHONE.unlock(&sample.store).unwrap();
    // Also if it was replaced long ago.
    for password in ["the second one", NEW_PASSWORD] {
        let password = passphrase(password);
        let store = &sample.store;
        store
            .replace_emergency(&master, "New".into(), &password)
            .unwrap();
    }
    disk.put(&path, old);
    let new = passphrase(NEW_PASSWORD);
    let check = |store: &Store<SimDisk>| {
        let refused = store.open_with_password(&passphrase(PASSPHRASE));
        assert!(matches!(refused, Err(StoreError::Refused)));
        assert!(store.open_with_password(&new).is_ok());
        assert!(store.device(&sample.emergency).is_err());
        assert_eq!(store.devices().unwrap().len(), 2);
    };
    check(&sample.store);
    assert!(disk.files().contains(&path));
    check(&open(disk).unwrap());
    assert!(!disk.files().contains(&path));
}

/// Only the current record says that the old one is outdated.
#[test]
fn an_old_backup_password_opens_if_the_current_record_cannot_be_read() {
    for is_damaged in [true, false] {
        let sample = Sample::new();
        let (disk, path) = (&sample.disk, device_path(&sample.emergency));
        let old = disk.contents(&path);
        let master = PHONE.unlock(&sample.store).unwrap();
        let new = passphrase(NEW_PASSWORD);
        let store = &sample.store;
        store
            .replace_emergency(&master, "New".into(), &new)
            .unwrap();
        let current = device_path(&store.emergency_device().unwrap());
        disk.put(&path, old);
        assert!(store.open_with_password(&passphrase(PASSPHRASE)).is_err());
        if is_damaged {
            disk.put(&current, "damaged");
        } else {
            disk.fail_reads(Some(&current), 0, usize::MAX);
        }
        assert!(store.open_with_password(&passphrase(PASSPHRASE)).is_ok());
        assert!(store.open_with_password(&new).is_err());
    }
}

/// Two that nobody said anything about, as after a store was put together from backups.
#[test]
fn every_backup_password_is_tried() {
    let sample = Sample::new();
    let store = &sample.store;
    let master = PHONE.unlock(store).unwrap();
    let texts = [PASSPHRASE, "second", "third", "fourth"];
    for text in &texts[1..] {
        store.add_device(&master, emergency(text), None).unwrap();
    }
    for text in texts {
        assert!(store.open_with_password(&passphrase(text)).is_ok());
    }
    let wrong = passphrase("wrong");
    assert!(matches!(
        store.open_with_password(&wrong),
        Err(StoreError::Refused)
    ));
    // It may be the right one that the disk does not give.
    let path = device_path(&sample.emergency);
    sample.disk.fail_reads(Some(&path), 0, usize::MAX);
    assert!(matches!(
        store.open_with_password(&wrong),
        Err(StoreError::File { .. })
    ));
    assert!(store.open_with_password(&passphrase("third")).is_ok());
}

#[test]
fn a_password_with_something_invisible_is_refused_and_not_changed() {
    let typed = |text: &str| zeroize::Zeroizing::new(text.to_owned());
    assert!(Passphrase::chosen(typed(NEW_PASSWORD)).is_some());
    for hidden in ['\u{200b}', '\u{ad}', '\u{feff}', '\u{202e}', '\u{7}'] {
        let text = NEW_PASSWORD.replacen('v', &format!("v{hidden}"), 1);
        assert!(Passphrase::chosen(typed(&text)).is_none(), "{hidden:?}");
    }
}

const FAULTS: [Fault; 4] = [
    Fault::Full,
    Fault::ReadOnly,
    Fault::BrokenSync,
    Fault::OneSync,
];

/// The disk fails at each step. What the phone hears is so even after a power cut.
#[tokio::test]
async fn a_phone_hears_that_the_password_is_changed_only_if_it_is() {
    let mut unconfirmed = 0;
    for fault in FAULTS {
        for steps in 0.. {
            let mut host = Host::new(&Maker::new()).await;
            let tasks = Tasks::default();
            let Pairing {
                store, requests, ..
            } = &*host.pairing;
            let requester = sudo().requester;
            let started = tasks.new_password(store.clone(), requests, requester);
            started.await.unwrap();
            host.network.connect(APPROVER, &PHONE).await;
            let pending = host.network.pending().await;
            let shows = check(&PHONE, &host.network.host, pending).unwrap();
            host.disk.fail_after(steps, fault);
            let answer = shows.approve_with(&PHONE, NEW_PASSWORD);
            host.network.say(APPROVER, answer).await;
            let outcome = loop {
                if let Body::Settled(settled) = host.network.message().await {
                    break settled.outcome();
                }
            };

            let opens = |store: &Store<SimDisk>, text| {
                let opened = store.open_with_password(&passphrase(text));
                opened.is_ok()
            };
            let has_failed = host.disk.has_crashed();
            let later = open(&host.disk.after(Crash::PowerCut)).unwrap();
            let step = loop {
                match tasks.progress(store).await.unwrap().1.step {
                    Step::Password { .. } => tokio::time::sleep(Duration::from_millis(5)).await,
                    step => break step,
                }
            };
            let what = format!("{fault:?}, step {steps}, {step:?}");
            match outcome {
                Outcome::Approved => {
                    assert!(matches!(step, Step::PasswordSet { .. }), "{what}");
                    assert!(opens(&later, NEW_PASSWORD), "{what}");
                    assert!(!opens(&later, PASSPHRASE), "{what}");
                }
                Outcome::Failed => {
                    let is_unconfirmed = matches!(step, Step::Unconfirmed { .. });
                    assert!(is_unconfirmed || matches!(step, Step::Failed(_)), "{what}");
                    assert_eq!(opens(store, NEW_PASSWORD), is_unconfirmed, "{what}");
                    assert_eq!(opens(store, PASSPHRASE), !is_unconfirmed, "{what}");
                    if is_unconfirmed {
                        unconfirmed += 1;
                        host.disk.repair();
                        let step = tasks.progress(store).await.unwrap().1.step;
                        assert!(matches!(step, Step::PasswordSet { .. }), "{what}");
                        let later = open(&host.disk.after(Crash::PowerCut)).unwrap();
                        assert!(opens(&later, NEW_PASSWORD), "{what}");
                        assert!(!opens(&later, PASSPHRASE), "{what}");
                    } else {
                        // Whatever of it had reached the disk.
                        for seed in 0..8 {
                            let crash = Crash::PartlyWritten(seed);
                            let later = open(&host.disk.after(crash)).unwrap();
                            assert!(opens(&later, PASSPHRASE), "{what}, {seed}");
                        }
                    }
                }
                other => panic!("{other:?}: {what}"),
            }
            if steps == 0 {
                assert_eq!(outcome, Outcome::Failed, "{what}");
            }
            if !has_failed {
                assert_eq!(outcome, Outcome::Approved, "{what}");
                break;
            }
        }
    }
    assert!(unconfirmed > 0);
}

/// The same for the first phone and for another one.
#[tokio::test]
async fn a_phone_hears_that_it_is_paired_only_if_it_is() {
    let mut unconfirmed = 0;
    for (is_first, fault) in [true, false]
        .iter()
        .flat_map(|own| FAULTS.map(|f| (*own, f)))
    {
        for steps in 0.. {
            let (maker, other) = (Maker::new(), new_phone());
            let mut host = if is_first {
                let disk = SimDisk::default();
                Host::with(create(&disk).unwrap(), disk, &maker).await
            } else {
                Host::new(&maker).await
            };
            let approver = if is_first {
                Approver::First
            } else {
                Approver::BackupPassword
            };
            let mut running = host.pair_by(approver, None).await;
            let new = NewPhone::new(&other, &maker, &running.link);
            let (sent, reveal) = host.claim(&new, NEW).await;
            running.found().await;
            running.type_in(&new.code(&sent, &reveal).unwrap()).await;
            let trial = host.trial().await;
            host.disk.fail_after(steps, fault);
            let shows = new.trial(&host.network.host, &trial);
            let answer = if is_first {
                shows.approve_with(&other, NEW_PASSWORD)
            } else {
                shows.approve(&other)
            };
            host.network.say(NEW, answer).await;
            let end = running.end().await;

            let what = format!("first: {is_first}, {fault:?}, step {steps}");
            let has_failed = host.disk.has_crashed();
            if matches!(end, Ok(Step::Paired { .. })) {
                assert!(matches!(
                    host.network.message().await,
                    Body::PairComplete(_)
                ));
                let later = open(&host.disk.after(Crash::PowerCut)).unwrap();
                assert!(other.unlock(&later).is_ok(), "{what}");
            } else if end.is_err() {
                let Body::Settled(settled) = host.network.message().await else {
                    panic!("it heard something else: {what}");
                };
                assert_eq!(settled.outcome(), Outcome::Failed, "{what}");
                assert_eq!(settled.request_hash, shows.hash.as_bytes(), "{what}");
                // It comes back, to find out. `AllPendingSent` would say that it is paired.
                let again = ConnectionId(30);
                host.network.connect(again, &other).await;
                loop {
                    match host.network.next().await {
                        ToNetwork::Command(Command::ClosePhone { connection }) => {
                            assert_eq!(connection, again);
                            break;
                        }
                        ToNetwork::Command(Command::Send { .. }) => panic!("it heard: {what}"),
                        _ => {}
                    }
                }
            }
            if matches!(end, Ok(Step::Unconfirmed { .. })) {
                // Nobody knows yet, so the phone hears nothing.
                unconfirmed += 1;
                let heard = timeout(Duration::from_millis(50), host.network.message()).await;
                assert!(heard.is_err(), "it heard {heard:?}: {what}");
            }
            if !has_failed {
                assert!(matches!(end, Ok(Step::Paired { .. })), "{what}");
                break;
            }
        }
    }
    assert!(unconfirmed > 0);
}

#[test]
fn a_device_that_the_disk_did_not_confirm_counts_or_not_once_it_works_again() {
    let mut decided = [0, 0];
    for steps in 0.. {
        let sample = Sample::new();
        let (store, disk) = (&sample.store, &sample.disk);
        let master = PHONE.unlock(store).unwrap();
        disk.fail_after(steps, Fault::BrokenSync);
        let (new, old) = (OTHER_PHONE.id(), PHONE.id());
        let added = store.add_device(
            &master,
            NewDevice::Phone(OTHER_PHONE.phone.clone()),
            Some(&old),
        );
        if !disk.has_crashed() {
            break;
        }
        let Err(StoreError::DeviceUnconfirmed { device, .. }) = added else {
            continue;
        };
        assert_eq!(device, new);
        assert!(store.device(&new).is_ok() && store.device(&old).is_err());
        // Asking changes nothing for as long as the disk does not work.
        assert!(store.confirm_device(&new).is_err());
        for crash in [Crash::PowerCut, Crash::Process] {
            let found = disk.after(crash);
            let store = open(&found).unwrap();
            let counts = store.confirm_device(&new).unwrap();
            assert_eq!(store.device(&new).is_ok(), counts);
            assert_eq!(store.device(&old).is_err(), counts);
            decided[usize::from(counts)] += 1;
        }
        disk.repair();
        assert!(store.confirm_device(&new).unwrap());
        assert_eq!(store.problems().unwrap(), []);
        let later = open(&disk.after(Crash::PowerCut)).unwrap();
        assert!(OTHER_PHONE.unlock(&later).is_ok() && later.device(&old).is_err());
    }
    assert!(decided.iter().all(|count| *count > 0), "{decided:?}");
}
