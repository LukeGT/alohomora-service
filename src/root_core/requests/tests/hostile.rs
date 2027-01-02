//! The real requests behind a hostile network process, which holds the phones' end of the wire.

use std::{process::Child, sync::Arc, time::Duration};

use alohomora_protocol::{
    host_message::Body, load, HostMessage, Outcome, PairCancel, Pending, PhoneHello,
    SetBackupPassword, Shown,
};
use rustix::process::geteuid;
use tokio::{
    net::UnixStream,
    sync::watch,
    task::{JoinHandle, JoinSet},
    time::timeout,
};

use super::{
    super::*,
    phone::{check, Said, Shows},
    questions::{process, read_one, sudo},
};
use crate::{
    boundary::{
        read_frame, write_frame, Command, ConnectionId, FromNetwork, Message, ToNetwork, WakeId,
    },
    root_core::{
        network_link::{allowance::Allowance, serve_one, NetworkUser},
        tests::{
            never_stored::{contains, forms},
            sim_disk::SimDisk,
            support::*,
        },
    },
};

pub struct Hostile {
    stream: UnixStream,
    pub requests: Requests,
    pub store: Arc<Store<SimDisk>>,
    pub host: Vec<u8>,
    /// Everything that the core sent.
    pub received: Vec<u8>,
    worker: JoinHandle<io::Result<()>>,
    _tasks: JoinSet<()>,
}

const PHONES_CONNECTION: ConnectionId = ConnectionId(1);

impl Hostile {
    async fn new() -> Self {
        Self::with(Arc::new(Sample::new().store)).await
    }

    pub async fn with(store: Arc<Store<SimDisk>>) -> Self {
        let (stream, core) = UnixStream::pair().unwrap();
        let mut settings = Settings::default();
        settings.times.gather = Duration::ZERO;
        let (requests, worker) = Requests::new(store.clone(), settings);
        let mut tasks = JoinSet::new();
        tasks.spawn({
            let (requests, store) = (requests.clone(), store.clone());
            async move {
                let user = NetworkUser::new(geteuid().as_raw()).unwrap();
                let relay = "relay.example".to_owned().try_into().unwrap();
                let mut allowance = Allowance::full(tokio::time::Instant::now());
                let key = store.host_key();
                serve_one(core, user, key, &relay, &requests, &mut allowance).await;
            }
        });
        let mut hostile = Self {
            stream,
            requests,
            host: store.host_key().public_key().unwrap(),
            store,
            received: Vec::new(),
            worker: tokio::spawn(worker),
            _tasks: tasks,
        };
        assert!(matches!(hostile.next().await, ToNetwork::Welcome { .. }));
        hostile
    }

    pub async fn next(&mut self) -> ToNetwork {
        let read = timeout(
            Duration::from_secs(10),
            read_frame::<ToNetwork>(&mut self.stream),
        );
        let (message, _) = read.await.expect("the core said nothing").unwrap();
        self.received.extend(message.encode().1);
        message
    }

    pub async fn send(&mut self, message: FromNetwork) {
        write_frame(&mut self.stream, &message).await.unwrap();
    }

    pub async fn connect(&mut self, connection: ConnectionId, phone: &TestPhone) {
        let pin = PhonePin(phone.phone.transport_key.pin());
        self.send(FromNetwork::PhoneConnected { connection, pin })
            .await;
    }

    pub async fn say(&mut self, connection: ConnectionId, message: impl Into<Said>) {
        let message = message.into().0.try_into().unwrap();
        self.send(FromNetwork::PhoneMessage {
            connection,
            message,
        })
        .await;
    }

    /// The network process is gone, and the connection with it.
    pub fn vanish(&mut self) {
        let (gone, _) = UnixStream::pair().unwrap();
        self.stream = gone;
    }

    /// What the core has for the phone next, passing over anything else.
    pub async fn message(&mut self) -> Body {
        loop {
            if let ToNetwork::Command(Command::Send { message, .. }) = self.next().await {
                let message: HostMessage = load(message.as_bytes()).unwrap();
                return message.body.unwrap();
            }
        }
    }

    pub async fn pending(&mut self) -> Pending {
        loop {
            if let Body::Pending(pending) = self.message().await {
                return pending;
            }
        }
    }

    /// The phone is connected, and is asked this.
    async fn asked(&mut self, question: Question) -> (Ticket, Shows) {
        let ticket = self.requests.ask(question).await.unwrap();
        let pending = self.pending().await;
        (ticket, check(&PHONE, &self.host, pending).unwrap())
    }

    async fn outcome(&mut self) -> Outcome {
        loop {
            if let Body::Settled(settled) = self.message().await {
                return settled.outcome();
            }
        }
    }
}

async fn status_is(status: &mut watch::Receiver<Status>, wanted: Status) {
    let reached = status.wait_for(|status| *status == wanted);
    timeout(Duration::from_secs(10), reached)
        .await
        .expect("the status did not change")
        .unwrap();
}

/// The connection has been closed for what the phone sent.
async fn is_closed(hostile: &mut Hostile) {
    loop {
        if let ToNetwork::Command(Command::ClosePhone { connection }) = hostile.next().await {
            assert_eq!(connection, PHONES_CONNECTION);
            return;
        }
    }
}

#[tokio::test]
async fn an_answer_counts_only_for_its_own_request_and_kind() {
    let mut hostile = Hostile::new().await;
    hostile.connect(PHONES_CONNECTION, &PHONE).await;
    let (first, first_shows) = hostile.asked(sudo()).await;
    let (second, second_shows) = hostile.asked(sudo()).await;
    let (secret, secret_shows) = hostile.asked(read_one()).await;
    let nonce = first_shows.open(&PHONE);
    let blob = secret_shows.open(&PHONE);

    let wrong = [
        // For a decision, what releases the master key, and the reverse.
        first_shows.seal(&blob),
        secret_shows.seal(&nonce),
        // The nonce of another request, and an answer moved to another.
        second_shows.seal(&nonce),
        Answer {
            request_hash: second_shows.hash.as_bytes().to_vec(),
            ..first_shows.approve(&PHONE)
        },
    ];
    for answer in wrong {
        hostile.say(PHONES_CONNECTION, answer).await;
    }
    // The real ones still count, and each once.
    let approval = first_shows.approve(&PHONE);
    hostile.say(PHONES_CONNECTION, approval.clone()).await;
    assert!(matches!(
        first.ended().await,
        Ended::Approved(Approval::Decision)
    ));
    assert_eq!(hostile.outcome().await, Outcome::Approved);
    let answer = secret_shows.approve(&PHONE);
    hostile.say(PHONES_CONNECTION, answer).await;
    let Ended::Approved(Approval::Release(master)) = secret.ended().await else {
        panic!("no master key");
    };
    let item = &hostile.store.items().unwrap()[0].id;
    assert!(hostile.store.read_secret(&master, item).is_ok());

    // The fifth answer that does not hold ends the connection.
    hostile.say(PHONES_CONNECTION, approval).await;
    is_closed(&mut hostile).await;
    assert!(timeout(Duration::from_millis(200), second.ended())
        .await
        .is_err());
}

#[tokio::test]
async fn one_phones_answer_does_not_count_for_another() {
    let sample = Sample::new();
    let master = PHONE.unlock(&sample.store).unwrap();
    let other = OTHER_PHONE.with_another_transport_key();
    let add = sample.store.add_device(&master, other.new_device(), None);
    add.unwrap();
    let mut hostile = Hostile::with(Arc::new(sample.store)).await;
    let ticket = hostile.requests.ask(read_one()).await.unwrap();
    hostile.connect(PHONES_CONNECTION, &PHONE).await;
    let pending = hostile.pending().await;
    let shows = check(&PHONE, &hostile.host, pending).unwrap();
    hostile.connect(ConnectionId(2), &other).await;
    let pending = hostile.pending().await;
    let other_shows = check(&other, &hostile.host, pending).unwrap();
    assert_ne!(shows.hash, other_shows.hash);
    assert_eq!(shows.request, other_shows.request);

    // The first phone's answer from the other's connection, and its blob sealed as the other's.
    let connection = ConnectionId(2);
    hostile.say(connection, shows.approve(&PHONE)).await;
    let blob = shows.open(&PHONE);
    hostile.say(connection, other_shows.seal(&blob)).await;
    hostile.say(connection, other_shows.approve(&other)).await;
    assert!(matches!(ticket.ended().await, Ended::Approved(_)));
    // Both are told, each with its own hash.
    let mut told = Vec::new();
    while told.len() < 2 {
        if let Body::Settled(settled) = hostile.message().await {
            assert_eq!(settled.answered_by, "Phone");
            told.push(settled.request_hash);
        }
    }
    assert_eq!(
        told,
        [shows.hash, other_shows.hash].map(|hash| hash.as_bytes().to_vec())
    );
}

#[tokio::test]
async fn a_key_from_before_a_rotation_approves_nothing() {
    let mut sample = Sample::new();
    let old_blob = PHONE.raw_blob(&sample.store);
    let master = PHONE.unlock(&sample.store).unwrap();
    let passphrases = keep(sample.emergency, PASSPHRASE);
    sample.store.rotate(&master, &passphrases).unwrap();
    let mut hostile = Hostile::with(Arc::new(sample.store)).await;
    hostile.connect(PHONES_CONNECTION, &PHONE).await;
    let (ticket, shows) = hostile.asked(read_one()).await;
    let old = shows.seal(&[&[1], &old_blob[..]].concat());
    hostile.say(PHONES_CONNECTION, old).await;
    status_is(&mut ticket.status(), Status::OutdatedKey).await;
    hostile.say(PHONES_CONNECTION, shows.approve(&PHONE)).await;
    assert!(matches!(ticket.ended().await, Ended::Approved(_)));
}

#[tokio::test]
async fn a_device_that_is_about_to_be_replaced_is_not_asked() {
    let sample = Sample::new();
    let master = PHONE.unlock(&sample.store).unwrap();
    let other = OTHER_PHONE.with_another_transport_key();
    let add = sample.store.add_device(&master, other.new_device(), None);
    add.unwrap();
    let mut hostile = Hostile::with(Arc::new(sample.store)).await;
    let question = Question {
        except: Some(PHONE.id()),
        ..read_one()
    };
    let _ticket = hostile.requests.ask(question).await.unwrap();
    hostile.connect(PHONES_CONNECTION, &PHONE).await;
    assert!(matches!(hostile.message().await, Body::AllPendingSent(_)));
    hostile.connect(ConnectionId(2), &other).await;
    assert!(matches!(hostile.message().await, Body::Pending(_)));
}

#[tokio::test]
async fn a_phone_that_was_removed_approves_nothing() {
    let mut hostile = Hostile::new().await;
    hostile.connect(PHONES_CONNECTION, &PHONE).await;
    let (ticket, shows) = hostile.asked(sudo()).await;
    hostile.store.revoke_device(&PHONE.id()).unwrap();
    for _ in 0..5 {
        hostile.say(PHONES_CONNECTION, shows.approve(&PHONE)).await;
    }
    is_closed(&mut hostile).await;
    assert!(timeout(Duration::from_millis(200), ticket.ended())
        .await
        .is_err());
    // It cannot come back either.
    let connection = ConnectionId(2);
    hostile.connect(connection, &PHONE).await;
    let closed = ToNetwork::Command(Command::ClosePhone { connection });
    while hostile.next().await != closed {}
}

#[tokio::test]
async fn what_changed_after_it_was_shown_is_refused() {
    let mut hostile = Hostile::new().await;
    hostile.connect(PHONES_CONNECTION, &PHONE).await;
    let changed = Question {
        is_unchanged: Box::new(|| false),
        ..sudo()
    };
    let (ticket, shows) = hostile.asked(changed).await;
    hostile.say(PHONES_CONNECTION, shows.approve(&PHONE)).await;
    assert!(matches!(ticket.ended().await, Ended::Refused));
    assert_eq!(hostile.outcome().await, Outcome::Refused);
}

#[tokio::test]
async fn a_request_ends_with_its_requester() {
    let mut hostile = Hostile::new().await;
    hostile.connect(PHONES_CONNECTION, &PHONE).await;
    let mut child = sleeping_process();
    let question = Question {
        process: process(child.id()),
        ..sudo()
    };
    let (ticket, shows) = hostile.asked(question).await;
    child.kill().unwrap();
    assert!(matches!(ticket.ended().await, Ended::Cancelled));
    assert_eq!(hostile.outcome().await, Outcome::Cancelled);
    child.wait().unwrap();
    // Too late.
    hostile.say(PHONES_CONNECTION, shows.approve(&PHONE)).await;

    // Whoever holds the ticket can also just let go of it.
    let (ticket, _) = hostile.asked(sudo()).await;
    drop(ticket);
    assert_eq!(hostile.outcome().await, Outcome::Cancelled);
}

#[tokio::test]
async fn a_core_that_stops_waits_until_the_phones_are_gone() {
    let mut hostile = Hostile::new().await;
    hostile.connect(PHONES_CONNECTION, &PHONE).await;
    let (ticket, _) = hostile.asked(sudo()).await;
    hostile.requests.stop().await;
    assert_eq!(hostile.outcome().await, Outcome::Cancelled);
    assert!(matches!(ticket.ended().await, Ended::Cancelled));
    let wait = timeout(Duration::from_millis(300), &mut hostile.worker).await;
    assert!(wait.is_err(), "it did not wait");
    let connection = PHONES_CONNECTION;
    hostile.send(FromNetwork::PhoneGone { connection }).await;
    let end = timeout(Duration::from_secs(10), &mut hostile.worker).await;
    end.expect("it went on").unwrap().unwrap();
}

fn sleeping_process() -> Child {
    std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .unwrap()
}

/// The answer is there before the core has noticed that the requester is gone. So this asks the check
/// itself: which of the two the core hears first is chance.
#[tokio::test]
async fn an_approval_that_comes_right_after_the_requester_has_gone_does_not_count() {
    let settings = Settings::default();
    let mut worker = Worker {
        store: Arc::new(Sample::new().store),
        lifetime: settings.lifetime,
        state: RequestsState::new(settings, BootTime::now()),
        link: None,
        window: None,
        leaving: JoinSet::new(),
        had: std::collections::BTreeMap::new(),
        storing: JoinSet::new(),
    };
    let mut child = sleeping_process();
    let question = Question {
        process: process(child.id()),
        ..sudo()
    };
    let _ticket = worker.ask(question, None).await.unwrap();
    let device = PHONE.id();
    let prepared = &worker
        .state
        .prepared(worker.state.newest())
        .unwrap()
        .prepared;
    let pending = prepared
        .pending_for(&device, Duration::from_secs(1))
        .unwrap();
    let message: HostMessage = load(pending.as_bytes()).unwrap();
    let Some(Body::Pending(pending)) = message.body else {
        panic!("not a request");
    };
    let host = worker.store.host_key().public_key().unwrap();
    let answer = check(&PHONE, &host, pending).unwrap().approve(&PHONE);
    let phone = PhoneConnection {
        id: PHONES_CONNECTION,
        pin: PhonePin(PHONE.phone.transport_key.pin()),
    };

    let verdict = worker.judge(phone, &device, &answer).unwrap();
    assert_eq!(verdict.outcome, Outcome::Approved);
    child.kill().unwrap();
    // Its number is free after this.
    child.wait().unwrap();
    let verdict = worker.judge(phone, &device, &answer).unwrap();
    assert_eq!(verdict.outcome, Outcome::Cancelled);
    assert!(verdict.approval.is_none());
}

#[tokio::test]
async fn nonsense_ends_the_phones_connection() {
    let malformed = [
        vec![0xff],
        // An unknown field, and a second `PhoneHello`.
        [Said::from(hello()).0, vec![0x7a, 0]].concat(),
        [Said::from(hello()).0, Said::from(hello()).0].concat(),
        // `PairRequest` and `PairCancel` from a phone that is paired.
        vec![0x1a, 0],
        Said::from(PairCancel {}).0,
    ];
    for bytes in malformed {
        let mut hostile = Hostile::new().await;
        hostile.connect(PHONES_CONNECTION, &PHONE).await;
        hostile.say(PHONES_CONNECTION, Said(bytes)).await;
        is_closed(&mut hostile).await;
    }
}

fn hello() -> PhoneHello {
    PhoneHello {
        firebase_id: "dAnotherInstallation-_".into(),
    }
}

/// The next wake that the core orders, passing over anything else.
async fn next_wake(hostile: &mut Hostile) -> (WakeId, FirebaseId) {
    loop {
        if let ToNetwork::Command(Command::Wake {
            wake, firebase_id, ..
        }) = hostile.next().await
        {
            return (wake, firebase_id);
        }
    }
}

#[tokio::test]
async fn a_phone_says_by_which_id_it_is_found() {
    let mut hostile = Hostile::new().await;
    let id_in = |store: &Store<SimDisk>| store.push_address(&PHONE.id()).unwrap();
    hostile.connect(PHONES_CONNECTION, &PHONE).await;
    // The relay would close the whole connection for the first.
    let wrong = PhoneHello {
        firebase_id: "not an id".into(),
    };
    let new = hello().firebase_id;
    let old = PHONE.firebase_id.as_str().to_owned();
    for (hello, expected) in [(wrong, old), (hello(), new)] {
        let (ticket, shows) = hostile.asked(sudo()).await;
        hostile.say(PHONES_CONNECTION, hello).await;
        // The core takes one after the other, so with this it has also dealt with the first.
        let received = shows.received(Shown::Notified);
        hostile.say(PHONES_CONNECTION, received).await;
        status_is(&mut ticket.status(), Status::Reached).await;
        assert_eq!(id_in(&hostile.store).as_str(), expected);
    }
    assert!(PHONE.unlock(&hostile.store).is_ok());
}

#[tokio::test]
async fn a_phone_without_an_address_gets_no_push_until_it_has_connected() {
    let sample = Sample::new();
    sample.disk.take(&push_address_path(&PHONE.id()));
    let store = open(&sample.disk).unwrap();
    let mut hostile = Hostile::with(Arc::new(store)).await;
    let ticket = hostile.requests.ask(sudo()).await.unwrap();
    let wake = timeout(Duration::from_secs(2), next_wake(&mut hostile));
    assert!(wake.await.is_err());
    // The requester hears of it at once.
    status_is(&mut ticket.status(), Status::NotReached).await;
    // It can still answer.
    hostile.connect(PHONES_CONNECTION, &PHONE).await;
    hostile.say(PHONES_CONNECTION, hello()).await;
    let pending = hostile.pending().await;
    let shows = check(&PHONE, &hostile.host, pending).unwrap();
    hostile.say(PHONES_CONNECTION, shows.approve(&PHONE)).await;
    assert!(matches!(ticket.ended().await, Ended::Approved(_)));
    let connection = PHONES_CONNECTION;
    hostile.send(FromNetwork::PhoneGone { connection }).await;
    let _next = hostile.requests.ask(sudo()).await.unwrap();
    let (_, firebase_id) = next_wake(&mut hostile).await;
    assert_eq!(firebase_id.as_str(), hello().firebase_id);
}

#[tokio::test]
async fn the_wake_names_only_the_phone() {
    let mut hostile = Hostile::new().await;
    let mut status = hostile.requests.ask(sudo()).await.unwrap();
    let listen = hostile.next().await;
    assert!(
        matches!(&listen, ToNetwork::Command(Command::Listen(admission))
            if admission.phones().len() == 1 && admission.pairing().is_none())
    );
    let (wake, firebase_id) = next_wake(&mut hostile).await;
    assert_eq!(wake, WakeId(1));
    assert_eq!(firebase_id, PHONE.firebase_id);
    let outcome = WakeOutcome::DayUsedUp;
    hostile
        .send(FromNetwork::WakeResult { wake, outcome })
        .await;
    status_is(&mut status.status, Status::PushLimit).await;
}

#[tokio::test]
async fn no_secret_of_a_request_reaches_the_network_process() {
    let mut hostile = Hostile::new().await;
    hostile.connect(PHONES_CONNECTION, &PHONE).await;
    let mut secrets = vec![b"secret value one".to_vec()];
    for question in [sudo(), read_one()] {
        let (ticket, shows) = hostile.asked(question).await;
        secrets.push(shows.open(&PHONE)[1..].to_vec());
        hostile.say(PHONES_CONNECTION, shows.approve(&PHONE)).await;
        if let Ended::Approved(Approval::Release(master)) = ticket.ended().await {
            secrets.push(master.expose(<[u8]>::to_vec));
        }
        assert_eq!(hostile.outcome().await, Outcome::Approved);
    }
    assert_eq!(secrets.len(), 4);
    for form in secrets.iter().flat_map(|secret| forms(secret)) {
        assert!(!contains(&hostile.received, &form));
    }
}

/// Storing takes a while, or fails. Everything else goes on meanwhile.
#[tokio::test]
async fn a_new_password_is_approved_only_once_it_is_stored() {
    for is_stored in [true, false] {
        let mut hostile = Hostile::new().await;
        hostile.connect(PHONES_CONNECTION, &PHONE).await;
        let question = Question {
            action: Action::SetBackupPassword(SetBackupPassword {}),
            ..sudo()
        };
        let (mut ticket, shows) = hostile.asked(question).await;
        let answer = shows.approve_with(&PHONE, NEW_PASSWORD);
        hostile.say(PHONES_CONNECTION, answer.clone()).await;
        let (ended, by) = ticket.ended_by().await;
        let Ended::ToStore(Approval::NewPassword(..), unstored) = ended else {
            panic!("not approved");
        };
        assert_eq!(by, Some(PHONE.id()));
        // It counts once, and it is too late to take it back.
        drop(ticket);
        hostile.say(PHONES_CONNECTION, answer).await;
        hostile.say(PHONES_CONNECTION, shows.deny()).await;

        let _other = hostile.requests.ask(sudo()).await.unwrap();
        let Body::Pending(pending) = after_the_list(&mut hostile).await else {
            panic!("the phone heard of the password first");
        };
        let other = check(&PHONE, &hostile.host, pending).unwrap();
        hostile.say(PHONES_CONNECTION, other.approve(&PHONE)).await;
        let expected = if is_stored {
            unstored.stored();
            Outcome::Approved
        } else {
            drop(unstored);
            Outcome::Failed
        };
        // Which of the two ends first is chance.
        for _ in 0..2 {
            let Body::Settled(settled) = hostile.message().await else {
                panic!("something else");
            };
            let is_password = settled.request_hash == shows.hash.as_bytes();
            let wanted = if is_password {
                expected
            } else {
                Outcome::Approved
            };
            assert_eq!(settled.outcome(), wanted);
            assert_eq!(settled.answered_by, "Phone");
        }
    }
}

/// The host took the request back just before the approval came, so nothing failed.
#[tokio::test]
async fn a_new_password_that_nobody_takes_is_cancelled() {
    let mut hostile = Hostile::new().await;
    hostile.connect(PHONES_CONNECTION, &PHONE).await;
    // An open window gives this test the connection to the core, on which it can speak without a pause.
    let token = crate::boundary::RelayToken::new([3; 16]);
    let mut window = hostile.requests.open_window(token).await.unwrap();
    let stranger = PHONE.with_another_transport_key();
    hostile.connect(ConnectionId(2), &stranger).await;
    let (link, _) = window.recv().await.unwrap();

    let question = Question {
        action: Action::SetBackupPassword(SetBackupPassword {}),
        ..sudo()
    };
    let (ticket, shows) = hostile.asked(question).await;
    let phone = PhoneConnection {
        id: PHONES_CONNECTION,
        pin: PhonePin(PHONE.phone.transport_key.pin()),
    };
    let answer = Said::from(shows.approve_with(&PHONE, NEW_PASSWORD));
    let event = network_link::Event::PhoneMessage(phone, answer.0.try_into().unwrap());
    // The core runs on this thread, so it hears of the answer first, when the requester has gone.
    hostile.requests.handle(&link, event).await;
    drop(ticket);
    assert_eq!(hostile.outcome().await, Outcome::Cancelled);
}

async fn after_the_list(hostile: &mut Hostile) -> Body {
    loop {
        let message = hostile.message().await;
        if !matches!(message, Body::AllPendingSent(_)) {
            return message;
        }
    }
}

#[tokio::test]
async fn a_core_that_stops_first_says_how_the_storing_ended() {
    let mut hostile = Hostile::new().await;
    hostile.connect(PHONES_CONNECTION, &PHONE).await;
    let question = Question {
        action: Action::SetBackupPassword(SetBackupPassword {}),
        ..sudo()
    };
    let (ticket, shows) = hostile.asked(question).await;
    let answer = shows.approve_with(&PHONE, NEW_PASSWORD);
    hostile.say(PHONES_CONNECTION, answer).await;
    let Ended::ToStore(Approval::NewPassword(..), unstored) = ticket.ended().await else {
        panic!("not approved");
    };
    hostile.requests.stop().await;
    // It has heard of the stop before it hears of the storing.
    assert!(hostile.requests.list().await.is_err());
    unstored.stored();
    assert_eq!(hostile.outcome().await, Outcome::Approved);
    let disconnect = ToNetwork::Command(Command::Disconnect);
    while hostile.next().await != disconnect {}
}

#[tokio::test]
async fn settled_says_who_answered_and_when_a_password_was_chosen() {
    let sample = Sample::new();
    let master = PHONE.unlock(&sample.store).unwrap();
    // Same name as PHONE, so only `by_another_device` tells them apart.
    let mut twin = OTHER_PHONE.with_another_transport_key();
    twin.phone.name = PHONE.phone.name.clone();
    sample
        .store
        .add_device(&master, twin.new_device(), None)
        .unwrap();
    let emergency = sample.store.emergency_device().unwrap();
    let mut hostile = Hostile::with(Arc::new(sample.store)).await;

    let second = ConnectionId(2);
    hostile.connect(PHONES_CONNECTION, &PHONE).await;
    hostile.connect(second, &twin).await;

    async fn next_for(hostile: &mut Hostile) -> (ConnectionId, Body) {
        loop {
            if let ToNetwork::Command(Command::Send {
                connection,
                message,
            }) = hostile.next().await
            {
                let body = load::<HostMessage>(message.as_bytes())
                    .unwrap()
                    .body
                    .unwrap();
                if !matches!(body, Body::AllPendingSent(_)) {
                    return (connection, body);
                }
            }
        }
    }

    // 1. One phone approves; both have the same name, yet each knows whether its own answer counted.
    let ticket = hostile.requests.ask(sudo()).await.unwrap();
    let mut phone_shows = None;
    for _ in 0..2 {
        let (connection, Body::Pending(pending)) = next_for(&mut hostile).await else {
            panic!("not pending");
        };
        if connection == PHONES_CONNECTION {
            phone_shows = Some(check(&PHONE, &hostile.host, pending).unwrap());
        }
    }
    hostile
        .say(PHONES_CONNECTION, phone_shows.unwrap().approve(&PHONE))
        .await;
    let mut seen = BTreeMap::new();
    for _ in 0..2 {
        let (connection, Body::Settled(settled)) = next_for(&mut hostile).await else {
            panic!("not settled");
        };
        seen.insert(
            connection,
            (
                settled.outcome(),
                settled.answered_by,
                settled.by_another_device,
            ),
        );
    }
    assert_eq!(
        seen[&PHONES_CONNECTION],
        (Outcome::Approved, PHONE.phone.name.clone(), false)
    );
    assert_eq!(
        seen[&second],
        (Outcome::Approved, PHONE.phone.name.clone(), true)
    );
    assert!(matches!(
        ticket.ended().await,
        Ended::Approved(Approval::Decision)
    ));

    // 2. The backup password approves; every phone hears `by_another_device: true`.
    let ticket = hostile.requests.ask(sudo()).await.unwrap();
    for _ in 0..2 {
        assert!(matches!(next_for(&mut hostile).await.1, Body::Pending(_)));
    }
    let number = hostile.requests.list().await.unwrap()[0].number;
    let settlement = hostile
        .requests
        .approve_here(number, emergency, master)
        .await
        .unwrap();
    assert_eq!(settlement, Settlement::Settled(Outcome::Approved));
    for _ in 0..2 {
        let (_, Body::Settled(settled)) = next_for(&mut hostile).await else {
            panic!("not settled");
        };
        assert_eq!(
            (
                settled.outcome(),
                &settled.answered_by[..],
                settled.by_another_device
            ),
            (Outcome::Approved, "Emergency", true)
        );
    }
    assert!(matches!(
        ticket.ended().await,
        Ended::Approved(Approval::DecisionByPassword)
    ));

    // 3. Password chosen on the host vs generic cancellation.
    for (choose_password, expected) in
        [(true, Outcome::PasswordChosen), (false, Outcome::Cancelled)]
    {
        let ticket = hostile.requests.ask(sudo()).await.unwrap();
        for _ in 0..2 {
            assert!(matches!(next_for(&mut hostile).await.1, Body::Pending(_)));
        }
        if choose_password {
            ticket.choose_password();
        } else {
            drop(ticket);
        }
        for _ in 0..2 {
            let (_, Body::Settled(settled)) = next_for(&mut hostile).await else {
                panic!("not settled");
            };
            assert_eq!(
                (
                    settled.outcome(),
                    &settled.answered_by[..],
                    settled.by_another_device
                ),
                (expected, "", false)
            );
        }
    }
}

#[test]
fn fuzz_protocol_decoders_never_panic() {
    use alohomora_protocol::{
        answer, approval_request::Action, host_message::Body as HostBody,
        phone_message::Body as PhoneBody, AllPendingSent, Answer, ApprovalRequest, ChainEnd, Deny,
        HostMessage, LoadError, PairCancel, PairingOffer, PhoneHello, PhoneMessage, Received,
        Registration, Requester, Shown, Sudo, MAX_MESSAGE_BYTES,
    };
    use prost::Message as _;
    use rand::{rngs::StdRng, Rng, SeedableRng};

    use crate::root_core::{
        ids::RequestHash,
        requests::{approval::AnswerKey, message::Kind},
    };

    let valid_phone: Vec<Vec<u8>> = vec![
        PhoneMessage {
            body: Some(PhoneBody::Answer(Answer {
                request_hash: vec![1; 32],
                answer: Some(answer::Answer::SealedApproval(vec![2; 109])),
            })),
        }
        .encode_to_vec(),
        PhoneMessage {
            body: Some(PhoneBody::Answer(Answer {
                request_hash: vec![3; 32],
                answer: Some(answer::Answer::Deny(Deny {})),
            })),
        }
        .encode_to_vec(),
        PhoneMessage {
            body: Some(PhoneBody::Received(Received {
                request_hash: vec![4; 32],
                shown: Shown::Notified.into(),
            })),
        }
        .encode_to_vec(),
        PhoneMessage {
            body: Some(PhoneBody::PhoneHello(PhoneHello {
                firebase_id: "cExampleInstallation01".to_owned(),
            })),
        }
        .encode_to_vec(),
        PhoneMessage {
            body: Some(PhoneBody::PairCancel(PairCancel {})),
        }
        .encode_to_vec(),
    ];
    let valid_host: Vec<Vec<u8>> = vec![HostMessage {
        body: Some(HostBody::AllPendingSent(AllPendingSent {})),
    }
    .encode_to_vec()];
    let valid_request = ApprovalRequest {
        request_id: vec![4; 32],
        created_at_unix_ms: 1_800_000_000_000,
        lifetime_ms: 60_000,
        requester: Some(Requester {
            uid: 1000,
            username: "alice".to_owned(),
            chain: vec![],
            chain_end: ChainEnd::Root.into(),
        }),
        answer_key: vec![5; 32],
        action: Some(Action::Sudo(Sudo::default())),
    }
    .encode_to_vec();
    let valid_offer = PairingOffer {
        relay: "relay.example".to_owned(),
        host_pin: vec![6; 32],
        pairing_secret: vec![7; 32],
    }
    .encode_to_vec();

    let corpus: Vec<Vec<u8>> = valid_phone
        .into_iter()
        .chain(valid_host)
        .chain([valid_request, valid_offer])
        .collect();

    // Oversized inputs must be cleanly rejected without panicking.
    let oversized = vec![0x0a; MAX_MESSAGE_BYTES + 1];
    assert!(matches!(
        load::<PhoneMessage>(&oversized),
        Err(LoadError::TooLarge(_))
    ));
    assert!(matches!(
        load::<HostMessage>(&oversized),
        Err(LoadError::TooLarge(_))
    ));
    assert!(matches!(
        load::<ApprovalRequest>(&oversized),
        Err(LoadError::TooLarge(_))
    ));
    assert!(matches!(
        load::<Registration>(&oversized),
        Err(LoadError::TooLarge(_))
    ));
    assert!(matches!(
        load::<PairingOffer>(&oversized),
        Err(LoadError::TooLarge(_))
    ));

    let answer_key = AnswerKey::generate().unwrap();
    let hash = RequestHash::from_bytes([0x42; 32]);
    assert!(answer_key.open(&hash, Kind::Release, &oversized).is_err());

    let mut rng = StdRng::seed_from_u64(0x9b07_0003);
    for round in 0..1500 {
        let input = match round % 4 {
            // Arbitrary random bytes.
            0 => {
                let len = rng.gen_range(0..=512);
                (0..len).map(|_| rng.gen::<u8>()).collect::<Vec<_>>()
            }
            // Mutated valid protobuf message.
            1 => {
                let mut buf = corpus[round % corpus.len()].clone();
                for _ in 0..rng.gen_range(1..=4) {
                    let len = buf.len();
                    let at = rng.gen_range(0..=len);
                    match rng.gen_range(0..4) {
                        0 => buf.truncate(at),
                        1 => buf.insert(at, rng.gen()),
                        2 if !buf.is_empty() => {
                            buf.remove(at.min(len - 1));
                        }
                        _ if !buf.is_empty() => {
                            let idx = at.min(len - 1);
                            buf[idx] ^= 1 << rng.gen_range(0..8);
                        }
                        _ => {}
                    }
                }
                buf
            }
            // Truncated valid message.
            2 => {
                let base = &corpus[round % corpus.len()];
                let cut = rng.gen_range(0..=base.len());
                base[..cut].to_vec()
            }
            // Duplicated / concatenated messages (tests duplicate-field rejection).
            _ => {
                let a = &corpus[rng.gen_range(0..corpus.len())];
                let b = &corpus[rng.gen_range(0..corpus.len())];
                [a.as_slice(), b.as_slice()].concat()
            }
        };

        let _ = load::<PhoneMessage>(&input);
        let _ = load::<HostMessage>(&input);
        let _ = load::<ApprovalRequest>(&input);
        let _ = load::<Registration>(&input);
        let _ = load::<PairingOffer>(&input);
        let kind = match round % 3 {
            0 => Kind::Release,
            1 => Kind::Decision,
            _ => Kind::NewPassword,
        };
        assert!(answer_key.open(&hash, kind, &input).is_err());
    }
}
