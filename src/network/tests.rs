//! The network process and the core together, with a transport that the test plays.

use std::{path::PathBuf, sync::Arc};

use rustix::process::geteuid;
use tokio::{io::AsyncWriteExt, net::UnixListener, task::JoinHandle};

use super::{
    fake::{FakeTransport, NoTransport, Playing},
    *,
};
use crate::{
    boundary::{PhonePin, PushId, TranscriptHash, Urgency, WakeId, WakeOutcome, MAX_PHONES},
    root_core::{
        keys::HostKey,
        network_link::{serve, Event, Link, NetworkUser, Phones},
    },
};

struct Socket(PathBuf);

impl Socket {
    fn new() -> (Self, UnixListener) {
        let name = format!("alohomora-network-{}", uuid::Uuid::new_v4());
        let path = std::env::temp_dir().join(name);
        let listener = UnixListener::bind(&path).unwrap();
        (Self(path), listener)
    }

    async fn run(&self, transport: impl Transport) -> NetworkError {
        let Err(error) = run(
            &self.0,
            geteuid().as_raw(),
            transport,
            std::future::pending(),
        )
        .await;
        error
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        std::fs::remove_file(&self.0).unwrap();
    }
}

/// Greets every phone, and closes its connection once it has said something.
struct Greeter;

impl Phones for Greeter {
    async fn handle(&self, link: &Link, event: Event) {
        match event {
            Event::PhoneConnected(phone) => {
                let greeting = phone.pin.0.to_vec().try_into().unwrap();
                link.send(phone.id, greeting).await.unwrap();
            }
            Event::PhoneMessage(phone, _) => link.close_phone(phone.id).await.unwrap(),
            _ => {}
        }
    }
}

fn start_core(listener: UnixListener, key: Arc<HostKey>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let relay = "relay.example".to_owned().try_into().unwrap();
        let user = NetworkUser::owning(&listener).unwrap();
        match serve(&listener, user, &*key, &relay, &Greeter).await {}
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transport_can_do_its_work() {
    let (socket, listener) = Socket::new();
    let key = Arc::new(HostKey::generate().unwrap());
    let core_task = start_core(listener, key.clone());
    let (transport, playing) = FakeTransport::new();
    let work = async move {
        let Playing {
            host,
            core,
            mut commands,
            _running,
        } = playing.await.unwrap();
        assert_eq!(host.public_key[..], key.public_key().unwrap());
        assert_eq!(host.relay.as_str(), "relay.example");

        // Several at once: each gets its own answer.
        let hashes = [1, 2, 3].map(|byte| TranscriptHash::Sha256([byte; 32]));
        let (one, two, three, proof) = tokio::join!(
            core.sign_tls(hashes[0]),
            core.sign_tls(hashes[1]),
            core.sign_tls(hashes[2]),
            core.sign_relay_proof([4; 32]),
        );
        for (hash, signature) in hashes.iter().zip([one, two, three]) {
            assert_eq!(signature.unwrap(), key.sign_tls(hash).unwrap());
        }
        assert_eq!(
            proof.unwrap(),
            key.sign_relay_proof(&host.relay, &[4; 32]).unwrap()
        );
        // As a TLS library calls it, in the middle of an async task.
        assert_eq!(
            core.sign_tls_blocking(hashes[0]).unwrap(),
            key.sign_tls(&hashes[0]).unwrap()
        );

        let (first, second) = tokio::join!(
            core.phone_connected(PhonePin([1; 32])),
            core.phone_connected(PhonePin([2; 32]))
        );
        let (first, second) = (first.unwrap(), second.unwrap());
        let mut greeted = [commands.recv().await, commands.recv().await].map(Option::unwrap);
        greeted.sort_by_key(|command| match command {
            Command::Send { message, .. } => message.as_bytes()[0],
            other => panic!("{other:?}"),
        });
        let greeting = |connection, byte| Command::Send {
            connection,
            message: vec![byte; 32].try_into().unwrap(),
        };
        assert_eq!(greeted, [greeting(first, 1), greeting(second, 2)]);

        core.phone_message(first, vec![1].try_into().unwrap())
            .await
            .unwrap();
        assert_eq!(
            commands.recv().await,
            Some(Command::ClosePhone { connection: first })
        );
        core.phone_gone(second).await.unwrap();

        // As many as the core allows, more than once, and never one too many.
        for _ in 0..2 {
            let mut open = Vec::new();
            for _ in 0..MAX_PHONES {
                open.push(core.phone_connected(PhonePin([3; 32])).await.unwrap());
                assert!(matches!(commands.recv().await, Some(Command::Send { .. })));
            }
            let next = core.phone_connected(PhonePin([4; 32])).await;
            assert_eq!(next, Err(NotConnected::Full));
            // Half of them end by themselves, and the core closes the others.
            for (at, connection) in open.into_iter().enumerate() {
                if at % 2 == 0 {
                    core.phone_gone(connection).await.unwrap();
                } else {
                    core.phone_message(connection, vec![1].try_into().unwrap())
                        .await
                        .unwrap();
                    let closed = Some(Command::ClosePhone { connection });
                    assert_eq!(commands.recv().await, closed);
                }
            }
        }
        core.sign_tls(hashes[0]).await.unwrap();

        // The core stops: so does everything here.
        core_task.abort();
        assert_eq!(commands.recv().await, None);
        assert_eq!(core.sign_tls(hashes[0]).await, Err(CoreGone));
    };
    let working = tokio::spawn(work);
    let error = socket.run(transport).await;
    assert!(matches!(error, NetworkError::Core(_)), "{error}");
    working.await.unwrap();
}

#[tokio::test]
async fn it_stops_with_its_transport() {
    let (socket, listener) = Socket::new();
    let core = start_core(listener, Arc::new(HostKey::generate().unwrap()));
    let (transport, playing) = FakeTransport::new();
    drop(playing);
    let error = socket.run(transport).await;
    assert!(matches!(error, NetworkError::TransportStopped), "{error}");
    core.abort();
}

#[tokio::test]
async fn it_stops_if_the_core_makes_no_sense() {
    let signature: &[u8] = &[&[0, 0, 0, 69, 0x82][..], &[0; 68]].concat();
    for bytes in [&[][..], &[0, 0, 0, 1, 1], signature] {
        let (socket, listener) = Socket::new();
        let core = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(bytes).await.unwrap();
        };
        let (error, ()) = tokio::join!(socket.run(NoTransport), core);
        assert!(
            matches!(error, NetworkError::Core(_) | NetworkError::OutOfPlace),
            "{error}"
        );
    }
}

#[tokio::test]
async fn it_does_not_talk_to_another_users_socket() {
    let (socket, _listener) = Socket::new();
    let user = geteuid().as_raw() + 1;
    let Err(error) = run(&socket.0, user, NoTransport, std::future::pending()).await;
    assert!(matches!(error, NetworkError::WrongUser(_)), "{error}");
}

#[tokio::test]
async fn without_a_transport_every_wake_fails() {
    struct Waker(mpsc::UnboundedSender<Event>);
    impl Phones for Waker {
        async fn handle(&self, link: &Link, event: Event) {
            if event == Event::LinkUp {
                let firebase_id = "cExampleInstallation01".to_owned().try_into().unwrap();
                link.wake(
                    WakeId(9),
                    PushId::new([0; 16]),
                    firebase_id,
                    60,
                    Urgency::Normal,
                )
                .await
                .unwrap();
            }
            let _ = self.0.send(event);
        }
    }
    let (socket, listener) = Socket::new();
    let (tell, mut events) = mpsc::unbounded_channel();
    let key = HostKey::generate().unwrap();
    let relay = "relay.example".to_owned().try_into().unwrap();
    let user = NetworkUser::owning(&listener).unwrap();
    let waker = Waker(tell);
    tokio::select! {
        never = serve(&listener, user, &key, &relay, &waker) => match never {},
        error = socket.run(NoTransport) => panic!("{error}"),
        () = async {
            assert_eq!(events.recv().await, Some(Event::LinkUp));
            let failed = Event::WakeResult(WakeId(9), WakeOutcome::Failed);
            assert_eq!(events.recv().await, Some(failed));
        } => {}
    }
}
