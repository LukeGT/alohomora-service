//! A hostile network process against the real link. It speaks raw bytes, over a real socket.

use p256::ecdsa::{
    signature::{hazmat::PrehashVerifier, Verifier},
    Signature, VerifyingKey,
};
use rustix::process::geteuid;
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

use super::*;
use crate::{
    boundary::{CallId, Message, SignatureBytes, TranscriptHash, IO_TIMEOUT},
    root_core::ids::RequestHash,
};

const RELAY: &str = "relay.example";

fn relay() -> RelayName {
    RELAY.to_owned().try_into().unwrap()
}

fn this_user() -> NetworkUser {
    NetworkUser(geteuid().as_raw())
}

/// Passes every event on to the test, with the link.
struct Recorder(mpsc::UnboundedSender<(Link, Event)>);

impl Phones for Recorder {
    async fn handle(&self, link: &Link, event: Event) {
        let _ = self.0.send((link.clone(), event));
    }
}

struct Hostile {
    stream: UnixStream,
    events: mpsc::UnboundedReceiver<(Link, Event)>,
    end: JoinHandle<LinkError>,
    key: Arc<HostKey>,
}

impl Hostile {
    /// Without having read the core's welcome.
    fn unwelcomed(user: NetworkUser) -> Self {
        let key = Arc::new(HostKey::generate().unwrap());
        let (stream, core) = UnixStream::pair().unwrap();
        let (record, events) = mpsc::unbounded_channel();
        let end = tokio::spawn({
            let key = key.clone();
            async move { serve_one(core, user, &key, &relay(), &Recorder(record)).await }
        });
        Self {
            stream,
            events,
            end,
            key,
        }
    }

    async fn new() -> Self {
        let mut hostile = Self::unwelcomed(this_user());
        let welcome = ToNetwork::Welcome {
            host_public_key: hostile.key.public_key().unwrap().try_into().unwrap(),
            relay: relay(),
        };
        assert_eq!(hostile.receive().await, welcome);
        assert_eq!(hostile.event().await, Event::LinkUp);
        hostile
    }

    async fn send(&mut self, message: &FromNetwork) {
        write_frame(&mut self.stream, message).await.unwrap();
    }

    async fn receive(&mut self) -> ToNetwork {
        read_frame(&mut self.stream).await.unwrap().0
    }

    async fn event(&mut self) -> Event {
        self.events.recv().await.unwrap().1
    }

    async fn signature(&mut self, question: &FromNetwork) -> SignatureBytes {
        self.send(question).await;
        match self.receive().await {
            ToNetwork::Signature { signature, .. } => signature,
            other => panic!("{other:?}"),
        }
    }

    /// Why the core ended the connection, and all that it still sent.
    async fn end(mut self) -> (LinkError, Vec<u8>, Vec<Event>) {
        let end = timeout(Duration::from_secs(60), self.end)
            .await
            .expect("the core did not end the connection")
            .unwrap();
        let mut rest = Vec::new();
        // The core may have closed it with bytes unread, which is a reset.
        let _ = self.stream.read_to_end(&mut rest).await;
        let mut events = Vec::new();
        while let Some((_, event)) = self.events.recv().await {
            events.push(event);
        }
        (end, rest, events)
    }
}

fn sign_tls(hash: [u8; 32]) -> FromNetwork {
    FromNetwork::SignTls {
        call: CallId(1),
        hash: TranscriptHash::Sha256(hash),
    }
}

fn sign_relay_proof(nonce: [u8; 32]) -> FromNetwork {
    FromNetwork::SignRelayProof {
        call: CallId(1),
        nonce,
    }
}

fn connected(id: u32) -> FromNetwork {
    FromNetwork::PhoneConnected {
        connection: ConnectionId(id),
        pin: PhonePin([id as u8; 32]),
    }
}

fn message(id: u32) -> FromNetwork {
    FromNetwork::PhoneMessage {
        connection: ConnectionId(id),
        message: vec![1].try_into().unwrap(),
    }
}

fn gone(id: u32) -> FromNetwork {
    FromNetwork::PhoneGone {
        connection: ConnectionId(id),
    }
}

fn phone(id: u32) -> PhoneConnection {
    PhoneConnection {
        id: ConnectionId(id),
        pin: PhonePin([id as u8; 32]),
    }
}

/// The three texts, written out here a second time from the specification.
mod texts {
    use super::*;

    pub fn tls(hash: &[u8]) -> Vec<u8> {
        [
            &[0x20; 64],
            &b"TLS 1.3, server CertificateVerify"[..],
            &[0],
            hash,
        ]
        .concat()
    }

    pub fn relay_proof(nonce: &[u8; 32], key: &HostKey) -> Vec<u8> {
        [
            b"alohomora relay host",
            &Sha256::digest(RELAY)[..],
            nonce,
            &key.public_key().unwrap(),
        ]
        .concat()
    }

    pub fn request(hash: &[u8; 32], opens: &[u8]) -> Vec<u8> {
        [
            b"alohomora request signature",
            &hash[..],
            &Sha256::digest(opens),
        ]
        .concat()
    }
}

fn verifies(key: &HostKey, text: &[u8], signature: &SignatureBytes) -> bool {
    use p256::pkcs8::DecodePublicKey;
    let key = VerifyingKey::from_public_key_der(&key.public_key().unwrap()).unwrap();
    let signature = Signature::from_slice(signature).unwrap();
    key.verify(text, &signature).is_ok()
}

/// As a verifier would that takes these 32 bytes for a hash that was made already.
fn verifies_as_hash(key: &HostKey, hash: &[u8; 32], signature: &SignatureBytes) -> bool {
    use p256::pkcs8::DecodePublicKey;
    let key = VerifyingKey::from_public_key_der(&key.public_key().unwrap()).unwrap();
    let signature = Signature::from_slice(signature).unwrap();
    key.verify_prehash(hash, &signature).is_ok()
}

#[tokio::test]
async fn it_gets_signatures_of_the_two_allowed_texts() {
    let mut hostile = Hostile::new().await;
    let key = hostile.key.clone();
    let signature = hostile.signature(&sign_tls([1; 32])).await;
    assert!(verifies(&key, &texts::tls(&[1; 32]), &signature));
    let long = FromNetwork::SignTls {
        call: CallId(1),
        hash: TranscriptHash::Sha384([2; 48]),
    };
    let signature = hostile.signature(&long).await;
    assert!(verifies(&key, &texts::tls(&[2; 48]), &signature));
    let signature = hostile.signature(&sign_relay_proof([3; 32])).await;
    assert!(verifies(
        &key,
        &texts::relay_proof(&[3; 32], &key),
        &signature
    ));
}

#[tokio::test]
async fn a_signature_never_passes_for_another_purpose() {
    let mut hostile = Hostile::new().await;
    let key = hostile.key.clone();
    let (request, opens) = ([4; 32], [5; 256]);
    let text = texts::request(&request, &opens);
    let genuine = key
        .sign_request(&RequestHash::from_bytes(request), &opens)
        .unwrap();
    assert!(verifies(&key, &text, &genuine));

    // What an attacker would put in to get a request signed.
    let inputs: [[u8; 32]; 5] = [
        Sha256::digest(&text).into(),
        request,
        Sha256::digest(opens).into(),
        text[..32].try_into().unwrap(),
        *b"alohomora request signature\0\0\0\0\0",
    ];
    for input in inputs {
        let texts = [
            texts::tls(&input),
            texts::relay_proof(&input, &key),
            text.clone(),
        ];
        let tls = hostile.signature(&sign_tls(input)).await;
        let relay = hostile.signature(&sign_relay_proof(input)).await;
        for (own, signature) in [tls, relay, genuine].iter().enumerate() {
            for (other, text) in texts.iter().enumerate() {
                assert_eq!(verifies(&key, text, signature), own == other);
            }
            assert!(!verifies_as_hash(&key, &input, signature) || own == 2);
        }
    }
}

#[tokio::test]
async fn asking_again_gives_nothing_new() {
    let mut hostile = Hostile::new().await;
    let first = hostile.signature(&sign_relay_proof([1; 32])).await;
    let again = hostile.signature(&sign_relay_proof([1; 32])).await;
    assert_eq!(first, again);
}

/// Everything that is not a message. Each ends the connection, and gets no byte back.
#[tokio::test]
async fn anything_else_ends_the_connection() {
    let frame = |kind: u8, body: &[u8]| {
        let length = u32::try_from(body.len() + 1).unwrap().to_be_bytes();
        [&length[..], &[kind], body].concat()
    };
    let request = texts::request(&[4; 32], &[5; 256]);
    let unknown = (0..=u8::MAX)
        .filter(|kind| FromNetwork::longest_body(*kind).is_none())
        .map(|kind| frame(kind, &[0; 36]));
    let wrong = [
        // Texts of its own choosing, whole or cut to fit.
        frame(1, &request),
        frame(1, &[&[0; 4], &request[..]].concat()),
        frame(1, &[&[0; 4], &texts::tls(&[1; 32])[..]].concat()),
        frame(1, &[&[0; 4], &[1; 31][..]].concat()),
        frame(1, &[&[0; 4], &[1; 33][..]].concat()),
        frame(2, &[&[0; 4], &request[..]].concat()),
        frame(2, &[0; 35]),
        frame(2, &[0; 37]),
        frame(3, &[0; 35]),
        frame(4, &[0; 4]),
        frame(5, &[0; 5]),
        frame(6, &[0, 0, 0, 0, 0]),
        frame(6, &[0, 0, 0, 0, 5]),
        vec![0; 5],
        vec![0xff; 5],
        vec![0xff; 100_000],
        b"GET / HTTP/1.1\r\n\r\n".to_vec(),
    ];
    for bytes in unknown.chain(wrong) {
        let mut hostile = Hostile::new().await;
        // The core may be gone before it has all been sent.
        let _ = hostile.stream.write_all(&bytes).await;
        let (error, rest, events) = hostile.end().await;
        assert!(
            matches!(
                error,
                LinkError::Frame(
                    FrameError::UnknownKind(_)
                        | FrameError::Length { .. }
                        | FrameError::Malformed(_)
                )
            ),
            "{error} after {:?}",
            &bytes[..bytes.len().min(40)]
        );
        assert!(rest.is_empty());
        assert_eq!(events, [Event::LinkDown]);
    }
}

#[tokio::test]
async fn connections_are_kept_apart() {
    let cases: [(&[FromNetwork], &str); 7] = [
        (&[message(1)], "never there"),
        (&[gone(1)], "never there"),
        (&[connected(1), message(2)], "never there"),
        (&[connected(1), connected(1)], "again"),
        (&[connected(2), connected(1)], "again"),
        (&[connected(1), gone(1), connected(1)], "again"),
        (
            &(1..=17).map(connected).collect::<Vec<_>>(),
            "too many connections",
        ),
    ];
    for (messages, reason) in cases {
        let mut hostile = Hostile::new().await;
        for message in messages {
            hostile.send(message).await;
        }
        let (error, rest, _) = hostile.end().await;
        assert!(error.to_string().contains(reason), "{error}");
        assert!(rest.is_empty());
    }
}

#[tokio::test]
async fn nothing_arrives_from_a_connection_that_the_core_closed() {
    let mut hostile = Hostile::new().await;
    hostile.send(&connected(1)).await;
    let (link, event) = hostile.events.recv().await.unwrap();
    assert_eq!(event, Event::PhoneConnected(phone(1)));
    link.close_phone(ConnectionId(1)).await.unwrap();
    assert!(matches!(
        hostile.receive().await,
        ToNetwork::ClosePhone { .. }
    ));

    // It goes on as if nothing had happened.
    for late in [message(1), gone(1), message(1), connected(2)] {
        hostile.send(&late).await;
    }
    assert_eq!(hostile.event().await, Event::PhoneConnected(phone(2)));
    // The event of a repeated message is repeated too: only the request's state can tell.
    for _ in 0..2 {
        hostile.send(&message(2)).await;
        assert!(matches!(hostile.event().await, Event::PhoneMessage(from, _) if from == phone(2)));
    }
    hostile.send(&gone(2)).await;
    assert_eq!(hostile.event().await, Event::PhoneGone(phone(2)));
}

#[tokio::test]
async fn another_user_gets_nothing() {
    let other = NetworkUser(geteuid().as_raw() + 1);
    let (error, rest, events) = Hostile::unwelcomed(other).end().await;
    assert!(matches!(error, LinkError::WrongUser(_)), "{error}");
    assert_eq!((rest, events), (vec![], vec![]));
}

#[tokio::test]
async fn the_network_process_may_not_be_root() {
    let directory = scratch_directory();
    let path = directory.join("socket");
    let listener = UnixListener::bind(&path).unwrap();
    assert_eq!(
        NetworkUser::owning(&listener).ok(),
        (!geteuid().is_root()).then(this_user)
    );
    std::fs::remove_dir_all(directory).unwrap();
}

/// A session that uses every message, cut off after each byte.
#[tokio::test]
async fn it_may_disappear_at_any_point() {
    let session: Vec<u8> = [
        connected(1),
        sign_tls([1; 32]),
        sign_relay_proof([1; 32]),
        message(1),
        gone(1),
        FromNetwork::WakeResult {
            wake: WakeId(1),
            outcome: WakeOutcome::Sent,
        },
    ]
    .iter()
    .flat_map(|message| {
        let (kind, body) = message.encode();
        let length = u32::try_from(body.len() + 1).unwrap().to_be_bytes();
        [&length[..], &[kind], &body].concat()
    })
    .collect();
    for sent in 0..=session.len() {
        let Hostile {
            mut stream,
            mut events,
            end,
            ..
        } = Hostile::new().await;
        stream.write_all(&session[..sent]).await.unwrap();
        drop(stream);
        let error = end.await.unwrap();
        // If it is gone before the answer, the core may notice that first.
        assert!(
            matches!(
                error,
                LinkError::Frame(FrameError::Closed | FrameError::Cut | FrameError::Io(_))
                    | LinkError::NotReading
            ),
            "{error}"
        );
        let mut last = None;
        while let Some(event) = events.recv().await {
            last = Some(event);
        }
        let (link, event) = last.unwrap();
        assert_eq!(event, Event::LinkDown);
        assert_eq!(link.disconnect().await, Err(NoNetwork));
    }
}

// These two take the real 10 s: a paused clock can run ahead of a real socket.
#[tokio::test]
async fn one_that_stops_inside_a_frame_is_cut_off() {
    let mut hostile = Hostile::new().await;
    hostile.stream.write_all(&[0, 0, 0]).await.unwrap();
    let start = Instant::now();
    let (error, ..) = hostile.end().await;
    assert!(matches!(error, LinkError::Frame(FrameError::TooSlow)));
    assert!(start.elapsed() < 2 * IO_TIMEOUT);
}

#[tokio::test]
async fn one_that_does_not_read_is_cut_off() {
    let mut hostile = Hostile::new().await;
    hostile.send(&connected(1)).await;
    let (link, _) = hostile.events.recv().await.unwrap();
    let start = Instant::now();
    let large: Payload = vec![0; 200_000].try_into().unwrap();
    // Whoever sends to it waits for a limited time, and then knows.
    while link.send(ConnectionId(1), large.clone()).await.is_ok() {}
    assert!(start.elapsed() < 2 * IO_TIMEOUT);
    let error = hostile.end.await.unwrap();
    assert!(matches!(error, LinkError::NotReading), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flood_only_slows_itself_down() {
    let hostile = Hostile::new().await;
    let (mut reader, mut writer) = hostile.stream.into_split();
    let flood = tokio::spawn(async move {
        for call in 0.. {
            let question = FromNetwork::SignTls {
                call: CallId(call),
                hash: TranscriptHash::Sha256([0; 32]),
            };
            if write_frame(&mut writer, &question).await.is_err() {
                return;
            }
        }
    });
    let answers = Arc::new(Mutex::new(0));
    let count = tokio::spawn({
        let answers = answers.clone();
        async move {
            while read_frame::<ToNetwork>(&mut reader).await.is_ok() {
                *answers.lock().unwrap() += 1;
            }
        }
    });
    // Stands in for the core's other work, in the same runtime.
    let start = Instant::now();
    let mut longest = Duration::ZERO;
    while start.elapsed() < Duration::from_secs(4) {
        let before = Instant::now();
        sleep(Duration::from_millis(5)).await;
        longest = longest.max(before.elapsed());
    }
    let answers = *answers.lock().unwrap();
    // A burst of 60, and 2 a second.
    assert!((30..=70).contains(&answers), "{answers} signatures");
    assert!(longest < Duration::from_secs(1), "{longest:?}");
    flood.abort();
    count.abort();
}

fn scratch_directory() -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("alohomora-link-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&path).unwrap();
    path
}

/// The whole loop: one bad process after the other, and then a good one.
#[tokio::test]
async fn the_next_process_is_served_after_any_end() {
    let directory = scratch_directory();
    let path = directory.join("socket");
    let listener = UnixListener::bind(&path).unwrap();
    let (record, mut events) = mpsc::unbounded_channel();
    let core = tokio::spawn(async move {
        let key = HostKey::generate().unwrap();
        match serve(&listener, this_user(), &key, &relay(), &Recorder(record)).await {}
    });
    for bad in [&[][..], &[1], &[0xff; 64]] {
        let mut stream = UnixStream::connect(&path).await.unwrap();
        stream.write_all(bad).await.unwrap();
    }
    let mut good = UnixStream::connect(&path).await.unwrap();
    write_frame(&mut good, &connected(7)).await.unwrap();
    assert!(matches!(
        read_frame(&mut good).await.unwrap().0,
        ToNetwork::Welcome { .. }
    ));
    let mut seen = Vec::new();
    while seen.last() != Some(&Event::PhoneConnected(phone(7))) {
        seen.push(events.recv().await.unwrap().1);
    }
    assert!(seen.len() <= 2 * 3 + 2, "{seen:?}");
    assert!(!core.is_finished());
    core.abort();
    std::fs::remove_dir_all(directory).unwrap();
}
