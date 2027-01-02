//! The two relays that the tests run against: the real one's own code, and a stand-in.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    process::Stdio,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use futures_util::{SinkExt, StreamExt};
use p256::{
    ecdsa::{signature::Verifier, Signature, VerifyingKey},
    pkcs8::DecodePublicKey,
};
use prost::Message as _;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::{
    io::{copy_bidirectional, AsyncBufReadExt, BufReader},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    sync::{mpsc, oneshot, watch},
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{Request, Response},
        protocol::CloseFrame,
        Message,
    },
    WebSocketStream,
};

use super::super::{
    socket::config,
    wire::{
        Challenge, Empty, FromRelay, FromRelayBody, PhoneSecret, RelayWakeOutcome, Secret, ToRelay,
        ToRelayBody, WakePriority, WakeResult, CLOSED_OVER_LIMIT,
    },
};

/// As much as the real one takes at once.
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
/// The name that the host signs for, which is the one that the real relay sees here.
pub const RELAY: &str = "127.0.0.1";

#[derive(Clone, Copy)]
pub enum Kind {
    StandIn,
    /// The code in the directory that `ALOHOMORA_RELAY_CODE` names.
    Real,
}

/// One push message, as Google gets it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Push {
    pub firebase_id: String,
    pub push_id: [u8; 16],
    pub is_urgent: bool,
    pub ttl_seconds: u32,
}

pub type Pushes = Arc<Mutex<Vec<Push>>>;

enum Running {
    StandIn { _tasks: JoinSet<()> },
    Real { _child: Child, _tasks: JoinSet<()> },
}

/// A relay behind an address that stays the same when the relay is another one.
pub struct Relay {
    kind: Kind,
    /// How many wakes it sends today.
    wakes_today: Option<usize>,
    pub address: SocketAddr,
    pub pushes: Pushes,
    /// Only the stand-in counts them.
    pub refused_wakes: Arc<AtomicUsize>,
    /// The connections that the host called good. Only the stand-in counts them.
    pub established: Arc<AtomicUsize>,
    /// The host's public key, once it has registered. Only the stand-in keeps it.
    pub host_key: Arc<Mutex<Option<Vec<u8>>>>,
    behind: Arc<Mutex<Option<SocketAddr>>>,
    running: Option<Running>,
    connections: Arc<Mutex<JoinSet<()>>>,
    /// Counts how often every phone has vanished.
    vanished: watch::Sender<u32>,
    _door: JoinSet<()>,
}

impl Relay {
    pub async fn start(kind: Kind, wakes_today: Option<usize>) -> Self {
        let door = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = door.local_addr().unwrap();
        let behind: Arc<Mutex<Option<SocketAddr>>> = Arc::default();
        let connections: Arc<Mutex<JoinSet<()>>> = Arc::default();
        let (vanished, _) = watch::channel(0);
        let mut tasks = JoinSet::new();
        tasks.spawn({
            let (behind, connections) = (behind.clone(), connections.clone());
            let vanished = vanished.clone();
            async move {
                loop {
                    let (mut outside, _) = door.accept().await.unwrap();
                    let relay = *behind.lock().unwrap();
                    let mut vanished = vanished.subscribe();
                    connections.lock().unwrap().spawn(async move {
                        let Some(relay) = relay else {
                            return;
                        };
                        let mut inside = TcpStream::connect(relay).await.unwrap();
                        let is_phone = is_phone(&outside).await;
                        tokio::select! {
                            _ = copy_bidirectional(&mut outside, &mut inside) => {}
                            _ = vanished.changed(), if is_phone => std::future::pending().await,
                        }
                    });
                }
            }
        });
        let mut relay = Self {
            kind,
            wakes_today,
            address,
            pushes: Pushes::default(),
            refused_wakes: Arc::default(),
            established: Arc::default(),
            host_key: Arc::default(),
            behind,
            running: None,
            connections,
            vanished,
            _door: tasks,
        };
        relay.run().await;
        relay
    }

    async fn run(&mut self) {
        let (address, running) = match self.kind {
            Kind::StandIn => {
                let day = Day {
                    pushes: self.pushes.clone(),
                    wakes: self.wakes_today,
                    refused: self.refused_wakes.clone(),
                    established: self.established.clone(),
                    host_key: self.host_key.clone(),
                };
                stand_in(day).await
            }
            Kind::Real => real(self.pushes.clone(), self.wakes_today).await,
        };
        self.running = Some(running);
        *self.behind.lock().unwrap() = Some(address);
    }

    /// Every connection breaks, without a word.
    pub fn cut(&self) {
        *self.connections.lock().unwrap() = JoinSet::new();
    }

    /// Nothing comes from the phones that are connected any more, or reaches them, and their
    /// connections do not end either. New ones are as ever.
    pub fn lose_phones(&self) {
        self.vanished.send_modify(|count| *count += 1);
    }

    pub fn stop(&mut self) {
        *self.behind.lock().unwrap() = None;
        self.running = None;
        self.cut();
    }

    pub async fn restart(&mut self) {
        self.stop();
        self.run().await;
    }

    pub async fn pushed(&self, count: usize) -> Vec<Push> {
        for _ in 0..1000 {
            let pushes = self.pushes.lock().unwrap().clone();
            if pushes.len() >= count {
                return pushes;
            }
            sleep(Duration::from_millis(20)).await;
        }
        panic!("the relay sent {:?}", self.pushes.lock().unwrap());
    }
}

/// By the first line of its request.
async fn is_phone(stream: &TcpStream) -> bool {
    const LINE: &[u8] = b"GET /relay/phone/";
    let mut start = [0; LINE.len()];
    while let Ok(1..) = stream.peek(&mut start).await {
        if start == LINE || !LINE.starts_with(start.split(|byte| *byte == 0).next().unwrap()) {
            break;
        }
        start = [0; LINE.len()];
        sleep(Duration::from_millis(1)).await;
    }
    start == LINE
}

// ---- The real one ----

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Started {
    port: u16,
}

/// Exactly this may reach Google.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToGoogle {
    message: GoogleMessage,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GoogleMessage {
    fid: String,
    data: GoogleData,
    android: GoogleAndroid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GoogleData {
    host: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GoogleAndroid {
    priority: String,
    ttl: String,
}

impl From<ToGoogle> for Push {
    fn from(ToGoogle { message }: ToGoogle) -> Self {
        let ttl = message.android.ttl.strip_suffix('s').unwrap();
        Self {
            firebase_id: message.fid,
            push_id: URL_SAFE_NO_PAD
                .decode(message.data.host)
                .unwrap()
                .try_into()
                .unwrap(),
            is_urgent: message.android.priority == "HIGH",
            ttl_seconds: ttl.parse().unwrap(),
        }
    }
}

async fn real(pushes: Pushes, wakes_today: Option<usize>) -> (SocketAddr, Running) {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/relay/start.mts");
    let directory =
        std::env::var_os("ALOHOMORA_RELAY_CODE").expect("ALOHOMORA_RELAY_CODE is not set");
    let mut command = Command::new("node");
    command
        .arg(script)
        .arg(&directory)
        .current_dir(&directory)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(false);
    if let Some(wakes) = wakes_today {
        command.env("WAKES_TODAY", wakes.to_string());
    }
    let mut child = command.spawn().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let line = timeout(Duration::from_secs(120), async {
        loop {
            // The runtime may print lines of its own.
            let line = lines.next_line().await.unwrap().expect("it ended");
            if let Ok(started) = serde_json::from_str::<Started>(&line) {
                return started;
            }
        }
    });
    let Started { port } = line.await.expect("the relay did not start");
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        while let Ok(Some(line)) = lines.next_line().await {
            // As above.
            if !line.starts_with('{') {
                continue;
            }
            let push: ToGoogle = serde_json::from_str(&line).unwrap_or_else(|_| panic!("{line}"));
            pushes.lock().unwrap().push(push.into());
        }
    });
    let running = Running::Real {
        _child: child,
        _tasks: tasks,
    };
    (([127, 0, 0, 1], port).into(), running)
}

// ---- The stand-in ----

/// The wakes of a day, and what else a test asks about.
#[derive(Clone)]
struct Day {
    pushes: Pushes,
    /// How many there may be.
    wakes: Option<usize>,
    refused: Arc<AtomicUsize>,
    established: Arc<AtomicUsize>,
    host_key: Arc<Mutex<Option<Vec<u8>>>>,
}

/// As much of the relay as one host needs. It checks what the host sends.
#[derive(Default)]
struct StandIn {
    control: Option<mpsc::UnboundedSender<FromRelayBody>>,
    admitted: Vec<Vec<u8>>,
    waiting: BTreeMap<Secret, oneshot::Sender<Socket>>,
    /// Those that are not yet called good.
    joined: BTreeSet<Vec<u8>>,
}

type Socket = WebSocketStream<TcpStream>;
type Shared = Arc<Mutex<StandIn>>;

async fn stand_in(day: Day) -> (SocketAddr, Running) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let shared = Shared::default();
        let mut connections = JoinSet::new();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            connections.spawn(serve(stream, shared.clone(), day.clone()));
        }
    });
    (address, Running::StandIn { _tasks: tasks })
}

fn frame(body: FromRelayBody) -> Message {
    Message::Binary(FromRelay { body: Some(body) }.encode_to_vec().into())
}

fn body(message: Message) -> Option<ToRelayBody> {
    match message {
        Message::Binary(bytes) => ToRelay::decode(bytes).unwrap().body,
        _ => None,
    }
}

async fn close(mut socket: Socket, code: u16) {
    let reason = "".into();
    let code = code.into();
    let _ = socket.close(Some(CloseFrame { code, reason })).await;
}

async fn serve(stream: TcpStream, shared: Shared, day: Day) {
    let mut path = String::new();
    let mut token = None;
    #[allow(clippy::result_large_err)] // The library's own type.
    let look = |request: &Request, response: Response| {
        path = request.uri().path().to_owned();
        let header = request.headers().get("authorization");
        token = header.map(|token| token.to_str().unwrap().to_owned());
        Ok(response)
    };
    let Ok(socket) =
        accept_hdr_async_with_config(stream, look, Some(config(MAX_MESSAGE_BYTES))).await
    else {
        return;
    };
    let (end, pin) = path
        .strip_prefix("/relay/")
        .unwrap()
        .split_once('/')
        .unwrap();
    match end {
        "host" => control(socket, pin, shared, day).await,
        "data" => data(socket, shared).await,
        "phone" => phone(socket, token, shared).await,
        other => panic!("no path {other}"),
    }
}

fn holds(proof: &super::super::wire::HostProof, pin: &str, nonce: &[u8; 32]) -> bool {
    let text = [
        b"alohomora relay host",
        &Sha256::digest(RELAY)[..],
        nonce,
        &proof.public_key,
    ];
    let key = VerifyingKey::from_public_key_der(&proof.public_key).unwrap();
    let signature = Signature::from_slice(&proof.signature).unwrap();
    hex::encode(Sha256::digest(&proof.public_key)) == pin
        && key.verify(&text.concat(), &signature).is_ok()
}

async fn control(mut socket: Socket, pin: &str, shared: Shared, day: Day) {
    let nonce: [u8; 32] = rand::random();
    let challenge = Challenge {
        nonce: nonce.to_vec(),
    };
    let _ = socket
        .send(frame(FromRelayBody::Challenge(challenge)))
        .await;
    let Some(Ok(message)) = socket.next().await else {
        return;
    };
    let Some(ToRelayBody::HostProof(proof)) = body(message) else {
        panic!("no proof");
    };
    assert!(holds(&proof, pin, &nonce));
    *day.host_key.lock().unwrap() = Some(proof.public_key);
    let _ = socket
        .send(frame(FromRelayBody::Registered(Empty {})))
        .await;
    let (tell, mut told) = mpsc::unbounded_channel();
    shared.lock().unwrap().control = Some(tell);
    loop {
        let message = tokio::select! {
            Some(body) = told.recv() => {
                let _ = socket.send(frame(body)).await;
                continue;
            }
            message = socket.next() => message,
        };
        let Some(Ok(message)) = message else {
            shared.lock().unwrap().control = None;
            return;
        };
        match body(message) {
            Some(ToRelayBody::Admit(admit)) => shared.lock().unwrap().admitted = admit.token_hashes,
            Some(ToRelayBody::Wake(wake)) => {
                let sent = day.pushes.lock().unwrap().len();
                let is_over = day.wakes.is_some_and(|most| sent >= most);
                let is_urgent = wake.priority() == WakePriority::High;
                assert!((1..=3600).contains(&wake.ttl_seconds) && wake.fid.len() == 22);
                let outcome = if is_over {
                    day.refused.fetch_add(1, Ordering::Relaxed);
                    RelayWakeOutcome::RateLimited
                } else {
                    day.pushes.lock().unwrap().push(Push {
                        firebase_id: wake.fid,
                        push_id: wake.data.try_into().unwrap(),
                        is_urgent,
                        ttl_seconds: wake.ttl_seconds,
                    });
                    RelayWakeOutcome::Sent
                };
                let result = WakeResult {
                    id: wake.id,
                    outcome: outcome.into(),
                };
                let _ = socket.send(frame(FromRelayBody::WakeResult(result))).await;
                if is_over {
                    return close(socket, CLOSED_OVER_LIMIT).await;
                }
            }
            Some(ToRelayBody::Established(phone)) => {
                assert!(shared.lock().unwrap().joined.remove(&phone.secret));
                day.established.fetch_add(1, Ordering::Relaxed);
            }
            None => {}
            Some(ToRelayBody::HostProof(_) | ToRelayBody::Accept(_)) => panic!("out of place"),
        }
    }
}

async fn phone(mut socket: Socket, token: Option<String>, shared: Shared) {
    let token = token.expect("a phone without a token");
    let token = token.strip_prefix("Bearer ").unwrap();
    let hash = Sha256::digest(URL_SAFE_NO_PAD.decode(token).unwrap()).to_vec();
    let secret: Secret = rand::random();
    let (join, joined) = oneshot::channel();
    // As long as the real one waits for the host.
    for _ in 0..500 {
        let control = {
            let shared = shared.lock().unwrap();
            shared
                .control
                .clone()
                .filter(|_| !shared.admitted.is_empty())
        };
        let Some(control) = control else {
            sleep(Duration::from_millis(20)).await;
            continue;
        };
        if !shared.lock().unwrap().admitted.contains(&hash) {
            return close(socket, 4108).await;
        }
        shared.lock().unwrap().waiting.insert(secret, join);
        let open = PhoneSecret {
            secret: secret.to_vec(),
        };
        let _ = control.send(FromRelayBody::Open(open));
        let Ok(Ok(mut data)) = timeout(Duration::from_secs(10), joined).await else {
            return close(socket, 4103).await;
        };
        for end in [&mut data, &mut socket] {
            let _ = end.send(frame(FromRelayBody::Matched(Empty {}))).await;
        }
        let (to_phone, from_phone) = socket.split();
        let (to_host, from_host) = data.split();
        tokio::select! {
            _ = from_phone.forward(to_host) => {}
            _ = from_host.forward(to_phone) => {}
        }
        return;
    }
    close(socket, 4103).await;
}

async fn data(mut socket: Socket, shared: Shared) {
    let Some(Ok(message)) = socket.next().await else {
        return;
    };
    let Some(ToRelayBody::Accept(accept)) = body(message) else {
        panic!("no secret");
    };
    let secret: Secret = accept.secret.try_into().unwrap();
    let phone = shared.lock().unwrap().waiting.remove(&secret);
    if let Some(phone) = phone {
        shared.lock().unwrap().joined.insert(secret.to_vec());
        let _ = phone.send(socket);
    }
}
