//! How soon each end notices that the other has vanished, and that neither thinks so wrongly (9.3).
//! Between them is a network that the test plays. The time passes at once, but for the test with TLS.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::ServerName;
use tokio::{
    io::{duplex, DuplexStream},
    sync::{mpsc, watch},
    task::{JoinHandle, JoinSet},
    time::{sleep_until, timeout, Instant},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::{
    accept_async, client_async,
    tungstenite::{Error, Message},
    WebSocketStream,
};

use super::{
    super::{
        frame::{pad, unpad},
        heartbeat::{accept, Heard, HeardAt},
        phone::{carried_by, converse, secure, PhoneError},
        socket::{AnyStream, Ended, Socket},
        tls::acceptor,
        RelayTransport, Station,
    },
    handshakes::{admission, core},
    phone::client,
};
use crate::{
    boundary::{ConnectionId, FromNetwork, Payload, PhonePin},
    network::{Core, Host},
    root_core::{keys::HostKey, tests::support::PHONE},
};

/// After this long without bytes, the app gives the connection up.
const PHONE_GIVES_UP: Duration = Duration::from_secs(5);
/// Something that is shown on a phone may be this long, such as a long command.
const LONG: usize = 250_000;

fn seconds(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

/// What the network between the two is like.
#[derive(Clone, Copy)]
struct Network {
    /// One way.
    delay: Duration,
    bytes_per_second: u32,
    stalled_until: Instant,
    is_gone: bool,
}

const GOOD: u32 = 10_000_000;

/// How long each frame was that the relay passed on.
type Frames = Arc<Mutex<Vec<usize>>>;

/// The relay and the network, in one direction. Like a real one, it takes everything at once, and
/// passes on a frame only when all of it has come.
async fn carry(
    mut from: impl StreamExt<Item = Result<Message, Error>> + Unpin,
    mut to: impl SinkExt<Message> + Unpin,
    network: watch::Receiver<Network>,
    frames: Frames,
) {
    let (queue, mut queued) = mpsc::unbounded_channel();
    let take = async {
        while let Some(Ok(message)) = from.next().await {
            let _ = queue.send((Instant::now(), message));
        }
        // It is the other end that has to notice.
        std::future::pending::<()>().await;
    };
    let pass_on = async {
        let mut free_at = Instant::now();
        while let Some((came_at, message)) = queued.recv().await {
            let now = *network.borrow();
            let length = message.len();
            let takes = Duration::from_secs_f64(length as f64 / f64::from(now.bytes_per_second));
            free_at = free_at.max(came_at) + takes;
            sleep_until(free_at + now.delay).await;
            let stalled_until = network.borrow().stalled_until;
            sleep_until(stalled_until).await;
            if network.borrow().is_gone {
                continue;
            }
            frames.lock().unwrap().push(length);
            if to.send(message).await.is_err() {
                return;
            }
        }
    };
    tokio::join!(take, pass_on);
}

/// An end of it, as the host and the phone have it from the relay, and the relay's side of that.
async fn end() -> (AnyStream, WebSocketStream<DuplexStream>) {
    let (near, far) = duplex(64 * 1024);
    let near: AnyStream = Box::new(near);
    let (near, far) = tokio::join!(client_async("ws://relay.example/", near), accept_async(far));
    (carried_by(Socket::new(near.unwrap().0)), far.unwrap())
}

/// The app's end: it answers pings, sends none, and gives up by its own clock.
struct Phone {
    socket: WebSocketStream<Heard<AnyStream>>,
    heard_at: HeardAt,
}

impl Phone {
    async fn new(stream: AnyStream, tls: Option<([u8; 32], &[u8])>) -> Self {
        let stream: AnyStream = match tls {
            None => stream,
            Some((host, key)) => {
                let connector = TlsConnector::from(Arc::new(client(host, key)));
                let name = ServerName::try_from("relayed.invalid").unwrap();
                Box::new(connector.connect(name, stream).await.unwrap())
            }
        };
        let (stream, heard_at) = Heard::new(stream);
        let (socket, _) = client_async("ws://relayed.invalid/", stream).await.unwrap();
        Self { socket, heard_at }
    }

    /// The next message, or `None` if nothing at all came for too long.
    async fn next(&mut self) -> Option<Payload> {
        loop {
            let silent_at = self.heard_at.get() + PHONE_GIVES_UP;
            tokio::select! {
                biased;
                message = self.socket.next() => match message.unwrap().unwrap() {
                    Message::Binary(frame) => return Some(unpad(&frame).unwrap()),
                    Message::Ping(_) => {}
                    other => panic!("{other:?}"),
                },
                () = sleep_until(silent_at) => {
                    if self.heard_at.get() + PHONE_GIVES_UP <= silent_at {
                        return None;
                    }
                }
            }
        }
    }

    /// It is content all this time, and is told nothing.
    async fn is_content_for(&mut self, time: Duration) {
        let end = timeout(time, self.next()).await;
        assert!(end.is_err(), "{end:?}");
    }

    async fn say(&mut self, message: &Payload) {
        let message = Message::Binary(pad(message).into());
        self.socket.send(message).await.unwrap();
    }
}

struct World {
    station: Arc<Station>,
    network: watch::Sender<Network>,
    to_phone: Frames,
    to_host: Frames,
    /// The host's end, and when it came.
    host: JoinHandle<(Result<(), PhoneError>, Instant)>,
    _relay: JoinSet<()>,
}

fn station(key: &HostKey, core: Core) -> (Arc<Station>, TlsAcceptor) {
    let host = Host {
        public_key: key.public_key().unwrap().try_into().unwrap(),
        relay: "relay.example".to_owned().try_into().unwrap(),
    };
    let (keep, admitted) = watch::channel(admission(false));
    // Otherwise nobody could change it, which is for the real one to do.
    std::mem::forget(keep);
    let acceptor = acceptor(&host, core.clone(), admitted.clone()).unwrap();
    let (pipes, _) = mpsc::unbounded_channel();
    let station = RelayTransport::piped(pipes).station(host, core, admitted);
    (Arc::new(station.unwrap()), acceptor)
}

impl World {
    /// With TLS, if there is a key for it, which needs the real time.
    async fn new(core: Core, key: &HostKey, with_tls: bool) -> (Self, Phone) {
        let (network, now) = watch::channel(Network {
            delay: Duration::from_millis(20),
            bytes_per_second: GOOD,
            stalled_until: Instant::now(),
            is_gone: false,
        });
        let ((host, from_host), (phone, from_phone)) = (end().await, end().await);
        let (to_host, from_host) = from_host.split();
        let (to_phone, from_phone) = from_phone.split();
        let frames = [Frames::default(), Frames::default()];
        let mut relay = JoinSet::new();
        relay.spawn(carry(from_host, to_phone, now.clone(), frames[0].clone()));
        relay.spawn(carry(from_phone, to_host, now, frames[1].clone()));
        let (station, acceptor) = station(key, core);
        let same = station.clone();
        let host = tokio::spawn(async move {
            let (ends, pin) = if with_tls {
                secure(&acceptor, host).await.unwrap()
            } else {
                let pin = PhonePin(PHONE.phone.transport_key.pin());
                (accept(host).await.unwrap(), pin)
            };
            (converse(&same, ends, pin).await, Instant::now())
        });
        let tls = with_tls.then(|| (*key.pin().as_bytes(), &PHONE.transport_pkcs8[..]));
        let phone = Phone::new(phone, tls).await;
        let [to_phone, to_host] = frames;
        let world = Self {
            station,
            network,
            to_phone,
            to_host,
            host,
            _relay: relay,
        };
        (world, phone)
    }

    /// With a core that takes everything, and the number of the phone's connection.
    async fn connected() -> (
        Self,
        Phone,
        mpsc::UnboundedReceiver<FromNetwork>,
        ConnectionId,
    ) {
        let key = Arc::new(HostKey::generate().unwrap());
        let (core, mut events) = core(key.clone());
        let (world, phone) = Self::new(core, &key, false).await;
        let connection = connection(events.recv().await);
        (world, phone, events, connection)
    }

    async fn send(&self, connection: ConnectionId, message: &Payload) {
        assert!(self.station.phones.send(connection, message.clone()).await);
    }

    /// Once the host has given the phone up.
    async fn has_given_up(self) -> Instant {
        let (end, at) = self.host.await.unwrap();
        assert!(matches!(end, Err(PhoneError::Ended(Ended::Silent(..)))));
        at
    }

    fn is_content(&self) -> bool {
        !self.host.is_finished()
    }
}

fn connection(event: Option<FromNetwork>) -> ConnectionId {
    match event.unwrap() {
        FromNetwork::PhoneConnected { connection, .. } => connection,
        other => panic!("{other:?}"),
    }
}

fn long() -> Payload {
    vec![7; LONG].try_into().unwrap()
}

fn short() -> Payload {
    vec![1; 100].try_into().unwrap()
}

#[tokio::test(start_paused = true)]
async fn each_end_soon_notices_that_the_other_has_vanished() {
    // At whatever moment between two pings.
    for tenths in 0..20 {
        let (world, mut phone, mut events, _) = World::connected().await;
        phone
            .is_content_for(seconds(60) + Duration::from_millis(100 * tenths))
            .await;
        world.network.send_modify(|now| now.is_gone = true);
        let start = Instant::now();
        assert_eq!(phone.next().await, None);
        let phone_took = start.elapsed();
        let host_took = world.has_given_up().await - start;
        assert!(
            (seconds(3)..=seconds(5)).contains(&phone_took),
            "{phone_took:?}"
        );
        assert!(
            (Duration::from_millis(7900)..=seconds(10)).contains(&host_took),
            "{host_took:?}"
        );
        // So that the core can send its push.
        assert!(matches!(
            events.recv().await,
            Some(FromNetwork::PhoneGone { .. })
        ));
    }
}

#[tokio::test(start_paused = true)]
async fn a_quiet_connection_costs_a_ping_and_a_pong_every_two_seconds() {
    let (world, mut phone, _events, _) = World::connected().await;
    phone.is_content_for(seconds(1)).await;
    for frames in [&world.to_phone, &world.to_host] {
        frames.lock().unwrap().clear();
    }
    phone.is_content_for(seconds(600)).await;
    for frames in [&world.to_phone, &world.to_host] {
        let count = frames.lock().unwrap().len();
        assert!((299..=301).contains(&count), "{count}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_slow_way_there_and_back_and_a_stall_are_no_silence() {
    for delay in [150, 500] {
        let (world, mut phone, _events, connection) = World::connected().await;
        let delay = Duration::from_millis(delay);
        world.network.send_modify(|now| now.delay = delay);
        phone.is_content_for(seconds(60)).await;
        // At whatever moment between two pings. This leaves the phone nothing to spare.
        let stall = PHONE_GIVES_UP - seconds(2) - Duration::from_millis(50);
        for tenths in 0..20 {
            phone
                .is_content_for(seconds(20) + Duration::from_millis(100 * tenths))
                .await;
            let until = Instant::now() + stall;
            world.network.send_modify(|now| now.stalled_until = until);
        }
        phone.is_content_for(seconds(20)).await;
        world.send(connection, &short()).await;
        assert_eq!(phone.next().await, Some(short()));
        assert!(world.is_content());
    }
}

/// The slowest takes more than two minutes for it.
#[tokio::test(start_paused = true)]
async fn a_long_message_over_a_slow_network_is_no_silence() {
    for bytes_per_second in [2_000, 10_000, 30_000, 100_000] {
        let (world, mut phone, mut events, connection) = World::connected().await;
        world.network.send_modify(|now| {
            now.bytes_per_second = bytes_per_second;
            now.delay = Duration::from_millis(150);
        });
        let start = Instant::now();
        world.send(connection, &long()).await;
        world.send(connection, &short()).await;
        assert_eq!(phone.next().await, Some(long()));
        let took = start.elapsed().as_secs_f64();
        let least = LONG as f64 / f64::from(bytes_per_second);
        assert!((least..least * 1.1 + 1.0).contains(&took), "{took}");
        assert_eq!(phone.next().await, Some(short()));
        assert!(world.is_content());

        // The phone sends its own whole, and all of it goes to the relay as one. That is too long
        // for such a phone, but none sends more than a few KiB.
        world
            .network
            .send_modify(|now| now.bytes_per_second = bytes_per_second.max(30_000));
        phone.say(&long()).await;
        phone.is_content_for(seconds(10)).await;
        let heard = events.recv().await;
        assert!(
            matches!(heard, Some(FromNetwork::PhoneMessage { message, .. }) if message == long())
        );
        assert!(world.is_content());
    }
}

/// The core may be busy, or start again: that says nothing about the phone.
#[tokio::test(start_paused = true)]
async fn a_slow_core_is_no_silence() {
    let key = HostKey::generate().unwrap();
    let (core, mut events) = Core::unconnected();
    let earlier = ConnectionId(1000);
    // So many that it cannot even be told of the phone.
    for _ in 0..events.capacity() {
        core.phone_message(earlier, short()).await.unwrap();
    }
    let (world, mut phone) = World::new(core, &key, false).await;
    phone.is_content_for(seconds(60)).await;
    for _ in 0..events.len() {
        events.recv().await.unwrap();
    }
    let connection = connection(events.recv().await);

    // And now not of what the phone says.
    let many = events.max_capacity() + 10;
    for _ in 0..many {
        phone.say(&short()).await;
    }
    phone.is_content_for(seconds(60)).await;
    world.send(connection, &short()).await;
    assert_eq!(phone.next().await, Some(short()));
    for _ in 0..many {
        let heard = events.recv().await;
        assert!(matches!(heard, Some(FromNetwork::PhoneMessage { .. })));
    }
    phone.is_content_for(seconds(60)).await;
    assert!(world.is_content());
}

/// What the relay and the phone see of a long message, with TLS as in reality.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_long_message_goes_out_in_small_frames() {
    let key = Arc::new(HostKey::generate().unwrap());
    let (core, mut events) = core(key.clone());
    let (world, mut phone) = World::new(core, &key, true).await;
    let connection = connection(events.recv().await);
    world.send(connection, &long()).await;
    let message = timeout(seconds(5), phone.next()).await.unwrap();
    assert_eq!(message, Some(long()));
    let frames = world.to_phone.lock().unwrap();
    let longest = *frames.iter().max().unwrap();
    assert!(longest < 9 * 1024, "{longest}");
}
