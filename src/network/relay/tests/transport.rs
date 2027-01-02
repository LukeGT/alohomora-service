//! The transport by itself, between a core and a relay that the test plays. There is no socket to
//! wait for, so the time passes at once, and what takes minutes can be tested.

use std::{sync::Arc, time::Duration};

use futures_util::{SinkExt, StreamExt};
use prost::Message as _;
use tokio::{
    io::DuplexStream,
    sync::mpsc,
    task::JoinSet,
    time::{sleep, timeout, Instant},
};
use tokio_tungstenite::{accept_async, tungstenite::Message, WebSocketStream};

use super::{
    super::{
        wire::{
            Challenge, Empty, FromRelay, FromRelayBody, PhoneSecret, RelayWakeOutcome, ToRelay,
            ToRelayBody, WakeResult,
        },
        RelayTransport, WAKE_ANSWER_TIMEOUT,
    },
    handshakes::{admission, core},
};
use crate::{
    boundary::{Command, FromNetwork, PushId, Urgency, WakeId, WakeOutcome},
    network::{Host, Transport},
    root_core::keys::HostKey,
};

struct Play {
    commands: mpsc::UnboundedSender<Command>,
    /// Every connection that the host opens to the relay.
    connections: mpsc::UnboundedReceiver<DuplexStream>,
    events: mpsc::UnboundedReceiver<FromNetwork>,
    _transport: JoinSet<()>,
}

impl Play {
    /// The core has asked for something, so the host is to be reachable.
    fn new() -> Self {
        let key = Arc::new(HostKey::generate().unwrap());
        let host = Host {
            public_key: key.public_key().unwrap().try_into().unwrap(),
            relay: "relay.example".to_owned().try_into().unwrap(),
        };
        let (core, events) = core(key);
        let (pipes, connections) = mpsc::unbounded_channel();
        let (commands, given) = mpsc::unbounded_channel();
        let mut transport = JoinSet::new();
        transport.spawn(RelayTransport::piped(pipes).run(host, core, given));
        let play = Self {
            commands,
            connections,
            events,
            _transport: transport,
        };
        play.listen();
        play
    }

    fn listen(&self) {
        let listen = Command::Listen(admission(false).unwrap());
        self.commands.send(listen).unwrap();
    }

    fn wake(&self, wake: u32) {
        let wake = Command::Wake {
            wake: WakeId(wake),
            push_id: PushId::new([1; 16]),
            ttl_seconds: 60,
            urgency: Urgency::High,
            firebase_id: "cExampleInstallation01".to_owned().try_into().unwrap(),
        };
        self.commands.send(wake).unwrap();
    }

    /// The host's next attempt.
    async fn attempt(&mut self) -> DuplexStream {
        self.connections.recv().await.unwrap()
    }

    /// The same, and it comes to nothing. Returns how long it took to come.
    async fn failure(&mut self) -> Duration {
        let start = Instant::now();
        drop(self.attempt().await);
        start.elapsed()
    }

    async fn is_left_alone_for(&mut self, time: Duration) -> bool {
        timeout(time, self.connections.recv()).await.is_err()
    }

    async fn registered(&mut self) -> Control {
        let stream = self.attempt().await;
        let mut control = Control(accept_async(stream).await.unwrap());
        let nonce = vec![7; 32];
        control
            .say(FromRelayBody::Challenge(Challenge { nonce }))
            .await;
        assert!(matches!(control.hear().await, ToRelayBody::HostProof(_)));
        control.say(FromRelayBody::Registered(Empty {})).await;
        assert!(matches!(control.hear().await, ToRelayBody::Admit(_)));
        control
    }

    async fn result(&mut self) -> (u32, WakeOutcome) {
        match self.events.recv().await.unwrap() {
            FromNetwork::WakeResult { wake, outcome } => (wake.0, outcome),
            other => panic!("{other:?}"),
        }
    }
}

/// The relay's end of the control connection.
struct Control(WebSocketStream<DuplexStream>);

impl Control {
    async fn say(&mut self, body: FromRelayBody) {
        let bytes = FromRelay { body: Some(body) }.encode_to_vec();
        self.0.send(Message::Binary(bytes.into())).await.unwrap();
    }

    async fn hear(&mut self) -> ToRelayBody {
        loop {
            if let Message::Binary(bytes) = self.0.next().await.unwrap().unwrap() {
                return ToRelay::decode(bytes).unwrap().body.unwrap();
            }
        }
    }

    async fn wake(&mut self) -> u32 {
        match self.hear().await {
            ToRelayBody::Wake(wake) => wake.id.unwrap(),
            other => panic!("{other:?}"),
        }
    }
}

fn seconds(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

/// Whether it was the pause that is a second at most, and at least three quarters of that.
fn is_a_pause_of(pause: Duration, longest: u64) -> bool {
    let longest = seconds(longest);
    (longest.mul_f64(0.75)..=longest + Duration::from_millis(50)).contains(&pause)
}

/// Until the pauses are as long as they get.
async fn many_failures(play: &mut Play) {
    for _ in 0..8 {
        play.failure().await;
    }
}

#[tokio::test(start_paused = true)]
async fn the_pauses_between_attempts_grow_to_a_minute() {
    let mut play = Play::new();
    assert!(play.failure().await < seconds(1));
    for longest in [1, 2, 4, 8, 16, 32, 60, 60, 60] {
        let pause = play.failure().await;
        assert!(is_a_pause_of(pause, longest), "{longest}: {pause:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_new_request_does_not_wait_for_the_pause() {
    let mut play = Play::new();
    many_failures(&mut play).await;
    assert!(play.is_left_alone_for(seconds(20)).await);
    play.listen();
    let start = Instant::now();
    assert!(play.failure().await < Duration::from_millis(50));
    assert!(start.elapsed() < Duration::from_millis(50));
    // And the pauses begin anew.
    assert!(is_a_pause_of(play.failure().await, 1));
    assert!(is_a_pause_of(play.failure().await, 2));

    // Nor if it came in the middle of an attempt that then fails.
    many_failures(&mut play).await;
    let attempt = play.attempt().await;
    play.listen();
    sleep(seconds(1)).await;
    drop(attempt);
    assert!(play.failure().await < Duration::from_millis(50));
}

#[tokio::test(start_paused = true)]
async fn the_pause_is_short_again_after_a_connection_that_was_good_or_not_wanted() {
    let mut play = Play::new();
    many_failures(&mut play).await;
    let mut control = play.registered().await;
    // It is there for a minute, and answers.
    let _ = timeout(seconds(61), control.hear()).await;
    drop(control);
    assert!(is_a_pause_of(play.failure().await, 1));

    // One that broke soon was not good.
    many_failures(&mut play).await;
    drop(play.registered().await);
    assert!(is_a_pause_of(play.failure().await, 60));

    let _control = play.registered().await;
    play.commands.send(Command::Disconnect).unwrap();
    assert!(play.is_left_alone_for(seconds(300)).await);
    play.listen();
    assert!(play.failure().await < Duration::from_millis(50));
    assert!(is_a_pause_of(play.failure().await, 1));
}

#[tokio::test(start_paused = true)]
async fn a_wake_that_the_relay_never_got_is_given_up_and_not_sent_later() {
    let mut play = Play::new();
    drop(play.attempt().await);
    let start = Instant::now();
    play.wake(1);
    let result = loop {
        tokio::select! {
            _ = play.connections.recv() => {}
            event = play.events.recv() => break event.unwrap(),
        }
    };
    assert_eq!(start.elapsed().as_secs(), WAKE_ANSWER_TIMEOUT.as_secs());
    let (wake, outcome) = (WakeId(1), WakeOutcome::NotSent);
    assert_eq!(result, FromNetwork::WakeResult { wake, outcome });

    // This one waits only for a while: the pause could be longer, but a new request ends it.
    play.listen();
    play.wake(2);
    let mut control = play.registered().await;
    assert_eq!(control.wake().await, 2);
    let sent = WakeResult {
        id: Some(2),
        outcome: RelayWakeOutcome::Sent.into(),
    };
    control.say(FromRelayBody::WakeResult(sent)).await;
    assert_eq!(play.result().await, (2, WakeOutcome::Sent));
}

/// Otherwise the phone could come before the relay knows its token.
#[tokio::test(start_paused = true)]
async fn the_relay_hears_who_may_connect_before_anybody_is_woken() {
    for _ in 0..20 {
        let mut play = Play::new();
        play.wake(1);
        // This looks at the order.
        assert_eq!(play.registered().await.wake().await, 1);
    }
}

#[tokio::test(start_paused = true)]
async fn a_wake_that_the_relay_got_may_have_been_sent() {
    let mut play = Play::new();
    let mut control = play.registered().await;
    // The relay does not say what became of it.
    play.wake(1);
    assert_eq!(control.wake().await, 1);
    let start = Instant::now();
    assert_eq!(play.result().await, (1, WakeOutcome::Failed));
    assert_eq!(start.elapsed().as_secs(), WAKE_ANSWER_TIMEOUT.as_secs());
    // Or it vanishes before that.
    play.wake(2);
    assert_eq!(control.wake().await, 2);
    drop(control);
    assert_eq!(play.result().await, (2, WakeOutcome::Failed));
    assert!(start.elapsed() < WAKE_ANSWER_TIMEOUT + seconds(1));
}

#[tokio::test(start_paused = true)]
async fn a_relay_that_falls_silent_is_left() {
    let mut play = Play::new();
    let mut control = play.registered().await;
    // While it answers pings, it is there.
    let is_quiet = timeout(seconds(1000), control.hear()).await.is_err();
    assert!(is_quiet && play.connections.is_empty());
    let start = Instant::now();
    let _next = play.attempt().await;
    let silent = start.elapsed().as_secs();
    // Up to a ping earlier it was still heard.
    assert!((70 - 25..=71).contains(&silent), "{silent}");
    drop(control);
}

#[tokio::test(start_paused = true)]
async fn only_eight_phones_may_be_in_the_middle_of_connecting() {
    let mut play = Play::new();
    let mut control = play.registered().await;
    let open = |number| {
        FromRelayBody::Open(PhoneSecret {
            secret: vec![number; 32],
        })
    };
    for number in 0..9 {
        control.say(open(number)).await;
    }
    let mut attempts = Vec::new();
    for _ in 0..8 {
        attempts.push(play.attempt().await);
    }
    assert!(play.is_left_alone_for(seconds(5)).await);
    // They are given up in time, and make room.
    let _ = timeout(seconds(6), control.hear()).await;
    control.say(open(9)).await;
    assert!(!play.is_left_alone_for(seconds(1)).await);
}

#[tokio::test]
async fn websocket_compression_is_never_negotiated() {
    use tokio::io::duplex;
    use tokio_tungstenite::{
        accept_hdr_async, client_async,
        tungstenite::{
            client::IntoClientRequest,
            handshake::server::{Request, Response},
            http::HeaderValue,
        },
    };

    use super::super::{frame::pad, heartbeat};

    // 1. Phone-facing server: even when the phone explicitly offers `permessage-deflate`,
    // the daemon completes the handshake without echoing `Sec-WebSocket-Extensions`.
    let (phone_stream, host_stream) = duplex(64 * 1024);
    let mut request = "ws://relayed.invalid/".into_client_request().unwrap();
    request.headers_mut().insert(
        "Sec-WebSocket-Extensions",
        HeaderValue::from_static("permessage-deflate; client_max_window_bits"),
    );

    let host_accept = heartbeat::accept(Box::new(host_stream));
    let phone_connect = client_async(request, phone_stream);
    let (host_res, phone_res) = tokio::join!(host_accept, phone_connect);
    let (mut speaker, mut listener) = host_res.unwrap();
    let (mut phone_ws, response) = phone_res.unwrap();

    assert!(
        response.headers().get("sec-websocket-extensions").is_none(),
        "daemon must refuse permessage-deflate, got headers: {:?}",
        response.headers()
    );

    // Uncompressed padded binary frames still flow cleanly in both directions.
    let payload = b"uncompressed-check".to_vec().try_into().unwrap();
    let expected = pad(&payload);
    let send_task = async {
        phone_ws
            .send(Message::Binary(expected.clone().into()))
            .await
            .unwrap();
    };
    let recv_task = async { listener.receive().await.unwrap() };
    let ((), received) = tokio::join!(send_task, recv_task);
    assert_eq!(received.as_ref(), expected.as_slice());
    speaker.close().await;
    drop(phone_ws);

    // 2. Relay-facing client: the daemon's own WebSocket upgrade never offers compression.
    let mut play = Play::new();
    let stream = play.attempt().await;
    let mut offered_extensions = None;
    let _ws = accept_hdr_async(stream, |req: &Request, res: Response| {
        offered_extensions = req
            .headers()
            .get("sec-websocket-extensions")
            .map(|v| v.to_str().unwrap_or("<non-utf8>").to_owned());
        Ok(res)
    })
    .await
    .unwrap();
    assert_eq!(
        offered_extensions, None,
        "daemon must never offer WebSocket extensions to the relay"
    );
}
