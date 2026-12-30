//! The core's end of the connection to the network process (5.7).
//!
//! **Everything that arrives here is taken to come from an attacker.** What such a process gets:
//!
//! | It sends | It gets, or causes |
//! | --- | --- |
//! | `SignTls` | The signature of one TLS 1.3 server handshake: it can pose as the host in TLS |
//! | `SignRelayProof` | The proof to the one configured relay |
//! | `PhoneConnected`, `PhoneMessage`, `PhoneGone` | An event for [`Phones`], which has to check all of it (6.5) |
//! | `WakeResult` | An event for [`Phones`]. It decides what the requester is told, and whether another push message follows. Whatever it says, there is at most one each second for a request |
//! | No `WakeResult` in time | The end of the connection, and [`Event::WakeUnanswered`] |
//! | Anything else, or a frame that is not exact | The end of the connection |
//! | More than it may | It waits ([`allowance`]) |
//!
//! Nothing that a caller does here takes longer than [`SEND_TIMEOUT`], and only calls to [`Link`] wait
//! at all. A connection that ends, for whatever reason, is replaced by the next one. Only the
//! allowance is carried over. Without a connection, every call to [`Link`] fails at once.

pub(super) mod allowance;
mod state;
#[cfg(test)]
mod tests;

use std::{
    future::{pending, Future},
    io,
    os::unix::fs::MetadataExt,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use log::{info, warn};
use tokio::{
    net::{
        unix::{OwnedReadHalf, OwnedWriteHalf},
        UnixListener, UnixStream,
    },
    sync::{mpsc, Notify},
    task::JoinHandle,
    time::{sleep, sleep_until, timeout_at, Instant},
};

use self::{allowance::Allowance, state::LinkState};
use super::{keys::HostKey, StoreError};
use crate::boundary::{
    read_frame, write_frame, Admission, CallId, Command, ConnectionId, FirebaseId, FrameError,
    FromNetwork, Payload, PhonePin, PushId, RelayName, SignatureBytes, ToNetwork, Urgency, WakeId,
    WakeOutcome, IO_TIMEOUT,
};

/// How long the core waits before it accepts the next connection. A process that connects and fails
/// in a loop costs it next to nothing.
const PAUSE: Duration = Duration::from_secs(1);
/// How long the network process may take for a message, from the call that sends it: for the messages
/// before it, for a place in the queue, and for reading it.
pub const SEND_TIMEOUT: Duration = IO_TIMEOUT;
/// How many messages may wait for the network process. Whoever sends more waits too.
const QUEUE: usize = 32;

/// Why a connection to the network process ended.
#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error("it used the number of a connection again")]
    ReusedConnection,
    #[error("it named a connection that was never there")]
    UnknownConnection,
    #[error("it reported too many connections")]
    TooManyConnections,
    #[error("it answered a wake that nobody waits for")]
    UnknownWake,
    #[error("it did not say in time what became of a wake")]
    WakeUnanswered,
    #[error("it does not take what the core sends")]
    NotReading,
    #[error("it runs as user {0}, which is not the network process's")]
    WrongUser(u32),
    #[error("the core's own keys: {0}")]
    Keys(#[from] StoreError),
}

/// There is no network process, or not any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the network process is not connected")]
pub struct NoNetwork;

/// The user that the network process runs as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkUser(u32);

/// Who a socket belongs to. The socket unit says it (`SocketUser=`).
pub(super) fn owner(listener: &UnixListener) -> io::Result<u32> {
    let address = listener.local_addr()?;
    let path = address
        .as_pathname()
        .ok_or_else(|| io::Error::other("the socket has no path"))?;
    Ok(std::fs::symlink_metadata(path)?.uid())
}

impl NetworkUser {
    /// The owner of the socket, who is the only one but root that can connect to it. So the socket
    /// unit is the one place that names the user. Root is refused: the network process must not run
    /// as root.
    pub fn owning(listener: &UnixListener) -> io::Result<Self> {
        Self::new(owner(listener)?)
    }

    pub(super) fn new(uid: u32) -> io::Result<Self> {
        match uid {
            0 => Err(io::Error::other(
                "the socket belongs to root, and not to the user of the network process",
            )),
            uid => Ok(Self(uid)),
        }
    }
}

/// A phone's connection, as the network process reports it. **The pin is a claim.** It proves nothing
/// by itself: an answer counts because of what is sealed in it (6.5), and a pairing because of its
/// proof (7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhoneConnection {
    pub id: ConnectionId,
    pub pin: PhonePin,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A network process is there. It knows nothing yet, not even who may connect.
    LinkUp,
    PhoneConnected(PhoneConnection),
    PhoneMessage(PhoneConnection, Payload),
    PhoneGone(PhoneConnection),
    WakeResult(WakeId, WakeOutcome),
    /// Nobody will say what became of this wake. [`Event::LinkDown`] follows.
    WakeUnanswered(WakeId),
    /// The network process is gone, and every connection of a phone with it.
    LinkDown,
}

/// The part of the core that deals with phones: requests, answers and pairing.
pub trait Phones: Send + Sync {
    /// Called for one event after the other. The network process waits until it returns, and
    /// nothing else does. It always runs to its end, even if the connection breaks meanwhile.
    fn handle(&self, link: &Link, event: Event) -> impl Future<Output = ()> + Send;
}

/// Sends to one network process, for as long as it is connected.
#[derive(Clone)]
pub struct Link {
    queue: mpsc::Sender<Queued>,
    state: Arc<Mutex<LinkState>>,
    /// Tells the reader that there is a new deadline.
    woken: Arc<Notify>,
}

/// A message, and until when the network process has to have read it.
struct Queued {
    message: ToNetwork,
    deadline: Instant,
}

impl Link {
    fn state(&self) -> MutexGuard<'_, LinkState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits while the queue is full, but never beyond [`SEND_TIMEOUT`]. The connection ends then:
    /// messages get their places in the order of their deadlines, so an earlier one has passed too.
    async fn queue(&self, message: ToNetwork) -> Result<(), NoNetwork> {
        let deadline = Instant::now() + SEND_TIMEOUT;
        timeout_at(deadline, self.queue.send(Queued { message, deadline }))
            .await
            .map_err(|_| NoNetwork)?
            .map_err(|_| NoNetwork)
    }

    async fn command(&self, command: Command) -> Result<(), NoNetwork> {
        self.queue(ToNetwork::Command(command)).await
    }

    /// The phones that are connected now. [`super::requests`] follows the events instead, because it has
    /// to know which phones it has greeted, and counts the refused answers of each connection.
    pub fn phones(&self) -> Vec<PhoneConnection> {
        self.state().phones()
    }

    /// Be connected to the relay and let these phones in, instead of those named before.
    pub async fn listen(&self, admission: Admission) -> Result<(), NoNetwork> {
        self.command(Command::Listen(admission)).await
    }

    /// Be reachable for nobody.
    pub async fn disconnect(&self) -> Result<(), NoNetwork> {
        self.command(Command::Disconnect).await
    }

    /// Gives a phone a `HostMessage`. Without effect if its connection has ended, which
    /// [`Event::PhoneGone`] tells or has told.
    pub async fn send(&self, connection: ConnectionId, message: Payload) -> Result<(), NoNetwork> {
        self.command(Command::Send {
            connection,
            message,
        })
        .await
    }

    /// Ends a phone's connection. Nothing more arrives from it, not even [`Event::PhoneGone`],
    /// whether or not the network process obeys.
    pub async fn close_phone(&self, connection: ConnectionId) -> Result<(), NoNetwork> {
        let was_open = matches!(self.state().end(connection), Ok(Some(_)));
        if was_open {
            self.command(Command::ClosePhone { connection }).await?;
        }
        Ok(())
    }

    /// Sends one push message. Unless this fails, exactly one [`Event::WakeResult`] or
    /// [`Event::WakeUnanswered`] follows, with this number. Never use a number twice.
    pub async fn wake(
        &self,
        wake: WakeId,
        push_id: PushId,
        firebase_id: FirebaseId,
        ttl_seconds: u32,
        urgency: Urgency,
    ) -> Result<(), NoNetwork> {
        self.state().wake(wake, Instant::now())?;
        self.woken.notify_one();
        // If this fails, the connection is ending, and the event says so.
        let _ = self
            .command(Command::Wake {
                wake,
                push_id,
                ttl_seconds,
                urgency,
                firebase_id,
            })
            .await;
        Ok(())
    }
}

/// Serves one network process after the other, forever. Whatever such a process does, this neither
/// returns nor holds up anything else.
pub async fn serve<K: AsRef<HostKey>>(
    listener: &UnixListener,
    user: NetworkUser,
    keys: &K,
    relay: &RelayName,
    phones: &impl Phones,
) -> std::convert::Infallible {
    // Kept from one connection to the next, or connecting again would refill it.
    let mut allowance = Allowance::full(Instant::now());
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let end =
                    serve_one(stream, user, keys.as_ref(), relay, phones, &mut allowance).await;
                warn!("The connection to the network process ended: {end}");
            }
            Err(error) => warn!("Cannot accept the network process: {error}"),
        }
        sleep(PAUSE).await;
    }
}

/// One connection, from its start to its end.
pub(super) async fn serve_one(
    stream: UnixStream,
    user: NetworkUser,
    key: &HostKey,
    relay: &RelayName,
    phones: &impl Phones,
    allowance: &mut Allowance,
) -> LinkError {
    match begin(stream, user, key, relay).await {
        Err(error) => error,
        Ok((reader, writer)) => {
            info!("The network process is connected");
            let (queue, waiting) = mpsc::channel(QUEUE);
            let link = Link {
                queue,
                state: Arc::default(),
                woken: Arc::default(),
            };
            let mut writer = tokio::spawn(write_all(writer, waiting));
            phones.handle(&link, Event::LinkUp).await;
            let end = read_all(reader, &mut writer, &link, key, relay, phones, allowance).await;
            // Ends the writer, and with it whatever still waits to send.
            writer.abort();
            let unanswered = link.state().close();
            for wake in unanswered {
                phones.handle(&link, Event::WakeUnanswered(wake)).await;
            }
            phones.handle(&link, Event::LinkDown).await;
            end
        }
    }
}

async fn begin(
    stream: UnixStream,
    user: NetworkUser,
    key: &HostKey,
    relay: &RelayName,
) -> Result<(OwnedReadHalf, OwnedWriteHalf), LinkError> {
    let peer = stream.peer_cred().map_err(FrameError::Io)?.uid();
    if NetworkUser(peer) != user {
        return Err(LinkError::WrongUser(peer));
    }
    let (reader, mut writer) = stream.into_split();
    let host_public_key = key
        .public_key()?
        .try_into()
        .map_err(|_| StoreError::Damaged("the host key"))?;
    let welcome = ToNetwork::Welcome {
        host_public_key,
        relay: relay.clone(),
    };
    write_frame(&mut writer, &welcome).await?;
    Ok((reader, writer))
}

/// Ends when the network process does not take a message in time.
async fn write_all(mut writer: OwnedWriteHalf, mut waiting: mpsc::Receiver<Queued>) {
    while let Some(Queued { message, deadline }) = waiting.recv().await {
        let written = timeout_at(deadline, write_frame(&mut writer, &message)).await;
        if !matches!(written, Ok(Ok(()))) {
            return;
        }
    }
}

/// Ends when the answer to a wake is overdue.
async fn overdue(link: &Link) {
    loop {
        let deadline = link.state().first_deadline();
        let passed = async {
            match deadline {
                Some(deadline) => sleep_until(deadline).await,
                None => pending().await,
            }
        };
        tokio::select! {
            () = passed => return,
            () = link.woken.notified() => {}
        }
    }
}

async fn read_all(
    mut reader: OwnedReadHalf,
    writer: &mut JoinHandle<()>,
    link: &Link,
    key: &HostKey,
    relay: &RelayName,
    phones: &impl Phones,
    allowance: &mut Allowance,
) -> LinkError {
    loop {
        // Only reading may be interrupted, never what follows from it.
        let read = tokio::select! {
            read = read_frame::<FromNetwork>(&mut reader) => read,
            _ = &mut *writer => return LinkError::NotReading,
            () = overdue(link) => return LinkError::WakeUnanswered,
        };
        let (message, bytes) = match read {
            Ok(read) => read,
            Err(error) => return error.into(),
        };
        let asks_for_signature = matches!(
            message,
            FromNetwork::SignTls { .. } | FromNetwork::SignRelayProof { .. }
        );
        let (left, usable_at) =
            allowance.take(allowance::cost(bytes, asks_for_signature), Instant::now());
        *allowance = left;
        sleep_until(usable_at).await;

        if let Err(error) = act_on(message, link, key, relay, phones).await {
            return error;
        }
    }
}

async fn act_on(
    message: FromNetwork,
    link: &Link,
    key: &HostKey,
    relay: &RelayName,
    phones: &impl Phones,
) -> Result<(), LinkError> {
    let event = match message {
        FromNetwork::SignTls { call, hash } => {
            return answer(link, call, key.sign_tls(&hash)?).await;
        }
        FromNetwork::SignRelayProof { call, nonce } => {
            return answer(link, call, key.sign_relay_proof(relay, &nonce)?).await;
        }
        FromNetwork::PhoneConnected {
            connection: id,
            pin,
        } => {
            link.state().connect(id, pin)?;
            Some(Event::PhoneConnected(PhoneConnection { id, pin }))
        }
        FromNetwork::PhoneMessage {
            connection: id,
            message,
        } => link
            .state()
            .find(id)?
            .map(|pin| Event::PhoneMessage(PhoneConnection { id, pin }, message)),
        FromNetwork::PhoneGone { connection: id } => link
            .state()
            .end(id)?
            .map(|pin| Event::PhoneGone(PhoneConnection { id, pin })),
        FromNetwork::WakeResult { wake, outcome } => {
            link.state().wake_answered(wake)?;
            Some(Event::WakeResult(wake, outcome))
        }
    };
    // `None`: the core has closed that connection, and this was still on its way.
    if let Some(event) = event {
        phones.handle(link, event).await;
    }
    Ok(())
}

async fn answer(link: &Link, call: CallId, signature: SignatureBytes) -> Result<(), LinkError> {
    link.queue(ToNetwork::Signature { call, signature })
        .await
        .map_err(|NoNetwork| LinkError::NotReading)
}
