use std::{
    collections::{BTreeSet, HashMap},
    future::Future,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use tokio::{
    net::unix::OwnedWriteHalf,
    sync::{mpsc, oneshot},
    task::block_in_place,
    time::{timeout_at, Instant},
};

use crate::boundary::{
    write_frame, CallId, ConnectionId, FrameError, FromNetwork, Payload, PhonePin, SignatureBytes,
    TranscriptHash, WakeId, WakeOutcome, IO_TIMEOUT, MAX_PHONES,
};

/// How many messages may wait for the core. Whoever sends more waits too.
const QUEUE: usize = 32;

/// The core did not answer, or is not there any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the core does not answer")]
pub struct CoreGone;

/// Why a phone cannot be reported to the core. Its connection has to be closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NotConnected {
    #[error("{MAX_PHONES} phones are connected already")]
    Full,
    #[error(transparent)]
    CoreGone(#[from] CoreGone),
}

/// Asks the core and reports to it. Clones share one connection.
#[derive(Clone)]
pub struct Core {
    queue: mpsc::Sender<FromNetwork>,
    numbers: Arc<Mutex<NumbersState>>,
}

/// The numbers given out over this connection to the core, and what they still stand for. It lives as
/// long as that connection.
///
/// An answer only repeats the number of its question, so who asked has to be remembered here. The
/// open connections are counted here because this process has to stop at the core's limit.
#[derive(Default)]
struct NumbersState {
    last_call: u32,
    last_connection: u32,
    open: BTreeSet<ConnectionId>,
    waiting: HashMap<CallId, oneshot::Sender<SignatureBytes>>,
}

impl Core {
    /// The second value writes to the core, and has to be run along. It ends when that fails.
    pub(in crate::network) fn new(
        writer: OwnedWriteHalf,
    ) -> (Self, impl Future<Output = FrameError>) {
        let (queue, waiting) = mpsc::channel(QUEUE);
        let core = Self {
            queue,
            numbers: Arc::default(),
        };
        (core, write_all(writer, waiting))
    }

    /// Without a connection: what it says comes out of the second value.
    #[cfg(test)]
    pub fn unconnected() -> (Self, mpsc::Receiver<FromNetwork>) {
        let (queue, waiting) = mpsc::channel(QUEUE);
        let numbers = Arc::default();
        (Self { queue, numbers }, waiting)
    }

    fn numbers(&self) -> MutexGuard<'_, NumbersState> {
        self.numbers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues the message that `make` returns. The numbers in it are given out in the order of the
    /// queue, as the core requires.
    async fn queue<R, E: From<CoreGone>>(
        &self,
        make: impl FnOnce(&mut NumbersState) -> Result<(FromNetwork, R), E>,
    ) -> Result<R, E> {
        let place = self.queue.reserve().await.map_err(|_| CoreGone)?;
        let mut numbers = self.numbers();
        let (message, result) = make(&mut numbers)?;
        place.send(message);
        Ok(result)
    }

    async fn ask(
        &self,
        question: impl FnOnce(CallId) -> FromNetwork,
    ) -> Result<SignatureBytes, CoreGone> {
        // One deadline for the place in the queue and for the answer.
        let deadline = Instant::now() + IO_TIMEOUT;
        let queued = self.queue(|numbers| {
            numbers.last_call = numbers.last_call.wrapping_add(1);
            let call = CallId(numbers.last_call);
            let (tell, answer) = oneshot::channel();
            numbers.waiting.insert(call, tell);
            Ok::<_, CoreGone>((question(call), (call, answer)))
        });
        let (call, answer) = timeout_at(deadline, queued).await.map_err(|_| CoreGone)??;
        let answer = timeout_at(deadline, answer).await;
        self.numbers().waiting.remove(&call);
        answer.map_err(|_| CoreGone)?.map_err(|_| CoreGone)
    }

    pub(in crate::network) fn answered(&self, call: CallId, signature: SignatureBytes) {
        // Nobody waits any more if it took too long.
        if let Some(tell) = self.numbers().waiting.remove(&call) {
            let _ = tell.send(signature);
        }
    }

    /// The host's signature in a TLS 1.3 handshake, as `r || s`. TLS itself wants it in DER.
    pub async fn sign_tls(&self, hash: TranscriptHash) -> Result<SignatureBytes, CoreGone> {
        self.ask(|call| FromNetwork::SignTls { call, hash }).await
    }

    /// The same for a TLS library that signs in a function that is not `async`. Only for a runtime
    /// with several threads. It holds up the task that it is called in, and no other.
    pub fn sign_tls_blocking(&self, hash: TranscriptHash) -> Result<SignatureBytes, CoreGone> {
        block_in_place(|| tokio::runtime::Handle::current().block_on(self.sign_tls(hash)))
    }

    /// `signature` of the proof to the relay (9.2), for the nonce that it sent.
    pub async fn sign_relay_proof(&self, nonce: [u8; 32]) -> Result<SignatureBytes, CoreGone> {
        self.ask(|call| FromNetwork::SignRelayProof { call, nonce })
            .await
    }

    /// The core closed this phone's connection.
    pub(super) fn closed(&self, connection: ConnectionId) {
        self.numbers().open.remove(&connection);
    }

    /// A phone completed TLS with this key. The core refers to it by the number returned.
    pub async fn phone_connected(&self, pin: PhonePin) -> Result<ConnectionId, NotConnected> {
        self.queue(|numbers| {
            if numbers.open.len() >= MAX_PHONES {
                return Err(NotConnected::Full);
            }
            numbers.last_connection += 1;
            let connection = ConnectionId(numbers.last_connection);
            numbers.open.insert(connection);
            Ok((FromNetwork::PhoneConnected { connection, pin }, connection))
        })
        .await
    }

    async fn tell(&self, message: FromNetwork) -> Result<(), CoreGone> {
        self.queue(|_| Ok((message, ()))).await
    }

    /// What a phone sent, without the padding.
    pub async fn phone_message(
        &self,
        connection: ConnectionId,
        message: Payload,
    ) -> Result<(), CoreGone> {
        self.tell(FromNetwork::PhoneMessage {
            connection,
            message,
        })
        .await
    }

    pub async fn phone_gone(&self, connection: ConnectionId) -> Result<(), CoreGone> {
        self.queue(|numbers| {
            numbers.open.remove(&connection);
            Ok((FromNetwork::PhoneGone { connection }, ()))
        })
        .await
    }

    pub async fn wake_result(&self, wake: WakeId, outcome: WakeOutcome) -> Result<(), CoreGone> {
        self.tell(FromNetwork::WakeResult { wake, outcome }).await
    }
}

async fn write_all(
    mut writer: OwnedWriteHalf,
    mut waiting: mpsc::Receiver<FromNetwork>,
) -> FrameError {
    while let Some(message) = waiting.recv().await {
        if let Err(error) = write_frame(&mut writer, &message).await {
            return error;
        }
    }
    FrameError::Closed
}
