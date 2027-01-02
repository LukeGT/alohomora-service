//! One phone's connection, from the relay's word that it waits to its end.

use std::{
    collections::BTreeMap,
    future::Future,
    io,
    pin::{pin, Pin},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use futures_util::{
    future::{maybe_done, ready, MaybeDone},
    SinkExt, StreamExt, TryStreamExt,
};
use log::{info, warn};
use tokio::{
    sync::{mpsc, Mutex, OwnedSemaphorePermit},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::{Error, Message};
use tokio_util::io::{CopyToBytes, SinkWriter, StreamReader};

use super::{
    dial::End,
    frame::{pad, unpad},
    heartbeat::{self, Listener, Speaker},
    socket::{AnyStream, Ended, Socket},
    tls::{admission_is, admits, phone_of},
    wire::{self, Said, Secret},
    Station,
};
use crate::{
    boundary::{ConnectionId, Payload, PhonePin},
    network::{CoreGone, NotConnected},
};

/// For everything before the first message: as long as the relay gives a phone.
const ADMISSION_TIMEOUT: Duration = Duration::from_secs(10);
/// How many messages may wait for one phone: every pending request, and as much again.
const QUEUE: usize = 64;

/// Where the messages for each connected phone go. The core names a phone by the number of its
/// connection, so there has to be a list of what the numbers stand for. An entry lives as long as
/// its connection, and removing it ends that, after what already waits has been sent.
#[derive(Default)]
pub struct PhoneQueues(Mutex<BTreeMap<ConnectionId, mpsc::Sender<Payload>>>);

impl PhoneQueues {
    /// `false` if too much waits already, and the connection ends. A phone that is gone needs nothing.
    pub async fn send(&self, connection: ConnectionId, message: Payload) -> bool {
        let mut queues = self.0.lock().await;
        let takes_it = queues
            .get(&connection)
            .is_none_or(|queue| queue.try_send(message).is_ok());
        if !takes_it {
            queues.remove(&connection);
        }
        takes_it
    }

    pub async fn close(&self, connection: ConnectionId) {
        self.0.lock().await.remove(&connection);
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PhoneError {
    #[error(transparent)]
    Ended(#[from] Ended),
    #[error("it did not finish connecting in time")]
    TooSlow,
    #[error("the relay sent a frame that is out of place")]
    OutOfPlace,
    #[error("TLS: {0}")]
    Tls(io::Error),
    #[error("it speaks another protocol")]
    WrongProtocol,
    #[error("a malformed frame")]
    Malformed,
    #[error(transparent)]
    NotConnected(#[from] NotConnected),
    #[error(transparent)]
    CoreGone(#[from] CoreGone),
}

/// `proven` is told once the phone is admitted, and `attempt` is given back.
pub async fn serve(
    station: Arc<Station>,
    secret: Secret,
    proven: mpsc::UnboundedSender<Secret>,
    attempt: OwnedSemaphorePermit,
) {
    let admission = timeout(ADMISSION_TIMEOUT, admit(&station, &secret))
        .await
        .unwrap_or(Err(PhoneError::TooSlow));
    let end = match admission {
        Err(error) => Err(error),
        Ok((ends, pin)) => {
            // If the control connection was lost meanwhile, the relay ends the attempt.
            let _ = proven.send(secret);
            drop(attempt);
            converse(&station, ends, pin).await
        }
    };
    match end {
        Ok(()) => info!("A phone's connection was closed"),
        Err(error) => warn!("A phone's connection ended: {error}"),
    }
}

pub type Ends = (Speaker, Listener);

async fn admit(station: &Station, secret: &Secret) -> Result<(Ends, PhonePin), PhoneError> {
    let mut relay = station.dial.connect(End::Data).await?;
    relay.send(wire::accept(secret)).await?;
    if wire::load(&relay.receive().await?) != Some(Said::Matched) {
        return Err(PhoneError::OutOfPlace);
    }
    secure(&station.acceptor, carried_by(relay)).await
}

/// TLS and then a WebSocket with the phone, over any stream.
pub async fn secure(
    acceptor: &TlsAcceptor,
    stream: AnyStream,
) -> Result<(Ends, PhonePin), PhoneError> {
    let stream = acceptor.accept(stream).await.map_err(PhoneError::Tls)?;
    let pin = phone_of(&stream).ok_or(PhoneError::WrongProtocol)?;
    Ok((heartbeat::accept(Box::new(stream)).await?, pin))
}

/// The bytes that the relay carries, each binary message being the next part of them.
pub fn carried_by(relay: Socket) -> AnyStream {
    let (sink, stream) = relay.into_inner().split();
    let reader = StreamReader::new(
        stream
            .map_err(io::Error::other)
            .try_filter_map(|message| {
                ready(match message {
                    Message::Binary(bytes) => Ok(Some(bytes)),
                    Message::Text(_) => Err(io::ErrorKind::InvalidData.into()),
                    // After a close there is nothing more to read.
                    _ => Ok(None),
                })
            })
            .boxed(),
    );
    let writer = SinkWriter::new(CopyToBytes::new(
        sink.with(|bytes: Bytes| ready(Ok::<_, Error>(Message::Binary(bytes))))
            .sink_map_err(io::Error::other),
    ));
    Box::new(tokio::io::join(reader, writer))
}

/// Carries messages both ways until one side ends it.
pub async fn converse(
    station: &Station,
    (speaker, mut listener): Ends,
    pin: PhonePin,
) -> Result<(), PhoneError> {
    let (queue, waiting) = mpsc::channel(QUEUE);
    // From the start and until the end, whatever else takes long: the phone counts the seconds.
    let mut speaking = pin!(maybe_done(speak(station, speaker, pin, waiting)));
    let connection = alongside(speaking.as_mut(), async {
        // Held while the core is told, so that its first message finds the entry.
        let mut queues = station.phones.0.lock().await;
        let connection = station.core.phone_connected(pin).await?;
        queues.insert(connection, queue);
        Ok::<_, NotConnected>(connection)
    })
    .await?;
    let end = loop {
        let received = tokio::select! {
            // The last thing that the phone said counts, also if it takes no more.
            biased;
            received = listener.receive() => received,
            () = speaking.as_mut() => {
                // Nothing more goes into its queue.
                station.phones.close(connection).await;
                listener.hear_out().await;
                break speaking.as_mut().take_output().expect("it has just ended");
            }
        };
        let frame = match received {
            Ok(frame) => frame,
            Err(Ended::Closed(_) | Ended::ClosedWithoutCode) => break Ok(()),
            Err(ended) => break Err(ended.into()),
        };
        let Some(message) = unpad(&frame) else {
            break Err(PhoneError::Malformed);
        };
        let told = station.core.phone_message(connection, message);
        if let Err(gone) = alongside(speaking.as_mut(), told).await {
            break Err(gone.into());
        }
    };
    station.phones.close(connection).await;
    station.core.phone_gone(connection).await?;
    end
}

/// Does all of `work` while the speaking goes on. If that ends, it keeps how.
async fn alongside<T>(
    speaking: Pin<&mut MaybeDone<impl Future>>,
    work: impl Future<Output = T>,
) -> T {
    let mut work = pin!(work);
    tokio::select! {
        biased;
        () = speaking => work.await,
        done = &mut work => done,
    }
}

/// Sends what waits, and pings, until nothing more is to be said to this phone.
async fn speak(
    station: &Station,
    mut speaker: Speaker,
    pin: PhonePin,
    mut waiting: mpsc::Receiver<Payload>,
) -> Result<(), PhoneError> {
    let mut admitted = station.admitted.clone();
    loop {
        tokio::select! {
            message = waiting.recv() => match message {
                Some(message) => speaker.send(pad(&message)).await?,
                None => break,
            },
            // The core has changed its mind about this phone.
            () = admission_is(&mut admitted, |now| !admits(now, &pin)) => {
                // What it said before that still counts, such as that a request has ended.
                while let Ok(message) = waiting.try_recv() {
                    speaker.send(pad(&message)).await?;
                }
                break;
            }
            () = speaker.ping_is_due() => speaker.ping().await?,
        }
    }
    speaker.close().await;
    Ok(())
}
