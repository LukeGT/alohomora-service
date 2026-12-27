//! One phone's connection, from the relay's word that it waits to its end.

use std::{collections::BTreeMap, io, sync::Arc, time::Duration};

use bytes::Bytes;
use futures_util::{future::ready, SinkExt, StreamExt, TryStreamExt};
use log::{info, warn};
use tokio::{
    sync::{mpsc, Mutex, OwnedSemaphorePermit},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{
    accept_async_with_config,
    tungstenite::{Error, Message},
};
use tokio_util::io::{CopyToBytes, SinkWriter, StreamReader};

use super::{
    dial::End,
    frame::{pad, unpad, MAX_FRAME_BYTES},
    socket::{config, AnyStream, Ended, Socket},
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
enum PhoneError {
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
        Ok((socket, pin)) => {
            // If the control connection was lost meanwhile, the relay ends the attempt.
            let _ = proven.send(secret);
            drop(attempt);
            converse(&station, socket, pin).await
        }
    };
    match end {
        Ok(()) => info!("A phone's connection was closed"),
        Err(error) => warn!("A phone's connection ended: {error}"),
    }
}

async fn admit(station: &Station, secret: &Secret) -> Result<(Socket, PhonePin), PhoneError> {
    let mut relay = station.dial.connect(End::Data).await?;
    relay.send(wire::accept(secret)).await?;
    if wire::load(&relay.receive().await?) != Some(Said::Matched) {
        return Err(PhoneError::OutOfPlace);
    }
    secure(&station.acceptor, carried_by(relay)).await
}

/// TLS and then a WebSocket with the phone, over any stream.
async fn secure(
    acceptor: &TlsAcceptor,
    stream: AnyStream,
) -> Result<(Socket, PhonePin), PhoneError> {
    let stream = acceptor.accept(stream).await.map_err(PhoneError::Tls)?;
    let pin = phone_of(&stream).ok_or(PhoneError::WrongProtocol)?;
    let stream: AnyStream = Box::new(stream);
    let socket = accept_async_with_config(stream, Some(config(MAX_FRAME_BYTES)))
        .await
        .map_err(Ended::from)?;
    Ok((Socket::new(socket), pin))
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

async fn converse(station: &Station, socket: Socket, pin: PhonePin) -> Result<(), PhoneError> {
    let (queue, waiting) = mpsc::channel(QUEUE);
    let connection = {
        // Held while the core is told, so that its first message finds the entry.
        let mut queues = station.phones.0.lock().await;
        let connection = station.core.phone_connected(pin).await?;
        queues.insert(connection, queue);
        connection
    };
    let end = carry(station, socket, connection, pin, waiting).await;
    station.phones.close(connection).await;
    station.core.phone_gone(connection).await?;
    end
}

/// Carries messages both ways until one side ends it.
async fn carry(
    station: &Station,
    mut socket: Socket,
    connection: ConnectionId,
    pin: PhonePin,
    mut waiting: mpsc::Receiver<Payload>,
) -> Result<(), PhoneError> {
    let mut admitted = station.admitted.clone();
    loop {
        tokio::select! {
            received = socket.receive() => match received {
                Ok(frame) => {
                    let message = unpad(&frame).ok_or(PhoneError::Malformed)?;
                    station.core.phone_message(connection, message).await?;
                }
                Err(Ended::Closed(_) | Ended::ClosedWithoutCode) => return Ok(()),
                Err(ended) => return Err(ended.into()),
            },
            message = waiting.recv() => match message {
                Some(message) => socket.send(pad(&message)).await?,
                None => {
                    socket.close().await;
                    return Ok(());
                }
            },
            // The core has changed its mind about this phone.
            () = admission_is(&mut admitted, |now| !admits(now, &pin)) => {
                // What it said before that still counts, such as that a request has ended.
                while let Ok(message) = waiting.try_recv() {
                    socket.send(pad(&message)).await?;
                }
                socket.close().await;
                return Ok(());
            }
        }
    }
}
