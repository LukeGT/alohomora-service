//! A WebSocket to the relay that notices when the other end has vanished. For the one with a phone,
//! see [`super::heartbeat`].

use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::{sleep_until, timeout, Instant},
};
use tokio_tungstenite::{
    tungstenite::{
        protocol::{frame::coding::CloseCode, CloseFrame, WebSocketConfig},
        Error, Message,
    },
    WebSocketStream,
};

/// Nobody looks at this connection, and the relay counts what it is sent.
const PING_EVERY: Duration = Duration::from_secs(25);
/// Longer than two pings, so that one may go missing.
const SILENT_AFTER: Duration = Duration::from_secs(70);
/// How long the other end may take to accept a message.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(20);
pub const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

pub trait Bidirectional: AsyncRead + AsyncWrite + Unpin + Send {}
impl<S: AsyncRead + AsyncWrite + Unpin + Send> Bidirectional for S {}
pub type AnyStream = Box<dyn Bidirectional>;

/// Why a connection ended. It never holds what the other end sent.
#[derive(Debug, thiserror::Error)]
pub enum Ended {
    #[error("closed with code {0}")]
    Closed(u16),
    #[error("closed")]
    ClosedWithoutCode,
    #[error("nothing came for {} s", .0.as_secs())]
    Silent(Duration),
    #[error("a message was not accepted in time")]
    TooSlow,
    #[error("a message that is not binary")]
    NotBinary,
    #[error(transparent)]
    Socket(Box<Error>),
}

impl From<Error> for Ended {
    fn from(error: Error) -> Self {
        Self::Socket(Box::new(error))
    }
}

/// Nothing here can agree to compress: `tungstenite` has no extensions, and so ignores the offer of
/// `permessage-deflate` that phones make (6.11).
pub fn config(longest_message: usize) -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(16 * 1024)
        .write_buffer_size(0)
        .max_message_size(Some(longest_message))
        .max_frame_size(Some(longest_message))
}

/// What came, if it is for somebody else than the library.
pub fn content(message: Option<Result<Message, Error>>) -> Result<Option<Bytes>, Ended> {
    match message.ok_or(Ended::ClosedWithoutCode)?? {
        Message::Binary(bytes) => Ok(Some(bytes)),
        Message::Ping(_) | Message::Pong(_) => Ok(None),
        Message::Close(Some(frame)) => Err(Ended::Closed(frame.code.into())),
        Message::Close(None) => Err(Ended::ClosedWithoutCode),
        Message::Text(_) | Message::Frame(_) => Err(Ended::NotBinary),
    }
}

/// Always with the same code: a phone learns nothing from it (6.4).
pub fn goodbye() -> Message {
    Message::Close(Some(CloseFrame {
        code: CloseCode::Normal,
        reason: "".into(),
    }))
}

pub struct Socket {
    stream: WebSocketStream<AnyStream>,
    heard_at: Instant,
    ping_at: Instant,
}

impl Socket {
    pub fn new(stream: WebSocketStream<AnyStream>) -> Self {
        let now = Instant::now();
        Self {
            stream,
            heard_at: now,
            ping_at: now + PING_EVERY,
        }
    }

    /// The next message. It may be dropped while it waits, and loses nothing. It has to be called
    /// again and again, because it is also what pings.
    pub async fn receive(&mut self) -> Result<Bytes, Ended> {
        loop {
            let message = tokio::select! {
                message = self.stream.next() => message,
                () = sleep_until(self.heard_at + SILENT_AFTER) => return Err(Ended::Silent(SILENT_AFTER)),
                () = sleep_until(self.ping_at) => {
                    self.ping_at = Instant::now() + PING_EVERY;
                    self.pass_on(Message::Ping(Bytes::new())).await?;
                    continue;
                }
            };
            self.heard_at = Instant::now();
            if let Some(bytes) = content(message)? {
                return Ok(bytes);
            }
        }
    }

    pub async fn send(&mut self, message: impl Into<Vec<u8>>) -> Result<(), Ended> {
        self.pass_on(Message::Binary(message.into().into())).await
    }

    async fn pass_on(&mut self, message: Message) -> Result<(), Ended> {
        timeout(SEND_TIMEOUT, self.stream.send(message))
            .await
            .map_err(|_| Ended::TooSlow)?
            .map_err(Ended::from)
    }

    #[cfg(test)]
    pub async fn close(mut self) {
        let _ = timeout(CLOSE_TIMEOUT, self.stream.send(goodbye())).await;
    }

    pub fn into_inner(self) -> WebSocketStream<AnyStream> {
        self.stream
    }
}
