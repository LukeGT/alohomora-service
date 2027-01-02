//! The WebSocket with a phone. Somebody may be looking at that phone, so both ends have to notice
//! soon that the other has vanished.
//!
//! The host pings, and the phone gives up once no bytes at all have come for 5 s. So the two
//! directions are apart here: [`Speaker`] goes on while [`Listener`] is not asked, and a long message
//! goes out in parts.

use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    task::{ready, Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use futures_util::{
    stream::{SplitSink, SplitStream},
    SinkExt, StreamExt,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{sleep_until, timeout, Instant},
};
use tokio_tungstenite::{
    accept_async_with_config,
    tungstenite::{
        protocol::frame::{
            coding::{Data, OpCode},
            Frame,
        },
        Message,
    },
    WebSocketStream,
};

use super::{
    frame::MAX_FRAME_BYTES,
    socket::{config, content, goodbye, AnyStream, Ended, CLOSE_TIMEOUT, SEND_TIMEOUT},
};

const PING_EVERY: Duration = Duration::from_secs(2);
/// A pong may be late by a ping, a slow way there and back, and a few seconds without a network.
const SILENT_AFTER: Duration = Duration::from_secs(10);
/// The relay passes on only whole frames, and so the phone hears nothing while one is on its way.
/// Over a slow network, each has to get there within the phone's 5 s.
const PART_BYTES: usize = 8 * 1024;

type Socket = WebSocketStream<Heard<AnyStream>>;

/// As the server of a WebSocket.
pub async fn accept(stream: AnyStream) -> Result<(Speaker, Listener), Ended> {
    let (stream, heard_at) = Heard::new(stream);
    let socket = accept_async_with_config(stream, Some(config(MAX_FRAME_BYTES))).await?;
    let (sink, stream) = socket.split();
    let speaker = Speaker {
        sink,
        ping_at: Instant::now(),
    };
    Ok((speaker, Listener { stream, heard_at }))
}

pub struct Speaker {
    sink: SplitSink<Socket, Message>,
    ping_at: Instant,
}

impl Speaker {
    /// Over once a ping is due. It may be dropped while it waits.
    pub async fn ping_is_due(&self) {
        sleep_until(self.ping_at).await;
    }

    pub async fn ping(&mut self) -> Result<(), Ended> {
        self.ping_at = Instant::now() + PING_EVERY;
        self.pass_on(Message::Ping(Bytes::new())).await
    }

    /// With a ping before every part. The network may take the whole message at once and need long
    /// to deliver it, and the phone answers each ping when it gets there.
    pub async fn send(&mut self, message: Vec<u8>) -> Result<(), Ended> {
        let mut rest = Bytes::from(message);
        let mut kind = Data::Binary;
        loop {
            let part = rest.split_to(rest.len().min(PART_BYTES));
            let is_last = rest.is_empty();
            self.ping().await?;
            let frame = Frame::message(part, OpCode::Data(kind), is_last);
            self.pass_on(Message::Frame(frame)).await?;
            if is_last {
                return Ok(());
            }
            kind = Data::Continue;
        }
    }

    async fn pass_on(&mut self, message: Message) -> Result<(), Ended> {
        timeout(SEND_TIMEOUT, self.sink.send(message))
            .await
            .map_err(|_| Ended::TooSlow)?
            .map_err(Ended::from)
    }

    pub async fn close(&mut self) {
        // It is over either way.
        let _ = timeout(CLOSE_TIMEOUT, self.sink.send(goodbye())).await;
    }
}

pub struct Listener {
    stream: SplitStream<Socket>,
    heard_at: HeardAt,
}

impl Listener {
    /// The next message. It may be dropped while it waits, and loses nothing. Only while it waits can
    /// it know of silence, so time in which nobody asked does not count.
    pub async fn receive(&mut self) -> Result<Bytes, Ended> {
        let asked_at = Instant::now();
        loop {
            let silent_at = asked_at.max(self.heard_at.get()) + SILENT_AFTER;
            let message = tokio::select! {
                // What is there already was heard.
                biased;
                message = self.stream.next() => message,
                () = sleep_until(silent_at) => {
                    if self.heard_at.get() + SILENT_AFTER > silent_at {
                        // Of a part of a message, only the time is known.
                        continue;
                    }
                    return Err(Ended::Silent(SILENT_AFTER));
                }
            };
            if let Some(bytes) = content(message)? {
                return Ok(bytes);
            }
        }
    }

    /// After the goodbye, until the phone has answered it. It may still be reading what came before,
    /// and would lose that if its pongs found the connection closed.
    pub async fn hear_out(&mut self) {
        let _ = timeout(CLOSE_TIMEOUT, async {
            while self.receive().await.is_ok() {}
        })
        .await;
    }
}

/// When something last came. The library says so only of whole messages, and a long one over a slow
/// network is no silence.
#[derive(Clone)]
pub struct HeardAt(Arc<Mutex<Instant>>);

impl HeardAt {
    pub fn get(&self) -> Instant {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_to_now(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }
}

/// Notes when bytes come.
pub struct Heard<S> {
    stream: S,
    at: HeardAt,
}

impl<S> Heard<S> {
    pub fn new(stream: S) -> (Self, HeardAt) {
        let at = HeardAt(Arc::new(Mutex::new(Instant::now())));
        let same = at.clone();
        (Self { stream, at }, same)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Heard<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        ready!(Pin::new(&mut self.stream).poll_read(context, buffer))?;
        if buffer.filled().len() > before {
            self.at.set_to_now();
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Heard<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}
