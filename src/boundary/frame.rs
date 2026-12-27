use std::{io, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};

use super::Message;

/// How long the other side may take to finish a frame that it has begun, or to accept one.
pub const IO_TIMEOUT: Duration = Duration::from_secs(10);

const LENGTH: usize = 4;

/// Why no message could be read or written. It never holds what the other side sent.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("the other process closed the connection")]
    Closed,
    #[error("the connection ended inside a frame")]
    Cut,
    #[error("the other process stopped in the middle of a frame")]
    TooSlow,
    #[error("there is no message of kind {0:#04x} in this direction")]
    UnknownKind(u8),
    #[error("a frame of kind {kind:#04x} with a length of {length}")]
    Length { kind: u8, length: usize },
    #[error("a malformed frame of kind {0:#04x}")]
    Malformed(u8),
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Reads one message, and says how many bytes it took. It may wait forever for the first byte.
///
/// Dropping this future can lose part of a frame, so the connection has to end then.
pub async fn read_frame<M: Message>(
    reader: &mut (impl AsyncRead + Unpin),
) -> Result<(M, usize), FrameError> {
    let mut first = [0; 1];
    if reader.read(&mut first).await? == 0 {
        return Err(FrameError::Closed);
    }
    timeout(IO_TIMEOUT, read_rest(first[0], reader))
        .await
        .unwrap_or(Err(FrameError::TooSlow))
}

async fn read_rest<M: Message>(
    first: u8,
    reader: &mut (impl AsyncRead + Unpin),
) -> Result<(M, usize), FrameError> {
    let mut rest = [0; LENGTH];
    reader.read_exact(&mut rest).await.map_err(cut)?;
    let [second, third, fourth, kind] = rest;
    let length = u32::from_be_bytes([first, second, third, fourth]) as usize;

    let longest = M::longest_body(kind).ok_or(FrameError::UnknownKind(kind))?;
    let body_length = length
        .checked_sub(1)
        .filter(|body| *body <= longest)
        .ok_or(FrameError::Length { kind, length })?;
    let mut body = vec![0; body_length];
    reader.read_exact(&mut body).await.map_err(cut)?;
    let message = M::decode(kind, &body).ok_or(FrameError::Malformed(kind))?;
    Ok((message, LENGTH + length))
}

pub async fn write_frame<M: Message>(
    writer: &mut (impl AsyncWrite + Unpin),
    message: &M,
) -> Result<(), FrameError> {
    let (kind, body) = message.encode();
    let length = u32::try_from(1 + body.len()).map_err(io::Error::other)?;
    let frame = [&length.to_be_bytes()[..], &[kind], &body].concat();
    timeout(IO_TIMEOUT, writer.write_all(&frame))
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
        .map_err(FrameError::Io)
}

fn cut(error: io::Error) -> FrameError {
    match error.kind() {
        io::ErrorKind::UnexpectedEof => FrameError::Cut,
        _ => FrameError::Io(error),
    }
}
