//! What sudo's helper and the root core say to each other (6.14), over a Unix socket that only root can
//! reach. Each message is a line of JSON.
//!
//! **The socket belongs to systemd and not to the core.** So it is there while the core is restarted, and
//! what a helper says meanwhile waits in it for the next core, also if the helper has gone by then.
//!
//! Alohomora may be upgraded while a helper waits, so the two can be of different versions. A helper that
//! does not understand the core gives up, and sudo asks for the password.

use std::{
    io::{self, IoSlice, IoSliceMut},
    mem::MaybeUninit,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
};

use rustix::net::{
    recvmsg, sendmsg, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags,
};
use serde::{Deserialize, Serialize};

use crate::root_core::requests::Status;

pub const PATH: &str = "/run/alohomora-sudo.sock";

/// What the helper has to present to a new core. It means nothing to the helper.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Token(pub String);

/// The first and only message of a connection. After it, closing the connection cancels the request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FromHelper {
    /// Ask the phones about the sudo process that is this process's parent. Two descriptors come with
    /// it: a [`Report`](crate::root_core::sudo::report::Report), and the core's end of a channel for the
    /// second check.
    Ask,
    /// The same again, with new descriptors, because the core that was asked has ended.
    AskAgain(Token),
    /// Whether what the user typed is the backup password. That many bytes follow the line, as they
    /// were typed. They are never part of a line, which would leave copies of them.
    Password { sudo: u32, length: usize },
}

/// A longer password is wrong.
pub const MAX_PASSWORD_BYTES: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToHelper {
    /// Keep this instead of the one before.
    Keep(Token),
    Is(Status),
    /// The last message. **If the connection ends without it, the core has ended and not the request.**
    Ended(End),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum End {
    Approved,
    Denied,
    Expired,
    Cancelled,
    /// It was approved, or should have come back, but something about it had changed.
    Changed,
    /// Requests or passwords.
    TooMany,
    /// After denials.
    Blocked,
    /// There is none that could approve.
    NoPhone,
    /// Nobody was asked. The log says why.
    Failed,
}

const DESCRIPTORS: usize = 2;

/// Sends the first message of a connection.
pub fn send(socket: impl AsFd, message: &FromHelper, descriptors: &[BorrowedFd]) -> io::Result<()> {
    let line = serde_json::to_string(message)? + "\n";
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(DESCRIPTORS))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !descriptors.is_empty() && !control.push(SendAncillaryMessage::ScmRights(descriptors)) {
        return Err(io::Error::other("too many descriptors"));
    }
    let flags = SendFlags::NOSIGNAL;
    let sent = sendmsg(
        socket,
        &[IoSlice::new(line.as_bytes())],
        &mut control,
        flags,
    )?;
    // It is short, and nothing else is in the socket yet.
    (sent == line.len())
        .then_some(())
        .ok_or_else(|| io::ErrorKind::WriteZero.into())
}

/// The first byte, and the descriptors that come with it.
pub fn receive(socket: impl AsFd) -> io::Result<(u8, Vec<OwnedFd>)> {
    let mut byte = [0; 1];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(DESCRIPTORS))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let flags = RecvFlags::CMSG_CLOEXEC;
    let received = recvmsg(
        socket,
        &mut [IoSliceMut::new(&mut byte)],
        &mut control,
        flags,
    )?;
    if received.bytes == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let descriptors = control.drain().filter_map(|message| match message {
        RecvAncillaryMessage::ScmRights(descriptors) => Some(descriptors),
        _ => None,
    });
    Ok((byte[0], descriptors.flatten().collect()))
}
