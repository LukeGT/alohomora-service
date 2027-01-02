//! What sudo's helper and the root core say to each other (6.14), over a Unix socket that only root can
//! reach. Each message is a line of JSON.
//!
//! **The socket belongs to systemd and not to the core.** So it is there while the core is restarted, and
//! what a helper says meanwhile waits in it for the next core, also if the helper has gone by then.
//!
//! Alohomora may be upgraded while a helper waits, so the two can be of different versions. A helper that
//! does not understand the core gives up, and sudo asks for the password.

use std::{
    io,
    os::fd::{AsFd, BorrowedFd},
};

use rustix::net::SendFlags;
use serde::{Deserialize, Serialize};

pub use crate::local_socket::Token;
use crate::{local_socket, root_core::requests::Status};

pub const PATH: &str = "/run/alohomora-sudo.sock";

/// The first message of a connection. While it waits, the helper may send [`WhileWaiting`]; closing
/// the connection cancels the request.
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

/// What a helper may say while it waits for an answer, before closing the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WhileWaiting {
    /// The user pressed Enter to type a password instead.
    PasswordChosen,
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
    /// There is none that could approve.
    NoPhone,
    /// Nobody was asked. The log says why.
    Failed,
}

/// Sends the first message of a connection.
pub fn send(socket: impl AsFd, message: &FromHelper, descriptors: &[BorrowedFd]) -> io::Result<()> {
    let line = local_socket::line(message)?;
    let sent = local_socket::send(socket, &line, descriptors, SendFlags::empty())?;
    // It is short, and nothing else is in the socket yet.
    (sent == line.len())
        .then_some(())
        .ok_or_else(|| io::ErrorKind::WriteZero.into())
}

/// Sends a message on a connection that already asked.
pub fn tell(socket: impl AsFd, message: WhileWaiting) -> io::Result<()> {
    let line = local_socket::line(&message)?;
    let sent = local_socket::send(socket, &line, &[], SendFlags::empty())?;
    (sent == line.len())
        .then_some(())
        .ok_or_else(|| io::ErrorKind::WriteZero.into())
}
