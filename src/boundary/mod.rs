//! What the root core and the network process say to each other, over a private Unix socket (5.7).
//!
//! The network process reads hostile input, so the core treats it as hostile too. Every frame is
//!
//! ```text
//! 4-byte big-endian length || 1-byte kind || body        the length counts the kind and the body
//! ```
//!
//! Each kind has a fixed layout in which at most the last part varies in length, and exactly one
//! encoding. Anything else ends the connection. A frame's length is compared with the most that its
//! kind allows before any memory is set aside for it. Both processes come from the same build, so
//! there are no versions.
//!
//! **There is no message with which to have a text signed.** The network process passes a hash or a
//! nonce of a fixed size, and the core builds the text around it.
//!
//! This module holds no key and uses nothing else of this crate. Both processes use it.

mod frame;
mod messages;
mod values;

pub use frame::{read_frame, write_frame, FrameError, IO_TIMEOUT};
pub use messages::{Command, FromNetwork, Message, ToNetwork, WAKE_TIMEOUT};
pub use values::*;

#[cfg(test)]
mod tests;
