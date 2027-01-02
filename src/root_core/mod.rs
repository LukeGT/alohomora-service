//! The root core's keys and secret store.
//!
//! Everything here belongs to the process that holds the keys. It uses nothing from the rest of
//! this crate but [`crate::boundary`], what reads `/proc`, and what it says to sudo's helper and to the go-between.
//! It knows nothing of D-Bus, systemd or TLS. The running daemon does not use it yet.
//!
//! Section numbers refer to the Protocol v2 specification.
//!
//! | Module | What it holds |
//! | --- | --- |
//! | [`crypto`] | The few primitives, and every label, in one place |
//! | [`ids`] | Identifiers of items, collections, devices and the host |
//! | [`keys`] | Local key, master key, host key, and the ways to wrap the master key (5) |
//! | [`network_link`] | The core's end of the connection to the network process (5.7) |
//! | [`requests`] | Requests, answers, limits, and when to wake a phone (6, 9.3) |
//! | [`sudo`] | Asking for sudo (6.14) |
//! | [`programs`] | Programs that want secrets, through the go-between on their session bus (6.16) |
//! | [`processes`], [`accounts`] | Who asks |
//! | [`pairing`] | Pairing phones (7) |
//! | [`tasks`] | What a command starts and does not wait for, and where it stands (7.5) |
//! | [`commands`] | The commands that root runs, over a local socket (7.5) |
//! | [`process`] | Keeps the process's memory out of swap and core dumps |
//! | [`disk`] | The store's directory, and atomic changes in it (8) |
//! | [`backup`] | The file with a whole store, and putting it in place on a new machine (10) |
//! | [`store`] | One file per secret, collection and device, and rotation (5.5, 8) |

mod accounts;
pub mod backup;
pub mod commands;
mod crypto;
pub mod disk;
mod error;
pub mod ids;
pub mod keys;
mod locked;
pub mod network_link;
pub mod pairing;
pub mod process;
pub mod processes;
pub mod programs;
pub mod requests;
pub mod store;
pub mod sudo;
pub mod tasks;
#[cfg(test)]
pub(crate) mod tests;

pub use error::{Result, StoreError};
