//! Keeping the whole process's memory off the disk (5.3).
//!
//! The keys themselves are always in locked memory of their own. But the libraries work on copies:
//! on the stack, and on the heap for RSA padding, Argon2id, a decrypted secret and the answer that
//! arrives from a phone. [`protect_memory`] covers those as well.
//!
//! What remains even then:
//!
//! - Some copies are not wiped after use: the state of HKDF and HMAC, the padded RSA plaintext as a
//!   big number, and whatever the compiler left in registers and on the stack.
//! - Hibernation writes all memory to the disk, locked or not.
//! - systemd holds the local key in the service's credentials directory while the service runs.
//! - Root can read the memory of every process.

use std::io;

use rustix::{
    mm::{mlockall, MlockAllFlags},
    process::{set_dumpable_behavior, setrlimit, DumpableBehavior, Resource, Rlimit},
};

use super::Result;

/// Disables core dumps and keeps all present and future memory out of swap. The core has to call
/// this at its start, before it holds any key, and must stop if it fails.
///
/// Locking needs `CAP_IPC_LOCK`, or a memlock limit (`LimitMEMLOCK=`) above all the memory that
/// the process will ever map, including the 256 MiB of Argon2id.
pub fn protect_memory() -> Result<()> {
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, none).map_err(io::Error::from)?;
    // The limit does not apply to a handler that gets the dump through a pipe. This does.
    set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(io::Error::from)?;
    // On fault: pages are locked once they are used, instead of filling every reserved stack.
    let flags = MlockAllFlags::CURRENT | MlockAllFlags::FUTURE | MlockAllFlags::ONFAULT;
    mlockall(flags).map_err(io::Error::from)?;
    Ok(())
}
