//! Stores that take longer than a call may (6.16). After that the program is told that the collection is
//! locked, and the request goes on. libsecret then wants it unlocked, which has a prompt and waits as long
//! as it takes, and calls once more. **That second call gets the answer to the request of the first.**
//!
//! Nothing here counts as an unlock: no read, search or other store can use it.

use std::{future::Future, pin::Pin};

use sha2::{Digest, Sha256};
use tokio::time::Instant;
use zbus::zvariant::OwnedObjectPath;
use zeroize::Zeroizing;

use super::core::{Connection, NoAnswer, Outcome};
use crate::program_socket::{Target, Write};

/// A request that is on the phones. Dropping it takes it from them.
pub type Asking = Pin<Box<dyn Future<Output = Result<Outcome, NoAnswer>> + Send>>;

/// What a call wants stored. The value of the first call is not kept: the second brings it again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stored {
    write: Write,
    /// The phone does not show the value, so this protects nobody. It tells two stores of one program apart
    /// that differ in nothing else, and so may have different answers.
    value: [u8; 32],
}

impl Stored {
    pub fn new(write: &Write, value: &Zeroizing<Vec<u8>>) -> Self {
        Self {
            write: write.clone(),
            value: Sha256::digest(value).into(),
        }
    }

    fn collection(&self) -> Target {
        let collection = match &self.write {
            Write::Create { collection, .. } => *collection,
            Write::Replace(target) => target.collection,
        };
        Target {
            collection,
            item: None,
        }
    }
}

/// One that the program was told is locked, and that nobody has wanted unlocked yet.
struct Waiting {
    number: u64,
    stored: Stored,
    /// What the program called, which is also what libsecret wants unlocked.
    path: OwnedObjectPath,
    asking: Asking,
}

/// One that was answered, for the second call.
struct Answered {
    stored: Stored,
    answer: Result<Connection, NoAnswer>,
    until: Instant,
}

/// Those of one program.
#[derive(Default)]
pub struct Stores {
    last: u64,
    waiting: Vec<Waiting>,
    answered: Vec<Answered>,
}

impl Stores {
    /// The number is for [`Self::withdraw`].
    pub fn wait(&mut self, stored: Stored, path: OwnedObjectPath, asking: Asking) -> u64 {
        self.last += 1;
        self.waiting.push(Waiting {
            number: self.last,
            stored,
            path,
            asking,
        });
        self.last
    }

    /// Unless it was wanted in the meantime.
    pub fn withdraw(&mut self, number: u64) {
        self.waiting.retain(|one| one.number != number);
    }

    /// The first that was called at this path, so that several are answered in their order.
    pub fn at_path(&mut self, path: &OwnedObjectPath) -> Option<(Stored, Asking)> {
        self.take(|one| one.path == *path)
    }

    /// The first in this collection, whatever its name was in the call.
    pub fn in_collection(&mut self, collection: &Target) -> Option<(Stored, Asking)> {
        self.take(|one| one.stored.collection() == *collection)
    }

    pub fn is_waiting(&self) -> bool {
        !self.waiting.is_empty()
    }

    fn take(&mut self, is_it: impl Fn(&Waiting) -> bool) -> Option<(Stored, Asking)> {
        let at = self.waiting.iter().position(is_it)?;
        let one = self.waiting.remove(at);
        Some((one.stored, one.asking))
    }

    pub fn answer(&mut self, stored: Stored, answer: Result<Connection, NoAnswer>, until: Instant) {
        self.answered.push(Answered {
            stored,
            answer,
            until,
        });
    }

    /// Once. The core does not accept an approval that is too old.
    pub fn take_answer(&mut self, stored: &Stored) -> Option<Result<Connection, NoAnswer>> {
        self.forget_old();
        let at = self.answered.iter().position(|one| one.stored == *stored)?;
        Some(self.answered.remove(at).answer)
    }

    /// Whether another one in the same collection was answered, and its second call has not come.
    pub fn has_answered_beside(&self, stored: &Stored) -> bool {
        let collection = stored.collection();
        let mut others = self.answered.iter();
        others.any(|one| one.stored != *stored && one.stored.collection() == collection)
    }

    pub fn forget_old(&mut self) {
        let now = Instant::now();
        self.answered.retain(|one| one.until > now);
    }
}
