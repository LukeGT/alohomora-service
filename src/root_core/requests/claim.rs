//! How a request comes back after a restart of the core (6.6).
//!
//! The core remembers nothing of a request on disk. The requester keeps a [`Claim`] instead, and
//! presents it to the next core, which makes the request anew **under the same id**. The id alone says
//! that an earlier core made it, for whom, for what and when:
//!
//! ```text
//! id = random (16) || first 16 bytes of HMAC(K, boot id || pid || start time || first asked || seen || random)
//! ```
//!
//! `K` comes from the local key, so nobody but the core can make one. `seen` is a hash of what the second
//! check compares. So an id is of no use to another process, for anything else, or with a later start of
//! its hour, and what changed while there was no core is noticed.
//!
//! **An id is no secret, and proves nothing about an answer.** An answer counts because of the key that
//! was made for this version of the request ([`super::approval`]).

use std::{collections::BTreeMap, fs, io};

use alohomora_protocol::Shown;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use super::{clock::BootTime, process::ProcessIdentity};
use crate::root_core::{
    crypto::{self, DerivedKey},
    ids::{DeviceId, RequestId},
    Result,
};

const HALF: usize = 16;

/// What a phone knows of a request. It decides whether the phone still has to be woken for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Known {
    /// Its push message was sent, or may have been.
    Pushed,
    /// It has fetched it, and posted a notification.
    Notified,
    OnScreen,
    NotificationsOff,
}

impl Known {
    /// `None` if the phone only got the push message.
    pub fn shown(self) -> Option<Shown> {
        match self {
            Self::Pushed => None,
            Self::Notified => Some(Shown::Notified),
            Self::OnScreen => Some(Shown::OnScreen),
            Self::NotificationsOff => Some(Shown::NotificationsOff),
        }
    }

    pub fn of(shown: Shown) -> Self {
        match shown {
            // The loader refuses the first.
            Shown::Unspecified | Shown::Notified => Self::Notified,
            Shown::OnScreen => Self::OnScreen,
            Shown::NotificationsOff => Self::NotificationsOff,
        }
    }
}

pub type Phones = BTreeMap<DeviceId, Known>;

/// What the requester keeps while it waits. Whoever has it need not understand it.
///
/// `phones` is not protected: the requester's own word decides whether its phone is woken again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub id: RequestId,
    /// The first time. The request's hour counts from here.
    pub asked_at: BootTime,
    pub phones: Phones,
}

/// Whom and what an id is for.
pub struct Subject {
    pub process: ProcessIdentity,
    pub asked_at: BootTime,
    pub seen: [u8; 32],
}

impl Subject {
    pub fn new_id(&self, key: &DerivedKey) -> Result<RequestId> {
        Ok(self.id_with(key, &boot_id()?, crypto::random_bytes()?))
    }

    pub fn has(&self, key: &DerivedKey, id: &RequestId) -> Result<bool> {
        let (random, _) = id.as_bytes().split_at(HALF);
        let random = random.try_into().expect("it is half of the id");
        let own = self.id_with(key, &boot_id()?, random);
        Ok(own.as_bytes().ct_eq(id.as_bytes()).into())
    }

    fn id_with(&self, key: &DerivedKey, boot_id: &[u8], random: [u8; HALF]) -> RequestId {
        let mac = key.mac(&[
            boot_id,
            &self.process.pid.to_be_bytes(),
            &self.process.started.to_be_bytes(),
            &self.asked_at.as_nanos().to_be_bytes(),
            &self.seen,
            &random,
        ]);
        let mut id = [0; 2 * HALF];
        id[..HALF].copy_from_slice(&random);
        id[HALF..].copy_from_slice(&mac[..HALF]);
        RequestId::from_bytes(id)
    }
}

/// New with every start of the machine. Always 36 characters.
fn boot_id() -> io::Result<Vec<u8>> {
    let id = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    Ok(id.trim_end().into())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn an_id_fits_only_its_own_process_time_and_question() {
        let key = crypto::derive(&[1; 32], "test").unwrap();
        let subject = |pid, started, asked_at, seen| Subject {
            process: ProcessIdentity { pid, started },
            asked_at: BootTime::at(Duration::from_nanos(asked_at)),
            seen: [seen; 32],
        };
        let own = subject(7, 100, 5000, 1);
        let id = own.new_id(&key).unwrap();
        assert!(own.has(&key, &id).unwrap());
        assert_ne!(own.new_id(&key).unwrap(), id);

        let others = [
            subject(8, 100, 5000, 1),
            subject(7, 101, 5000, 1),
            subject(7, 100, 5001, 1),
            subject(7, 100, 5000, 2),
        ];
        for other in others {
            assert!(!other.has(&key, &id).unwrap());
        }
        for at in 0..32 {
            let mut changed = *id.as_bytes();
            changed[at] ^= 1;
            assert!(!own.has(&key, &RequestId::from_bytes(changed)).unwrap());
        }
        let after_a_reboot = own.id_with(&key, b"another start of the machine", [1; HALF]);
        assert!(!own.has(&key, &after_a_reboot).unwrap());
        let other_key = crypto::derive(&[2; 32], "test").unwrap();
        assert!(!own.has(&other_key, &id).unwrap());
    }
}
