//! The backup password in the place of the Linux password (6.14). It is the passphrase of the emergency
//! device, and approves one sudo. It opens nothing here: the master key is wiped as soon as it was found
//! to be right.
//!
//! Every guess costs an Argon2id run with 256 MiB, so there is only one at a time, in the order in which
//! they come. **Each user has guesses of their own**, so nobody can use up another's.

use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use log::{info, warn};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::{
    root_core::{
        disk::Disk,
        keys::Passphrase,
        requests::clock::BootTime,
        store::{Device, Store},
        Result,
    },
    sudo_socket::End,
};

const MOST_WRONG: usize = 5;
const FORGOTTEN_AFTER: Duration = Duration::from_secs(10 * 60);

/// The guesses of each user that were wrong lately, or are still being checked.
#[derive(Default)]
struct Guesses(BTreeMap<u32, VecDeque<BootTime>>);

impl Guesses {
    /// Counts the guess before it is checked, so that several at once are no way around the limit.
    fn begin(&mut self, uid: u32, now: BootTime) -> bool {
        self.0.retain(|_, guesses| {
            guesses.retain(|at| *at + FORGOTTEN_AFTER > now);
            !guesses.is_empty()
        });
        let guesses = self.0.entry(uid).or_default();
        let is_allowed = guesses.len() < MOST_WRONG;
        if is_allowed {
            guesses.push_back(now);
        }
        is_allowed
    }

    /// Whoever knows it need not wait because of earlier mistakes.
    fn was_right(&mut self, uid: u32) {
        self.0.remove(&uid);
    }
}

pub struct Passwords<D: Disk> {
    store: Arc<Store<D>>,
    guesses: Mutex<Guesses>,
    turn: Arc<tokio::sync::Mutex<()>>,
}

impl<D: Disk + Send + Sync + 'static> Passwords<D> {
    pub fn new(store: Arc<Store<D>>) -> Self {
        Self {
            store,
            guesses: Mutex::default(),
            turn: Arc::default(),
        }
    }

    pub fn has_phone(&self) -> Result<bool> {
        let devices = self.store.devices()?.into_iter();
        let mut kinds = devices.map(|(_, device)| device);
        Ok(kinds.any(|device| matches!(device, Device::Phone { .. })))
    }

    /// Whether `typed` is the backup password. `uid` is who called sudo.
    pub async fn check(&self, uid: u32, typed: Zeroizing<Vec<u8>>) -> End {
        let guesses = || self.guesses.lock().unwrap_or_else(PoisonError::into_inner);
        if !guesses().begin(uid, BootTime::now()) {
            warn!("User {uid} typed too many wrong passwords for sudo");
            return End::TooMany;
        }
        let turn = self.turn.clone().lock_owned().await;
        let store = self.store.clone();
        let (tell, told) = oneshot::channel();
        // Not a task of the runtime, which would wait for it when the core stops.
        std::thread::spawn(move || {
            let _ = tell.send(is_backup_password(&store, typed));
            // Not before, even if nobody waits for it any more.
            drop(turn);
        });
        if told.await.unwrap_or(false) {
            guesses().was_right(uid);
            info!("The backup password approved a sudo of user {uid}");
            End::Approved
        } else {
            End::Denied
        }
    }
}

fn is_backup_password<D: Disk>(store: &Store<D>, mut typed: Zeroizing<Vec<u8>>) -> bool {
    let text = match String::from_utf8(std::mem::take(&mut *typed)) {
        Ok(text) => Zeroizing::new(text),
        Err(error) => {
            drop(Zeroizing::new(error.into_bytes()));
            return false;
        }
    };
    let passphrase = Passphrase::new(text);
    let devices = match store.devices() {
        Ok(devices) => devices,
        Err(error) => {
            warn!("Cannot check the backup password: {error}");
            return false;
        }
    };
    let mut emergency = devices
        .iter()
        .filter(|(_, device)| matches!(device, Device::Emergency { .. }));
    // The master key is dropped here, and so wiped.
    emergency.any(|(id, _)| store.open_emergency(id, &passphrase).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::root_core::tests::support::{Sample, PASSPHRASE};

    const ALICE: u32 = 1000;
    const BOB: u32 = 1001;

    fn typed(text: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(text.to_vec())
    }

    #[tokio::test]
    async fn only_the_right_password_counts() {
        let passwords = Passwords::new(Arc::new(Sample::new().store));
        let right = PASSPHRASE.as_bytes();
        assert_eq!(passwords.check(ALICE, typed(right)).await, End::Approved);
        for wrong in [&b"wrong"[..], b"", &right[1..], &[0xff, 0xfe]] {
            assert_eq!(passwords.check(ALICE, typed(wrong)).await, End::Denied);
        }
        // That was not too many, and the right one makes up for them.
        for _ in 0..2 {
            assert_eq!(passwords.check(ALICE, typed(right)).await, End::Approved);
        }
    }

    #[tokio::test]
    async fn too_many_guesses_stop_only_their_own_user() {
        let passwords = Passwords::new(Arc::new(Sample::new().store));
        let guesses = (0..MOST_WRONG + 1).map(|_| passwords.check(ALICE, typed(b"wrong")));
        let answers = futures_util::future::join_all(guesses).await;
        let refused = answers.iter().filter(|end| **end == End::TooMany);
        assert_eq!(refused.count(), 1);
        let right = PASSPHRASE.as_bytes();
        assert_eq!(passwords.check(ALICE, typed(right)).await, End::TooMany);
        assert_eq!(passwords.check(BOB, typed(right)).await, End::Approved);
    }

    #[test]
    fn guesses_are_forgotten() {
        let at = |seconds: u64| BootTime::at(Duration::from_secs(1000 + seconds));
        let mut guesses = Guesses::default();
        for second in 0..5 {
            assert!(guesses.begin(ALICE, at(second)));
        }
        assert!(!guesses.begin(ALICE, at(599)));
        assert!(guesses.begin(ALICE, at(600)));
        assert!(!guesses.begin(ALICE, at(600)));
        assert!(guesses.begin(BOB, at(2000)));
        assert_eq!(guesses.0.len(), 1);
    }
}
