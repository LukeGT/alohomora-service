use std::sync::{Mutex, PoisonError};

use secure_types::SecureArray;

use super::{crypto, Result, StoreError};

/// Key bytes in memory that is locked, kept out of core dumps and wiped when dropped.
///
/// It has no `Clone`, `Debug` or serialisation, and neither has any type built on it.
///
/// The mutex is needed: `SecureArray` makes its memory readable only while a closure runs, without
/// counting, so a second thread would lose access in the middle of its own.
pub struct Locked<const N: usize>(Mutex<SecureArray<u8, N>>);

impl<const N: usize> Locked<N> {
    /// Runs `fill` on the locked memory itself, so that no copy exists elsewhere.
    pub fn filled(fill: impl FnOnce(&mut [u8]) -> Result<()>) -> Result<Self> {
        let mut memory =
            SecureArray::empty().map_err(|error| StoreError::LockedMemory(error.to_string()))?;
        memory.unlock_mut(fill)?;
        Ok(Self(Mutex::new(memory)))
    }

    pub fn random() -> Result<Self> {
        Self::filled(crypto::fill_random)
    }

    /// `None` if the length is wrong.
    pub fn copy_of(bytes: &[u8]) -> Result<Option<Self>> {
        if bytes.len() != N {
            return Ok(None);
        }
        Self::filled(|memory| {
            memory.copy_from_slice(bytes);
            Ok(())
        })
        .map(Some)
    }

    pub fn expose<R>(&self, read: impl FnOnce(&[u8]) -> R) -> R {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .unlock(read)
    }
}
