//! The key hierarchy (5).
//!
//! The local key L binds the store to this machine. The master key M encrypts the secrets, and is
//! stored only inside two layers, once per device: the inner one under L, the outer one under the
//! phone's hardware key ([`SealedMaster`]) or the backup password ([`EmergencyRecord`]).
//!
//! **What is inside the outer layer, [`InnerBlob`], must never be stored**: with L, it is M.

mod emergency;
mod host_key;
mod phone_keys;

use zeroize::Zeroizing;

use super::{
    crypto::{self, label, DerivedKey, KEY_LEN, OVERHEAD},
    ids::{DeviceId, HostPin},
    locked::Locked,
    Result, StoreError,
};
pub use emergency::{Argon2Cost, EmergencyRecord, Passphrase};
pub use host_key::HostKey;
pub use phone_keys::{
    Challenge, FingerprintKey, Nonce, SealedMaster, TransportKey, DECISION, NEW_PASSWORD, RELEASE,
};

/// L. Protects everything that has to be readable while secrets are locked.
pub struct LocalKey(Locked<KEY_LEN>);

impl LocalKey {
    pub(super) fn generate() -> Result<Self> {
        Locked::random().map(Self)
    }

    /// Runs `fill` on the locked memory itself.
    pub(super) fn filled(fill: impl FnOnce(&mut [u8]) -> Result<()>) -> Result<Self> {
        Locked::filled(fill).map(Self)
    }

    /// For another store that is opened with the same key.
    pub(super) fn copy(&self) -> Result<Self> {
        self.expose(|key| {
            Self::filled(|memory| {
                memory.copy_from_slice(key);
                Ok(())
            })
        })
    }

    /// The key as the credential store gave it back.
    pub fn from_unsealed(bytes: Zeroizing<Vec<u8>>) -> Result<Self> {
        Locked::copy_of(&bytes)?
            .map(Self)
            .ok_or(StoreError::Damaged("the local key"))
    }

    /// For a [`LocalKeySealer`], and nothing else.
    pub fn expose<R>(&self, read: impl FnOnce(&[u8]) -> R) -> R {
        self.0.expose(read)
    }

    pub(super) fn derive(&self, info: &str) -> Result<DerivedKey> {
        self.expose(|key| crypto::derive(key, info))
    }
}

/// Seals L to this machine, for example with `systemd-creds` and a TPM (5.1).
pub trait LocalKeySealer {
    /// The result is stored next to the store's folder.
    fn seal(&self, local_key: &LocalKey) -> Result<Vec<u8>>;
    fn unseal(&self, sealed: &[u8]) -> Result<LocalKey>;
}

/// M. A holder of this type has opened a device's record or made the key, but the key may be from
/// before a rotation: the store checks that for itself, every time ([`Self::opens_check`]).
///
/// Dropping it wipes it.
pub struct MasterKey(Locked<KEY_LEN>);

impl MasterKey {
    pub(super) fn generate() -> Result<Self> {
        Locked::random().map(Self)
    }

    pub(super) fn derive(&self, info: &str) -> Result<DerivedKey> {
        self.0.expose(|key| crypto::derive(key, info))
    }

    /// `master_check`: a value that only this master key opens (5.3).
    pub(super) fn make_check(&self, host: &HostPin) -> Result<Vec<u8>> {
        self.derive(label::MASTER_CHECK_KEY)?
            .seal(b"", &check_aad(host))
    }

    pub(super) fn opens_check(&self, check: &[u8], host: &HostPin) -> Result<bool> {
        let opened = self
            .derive(label::MASTER_CHECK_KEY)?
            .open(check, &check_aad(host));
        Ok(opened.is_some_and(|plaintext| plaintext.is_empty()))
    }

    #[cfg(test)]
    pub(crate) fn expose<R>(&self, read: impl FnOnce(&[u8]) -> R) -> R {
        self.0.expose(read)
    }

    #[cfg(test)]
    pub(super) fn from_test_bytes(bytes: &[u8]) -> Self {
        Self(Locked::copy_of(bytes).unwrap().unwrap())
    }
}

fn check_aad(host: &HostPin) -> [&[u8]; 2] {
    [label::MASTER_CHECK.as_bytes(), host.as_bytes()]
}

/// `inner_blob`: M under L. **With L this is M, so it must never be stored** (5.3).
///
/// It has no `Clone`, `Debug` or serialisation. Its bytes leave this module only inside the
/// output of the RSA step or of the emergency record's encryption.
pub struct InnerBlob(Locked<{ Self::LEN }>);

impl InnerBlob {
    pub const LEN: usize = KEY_LEN + OVERHEAD;

    /// What a phone returned for a release, without the first byte.
    pub fn from_answer(bytes: Zeroizing<Vec<u8>>) -> Result<Self> {
        Locked::copy_of(&bytes)?
            .map(Self)
            .ok_or(StoreError::Refused)
    }

    pub(super) fn wrap(
        master: &MasterKey,
        local_key: &LocalKey,
        host: &HostPin,
        device: &DeviceId,
    ) -> Result<Self> {
        let wrap_key = local_key.derive(label::MASTER_WRAP_KEY)?;
        Locked::filled(|blob| {
            master
                .0
                .expose(|key| wrap_key.seal_into(key, &wrap_aad(host, device), blob))
        })
        .map(Self)
    }

    /// Opens it for one device. The caller has to compare the key with the check value next.
    pub(super) fn unwrap(
        &self,
        local_key: &LocalKey,
        host: &HostPin,
        device: &DeviceId,
    ) -> Result<MasterKey> {
        let wrap_key = local_key.derive(label::MASTER_WRAP_KEY)?;
        Locked::filled(|key| {
            self.expose(|blob| wrap_key.open_into(blob, &wrap_aad(host, device), key))
                .ok_or(StoreError::Refused)
        })
        .map(MasterKey)
    }

    fn expose<R>(&self, read: impl FnOnce(&[u8]) -> R) -> R {
        self.0.expose(read)
    }

    #[cfg(test)]
    pub fn expose_to_test<R>(&self, read: impl FnOnce(&[u8]) -> R) -> R {
        self.expose(read)
    }
}

fn wrap_aad<'a>(host: &'a HostPin, device: &'a DeviceId) -> [&'a [u8]; 3] {
    [
        label::MASTER_WRAP.as_bytes(),
        host.as_bytes(),
        device.as_bytes(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    // Copying, printing or serialising any of these must not compile.
    macro_rules! assert_opaque {
        ($($secret:ty),+) => {
            $(static_assertions::assert_not_impl_any!(
                $secret: Clone, std::fmt::Debug, std::fmt::Display, serde::Serialize
            );)+
        };
    }
    assert_opaque!(
        LocalKey, MasterKey, InnerBlob, HostKey, Passphrase, DerivedKey, Nonce, Challenge
    );
    // The way back from bytes to a sealed record is closed outside the store.
    static_assertions::assert_not_impl_any!(SealedMaster: serde::Serialize, serde::de::DeserializeOwned, From<Vec<u8>>);
}
