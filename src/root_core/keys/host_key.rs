use p256::{
    pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey},
    SecretKey,
};
use rand::{rngs::OsRng, RngCore};
use zeroize::Zeroizing;

use super::{
    super::crypto::{self, label},
    HostPin, LocalKey, Result, StoreError,
};

/// The host's P-256 key, which is its identity.
///
/// It cannot sign yet. The core may only ever sign the texts that 5.7 and 6.2 allow, so signing
/// belongs in functions here that build or check those texts, and never in a general one.
pub struct HostKey {
    key: SecretKey,
    pin: HostPin,
}

impl HostKey {
    pub(in super::super) fn generate() -> Result<Self> {
        // `SecretKey::random` would panic if there were no random bytes.
        OsRng
            .try_fill_bytes(&mut [0; 1])
            .map_err(|_| StoreError::Random)?;
        Self::new(SecretKey::random(&mut OsRng))
    }

    fn new(key: SecretKey) -> Result<Self> {
        let pin = HostPin::from_bytes(crypto::hash(&public_key(&key)?));
        Ok(Self { key, pin })
    }

    pub fn pin(&self) -> &HostPin {
        &self.pin
    }

    /// DER SubjectPublicKeyInfo.
    pub fn public_key(&self) -> Result<Vec<u8>> {
        public_key(&self.key)
    }

    pub(in super::super) fn to_record(&self, local_key: &LocalKey) -> Result<Vec<u8>> {
        let pkcs8 = self.key.to_pkcs8_der().map_err(|_| damaged())?;
        local_key
            .derive(label::HOST_KEY)?
            .seal(pkcs8.as_bytes(), &AAD)
    }

    pub(in super::super) fn from_record(record: &[u8], local_key: &LocalKey) -> Result<Self> {
        let pkcs8: Zeroizing<Vec<u8>> = local_key
            .derive(label::HOST_KEY)?
            .open(record, &AAD)
            .ok_or_else(damaged)?;
        Self::new(SecretKey::from_pkcs8_der(&pkcs8).map_err(|_| damaged())?)
    }
}

const AAD: [&[u8]; 1] = [label::HOST_KEY_RECORD.as_bytes()];

fn damaged() -> StoreError {
    StoreError::Damaged("the host key")
}

fn public_key(key: &SecretKey) -> Result<Vec<u8>> {
    key.public_key()
        .to_public_key_der()
        .map(|der| der.into_vec())
        .map_err(|_| damaged())
}
