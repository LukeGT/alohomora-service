use rand::rngs::OsRng;
use rsa::{
    pkcs8::{DecodePublicKey, EncodePublicKey},
    traits::PublicKeyParts,
    BigUint, Oaep, RsaPublicKey,
};
use sha1::Sha1;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use super::{
    super::{
        crypto,
        ids::{DeviceId, RequestHash},
        locked::Locked,
        Result, StoreError,
    },
    InnerBlob,
};

/// The first byte of what the phone opens and returns: the master key's layer, or a challenge (4.2).
pub const RELEASE: u8 = 0x01;
/// Only in an answer, before the master key and a new backup password (6.4).
pub const NEW_PASSWORD: u8 = 0x03;
pub const DECISION: u8 = 0x02;

const NONCE_LEN: usize = 32;

/// U, the phone's RSA key that needs a fingerprint for every use. The host only encrypts to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FingerprintKey {
    key: RsaPublicKey,
    spki: Vec<u8>,
}

impl FingerprintKey {
    /// Accepts DER SubjectPublicKeyInfo of 2048 or 3072 bits with the exponent 65537.
    pub fn from_spki(spki: &[u8]) -> Result<Self> {
        let unsuitable = || StoreError::UnsuitableKey("fingerprint key");
        let key = RsaPublicKey::from_public_key_der(spki).map_err(|_| unsuitable())?;
        // One key must have one encoding, because the device id is a hash of it.
        let encoded = key.to_public_key_der().map_err(|_| unsuitable())?;
        let accepted = matches!(key.n().bits(), 2048 | 3072)
            && *key.e() == BigUint::from(65537_u32)
            && encoded.as_bytes() == spki;
        accepted
            .then(|| Self {
                key,
                spki: spki.to_vec(),
            })
            .ok_or_else(unsuitable)
    }

    pub fn spki(&self) -> &[u8] {
        &self.spki
    }

    /// `H(SPKI(U))`. It is derived, so a phone cannot choose it.
    pub fn device_id(&self) -> DeviceId {
        DeviceId::from_bytes(crypto::hash(&self.spki))
    }

    /// RSA-OAEP with SHA-256, MGF1 with SHA-1 and an empty label (4.1). There is no other setting
    /// and no fallback.
    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.key
            .encrypt(
                &mut OsRng,
                Oaep::new_with_mgf_hash::<Sha256, Sha1>(),
                plaintext,
            )
            .map_err(|_| StoreError::Encrypt)
    }
}

/// The secret half of a challenge. Whoever returns it has opened the challenge with a fingerprint, so
/// it must not be stored or logged (4.2).
pub struct Nonce(Locked<NONCE_LEN>);

impl Nonce {
    /// In constant time.
    pub fn is(&self, returned: &[u8]) -> bool {
        self.0.expose(|nonce| nonce.ct_eq(returned).into())
    }
}

/// `challenge = RSA-OAEP(U, 0x02 || nonce || request_hash)`, for one request and one phone (4.2).
pub struct Challenge {
    pub sealed: Vec<u8>,
    pub nonce: Nonce,
}

impl Challenge {
    pub fn new(key: &FingerprintKey, request: &RequestHash) -> Result<Self> {
        let nonce = Nonce(Locked::random()?);
        let plaintext = Locked::<{ 1 + NONCE_LEN + 32 }>::filled(|plaintext| {
            plaintext[0] = DECISION;
            let (into_nonce, into_hash) = plaintext[1..].split_at_mut(NONCE_LEN);
            nonce.0.expose(|nonce| into_nonce.copy_from_slice(nonce));
            into_hash.copy_from_slice(request.as_bytes());
            Ok(())
        })?;
        let sealed = plaintext.expose(|plaintext| key.encrypt(plaintext))?;
        Ok(Self { sealed, nonce })
    }
}

/// T, the phone's P-256 key for TLS. It cannot approve anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportKey(Vec<u8>);

impl TransportKey {
    /// Accepts DER SubjectPublicKeyInfo of an uncompressed P-256 point.
    pub fn from_spki(spki: &[u8]) -> Result<Self> {
        let unsuitable = || StoreError::UnsuitableKey("transport key");
        let key = p256::PublicKey::from_public_key_der(spki).map_err(|_| unsuitable())?;
        let encoded = key.to_public_key_der().map_err(|_| unsuitable())?;
        (encoded.as_bytes() == spki)
            .then(|| Self(spki.to_vec()))
            .ok_or_else(unsuitable)
    }

    pub fn spki(&self) -> &[u8] {
        &self.0
    }

    /// `H(SPKI(T))`, which the TLS connection is compared with.
    pub fn pin(&self) -> [u8; 32] {
        crypto::hash(&self.0)
    }
}

/// `sealed_master = RSA-OAEP(U, 0x01 || inner_blob)`: all that the host stores for a phone (5.3).
///
/// Only the RSA step makes one, and the store accepts nothing else. That is what keeps the inner
/// layer off the disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedMaster(Vec<u8>);

impl SealedMaster {
    pub(in super::super) fn seal(key: &FingerprintKey, inner: &InnerBlob) -> Result<Self> {
        let plaintext = Locked::<{ 1 + InnerBlob::LEN }>::filled(|plaintext| {
            plaintext[0] = RELEASE;
            inner.expose(|blob| plaintext[1..].copy_from_slice(blob));
            Ok(())
        })?;
        plaintext
            .expose(|plaintext| key.encrypt(plaintext))
            .map(Self)
    }

    /// Only for a device record that was read back. `None` if it cannot be the output of `key`.
    pub(in super::super) fn from_record(bytes: Vec<u8>, key: &FingerprintKey) -> Option<Self> {
        (bytes.len() == key.key.size()).then_some(Self(bytes))
    }

    /// What is sent to the phone with a request that needs the master key.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
