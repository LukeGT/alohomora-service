//! AES-256-GCM, HKDF-SHA256 and SHA-256 as the specification uses them (4), and every label.

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Key, Nonce, Tag,
};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{Result, StoreError};

pub const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// What encryption adds: `nonce || ciphertext || tag`.
pub const OVERHEAD: usize = NONCE_LEN + TAG_LEN;

/// Every text that separates one use of a key from another. Each is used in one place only.
pub mod label {
    pub const HOST_KEY: &str = "alohomora host key";
    pub const HOST_KEY_RECORD: &str = "alohomora host key record";
    pub const MASTER_WRAP_KEY: &str = "alohomora master wrap key";
    pub const MASTER_WRAP: &str = "alohomora master wrap";
    pub const MASTER_CHECK_KEY: &str = "alohomora master check key";
    pub const MASTER_CHECK: &str = "alohomora master check";
    pub const EMERGENCY_KEY: &str = "alohomora emergency key";
    pub const EMERGENCY_RECORD: &str = "alohomora emergency record";
    pub const SECRET_KEY: &str = "alohomora secret key";
    pub const SECRET: &str = "alohomora secret";
    pub const METADATA_KEY: &str = "alohomora metadata key";
    pub const ITEM: &str = "alohomora item";
    pub const COLLECTION: &str = "alohomora collection";
    pub const DEVICE_RECORD_KEY: &str = "alohomora device record key";
    pub const DEVICE_RECORD: &str = "alohomora device record";
}

/// A key made for one purpose, wiped when dropped.
pub struct DerivedKey(Zeroizing<[u8; KEY_LEN]>);

/// `HKDF("", ikm, info)`.
pub fn derive(ikm: &[u8], info: &str) -> DerivedKey {
    let mut key = Zeroizing::new([0; KEY_LEN]);
    Hkdf::<Sha256>::new(None, ikm)
        .expand(info.as_bytes(), key.as_mut_slice())
        .expect("32 bytes are a valid output length for HKDF-SHA256");
    DerivedKey(key)
}

pub fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub fn fill_random(bytes: &mut [u8]) -> Result<()> {
    OsRng.try_fill_bytes(bytes).map_err(|_| StoreError::Random)
}

/// Random bytes that are not secret, such as an id, a salt or a nonce.
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    fill_random(&mut bytes)?;
    Ok(bytes)
}

impl DerivedKey {
    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(self.0.as_slice()))
    }

    /// `AEAD(key, plaintext, aad)`, where `aad` is the parts one after the other.
    pub fn seal(&self, plaintext: &[u8], aad: &[&[u8]]) -> Result<Vec<u8>> {
        self.seal_with_nonce(random_bytes()?, plaintext, aad)
    }

    /// Only for [`Self::seal`]: a nonce must never be used twice.
    fn seal_with_nonce(
        &self,
        nonce: [u8; NONCE_LEN],
        plaintext: &[u8],
        aad: &[&[u8]],
    ) -> Result<Vec<u8>> {
        // At its full size from the start: growing would leave a copy of the plaintext behind.
        let mut record = Vec::with_capacity(plaintext.len() + OVERHEAD);
        record.extend_from_slice(&nonce);
        record.extend_from_slice(plaintext);
        let sealed = self.cipher().encrypt_in_place_detached(
            Nonce::from_slice(&nonce),
            &aad.concat(),
            &mut record[NONCE_LEN..],
        );
        let Ok(tag) = sealed else {
            // Nothing that is still readable may be returned or dropped unwiped.
            drop(Zeroizing::new(record));
            return Err(StoreError::Encrypt);
        };
        record.extend_from_slice(&tag);
        Ok(record)
    }

    /// `None` if anything at all is wrong with the record, the key or the associated data.
    pub fn open(&self, record: &[u8], aad: &[&[u8]]) -> Option<Zeroizing<Vec<u8>>> {
        let (nonce, rest) = record.split_at_checked(NONCE_LEN)?;
        let (ciphertext, tag) = rest.split_at_checked(rest.len().checked_sub(TAG_LEN)?)?;
        let mut plaintext = Zeroizing::new(ciphertext.to_vec());
        self.cipher()
            .decrypt_in_place_detached(
                Nonce::from_slice(nonce),
                &aad.concat(),
                &mut plaintext,
                Tag::from_slice(tag),
            )
            .ok()?;
        Some(plaintext)
    }
}
