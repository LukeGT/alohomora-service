//! AES-256-GCM, HKDF-SHA256 and SHA-256 as the specification uses them (4), and every label.

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Key, Nonce, Tag,
};
use hkdf::{
    hmac::{Hmac, Mac},
    Hkdf,
};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{locked::Locked, Result, StoreError};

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
    pub const MASTER_CHECK_RECORD_KEY: &str = "alohomora master check record key";
    pub const MASTER_CHECK_RECORD: &str = "alohomora master check record";
    pub const EMERGENCY_KEY: &str = "alohomora emergency key";
    pub const EMERGENCY_RECORD: &str = "alohomora emergency record";
    pub const SECRET_KEY: &str = "alohomora secret key";
    pub const SECRET: &str = "alohomora secret";
    pub const METADATA_KEY: &str = "alohomora metadata key";
    pub const ITEM: &str = "alohomora item";
    pub const COLLECTION: &str = "alohomora collection";
    pub const PUSH_ADDRESS: &str = "alohomora push address";
    pub const DEVICE_RECORD_KEY: &str = "alohomora device record key";
    pub const DEVICE_RECORD: &str = "alohomora device record";
    pub const BACKUP_KEY: &str = "alohomora backup key";
    pub const BACKUP: &str = "alohomora backup";
    pub const RELAY_HOST: &str = "alohomora relay host";
    pub const REQUEST: &str = "alohomora request";
    pub const REQUEST_ID_KEY: &str = "alohomora request id key";
    pub const APPROVAL: &str = "alohomora approval";
    pub const REQUEST_SIGNATURE: &str = "alohomora request signature";
    pub const PAIR_PROOF_KEY: &str = "alohomora pairing proof key";
    pub const PAIR_ATTESTATION: &str = "alohomora pairing attestation";
    pub const PAIR_RELAY_TOKEN: &str = "alohomora pairing relay token";
    pub const PAIR_COMMIT: &str = "alohomora pair commit";
    pub const PAIR_PROOF: &str = "alohomora pair proof";
    pub const PAIR_CODE: &str = "alohomora pair code";
}

/// A key made for one purpose, in locked memory and wiped when dropped.
pub struct DerivedKey(Locked<KEY_LEN>);

/// `HKDF("", ikm, info)`.
///
/// The `hkdf` and `hmac` crates cannot wipe their state, so a value from which `ikm`'s derived keys
/// follow stays on the stack until something overwrites it. See [`super::process`].
pub fn derive(ikm: &[u8], info: &str) -> Result<DerivedKey> {
    Locked::filled(|key| {
        Hkdf::<Sha256>::new(None, ikm)
            .expand(info.as_bytes(), key)
            .expect("32 bytes are a valid output length for HKDF-SHA256");
        Ok(())
    })
    .map(DerivedKey)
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
        self.0
            .expose(|key| Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key)))
    }

    /// For a derived value that is no key, such as a token.
    pub fn expose<R>(&self, read: impl FnOnce(&[u8]) -> R) -> R {
        self.0.expose(read)
    }

    /// HMAC-SHA256 of the parts, one after the other. All but one need a fixed length, or two different
    /// lists could give the same.
    pub fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        self.hmac(parts).finalize().into_bytes().into()
    }

    /// Whether `mac` is that of the parts. In constant time.
    pub fn is_mac(&self, parts: &[&[u8]], mac: &[u8]) -> bool {
        self.hmac(parts).verify_slice(mac).is_ok()
    }

    fn hmac(&self, parts: &[&[u8]]) -> Hmac<Sha256> {
        let state = self.0.expose(|key| {
            <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes keys of any length")
        });
        parts
            .iter()
            .fold(state, |state, part| state.chain_update(part))
    }

    /// `AEAD(key, plaintext, aad)`, where `aad` is the parts one after the other.
    pub fn seal(&self, plaintext: &[u8], aad: &[&[u8]]) -> Result<Vec<u8>> {
        let mut record = Zeroizing::new(vec![0; plaintext.len() + OVERHEAD]);
        self.seal_into(plaintext, aad, &mut record)?;
        Ok(std::mem::take(&mut *record))
    }

    /// The same, into memory of the right size that the caller chose.
    pub fn seal_into(&self, plaintext: &[u8], aad: &[&[u8]], record: &mut [u8]) -> Result<()> {
        let (nonce, rest) = record
            .split_at_mut_checked(NONCE_LEN)
            .ok_or(StoreError::Encrypt)?;
        let (text, tag) = rest
            .split_at_mut_checked(plaintext.len())
            .ok_or(StoreError::Encrypt)?;
        if tag.len() != TAG_LEN {
            return Err(StoreError::Encrypt);
        }
        // A nonce must never be used twice, so nobody else chooses it.
        fill_random(nonce)?;
        text.copy_from_slice(plaintext);
        let sealed = self
            .cipher()
            .encrypt_in_place_detached(Nonce::from_slice(nonce), &aad.concat(), text)
            .map_err(|_| StoreError::Encrypt)?;
        tag.copy_from_slice(&sealed);
        Ok(())
    }

    /// `None` if anything at all is wrong with the record, the key or the associated data.
    pub fn open(&self, record: &[u8], aad: &[&[u8]]) -> Option<Zeroizing<Vec<u8>>> {
        let mut plaintext = Zeroizing::new(vec![0; record.len().checked_sub(OVERHEAD)?]);
        self.open_into(record, aad, &mut plaintext)?;
        Some(plaintext)
    }

    /// The same, into memory that the caller chose. Also `None` if the length does not fit.
    pub fn open_into(&self, record: &[u8], aad: &[&[u8]], plaintext: &mut [u8]) -> Option<()> {
        let (nonce, rest) = record.split_at_checked(NONCE_LEN)?;
        let (ciphertext, tag) = rest.split_at_checked(plaintext.len())?;
        if tag.len() != TAG_LEN {
            return None;
        }
        plaintext.copy_from_slice(ciphertext);
        self.cipher()
            .decrypt_in_place_detached(
                Nonce::from_slice(nonce),
                &aad.concat(),
                plaintext,
                Tag::from_slice(tag),
            )
            .ok()
    }
}
