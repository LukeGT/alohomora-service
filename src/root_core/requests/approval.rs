//! Opening what a phone sealed for one request (6.4).

use hpke::{
    aead::AesGcm256, kdf::HkdfSha256, kem::X25519HkdfSha256, single_shot_open, Deserializable, Kem,
    OpModeR, Serializable,
};
use zeroize::Zeroizing;

use super::message::Kind;
use crate::root_core::{
    crypto::label,
    ids::RequestHash,
    keys::{InnerBlob, DECISION, RELEASE},
    locked::Locked,
    Result, StoreError,
};

type PrivateKey = <X25519HkdfSha256 as Kem>::PrivateKey;
type EncappedKey = <X25519HkdfSha256 as Kem>::EncappedKey;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 32;

/// The private half of a request's `answer_key`. It is never stored, and wiped with the request, so
/// that nobody can open a recorded answer later.
pub struct AnswerKey {
    private: Locked<KEY_LEN>,
    public: [u8; KEY_LEN],
}

/// What a phone returned, still to be compared with what it should be.
pub enum Returned {
    InnerBlob(InnerBlob),
    Nonce(Zeroizing<Vec<u8>>),
}

impl AnswerKey {
    /// Any 32 random bytes are an X25519 key.
    pub fn generate() -> Result<Self> {
        Self::new(Locked::random()?)
    }

    fn new(private: Locked<KEY_LEN>) -> Result<Self> {
        let public = X25519HkdfSha256::sk_to_pk(&load(&private)?)
            .to_bytes()
            .into();
        Ok(Self { private, public })
    }

    #[cfg(test)]
    pub fn from_test_bytes(bytes: &[u8]) -> Self {
        Self::new(Locked::copy_of(bytes).unwrap().unwrap()).unwrap()
    }

    pub fn public(&self) -> &[u8; KEY_LEN] {
        &self.public
    }

    /// The error is the same whatever is wrong, and says nothing (6.4).
    pub fn open(&self, request: &RequestHash, kind: Kind, sealed: &[u8]) -> Result<Returned> {
        let refused = || StoreError::Refused;
        let (enc, ciphertext) = sealed.split_at_checked(KEY_LEN).ok_or_else(refused)?;
        let info = [label::APPROVAL.as_bytes(), request.as_bytes()].concat();
        let plaintext = single_shot_open::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
            &OpModeR::Base,
            &load(&self.private)?,
            &EncappedKey::from_bytes(enc).map_err(|_| refused())?,
            &info,
            ciphertext,
            b"",
        );
        let plaintext = Zeroizing::new(plaintext.map_err(|_| refused())?);
        let (first, body) = plaintext.split_first().ok_or_else(refused)?;
        match (kind, *first, body.len()) {
            (Kind::Release, RELEASE, InnerBlob::LEN) => {
                InnerBlob::from_answer(Zeroizing::new(body.to_vec())).map(Returned::InnerBlob)
            }
            (Kind::Decision, DECISION, NONCE_LEN) => {
                Ok(Returned::Nonce(Zeroizing::new(body.to_vec())))
            }
            _ => Err(refused()),
        }
    }
}

fn load(private: &Locked<KEY_LEN>) -> Result<PrivateKey> {
    let key = private.expose(PrivateKey::from_bytes);
    key.map_err(|_| StoreError::Refused)
}
