use p256::{
    ecdsa::{signature::Signer, Signature, SigningKey},
    pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey},
    SecretKey,
};
use rand::{rngs::OsRng, RngCore};
use zeroize::Zeroizing;

use crate::boundary::{RelayName, SignatureBytes, TranscriptHash};

use super::{
    super::{
        crypto::{self, label},
        ids::RequestHash,
    },
    HostPin, LocalKey, Result, StoreError,
};

/// The host's P-256 key, which is its identity.
///
/// **It signs three texts and no others**, each in a function of its own that builds the whole text.
/// They start differently, so a signature for one is never valid as another:
///
/// | Function | The text starts with | Who may ask |
/// | --- | --- | --- |
/// | [`Self::sign_tls`] | 64 spaces | The network process |
/// | [`Self::sign_relay_proof`] | `alohomora relay host` | The network process |
/// | [`Self::sign_request`] | `alohomora request signature` | The core alone |
pub struct HostKey {
    key: SecretKey,
    pin: HostPin,
}

impl HostKey {
    pub(crate) fn generate() -> Result<Self> {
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

    /// The server's signature in a TLS 1.3 handshake (5.7). Whoever may ask without limit can pose
    /// as the host to phones for as long as it may: read requests, and forge denials and statuses.
    /// It cannot change a request or make one, because those need [`Self::sign_request`].
    pub fn sign_tls(&self, hash: &TranscriptHash) -> Result<SignatureBytes> {
        self.sign(&hash.server_text())
    }

    /// The proof to the relay of this name, for the nonce that it sent (9.2).
    pub fn sign_relay_proof(&self, relay: &RelayName, nonce: &[u8; 32]) -> Result<SignatureBytes> {
        self.sign(
            &[
                label::RELAY_HOST.as_bytes(),
                &crypto::hash(relay.as_str().as_bytes()),
                nonce,
                &self.public_key()?,
            ]
            .concat(),
        )
    }

    /// `host_signature` of a request that the core made (6.2). `opens` is its `sealed_master` or
    /// challenge.
    ///
    /// Nothing that the network process says may lead here.
    pub fn sign_request(&self, request: &RequestHash, opens: &[u8]) -> Result<SignatureBytes> {
        self.sign(
            &[
                label::REQUEST_SIGNATURE.as_bytes(),
                request.as_bytes(),
                &crypto::hash(opens),
            ]
            .concat(),
        )
    }

    /// Private, and it has to stay so.
    fn sign(&self, text: &[u8]) -> Result<SignatureBytes> {
        let signature: Signature = SigningKey::from(&self.key)
            .try_sign(text)
            .map_err(|_| StoreError::Sign)?;
        Ok(signature.to_bytes().into())
    }

    #[cfg(test)]
    pub(in super::super) fn from_test_pkcs8(pkcs8: &[u8]) -> Self {
        Self::new(SecretKey::from_pkcs8_der(pkcs8).unwrap()).unwrap()
    }

    #[cfg(test)]
    pub(crate) fn secret_bytes(&self) -> Vec<u8> {
        self.key.to_bytes().to_vec()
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

impl AsRef<HostKey> for HostKey {
    fn as_ref(&self) -> &HostKey {
        self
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
