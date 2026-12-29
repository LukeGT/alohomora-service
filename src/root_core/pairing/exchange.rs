//! What both sides work out in a pairing (7.1, 7.2). Nothing here has an effect.

use alohomora_protocol::{PairRequest, PairingOffer};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use prost::Message;

use crate::{
    boundary::{PhonePin, RelayName, RelayToken},
    root_core::{
        crypto::{self, label, DerivedKey},
        ids::HostPin,
        locked::Locked,
        Result,
    },
};

/// S: only in the QR code and in memory, and never sent.
pub struct PairingSecret(Locked<32>);

/// The host's half of the two numbers that the code is made of. The phone gets its hash first, so
/// that nobody can choose it to fit (7.3).
pub struct HostNonce([u8; 32]);

/// The six digits that the new phone shows.
#[derive(Clone, PartialEq, Eq)]
pub struct Code(String);

impl PairingSecret {
    pub fn generate() -> Result<Self> {
        Locked::random().map(Self)
    }

    fn derive(&self, info: &str) -> Result<DerivedKey> {
        self.0.expose(|secret| crypto::derive(secret, info))
    }

    /// `pair_token`.
    pub fn relay_token(&self) -> Result<RelayToken> {
        let token = self.derive(label::PAIR_RELAY_TOKEN)?;
        Ok(RelayToken::new(token.expose(|token| {
            token[..16].try_into().expect("a key has 32 bytes")
        })))
    }

    /// `att_challenge`.
    pub fn attestation_challenge(&self) -> Result<[u8; 32]> {
        let challenge = self.derive(label::PAIR_ATTESTATION)?;
        Ok(challenge.expose(|challenge| challenge.try_into().expect("a key has 32 bytes")))
    }

    /// What the QR code holds. **It gives the secret away.**
    pub fn link(&self, link_host: &RelayName, relay: &RelayName, host: &HostPin) -> String {
        let offer = PairingOffer {
            relay: relay.as_str().to_owned(),
            host_pin: host.as_bytes().to_vec(),
            pairing_secret: self.0.expose(<[u8]>::to_vec),
        };
        let offer = URL_SAFE_NO_PAD.encode(offer.encode_to_vec());
        format!("https://{}/pair#{offer}", link_host.as_str())
    }

    /// Whether the phone with this TLS key has seen the QR code, and sent exactly this.
    pub fn proves(
        &self,
        host: &HostPin,
        phone: PhonePin,
        commitment: &[u8; 32],
        request: &PairRequest,
    ) -> Result<bool> {
        let parts = [
            label::PAIR_PROOF.as_bytes(),
            host.as_bytes(),
            &phone.0,
            commitment,
            &request.phone_nonce,
            &crypto::hash(&request.registration),
        ];
        Ok(self
            .derive(label::PAIR_PROOF_KEY)?
            .is_mac(&parts, &request.proof))
    }

    #[cfg(test)]
    pub fn from_test_bytes(bytes: &[u8]) -> Self {
        Self(Locked::copy_of(bytes).unwrap().unwrap())
    }
}

impl HostNonce {
    pub fn generate() -> Result<Self> {
        crypto::random_bytes().map(Self)
    }

    /// What binds the host before it knows the phone's nonce.
    pub fn commitment(&self) -> [u8; 32] {
        crypto::hash(&[label::PAIR_COMMIT.as_bytes(), &self.0].concat())
    }

    /// Only for a phone whose proof holds, and only once.
    pub fn reveal(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    pub fn code(&self, host: &HostPin, phone: PhonePin, request: &PairRequest) -> Code {
        let hash = crypto::hash(
            &[
                label::PAIR_CODE.as_bytes(),
                host.as_bytes(),
                &phone.0,
                &crypto::hash(&request.registration),
                &self.0,
                &request.phone_nonce,
            ]
            .concat(),
        );
        let (first, _) = hash.split_first_chunk().expect("a hash has 32 bytes");
        Code(format!("{:06}", u64::from_be_bytes(*first) % 1_000_000))
    }

    #[cfg(test)]
    pub fn from_test_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl Code {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
