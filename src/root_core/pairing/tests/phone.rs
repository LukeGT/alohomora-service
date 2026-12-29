//! What a phone does to be paired, by the specification and without the host's code (7.2).

use alohomora_protocol::{
    load, Answer, PairCommit, PairRequest, PairReveal, PairTrial, PairingOffer, Registration,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hkdf::{
    hmac::{Hmac, Mac},
    Hkdf,
};
use prost::Message;
use sha2::{Digest, Sha256};

use super::super::attestation::tests::{Claims, Maker};
use crate::root_core::{
    requests::tests::phone::{check, Shows},
    tests::support::TestPhone,
};

pub struct NewPhone<'a> {
    pub phone: &'a TestPhone,
    pub offer: PairingOffer,
    /// What it says about itself. A test may change it before [`Self::request`].
    pub registration: Registration,
    nonce: [u8; 32],
}

/// What was said, for the code.
pub struct Sent {
    pub request: PairRequest,
    commitment: Vec<u8>,
}

impl<'a> NewPhone<'a> {
    /// It scans the QR code and makes its keys.
    pub fn new(phone: &'a TestPhone, maker: &Maker, link: &str) -> Self {
        let offer = link.split_once("/pair#").unwrap().1;
        let offer: PairingOffer = load(&URL_SAFE_NO_PAD.decode(offer).unwrap()).unwrap();
        let challenge = derive(&offer.pairing_secret, "alohomora pairing attestation");
        let own = &phone.phone;
        let registration = Registration {
            device_name: own.name.clone(),
            model: own.model.clone(),
            firebase_id: phone.firebase_id.as_str().to_owned(),
            transport_chain: maker.chain(own.transport_key.spki(), &Claims::transport(challenge)),
            fingerprint_key_chain: maker
                .chain(own.fingerprint_key.spki(), &Claims::fingerprint(challenge)),
        };
        Self {
            phone,
            offer,
            registration,
            nonce: rand::random(),
        }
    }

    pub fn pair_token(&self) -> [u8; 16] {
        let token = derive(&self.offer.pairing_secret, "alohomora pairing relay token");
        token[..16].try_into().unwrap()
    }

    pub fn request(&self, commit: &PairCommit) -> Sent {
        let registration = self.registration.encode_to_vec();
        let key = derive(&self.offer.pairing_secret, "alohomora pairing proof key");
        let proof = <Hmac<Sha256> as Mac>::new_from_slice(&key)
            .unwrap()
            .chain_update(b"alohomora pair proof")
            .chain_update(&self.offer.host_pin)
            .chain_update(self.phone.phone.transport_key.pin())
            .chain_update(&commit.commitment)
            .chain_update(self.nonce)
            .chain_update(Sha256::digest(&registration));
        Sent {
            request: PairRequest {
                registration,
                phone_nonce: self.nonce.to_vec(),
                proof: proof.finalize().into_bytes().to_vec(),
            },
            commitment: commit.commitment.clone(),
        }
    }

    /// `None` if the host changed its number after it had promised another.
    pub fn code(&self, sent: &Sent, reveal: &PairReveal) -> Option<String> {
        let promised = Sha256::new()
            .chain_update(b"alohomora pair commit")
            .chain_update(&reveal.host_nonce);
        if promised.finalize()[..] != sent.commitment {
            return None;
        }
        let hash = Sha256::new()
            .chain_update(b"alohomora pair code")
            .chain_update(&self.offer.host_pin)
            .chain_update(self.phone.phone.transport_key.pin())
            .chain_update(Sha256::digest(&sent.request.registration))
            .chain_update(&reveal.host_nonce)
            .chain_update(self.nonce)
            .finalize();
        let number = u64::from_be_bytes(hash[..8].try_into().unwrap());
        Some(format!("{:06}", number % 1_000_000))
    }

    /// What the fingerprint is asked for. `host` is the public key that TLS showed.
    pub fn trial(&self, host: &[u8], trial: &PairTrial) -> Shows {
        assert_eq!(Sha256::digest(host)[..], self.offer.host_pin);
        let pending = trial.pending.clone().unwrap();
        check(self.phone, host, pending).unwrap()
    }

    pub fn confirm(&self, host: &[u8], trial: &PairTrial) -> Answer {
        self.trial(host, trial).approve(self.phone)
    }
}

fn derive(secret: &[u8], info: &str) -> [u8; 32] {
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(None, secret)
        .expand(info.as_bytes(), &mut key)
        .unwrap();
    key
}
