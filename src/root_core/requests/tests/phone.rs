//! What a phone does with a request, by the specification: check it, open it and seal an answer.

use std::io::Read;

use alohomora_protocol::{
    answer, load, pending::Opens, phone_message::Body, Answer, ApprovalRequest, Deny, PairCancel,
    PairRequest, Pending, PhoneHello, PhoneMessage, Received, Shown,
};
use flate2::bufread::DeflateDecoder;
use hpke::{
    aead::AesGcm256, kdf::HkdfSha256, kem::X25519HkdfSha256, single_shot_seal, Deserializable, Kem,
    OpModeS, Serializable,
};
use p256::{
    ecdsa::{signature::Verifier, Signature, VerifyingKey},
    pkcs8::DecodePublicKey,
};
use prost::Message;
use sha2::{Digest, Sha256};

use super::super::message::{request_hash, Kind};
use crate::root_core::{
    ids::{HostPin, RequestHash},
    tests::support::TestPhone,
};

/// A request that a phone has checked.
#[derive(Clone, Debug)]
pub struct Shows {
    pub request: ApprovalRequest,
    pub hash: RequestHash,
    /// Exactly as it came, but for the time that is left.
    pub fixed: Pending,
    pub remaining_ms: u32,
}

/// The checks before anything is shown (6.2). `host` is the pinned key.
pub fn check(phone: &TestPhone, host: &[u8], pending: Pending) -> Result<Shows, &'static str> {
    let mut bytes = Vec::new();
    let mut decoder = DeflateDecoder::new(&pending.compressed_request[..]).take(256 * 1024 + 1);
    let inflated = decoder.read_to_end(&mut bytes).is_ok();
    let whole = decoder.get_ref().total_in() == pending.compressed_request.len() as u64;
    if !inflated || !whole || bytes.len() > 256 * 1024 {
        return Err("compression");
    }
    let host_pin = HostPin::from_bytes(Sha256::digest(host).into());
    let hash = request_hash(&host_pin, &phone.id(), &bytes);
    let opens = match &pending.opens {
        Some(Opens::SealedMaster(sealed) | Opens::Challenge(sealed)) => sealed,
        None => return Err("nothing to open"),
    };
    let text = [
        b"alohomora request signature",
        &hash.as_bytes()[..],
        &Sha256::digest(opens),
    ];
    let signature = Signature::from_slice(&pending.host_signature).map_err(|_| "signature")?;
    VerifyingKey::from_public_key_der(host)
        .unwrap()
        .verify(&text.concat(), &signature)
        .map_err(|_| "signature")?;

    let request: ApprovalRequest = load(&bytes).map_err(|_| "request")?;
    let expected = Kind::of(request.action.as_ref().unwrap());
    let found = match &pending.opens {
        Some(Opens::SealedMaster(_)) if expected != Kind::NewPassword => Kind::Release,
        Some(Opens::SealedMaster(_)) => Kind::NewPassword,
        _ => Kind::Decision,
    };
    if expected != found {
        return Err("kind");
    }
    // One request never alerts twice (9.3).
    if pending.remind {
        return Err("a reminder");
    }
    let remaining_ms = pending.remaining_ms;
    let fixed = Pending {
        remaining_ms: 0,
        ..pending
    };
    Ok(Shows {
        request,
        hash,
        fixed,
        remaining_ms,
    })
}

impl Shows {
    /// What the fingerprint gives: `inner_blob` or the nonce, behind its first byte (4.2).
    pub fn open(&self, phone: &TestPhone) -> Vec<u8> {
        match self.fixed.opens.as_ref().unwrap() {
            Opens::SealedMaster(sealed) => {
                let opened = phone.open_any(sealed);
                assert_eq!((opened.len(), opened[0]), (61, 1));
                opened
            }
            Opens::Challenge(sealed) => {
                let opened = phone.open_any(sealed);
                assert_eq!((opened.len(), opened[0]), (65, 2));
                assert_eq!(opened[33..], self.hash.as_bytes()[..]);
                opened[..33].to_vec()
            }
        }
    }

    /// Seals this plaintext to the request, whatever it is.
    pub fn seal(&self, plaintext: &[u8]) -> Answer {
        let key = &self.request.answer_key;
        let info = [b"alohomora approval", &self.hash.as_bytes()[..]].concat();
        let (enc, sealed) = single_shot_seal::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
            &OpModeS::Base,
            &<X25519HkdfSha256 as Kem>::PublicKey::from_bytes(key).unwrap(),
            &info,
            plaintext,
            b"",
        )
        .unwrap();
        self.answer(answer::Answer::SealedApproval(
            [&enc.to_bytes()[..], &sealed].concat(),
        ))
    }

    pub fn approve(&self, phone: &TestPhone) -> Answer {
        self.seal(&self.open(phone))
    }

    /// With a backup password that the user chose, exactly as it was typed.
    pub fn approve_with(&self, phone: &TestPhone, password: &str) -> Answer {
        let mut plaintext = self.open(phone);
        plaintext[0] = 3;
        plaintext.extend(u16::try_from(password.len()).unwrap().to_be_bytes());
        plaintext.extend(password.as_bytes());
        plaintext.resize(319, 0);
        self.seal(&plaintext)
    }

    pub fn deny(&self) -> Answer {
        self.answer(answer::Answer::Deny(Deny {}))
    }

    fn answer(&self, answer: answer::Answer) -> Answer {
        Answer {
            request_hash: self.hash.as_bytes().to_vec(),
            answer: Some(answer),
        }
    }

    pub fn received(&self, shown: Shown) -> Received {
        Received {
            request_hash: self.hash.as_bytes().to_vec(),
            shown: shown.into(),
        }
    }
}

macro_rules! into_message {
    ($($type:ident),+) => {
        $(impl From<$type> for Said {
            fn from(message: $type) -> Self {
                Self(PhoneMessage { body: Some(Body::$type(message)) }.encode_to_vec())
            }
        })+
    };
}

/// A `PhoneMessage`, serialised.
pub struct Said(pub Vec<u8>);

into_message!(Answer, Received, PhoneHello, PairRequest, PairCancel);
