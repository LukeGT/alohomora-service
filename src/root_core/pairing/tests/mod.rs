mod hostile;
pub mod phone;

use std::time::Duration;

use serde::Deserialize;

use super::{
    attestation::tests::Maker,
    exchange::{HostNonce, PairingSecret},
    Settings,
};
use crate::{
    boundary::{PhonePin, RelayName},
    root_core::{ids::HostPin, tests::support::array},
};
use alohomora_protocol::PairRequest;

fn name(name: &str) -> RelayName {
    name.to_owned().try_into().unwrap()
}

/// `maker` is whose hardware counts as genuine.
pub fn settings(relay: &str, maker: &Maker, window: Duration) -> Settings {
    Settings {
        relay: name(relay),
        link_host: name("link.example.com"),
        app: maker.app(),
        window,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Vectors {
    #[serde(rename = "offer")]
    _offer: String,
    link: String,
    relay: String,
    host_pin: String,
    pairing_secret: String,
    /// It never leaves the key derivation. The proof shows that it is right.
    #[serde(rename = "proofKey")]
    _proof_key: String,
    attestation_challenge: String,
    pair_token: String,
    phone_pin: String,
    host_nonce: String,
    commitment: String,
    registration: String,
    phone_nonce: String,
    proof: String,
    code: String,
}

#[test]
fn the_exchange_is_that_of_the_shared_vectors() {
    let vectors = include_str!("../../../../protocol/vectors/pairing.json");
    let vectors: Vectors = serde_json::from_str(vectors).unwrap();
    let hex = |text: &str| hex::decode(text).unwrap();
    let secret = PairingSecret::from_test_bytes(&hex(&vectors.pairing_secret));
    let host = HostPin::from_bytes(array(&vectors.host_pin));
    let phone = PhonePin(array(&vectors.phone_pin));

    let link = secret.link(&name("link.example.com"), &name(&vectors.relay), &host);
    assert_eq!(link, vectors.link);
    assert_eq!(
        secret.relay_token().unwrap().as_bytes()[..],
        hex(&vectors.pair_token)
    );
    assert_eq!(
        secret.attestation_challenge().unwrap()[..],
        hex(&vectors.attestation_challenge)
    );
    let nonce = HostNonce::from_test_bytes(array(&vectors.host_nonce));
    let commitment = nonce.commitment();
    assert_eq!(commitment[..], hex(&vectors.commitment));
    let request = PairRequest {
        registration: hex(&vectors.registration),
        phone_nonce: hex(&vectors.phone_nonce),
        proof: hex(&vectors.proof),
    };
    let proves = |phone, commitment, request: &PairRequest| {
        secret.proves(&host, phone, commitment, request).unwrap()
    };
    assert!(proves(phone, &commitment, &request));
    assert_eq!(nonce.code(&host, phone, &request).as_str(), vectors.code);

    // It holds for exactly this.
    assert!(!proves(PhonePin([1; 32]), &commitment, &request));
    assert!(!proves(phone, &[1; 32], &request));
    let changes: [fn(&mut PairRequest); 4] = [
        |request| request.registration[10] ^= 1,
        |request| request.phone_nonce[0] ^= 1,
        |request| request.proof[31] ^= 1,
        |request| request.proof.truncate(16),
    ];
    for change in changes {
        let mut changed = request.clone();
        change(&mut changed);
        assert!(!proves(phone, &commitment, &changed));
    }
}
