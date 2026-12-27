//! No key material reaches the network process (5.7).

use std::time::Duration;

use rustix::process::geteuid;
use tokio::{io::AsyncReadExt, net::UnixStream};

use super::{
    never_stored::{contains, forms},
    support::*,
};
use crate::{
    boundary::{
        write_frame, Admission, AdmittedPhone, CallId, ConnectionId, FromNetwork, PhonePin, PushId,
        RelayToken, TranscriptHash, Urgency, WakeId, WakeOutcome,
    },
    root_core::{
        ids::RequestHash,
        network_link::{allowance::Allowance, serve_one, Event, Link, NetworkUser, Phones},
        store::Device,
    },
};

/// Does what the core's requests will do: uses every message to the network process, with a real
/// store and with the secrets of one request and one pairing at hand.
struct Requests {
    sample: Sample,
    secrets: RequestSecrets,
}

struct RequestSecrets {
    answer_private_key: [u8; 32],
    nonce: [u8; 32],
    pairing_secret: [u8; 32],
}

impl Requests {
    fn pending(&self) -> Vec<u8> {
        let store = &self.sample.store;
        let Device::Phone { sealed_master, .. } = store.device(&PHONE.id()).unwrap() else {
            panic!("not a phone");
        };
        let opens = sealed_master.as_bytes();
        let hash = RequestHash::from_bytes([1; 32]);
        let signature = store.host_key().sign_request(&hash, opens).unwrap();
        [b"a compressed request", opens, &signature].concat()
    }
}

impl Phones for Requests {
    async fn handle(&self, link: &Link, event: Event) {
        let phone = &PHONE.phone;
        match event {
            Event::LinkUp => {
                let admitted = AdmittedPhone {
                    pin: PhonePin(phone.transport_key.pin()),
                    relay_token: RelayToken::new(phone.relay_token),
                };
                let admission = Admission::new(vec![admitted], Some(RelayToken::new([8; 16])));
                link.listen(admission.unwrap()).await.unwrap();
                let push_id = PushId::new(phone.push_id);
                let firebase_id = phone.firebase_id.clone().try_into().unwrap();
                link.wake(WakeId(1), push_id, firebase_id, 3600, Urgency::High)
                    .await
                    .unwrap();
            }
            Event::PhoneConnected(connection) => {
                // An approval is being used while this goes on.
                let _master = PHONE.unlock(&self.sample.store).unwrap();
                let message = self.pending().try_into().unwrap();
                link.send(connection.id, message).await.unwrap();
            }
            Event::PhoneMessage(connection, _) => link.close_phone(connection.id).await.unwrap(),
            Event::WakeResult(..) => link.disconnect().await.unwrap(),
            Event::PhoneGone(_) | Event::WakeUnanswered(_) | Event::LinkDown => {}
        }
    }
}

#[tokio::test]
async fn no_key_material_is_ever_sent() {
    let requests = Requests {
        sample: Sample::new(),
        secrets: RequestSecrets {
            answer_private_key: rand::random(),
            nonce: rand::random(),
            pairing_secret: rand::random(),
        },
    };
    let store = &requests.sample.store;
    let keys = host_keys_of(&requests.sample.disk);
    let secrets = [
        keys.local_key.expose(<[u8]>::to_vec),
        keys.host_key.secret_bytes(),
        PHONE.unlock(store).unwrap().expose(<[u8]>::to_vec),
        PHONE.raw_blob(store).to_vec(),
        requests.secrets.answer_private_key.to_vec(),
        requests.secrets.nonce.to_vec(),
        requests.secrets.pairing_secret.to_vec(),
        PASSPHRASE.into(),
        b"secret value one".to_vec(),
    ];
    let public = [
        store.host_key().public_key().unwrap(),
        requests.pending(),
        PHONE.phone.relay_token.to_vec(),
        PHONE.phone.push_id.to_vec(),
    ];

    let (mut network, core) = UnixStream::pair().unwrap();
    let ask = async {
        let connection = ConnectionId(1);
        let questions = [
            FromNetwork::SignTls {
                call: CallId(1),
                hash: TranscriptHash::Sha256([1; 32]),
            },
            FromNetwork::SignRelayProof {
                call: CallId(2),
                nonce: [2; 32],
            },
            FromNetwork::PhoneConnected {
                connection,
                pin: PhonePin([3; 32]),
            },
            FromNetwork::PhoneMessage {
                connection,
                message: vec![4].try_into().unwrap(),
            },
            FromNetwork::WakeResult {
                wake: WakeId(1),
                outcome: WakeOutcome::Sent,
            },
        ];
        for question in questions {
            write_frame(&mut network, &question).await.unwrap();
        }
        // Everything has been answered once the core falls silent.
        let mut received = Vec::new();
        let mut part = [0; 4096];
        while let Ok(read) =
            tokio::time::timeout(Duration::from_secs(1), network.read(&mut part)).await
        {
            received.extend_from_slice(&part[..read.unwrap()]);
        }
        drop(network);
        received
    };
    let mut allowance = Allowance::full(tokio::time::Instant::now());
    let user = NetworkUser::new(geteuid().as_raw()).unwrap();
    let relay = "relay.example".to_owned().try_into().unwrap();
    let (_, received) = tokio::join!(
        serve_one(
            core,
            user,
            store.host_key(),
            &relay,
            &requests,
            &mut allowance
        ),
        ask
    );

    for expected in public {
        assert!(contains(&received, &expected));
    }
    for form in secrets.iter().flat_map(|secret| forms(secret)) {
        assert!(!contains(&received, &form));
    }
}

/// The network process's code cannot even name a key: it uses nothing of the core's.
#[test]
fn the_network_process_uses_nothing_of_the_core() {
    let sources = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut directories = ["network", "boundary"]
        .map(|name| sources.join(name))
        .to_vec();
    let mut files = Vec::new();
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            // The tests run against a real core.
            if path.is_dir() && !path.ends_with("tests") {
                directories.push(path);
            } else if path.is_file() && !path.ends_with("network/tests.rs") {
                files.push(path);
            }
        }
    }
    assert!(files.len() > 10);
    let shared = [
        sources.join("bin/alohomora_network.rs"),
        sources.join("service_manager.rs"),
    ];
    for file in files.into_iter().chain(shared) {
        for line in std::fs::read_to_string(&file).unwrap().lines() {
            let code = !line.trim_start().starts_with("//");
            assert!(!(code && line.contains("root_core")), "{file:?}: {line}");
        }
    }
}
