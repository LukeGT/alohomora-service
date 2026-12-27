use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};
use tokio::io::{AsyncWriteExt, DuplexStream};

use super::*;

fn payload(length: usize) -> Payload {
    vec![7; length].try_into().unwrap()
}

fn from_network() -> Vec<FromNetwork> {
    let outcomes = [
        WakeOutcome::Sent,
        WakeOutcome::Unregistered,
        WakeOutcome::RateLimited,
        WakeOutcome::Failed,
    ];
    [
        FromNetwork::SignTls {
            call: CallId(1),
            hash: TranscriptHash::Sha256([1; 32]),
        },
        FromNetwork::SignTls {
            call: CallId(2),
            hash: TranscriptHash::Sha384([2; 48]),
        },
        FromNetwork::SignRelayProof {
            call: CallId(u32::MAX),
            nonce: [3; 32],
        },
        FromNetwork::PhoneConnected {
            connection: ConnectionId(4),
            pin: PhonePin([4; 32]),
        },
        FromNetwork::PhoneMessage {
            connection: ConnectionId(5),
            message: payload(1),
        },
        FromNetwork::PhoneMessage {
            connection: ConnectionId(5),
            message: payload(MAX_PAYLOAD_BYTES),
        },
        FromNetwork::PhoneGone {
            connection: ConnectionId(6),
        },
    ]
    .into_iter()
    .chain(outcomes.map(|outcome| FromNetwork::WakeResult {
        wake: WakeId(7),
        outcome,
    }))
    .collect()
}

fn to_network() -> Vec<ToNetwork> {
    let phone = AdmittedPhone {
        pin: PhonePin([1; 32]),
        relay_token: RelayToken::new([2; 16]),
    };
    let token = RelayToken::new([3; 16]);
    let admissions = [
        Admission::new(vec![], None),
        Admission::new(vec![phone.clone()], None),
        Admission::new(vec![phone; MAX_PHONES], Some(token)),
    ];
    let wakes = [Urgency::High, Urgency::Normal].map(|urgency| {
        ToNetwork::Command(Command::Wake {
            wake: WakeId(1),
            push_id: PushId::new([4; 16]),
            ttl_seconds: 3600,
            urgency,
            firebase_id: "f".repeat(22).try_into().unwrap(),
        })
    });
    [
        ToNetwork::Welcome {
            host_public_key: [5; HOST_PUBLIC_KEY_BYTES],
            relay: "relay.example".to_owned().try_into().unwrap(),
        },
        ToNetwork::Signature {
            call: CallId(1),
            signature: [6; 64],
        },
        ToNetwork::Command(Command::Disconnect),
        ToNetwork::Command(Command::Send {
            connection: ConnectionId(1),
            message: payload(MAX_PAYLOAD_BYTES),
        }),
        ToNetwork::Command(Command::ClosePhone {
            connection: ConnectionId(1),
        }),
    ]
    .into_iter()
    .chain(admissions.map(|admission| ToNetwork::Command(Command::Listen(admission.unwrap()))))
    .chain(wakes)
    .collect()
}

/// The two ends of a connection in memory, with room for any frame.
fn connection() -> (DuplexStream, DuplexStream) {
    tokio::io::duplex(2 * MAX_PAYLOAD_BYTES)
}

async fn survives_the_wire<M: Message + PartialEq + std::fmt::Debug>(messages: Vec<M>) {
    for message in messages {
        let (mut near, mut far) = connection();
        write_frame(&mut near, &message).await.unwrap();
        let length = 5 + message.encode().1.len();
        assert_eq!(read_frame(&mut far).await.unwrap(), (message, length));
    }
}

#[tokio::test]
async fn every_message_survives_the_wire() {
    survives_the_wire(from_network()).await;
    survives_the_wire(to_network()).await;
}

/// Whatever is accepted is exactly what this side would have written.
fn has_one_encoding<M: Message>(messages: &[M], random: &mut StdRng) {
    let assert_exact = |kind: u8, body: &[u8]| {
        if let Some(message) = M::decode(kind, body) {
            assert!(body.len() <= M::longest_body(kind).unwrap());
            assert_eq!(message.encode(), (kind, body.to_vec()));
        }
    };
    for kind in 0..=u8::MAX {
        assert!(M::longest_body(kind).is_some() || M::decode(kind, &[0; 36]).is_none());
        for _ in 0..200 {
            let mut body = vec![0; random.gen_range(0..200)];
            random.fill_bytes(&mut body);
            assert_exact(kind, &body);
        }
    }
    for message in messages {
        let (kind, body) = message.encode();
        for _ in 0..50 {
            let mut changed = body.clone();
            match random.gen_range(0..3) {
                0 => changed.truncate(random.gen_range(0..=body.len())),
                1 => changed.push(random.gen()),
                _ if changed.is_empty() => {}
                _ => {
                    let at = random.gen_range(0..body.len());
                    changed[at] = random.gen();
                }
            }
            assert_exact(kind, &changed);
        }
    }
}

#[test]
fn every_message_has_one_encoding() {
    let mut random = StdRng::seed_from_u64(1);
    has_one_encoding(&from_network(), &mut random);
    has_one_encoding(&to_network(), &mut random);
}

#[test]
fn fixed_parts_have_exactly_their_length() {
    for message in from_network() {
        let (kind, body) = message.encode();
        let is_payload = matches!(message, FromNetwork::PhoneMessage { .. });
        for length in 0..body.len().min(200) {
            let allowed = (is_payload && length > 4)
                || (matches!(message, FromNetwork::SignTls { .. }) && length == 4 + 32);
            let accepted = FromNetwork::decode(kind, &body[..length]).is_some();
            assert_eq!(accepted, allowed, "{message:?} cut to {length}");
        }
        if !is_payload {
            let longer = [&body[..], &[0]].concat();
            assert_eq!(FromNetwork::decode(kind, &longer), None, "{message:?}");
        }
    }
}

#[test]
fn neither_side_accepts_the_other_sides_messages() {
    for (kind, _) in from_network().iter().map(Message::encode) {
        assert_eq!(ToNetwork::longest_body(kind), None);
    }
    for (kind, _) in to_network().iter().map(Message::encode) {
        assert_eq!(FromNetwork::longest_body(kind), None);
    }
}

#[tokio::test]
async fn a_length_is_refused_before_the_body_comes() {
    for (length, kind) in [(0_u32, 1_u8), (u32::MAX, 4), (54, 1), (262_150, 4), (7, 6)] {
        let (mut near, mut far) = connection();
        near.write_all(&length.to_be_bytes()).await.unwrap();
        near.write_all(&[kind]).await.unwrap();
        // The connection stays open, so waiting for the body would never end well.
        let error = read_frame::<FromNetwork>(&mut far).await.unwrap_err();
        assert!(matches!(error, FrameError::Length { .. }), "{error}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_frame_has_to_be_finished_in_time() {
    for sent in 1..9 {
        let (mut near, mut far) = connection();
        near.write_all(&[0, 0, 0, 5, 5, 0, 0, 0, 1][..sent])
            .await
            .unwrap();
        let error = read_frame::<FromNetwork>(&mut far).await.unwrap_err();
        assert!(matches!(error, FrameError::TooSlow), "{error}");

        drop(near);
        let error = read_frame::<FromNetwork>(&mut far).await.unwrap_err();
        assert!(matches!(error, FrameError::Closed), "{error}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_frame_has_to_be_taken_in_time() {
    let (mut near, _far) = tokio::io::duplex(8);
    let message = FromNetwork::PhoneGone {
        connection: ConnectionId(1),
    };
    let error = write_frame(&mut near, &message).await.unwrap_err();
    assert!(matches!(error, FrameError::Io(error) if error.kind() == std::io::ErrorKind::TimedOut));
}

#[test]
fn only_a_servers_text_has_a_transcript_hash() {
    // Written out here, from RFC 8446, 4.4.3.
    let text = |context: &str, hash: &[u8]| {
        [" ".repeat(64).as_bytes(), context.as_bytes(), &[0], hash].concat()
    };
    let server = "TLS 1.3, server CertificateVerify";
    for hash in [
        TranscriptHash::Sha256([9; 32]),
        TranscriptHash::Sha384([9; 48]),
    ] {
        assert_eq!(hash.server_text(), text(server, hash.as_bytes()));
        assert_eq!(
            TranscriptHash::from_server_text(&hash.server_text()),
            Some(hash)
        );
    }
    let others = [
        text("TLS 1.3, client CertificateVerify", &[9; 32]),
        text(server, &[9; 31]),
        text(server, &[9; 33]),
        text(server, &[9; 64]),
        text(server, &[]),
        text(server, &[9; 32])[1..].to_vec(),
        [&b"alohomora request signature"[..], &[9; 64]].concat(),
        vec![],
    ];
    for other in others {
        assert_eq!(TranscriptHash::from_server_text(&other), None);
    }
}

#[test]
fn values_have_limits() {
    let relay = |name: &str| RelayName::try_from(name.to_owned()).is_ok();
    assert!(relay("relay.example-1.org"));
    for wrong in ["", ".", "a..b", "Relay.example", "a.b:443", "a/b", "ä.b"] {
        assert!(!relay(wrong), "{wrong}");
    }
    assert!(!relay(&"a".repeat(254)));
    let firebase = |id: String| FirebaseId::try_from(id).is_ok();
    assert!(
        !firebase(String::new())
            && !firebase("c b".repeat(8)[..22].into())
            && !firebase("c".repeat(23))
            && !firebase("a".repeat(22))
    );
    assert!(Payload::try_from(vec![]).is_err());
    assert!(Payload::try_from(vec![0; MAX_PAYLOAD_BYTES + 1]).is_err());
}

#[test]
fn nothing_private_is_printed() {
    let text = format!("{:?}", to_network());
    for private in ["2, 2, 2", "3, 3, 3", "4, 4, 4", "7, 7, 7", "fff"] {
        assert!(!text.contains(private), "{private}");
    }
}
