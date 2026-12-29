//! The core's own code against the shared vectors of `alohomora-protocol`.

use std::{collections::HashMap, io::Read, time::Duration};

use alohomora_protocol::{
    load, ApprovalRequest, Attribute, ChainEnd, LoadError, Process, ReadSecrets, Requester, Spoof,
    Sudo, Target, TargetKind,
};
use flate2::bufread::DeflateDecoder;
use serde::Deserialize;

use super::{
    super::{
        approval::{AnswerKey, Returned},
        message::{request_hash, text, Kind, Lasting, MessageError, RequestBytes},
        Action,
    },
    questions::true_as_root,
};
use crate::root_core::{
    crypto,
    ids::{DeviceId, HostPin, RequestHash, RequestId},
    keys::HostKey,
    StoreError,
};

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum KindName {
    Release,
    Decision,
    NewPassword,
}

impl From<KindName> for Kind {
    fn from(name: KindName) -> Self {
        match name {
            KindName::Release => Self::Release,
            KindName::Decision => Self::Decision,
            KindName::NewPassword => Self::NewPassword,
        }
    }
}

/// Bytes in hexadecimal.
#[derive(Deserialize)]
struct Hex(#[serde(with = "hex")] Vec<u8>);

impl Hex {
    fn array<const N: usize>(&self) -> [u8; N] {
        self.0[..].try_into().unwrap()
    }
}

/// The names of the other fields are not needed here, and `alohomora-protocol` checks them.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Approval {
    name: String,
    kind: KindName,
    host_pin: Hex,
    device_id: Hex,
    request_bytes: Hex,
    request_hash: Hex,
    opens: Hex,
    host_signature: Hex,
    answer: Hex,
    answer_private_key: Hex,
    sealed_approval: Hex,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RefusedApproval {
    name: String,
    expected_kind: KindName,
    request_hash: Hex,
    answer_private_key: Hex,
    sealed_approval: Hex,
}

#[derive(Deserialize)]
struct Refused {
    approvals: Vec<RefusedApproval>,
}

#[derive(Deserialize)]
struct Keys {
    host: HashMap<String, Hex>,
}

fn approvals() -> Vec<Approval> {
    let text = include_str!("../../../../protocol/vectors/approvals.json");
    serde_json::from_str(text).unwrap()
}

/// The plaintext of the answer, put together again from what was found in it.
fn opened(key: &Hex, hash: &Hex, kind: KindName, sealed: &[u8]) -> Result<Vec<u8>, StoreError> {
    let hash = RequestHash::from_bytes(hash.array());
    let returned = AnswerKey::from_test_bytes(&key.0).open(&hash, kind.into(), sealed)?;
    Ok(match returned {
        Returned::InnerBlob(blob) => blob.expose_to_test(|blob| [&[1], blob].concat()),
        Returned::Nonce(nonce) => [&[2], &nonce[..]].concat(),
        Returned::NewPassword(blob, password) => {
            let length = u16::try_from(password.len()).unwrap().to_be_bytes();
            let mut plaintext = blob.expose_to_test(|blob| [&[3], blob, &length].concat());
            plaintext.extend(password.as_bytes());
            plaintext.resize(319, 0);
            plaintext
        }
    })
}

#[test]
fn requests_are_hashed_and_signed_as_the_vectors_say() {
    let keys = include_str!("../../../../protocol/vectors/keys.json");
    let keys: Keys = serde_json::from_str(keys).unwrap();
    let key = HostKey::from_test_pkcs8(&keys.host["privatePkcs8"].0);
    for approval in approvals() {
        let name = approval.name;
        let host = HostPin::from_bytes(approval.host_pin.array());
        let device = DeviceId::from_bytes(approval.device_id.array());
        let hash = request_hash(&host, &device, &approval.request_bytes.0);
        assert_eq!(hash.as_bytes()[..], approval.request_hash.0, "{name}");
        // Both sides choose the nonce of the signature as RFC 6979 says.
        let signature = key.sign_request(&hash, &approval.opens.0).unwrap();
        assert_eq!(signature[..], approval.host_signature.0, "{name}");

        let mut inflated = Vec::new();
        let compressed = RequestBytes::from_test_bytes(approval.request_bytes.0).compressed();
        let mut decoder = DeflateDecoder::new(&compressed[..]);
        decoder.read_to_end(&mut inflated).unwrap();
        assert_eq!(decoder.total_in(), compressed.len() as u64);
        assert_eq!(request_hash(&host, &device, &inflated), hash, "{name}");
    }
}

#[test]
fn approvals_open_only_with_their_own_request() {
    let approvals = approvals();
    for approval in &approvals {
        let (key, hash) = (&approval.answer_private_key, &approval.request_hash);
        let sealed = &approval.sealed_approval.0;
        let returned = opened(key, hash, approval.kind, sealed).unwrap();
        assert_eq!(returned, approval.answer.0, "{}", approval.name);

        let others = approvals.iter().filter(|other| other.name != approval.name);
        for other in others {
            assert!(opened(&other.answer_private_key, hash, approval.kind, sealed).is_err());
            assert!(opened(key, &other.request_hash, approval.kind, sealed).is_err());
        }
        for length in [0, 31, 32, sealed.len() - 1] {
            assert!(opened(key, hash, approval.kind, &sealed[..length]).is_err());
        }
    }
}

#[test]
fn what_the_vectors_refuse_is_refused_without_a_reason() {
    let refused = include_str!("../../../../protocol/vectors/refused.json");
    let refused: Refused = serde_json::from_str(refused).unwrap();
    assert!(!refused.approvals.is_empty());
    for approval in refused.approvals {
        let (key, hash) = (&approval.answer_private_key, &approval.request_hash);
        let sealed = &approval.sealed_approval.0;
        let end = opened(key, hash, approval.expected_kind, sealed);
        assert!(matches!(end, Err(StoreError::Refused)), "{}", approval.name);
    }
}

fn process(pid: u32, command_line: &[u8]) -> Process {
    Process {
        pid,
        comm: "example".into(),
        command_line: Some(text(command_line)),
        spoof: None,
    }
}

fn requester(chain: Vec<Process>) -> Requester {
    Requester {
        uid: 1000,
        username: "alice".into(),
        chain,
        chain_end: ChainEnd::Root.into(),
    }
}

fn read(label: &str) -> Action {
    Action::Read(ReadSecrets {
        targets: vec![Target {
            kind: TargetKind::Item.into(),
            collection: "Default".into(),
            label: Some(label.into()),
            attributes: vec![Attribute::default()],
        }],
    })
}

fn made(requester: Requester, action: Action) -> Result<ApprovalRequest, MessageError> {
    let key = AnswerKey::generate().unwrap();
    let lasting = Lasting {
        id: RequestId::generate().unwrap(),
        created_at: Duration::from_secs(1),
        lifetime: Duration::from_secs(3600),
    };
    let request = RequestBytes::new(requester, action, &lasting, &key)?;
    Ok(load(&request.into_test_bytes()).unwrap())
}

#[test]
fn a_long_text_keeps_its_start_and_end() {
    let long: Vec<u8> = (0..=255).cycle().take(16 * 1024 + 1).collect();
    let whole = text(&long[1..]);
    assert_eq!((whole.start.len(), whole.end.len()), (16 * 1024, 0));
    assert_eq!(whole.omitted_bytes, 0);
    let short = text(&long);
    assert_eq!(short.start, long[..12 * 1024]);
    assert_eq!(short.end, long[long.len() - 4096..]);
    assert_eq!(short.omitted_bytes, 1);
}

#[test]
fn only_the_oldest_ancestors_are_left_out_of_a_large_request() {
    // Does not compress away, and each is as large as a text can be.
    let noise = |_| (0..512).flat_map(|_| crypto::random_bytes::<32>().unwrap());
    let chain = (0..20).map(|pid| process(pid, &noise(pid).collect::<Vec<_>>()));
    let chain: Vec<_> = chain.collect();
    let request = made(requester(chain.clone()), read("one")).unwrap();
    let kept = request.requester.unwrap();
    assert_eq!(kept.chain_end(), ChainEnd::DepthLimit);
    assert_eq!(kept.chain.len(), 12);
    assert_eq!(kept.chain[..], chain[..12]);

    // What was asked is never cut.
    let end = made(
        requester(vec![process(1, b"x")]),
        read(&"x".repeat(200 * 1024)),
    );
    assert!(matches!(end, Err(MessageError::TooLarge)));
}

#[test]
fn a_request_that_a_phone_would_refuse_is_not_sent() {
    let end = made(requester(vec![]), read(""));
    assert!(matches!(
        end,
        Err(MessageError::Unsendable(LoadError::Empty(_)))
    ));
    let end = made(requester(vec![]), Action::Read(ReadSecrets::default()));
    assert!(matches!(end, Err(MessageError::Unsendable(_))));
    let named = |length| Requester {
        username: "a".repeat(length),
        ..requester(vec![])
    };
    assert!(made(named(256), read("one")).is_ok());
    let end = made(named(257), read("one"));
    assert!(matches!(end, Err(MessageError::TooLong(_))));
}

/// Both those that ask and those that write to a pipe.
#[test]
fn the_path_of_a_program_has_a_limit_wherever_it_is() {
    let program = |length| Process {
        pid: 7,
        comm: "example".into(),
        command_line: Some(text(b"example")),
        spoof: Some(Spoof {
            real_executable: Some(vec![b'a'; length]),
            arguments_moved: false,
        }),
    };
    let piped = |input_writers| {
        Action::Sudo(Sudo {
            input_writers,
            ..true_as_root()
        })
    };
    for (length, is_sent) in [(4096, true), (4097, false)] {
        for end in [
            made(requester(vec![program(length)]), piped(vec![])),
            made(requester(vec![]), piped(vec![program(length)])),
        ] {
            match end {
                Ok(_) => assert!(is_sent),
                Err(MessageError::TooLong(_)) => assert!(!is_sent),
                Err(other) => panic!("{other}"),
            }
        }
    }
}
