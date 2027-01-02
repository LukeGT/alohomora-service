//! The frames between the host and the relay, before the relay carries only the phone's bytes.
//!
//! They are the host's part of `proto/relay.proto`, which belongs to the relay and is not published
//! yet. Once it is, these types have to be generated from it like those of `alohomora-protocol`.

use prost::Message;

use crate::boundary::{SignatureBytes, HOST_PUBLIC_KEY_BYTES};

/// Names a phone that waits at the relay.
pub type Secret = [u8; 32];

#[derive(Clone, PartialEq, Message)]
pub struct ToRelay {
    #[prost(oneof = "ToRelayBody", tags = "1, 2, 3, 4, 5")]
    pub body: Option<ToRelayBody>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum ToRelayBody {
    #[prost(message, tag = "1")]
    HostProof(HostProof),
    #[prost(message, tag = "2")]
    Accept(PhoneSecret),
    #[prost(message, tag = "3")]
    Wake(Wake),
    #[prost(message, tag = "4")]
    Established(PhoneSecret),
    #[prost(message, tag = "5")]
    Admit(Admit),
}

#[derive(Clone, PartialEq, Message)]
pub struct HostProof {
    #[prost(bytes = "vec", tag = "1")]
    pub public_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub signature: Vec<u8>,
}

/// `Accept`, `Established` and `Open` have the same one field.
#[derive(Clone, PartialEq, Message)]
pub struct PhoneSecret {
    #[prost(bytes = "vec", tag = "1")]
    pub secret: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Admit {
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub token_hashes: Vec<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Wake {
    #[prost(uint32, optional, tag = "1")]
    pub id: Option<u32>,
    #[prost(string, tag = "2")]
    pub fid: String,
    #[prost(uint32, tag = "3")]
    pub ttl_seconds: u32,
    #[prost(bytes = "vec", tag = "4")]
    pub data: Vec<u8>,
    #[prost(enumeration = "WakePriority", tag = "5")]
    pub priority: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum WakePriority {
    Unspecified = 0,
    High = 1,
    Normal = 2,
}

#[derive(Clone, PartialEq, Message)]
pub struct FromRelay {
    #[prost(oneof = "FromRelayBody", tags = "1, 2, 3, 4, 5")]
    pub body: Option<FromRelayBody>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum FromRelayBody {
    #[prost(message, tag = "1")]
    Challenge(Challenge),
    #[prost(message, tag = "2")]
    Matched(Empty),
    #[prost(message, tag = "3")]
    Registered(Empty),
    #[prost(message, tag = "4")]
    Open(PhoneSecret),
    #[prost(message, tag = "5")]
    WakeResult(WakeResult),
}

#[derive(Clone, PartialEq, Message)]
pub struct Challenge {
    #[prost(bytes = "vec", tag = "1")]
    pub nonce: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Message)]
pub struct Empty {}

#[derive(Clone, Copy, PartialEq, Message)]
pub struct WakeResult {
    #[prost(uint32, optional, tag = "1")]
    pub id: Option<u32>,
    #[prost(enumeration = "RelayWakeOutcome", tag = "2")]
    pub outcome: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum RelayWakeOutcome {
    Unspecified = 0,
    Sent = 1,
    Unregistered = 2,
    Failed = 3,
    RateLimited = 4,
}

/// With this code the relay closes a connection that is over one of its limits. After a refused wake
/// it means that the wakes of the whole day are used up.
pub const CLOSED_OVER_LIMIT: u16 = 4109;

/// What the relay said, once it has been checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Said {
    Challenge([u8; 32]),
    Matched,
    Registered,
    Open(Secret),
    WakeResult(u32, RelayWakeOutcome),
}

/// `None` for anything that is not exactly one known message.
pub fn load(bytes: &[u8]) -> Option<Said> {
    let frame = FromRelay::decode(bytes).ok()?;
    // `prost` drops unknown fields and keeps the last of several. Both make the length differ.
    if frame.encoded_len() != bytes.len() {
        return None;
    }
    Some(match frame.body? {
        FromRelayBody::Challenge(Challenge { nonce }) => Said::Challenge(nonce.try_into().ok()?),
        FromRelayBody::Matched(Empty {}) => Said::Matched,
        FromRelayBody::Registered(Empty {}) => Said::Registered,
        FromRelayBody::Open(PhoneSecret { secret }) => Said::Open(secret.try_into().ok()?),
        FromRelayBody::WakeResult(WakeResult { id, outcome }) => {
            match RelayWakeOutcome::try_from(outcome).ok()? {
                RelayWakeOutcome::Unspecified => return None,
                outcome => Said::WakeResult(id?, outcome),
            }
        }
    })
}

impl From<ToRelayBody> for Vec<u8> {
    fn from(body: ToRelayBody) -> Self {
        ToRelay { body: Some(body) }.encode_to_vec()
    }
}

pub fn host_proof(
    public_key: &[u8; HOST_PUBLIC_KEY_BYTES],
    signature: &SignatureBytes,
) -> ToRelayBody {
    ToRelayBody::HostProof(HostProof {
        public_key: public_key.to_vec(),
        signature: signature.to_vec(),
    })
}

pub fn accept(secret: &Secret) -> ToRelayBody {
    ToRelayBody::Accept(PhoneSecret {
        secret: secret.to_vec(),
    })
}

pub fn established(secret: &Secret) -> ToRelayBody {
    ToRelayBody::Established(PhoneSecret {
        secret: secret.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(body: FromRelayBody) -> Vec<u8> {
        FromRelay { body: Some(body) }.encode_to_vec()
    }

    #[test]
    fn only_exact_frames_are_read() {
        // Written by the relay's own code.
        assert_eq!(load(&[0x12, 0]), Some(Said::Matched));
        assert_eq!(load(&[0x1a, 0]), Some(Said::Registered));
        assert_eq!(
            load(&[0x2a, 4, 0x08, 0, 0x10, 1]),
            Some(Said::WakeResult(0, RelayWakeOutcome::Sent))
        );
        let refused: [(&str, Vec<u8>); 9] = [
            ("nothing", vec![]),
            ("not protobuf", vec![0xff]),
            ("an unknown message", vec![0x32, 0]),
            ("an unknown field in a message", vec![0x12, 2, 0x08, 1]),
            ("two messages", vec![0x12, 0, 0x1a, 0]),
            ("the same twice", vec![0x12, 0, 0x12, 0]),
            ("a wake without a number", vec![0x2a, 2, 0x10, 1]),
            ("an unknown outcome", vec![0x2a, 4, 0x08, 1, 0x10, 5]),
            (
                "a short nonce",
                bytes(FromRelayBody::Challenge(Challenge { nonce: vec![1; 31] })),
            ),
        ];
        for (name, frame) in refused {
            assert_eq!(load(&frame), None, "{name}");
        }
    }

    #[test]
    fn fuzz_wire_load_never_panics() {
        use rand::{rngs::StdRng, Rng, SeedableRng};

        let corpus = [
            bytes(FromRelayBody::Challenge(Challenge { nonce: vec![7; 32] })),
            bytes(FromRelayBody::Matched(Empty {})),
            bytes(FromRelayBody::Registered(Empty {})),
            bytes(FromRelayBody::Open(PhoneSecret {
                secret: vec![9; 32],
            })),
            bytes(FromRelayBody::WakeResult(WakeResult {
                id: Some(42),
                outcome: RelayWakeOutcome::Sent.into(),
            })),
            bytes(FromRelayBody::WakeResult(WakeResult {
                id: Some(0),
                outcome: RelayWakeOutcome::RateLimited.into(),
            })),
        ];

        // Oversized inputs (arbitrary and valid-prefix + trailing junk).
        assert_eq!(load(&vec![0xff; 256 * 1024]), None);
        let mut oversized = corpus[0].clone();
        oversized.resize(1024 * 1024 + 1, 0xaa);
        assert_eq!(load(&oversized), None);

        let mut rng = StdRng::seed_from_u64(0x5718_e001);
        for round in 0..2000 {
            let input = match round % 4 {
                // Arbitrary random bytes.
                0 => {
                    let len = rng.gen_range(0..=512);
                    (0..len).map(|_| rng.gen::<u8>()).collect::<Vec<_>>()
                }
                // Mutated valid frame.
                1 => {
                    let mut buf = corpus[round % corpus.len()].clone();
                    for _ in 0..rng.gen_range(1..=4) {
                        let len = buf.len();
                        let at = rng.gen_range(0..=len);
                        match rng.gen_range(0..4) {
                            0 => buf.truncate(at),
                            1 => buf.insert(at, rng.gen()),
                            2 if !buf.is_empty() => {
                                buf.remove(at.min(len - 1));
                            }
                            _ if !buf.is_empty() => {
                                let idx = at.min(len - 1);
                                buf[idx] ^= 1 << rng.gen_range(0..8);
                            }
                            _ => {}
                        }
                    }
                    buf
                }
                // Truncated valid frame.
                2 => {
                    let base = &corpus[round % corpus.len()];
                    let cut = rng.gen_range(0..=base.len());
                    base[..cut].to_vec()
                }
                // Concatenated / spliced frames.
                _ => {
                    let a = &corpus[rng.gen_range(0..corpus.len())];
                    let b = &corpus[rng.gen_range(0..corpus.len())];
                    [a.as_slice(), b.as_slice()].concat()
                }
            };
            let _ = load(&input);
        }
    }
}
