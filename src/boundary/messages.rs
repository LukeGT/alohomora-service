//! The messages and their one encoding.

use std::time::Duration;

use super::values::{
    Admission, AdmittedPhone, CallId, ConnectionId, FirebaseId, Payload, PhonePin, PushId,
    RelayName, RelayToken, SignatureBytes, TranscriptHash, Urgency, WakeId, WakeOutcome,
    FIREBASE_ID_BYTES, HOST_PUBLIC_KEY_BYTES, MAX_HOST_NAME_BYTES, MAX_PAYLOAD_BYTES, MAX_PHONES,
};

/// What the network process may say. The first two are the only ones that give it anything back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FromNetwork {
    /// Asks for the server's signature of a TLS 1.3 handshake with this hash.
    SignTls {
        call: CallId,
        hash: TranscriptHash,
    },
    /// Asks for the proof to the configured relay, for the nonce that the relay sent (9.2).
    SignRelayProof {
        call: CallId,
        nonce: [u8; 32],
    },
    /// A phone completed TLS with the key that has this pin.
    PhoneConnected {
        connection: ConnectionId,
        pin: PhonePin,
    },
    /// A phone sent this.
    PhoneMessage {
        connection: ConnectionId,
        message: Payload,
    },
    PhoneGone {
        connection: ConnectionId,
    },
    WakeResult {
        wake: WakeId,
        outcome: WakeOutcome,
    },
}

/// What the core says. Nothing here is a secret of the core's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToNetwork {
    /// Always first, and only once.
    Welcome {
        /// DER SubjectPublicKeyInfo.
        host_public_key: [u8; HOST_PUBLIC_KEY_BYTES],
        relay: RelayName,
    },
    /// Answers `SignTls` and `SignRelayProof`.
    Signature {
        call: CallId,
        signature: SignatureBytes,
    },
    Command(Command),
}

/// What the core wants done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Be connected to the relay, and let only these phones in. Replaces the admission before it;
    /// connections of phones that are not in it any more have to end.
    Listen(Admission),
    /// End every connection, and be reachable for nobody.
    Disconnect,
    /// Give this to a phone.
    Send {
        connection: ConnectionId,
        message: Payload,
    },
    ClosePhone {
        connection: ConnectionId,
    },
    /// Send one push message, and answer with a `WakeResult` in time ([`WAKE_TIMEOUT`]). The core
    /// decides when to wake whom (9.3).
    Wake {
        wake: WakeId,
        push_id: PushId,
        ttl_seconds: u32,
        urgency: Urgency,
        firebase_id: FirebaseId,
    },
}

/// How long the network process may take to say what became of a wake, whatever the relay does.
pub const WAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// One direction's messages.
pub trait Message: Sized {
    /// The longest body of this kind. `None` if there is no such kind.
    fn longest_body(kind: u8) -> Option<usize>;
    /// `None` unless the body is exactly what [`Self::encode`] makes.
    fn decode(kind: u8, body: &[u8]) -> Option<Self>;
    /// The kind, and the parts of the body.
    fn encode(&self) -> (u8, Vec<u8>);
}

mod kind {
    pub const SIGN_TLS: u8 = 0x01;
    pub const SIGN_RELAY_PROOF: u8 = 0x02;
    pub const PHONE_CONNECTED: u8 = 0x03;
    pub const PHONE_MESSAGE: u8 = 0x04;
    pub const PHONE_GONE: u8 = 0x05;
    pub const WAKE_RESULT: u8 = 0x06;

    pub const WELCOME: u8 = 0x81;
    pub const SIGNATURE: u8 = 0x82;
    pub const LISTEN: u8 = 0x83;
    pub const DISCONNECT: u8 = 0x84;
    pub const SEND: u8 = 0x85;
    pub const CLOSE_PHONE: u8 = 0x86;
    pub const WAKE: u8 = 0x87;
}

const NUMBER: usize = 4;
const PHONE: usize = 32 + 16;

impl Message for FromNetwork {
    fn longest_body(kind: u8) -> Option<usize> {
        Some(match kind {
            kind::SIGN_TLS => NUMBER + 48,
            kind::SIGN_RELAY_PROOF | kind::PHONE_CONNECTED => NUMBER + 32,
            kind::PHONE_MESSAGE => NUMBER + MAX_PAYLOAD_BYTES,
            kind::PHONE_GONE => NUMBER,
            kind::WAKE_RESULT => NUMBER + 1,
            _ => return None,
        })
    }

    fn decode(kind: u8, body: &[u8]) -> Option<Self> {
        let mut body = Body(body);
        let message = match kind {
            kind::SIGN_TLS => Self::SignTls {
                call: CallId(body.number()?),
                hash: TranscriptHash::from_bytes(body.rest())?,
            },
            kind::SIGN_RELAY_PROOF => Self::SignRelayProof {
                call: CallId(body.number()?),
                nonce: body.array()?,
            },
            kind::PHONE_CONNECTED => Self::PhoneConnected {
                connection: ConnectionId(body.number()?),
                pin: PhonePin(body.array()?),
            },
            kind::PHONE_MESSAGE => Self::PhoneMessage {
                connection: ConnectionId(body.number()?),
                message: body.rest().to_vec().try_into().ok()?,
            },
            kind::PHONE_GONE => Self::PhoneGone {
                connection: ConnectionId(body.number()?),
            },
            kind::WAKE_RESULT => Self::WakeResult {
                wake: WakeId(body.number()?),
                outcome: match body.byte()? {
                    1 => WakeOutcome::Sent,
                    2 => WakeOutcome::Unregistered,
                    3 => WakeOutcome::RateLimited,
                    4 => WakeOutcome::Failed,
                    5 => WakeOutcome::DayUsedUp,
                    6 => WakeOutcome::NotSent,
                    _ => return None,
                },
            },
            _ => return None,
        };
        body.is_empty().then_some(message)
    }

    fn encode(&self) -> (u8, Vec<u8>) {
        match self {
            Self::SignTls { call, hash } => (
                kind::SIGN_TLS,
                [&call.0.to_be_bytes(), hash.as_bytes()].concat(),
            ),
            Self::SignRelayProof { call, nonce } => (
                kind::SIGN_RELAY_PROOF,
                [&call.0.to_be_bytes(), &nonce[..]].concat(),
            ),
            Self::PhoneConnected { connection, pin } => (
                kind::PHONE_CONNECTED,
                [&connection.0.to_be_bytes(), &pin.0[..]].concat(),
            ),
            Self::PhoneMessage {
                connection,
                message,
            } => (
                kind::PHONE_MESSAGE,
                [&connection.0.to_be_bytes(), message.as_bytes()].concat(),
            ),
            Self::PhoneGone { connection } => {
                (kind::PHONE_GONE, connection.0.to_be_bytes().to_vec())
            }
            Self::WakeResult { wake, outcome } => {
                let outcome = match outcome {
                    WakeOutcome::Sent => 1,
                    WakeOutcome::Unregistered => 2,
                    WakeOutcome::RateLimited => 3,
                    WakeOutcome::Failed => 4,
                    WakeOutcome::DayUsedUp => 5,
                    WakeOutcome::NotSent => 6,
                };
                (
                    kind::WAKE_RESULT,
                    [&wake.0.to_be_bytes()[..], &[outcome]].concat(),
                )
            }
        }
    }
}

impl Message for ToNetwork {
    fn longest_body(kind: u8) -> Option<usize> {
        Some(match kind {
            kind::WELCOME => HOST_PUBLIC_KEY_BYTES + MAX_HOST_NAME_BYTES,
            kind::SIGNATURE => NUMBER + 64,
            kind::LISTEN => 1 + 16 + MAX_PHONES * PHONE,
            kind::DISCONNECT => 0,
            kind::SEND => NUMBER + MAX_PAYLOAD_BYTES,
            kind::CLOSE_PHONE => NUMBER,
            kind::WAKE => NUMBER + 16 + 4 + 1 + FIREBASE_ID_BYTES,
            _ => return None,
        })
    }

    fn decode(kind: u8, body: &[u8]) -> Option<Self> {
        let mut body = Body(body);
        let message = match kind {
            kind::WELCOME => Self::Welcome {
                host_public_key: body.array()?,
                relay: body.text()?.try_into().ok()?,
            },
            kind::SIGNATURE => Self::Signature {
                call: CallId(body.number()?),
                signature: body.array()?,
            },
            _ => Self::Command(Command::decode(kind, &mut body)?),
        };
        body.is_empty().then_some(message)
    }

    fn encode(&self) -> (u8, Vec<u8>) {
        match self {
            Self::Welcome {
                host_public_key,
                relay,
            } => (
                kind::WELCOME,
                [&host_public_key[..], relay.as_str().as_bytes()].concat(),
            ),
            Self::Signature { call, signature } => (
                kind::SIGNATURE,
                [&call.0.to_be_bytes(), &signature[..]].concat(),
            ),
            Self::Command(command) => command.encode(),
        }
    }
}

impl Command {
    fn decode(kind: u8, body: &mut Body) -> Option<Self> {
        Some(match kind {
            kind::LISTEN => {
                let pairing = match body.byte()? {
                    0 => None,
                    1 => Some(RelayToken::new(body.array()?)),
                    _ => return None,
                };
                let mut phones = Vec::new();
                while !body.is_empty() {
                    phones.push(AdmittedPhone {
                        pin: PhonePin(body.array()?),
                        relay_token: RelayToken::new(body.array()?),
                    });
                }
                Self::Listen(Admission::new(phones, pairing).ok()?)
            }
            kind::DISCONNECT => Self::Disconnect,
            kind::SEND => Self::Send {
                connection: ConnectionId(body.number()?),
                message: body.rest().to_vec().try_into().ok()?,
            },
            kind::CLOSE_PHONE => Self::ClosePhone {
                connection: ConnectionId(body.number()?),
            },
            kind::WAKE => Self::Wake {
                wake: WakeId(body.number()?),
                push_id: PushId::new(body.array()?),
                ttl_seconds: body.number()?,
                urgency: match body.byte()? {
                    1 => Urgency::High,
                    2 => Urgency::Normal,
                    _ => return None,
                },
                firebase_id: body.text()?.try_into().ok()?,
            },
            _ => return None,
        })
    }

    fn encode(&self) -> (u8, Vec<u8>) {
        match self {
            Self::Listen(admission) => {
                let pairing = match admission.pairing() {
                    None => vec![0],
                    Some(token) => [&[1], &token.as_bytes()[..]].concat(),
                };
                let phones = admission
                    .phones()
                    .iter()
                    .flat_map(|phone| [&phone.pin.0[..], phone.relay_token.as_bytes()].concat());
                (kind::LISTEN, pairing.into_iter().chain(phones).collect())
            }
            Self::Disconnect => (kind::DISCONNECT, Vec::new()),
            Self::Send {
                connection,
                message,
            } => (
                kind::SEND,
                [&connection.0.to_be_bytes(), message.as_bytes()].concat(),
            ),
            Self::ClosePhone { connection } => {
                (kind::CLOSE_PHONE, connection.0.to_be_bytes().to_vec())
            }
            Self::Wake {
                wake,
                push_id,
                ttl_seconds,
                urgency,
                firebase_id,
            } => {
                let urgency = match urgency {
                    Urgency::High => 1,
                    Urgency::Normal => 2,
                };
                (
                    kind::WAKE,
                    [
                        &wake.0.to_be_bytes(),
                        &push_id.as_bytes()[..],
                        &ttl_seconds.to_be_bytes(),
                        &[urgency],
                        firebase_id.as_str().as_bytes(),
                    ]
                    .concat(),
                )
            }
        }
    }
}

/// What is left of a body.
struct Body<'a>(&'a [u8]);

impl<'a> Body<'a> {
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (first, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(*first)
    }

    fn number(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    fn byte(&mut self) -> Option<u8> {
        self.array().map(|[byte]| byte)
    }

    fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }

    fn text(&mut self) -> Option<String> {
        String::from_utf8(self.rest().to_vec()).ok()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
