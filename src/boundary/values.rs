//! The parts of the messages. Each can only be made with a value that is allowed.

use std::fmt;

use serde::{Deserialize, Serialize};

/// 256 KiB, the most that a message between host and phone may have (6).
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024;
/// DER SubjectPublicKeyInfo of an uncompressed P-256 point always has this length.
pub const HOST_PUBLIC_KEY_BYTES: usize = 91;
/// The most phones that a host can admit, and the most that can be connected, at once. The network
/// process refuses the next phone, and the core ends the connection to a network process that does
/// not.
pub const MAX_PHONES: usize = 32;
pub(super) const FIREBASE_ID_BYTES: usize = 22;
pub(super) const MAX_HOST_NAME_BYTES: usize = 253;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct NotAllowed(pub &'static str);

/// `r || s` of an ECDSA P-256 signature.
pub type SignatureBytes = [u8; 64];

macro_rules! number {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub u32);
    };
}

number!(
    /// One question to the core. The network process chooses it, and the answer repeats it.
    CallId
);
number!(
    /// One connection of a phone. The network process counts upwards from anywhere, and never uses a
    /// number twice while it is connected to the core.
    ConnectionId
);
number!(
    /// One wake. The core chooses it, and the result repeats it.
    WakeId
);

/// `H(SPKI(T))` of the key that a phone used for TLS. **The network process claims it.**
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PhonePin(pub [u8; 32]);

/// A value that gives access or identifies a phone to others. It must not get into a log (9.4).
macro_rules! unprintable {
    ($(#[$doc:meta])* $name:ident($inner:ty)) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq)]
        pub struct $name(pub(super) $inner);

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(…)"))
            }
        }
    };
}

unprintable!(
    /// What a phone shows the relay to be let through to this host (9.2). During pairing it is
    /// `pair_token` (7.1).
    RelayToken([u8; 16])
);
unprintable!(
    /// What a push message says instead of the host's name (9.2).
    PushId([u8; 16])
);
unprintable!(
    /// By which Firebase finds the phone.
    FirebaseId(String)
);

impl RelayToken {
    pub const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl PushId {
    pub const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl FirebaseId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for FirebaseId {
    type Error = NotAllowed;

    /// Exactly the form that Firebase gives them: 17 bytes that start with the bits 0111, in
    /// base64url. The relay ends the host's connection over any other, so one phone could keep all
    /// the others from being woken.
    fn try_from(id: String) -> Result<Self, NotAllowed> {
        let allowed = id.len() == FIREBASE_ID_BYTES
            && id.starts_with(['c', 'd', 'e', 'f'])
            && id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
        allowed.then_some(Self(id)).ok_or(NotAllowed("Firebase ID"))
    }
}

/// The relay's host name, in lower case and without a port, as the proof to the relay names it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RelayName(String);

impl From<RelayName> for String {
    fn from(name: RelayName) -> Self {
        name.0
    }
}

impl RelayName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for RelayName {
    type Error = NotAllowed;

    fn try_from(name: String) -> Result<Self, NotAllowed> {
        let is_part = |part: &str| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        };
        let allowed = name.len() <= MAX_HOST_NAME_BYTES && name.split('.').all(is_part);
        allowed
            .then_some(Self(name))
            .ok_or(NotAllowed("relay name"))
    }
}

/// One serialised `HostMessage` or `PhoneMessage`, without the padding of 6.13. The boundary does
/// not look inside: what comes from a phone still has to go through the schema's load function.
#[derive(Clone, PartialEq, Eq)]
pub struct Payload(Vec<u8>);

impl Payload {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<Vec<u8>> for Payload {
    type Error = NotAllowed;

    fn try_from(bytes: Vec<u8>) -> Result<Self, NotAllowed> {
        (1..=MAX_PAYLOAD_BYTES)
            .contains(&bytes.len())
            .then_some(Self(bytes))
            .ok_or(NotAllowed("payload length"))
    }
}

/// Request text must not get into a log.
impl fmt::Debug for Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Payload({} bytes)", self.0.len())
    }
}

/// What precedes the hash in the text that a TLS 1.3 server signs (RFC 8446, 4.4.3).
const SERVER_CERTIFICATE_VERIFY: &[u8] = b"TLS 1.3, server CertificateVerify\0";

/// The hash of a TLS 1.3 handshake, by SHA-256 or SHA-384 as its cipher suite says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TranscriptHash {
    Sha256([u8; 32]),
    Sha384([u8; 48]),
}

impl TranscriptHash {
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Sha256(hash) => hash,
            Self::Sha384(hash) => hash,
        }
    }

    pub(super) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        bytes
            .try_into()
            .map(Self::Sha256)
            .or_else(|_| bytes.try_into().map(Self::Sha384))
            .ok()
    }

    /// The text that a server signs: 64 spaces, the context, a zero byte and the hash.
    pub fn server_text(&self) -> Vec<u8> {
        [&[b' '; 64], SERVER_CERTIFICATE_VERIFY, self.as_bytes()].concat()
    }

    /// The hash in such a text, which is what TLS libraries pass to a signer. `None` for any other.
    pub fn from_server_text(text: &[u8]) -> Option<Self> {
        text.strip_prefix(&[b' '; 64])?
            .strip_prefix(SERVER_CERTIFICATE_VERIFY)
            .and_then(Self::from_bytes)
    }
}

/// A phone that may connect: the relay lets its token through, and TLS accepts its key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedPhone {
    pub pin: PhonePin,
    pub relay_token: RelayToken,
}

/// Who may connect now. It replaces what was said before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admission {
    phones: Vec<AdmittedPhone>,
    pairing: Option<RelayToken>,
}

impl Admission {
    /// With `pairing`, a phone that shows this token may connect with any TLS key.
    pub fn new(
        phones: Vec<AdmittedPhone>,
        pairing: Option<RelayToken>,
    ) -> Result<Self, NotAllowed> {
        (phones.len() <= MAX_PHONES)
            .then_some(Self { phones, pairing })
            .ok_or(NotAllowed("number of phones"))
    }

    pub fn phones(&self) -> &[AdmittedPhone] {
        &self.phones
    }

    pub fn pairing(&self) -> Option<&RelayToken> {
        self.pairing.as_ref()
    }
}

/// How urgent the push message is (9.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Urgency {
    /// A request waits.
    High,
    /// A request has ended, and its notification should go.
    Normal,
}

/// What the network process says became of a wake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeOutcome {
    /// Firebase accepted it.
    Sent,
    /// Firebase does not know the phone by this ID any more.
    Unregistered,
    RateLimited,
    /// The wakes that the relay allows for this day are used up. The core asks for no more until 00:05 UTC.
    DayUsedUp,
    /// The relay could not send it, or it is not known what became of it.
    Failed,
    /// The relay never got it.
    NotSent,
}
