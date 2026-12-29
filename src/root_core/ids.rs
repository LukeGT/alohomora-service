//! Identifiers. They are bytes that the host made or derived, never text that someone chose, so no
//! label can become part of a key or a path.

use std::fmt;

use serde::{de::Error, Deserialize, Deserializer, Serialize, Serializer};

use super::{crypto, Result};

macro_rules! define_id {
    ($(#[$doc:meta])* $name:ident, $len:literal) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name([u8; $len]);

        impl $name {
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }
        }

        /// Lower-case hexadecimal.
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({self})", stringify!($name))
            }
        }
    };
}

/// The exact inverse of an identifier's `Display`: no other spelling is accepted.
pub(super) fn parse_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let digits = text.as_bytes();
    if digits.len() != 2 * N {
        return None;
    }
    let mut bytes = [0; N];
    for (byte, pair) in bytes.iter_mut().zip(digits.as_chunks::<2>().0) {
        *byte = (hex_digit(pair[0])? << 4) | hex_digit(pair[1])?;
    }
    Some(bytes)
}

fn hex_digit(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

define_id!(
    /// An item: 16 random bytes.
    ItemId,
    16
);
define_id!(
    /// A collection: 16 random bytes.
    CollectionId,
    16
);
define_id!(
    /// A device. For a phone it is `H(SPKI(U))`, for an emergency device 32 random bytes.
    DeviceId,
    32
);
define_id!(
    /// The host's identity: `H(SPKI(host key))`.
    HostPin,
    32
);

define_id!(
    /// `H("alohomora request" || host_pin || device_id || request_bytes)` (6.1).
    RequestHash,
    32
);

define_id!(
    /// Which request it is, for as long as it waits, also if the core is restarted meanwhile. Made and
    /// checked in [`super::requests`].
    RequestId,
    32
);

impl ItemId {
    pub(super) fn generate() -> Result<Self> {
        crypto::random_bytes().map(Self)
    }
}

impl CollectionId {
    pub(super) fn generate() -> Result<Self> {
        crypto::random_bytes().map(Self)
    }
}

impl RequestId {
    /// For a request that cannot come back.
    pub(super) fn generate() -> Result<Self> {
        crypto::random_bytes().map(Self)
    }
}

/// As text, wherever something of ours keeps it or sends it on: the inverse of `Display`.
macro_rules! define_text_form {
    ($($name:ident),+) => {
        $(impl TryFrom<String> for $name {
            type Error = NotAnId;

            fn try_from(text: String) -> std::result::Result<Self, NotAnId> {
                parse_hex(&text).map(Self).ok_or(NotAnId)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(
                deserializer: D,
            ) -> std::result::Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                Self::try_from(text).map_err(D::Error::custom)
            }
        })+
    };
}

define_text_form!(DeviceId, RequestId, ItemId, CollectionId);

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not an id")]
pub struct NotAnId;

impl DeviceId {
    pub(super) fn generate() -> Result<Self> {
        crypto::random_bytes().map(Self)
    }
}
