//! Identifiers. They are bytes that the host made or derived, never text that someone chose, so no
//! label can become part of a key or a path.

use std::fmt;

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

impl DeviceId {
    pub(super) fn generate() -> Result<Self> {
        crypto::random_bytes().map(Self)
    }
}
