//! Identifiers of stored collections and secrets.
//!
//! An id is both a file name inside the store and a D-Bus object path element,
//! so it is limited to `[A-Za-z0-9_]`. Every path in the store is built from
//! these types: new ids come from `generate`, ids read back from disk or from
//! the database go through `parse`.

use std::{fmt, sync::Arc};

use nanoid::nanoid;

use super::{slugify, NANOID_ALPHABET};
use crate::error::{Error, Result};

/// Longest file name on Linux filesystems.
const NAME_MAX: usize = 255;
/// Longest part of a label that is carried over into a generated id.
const MAX_SLUG_LEN: usize = 64;

fn parse_id(id: &str, max_len: usize) -> Result<Arc<str>> {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    if (1..=max_len).contains(&id.len()) && id.bytes().all(allowed) {
        Ok(id.into())
    } else {
        Err(Error::InvalidRequest("invalid identifier".into()))
    }
}

/// A readable but unique id: the shortened slug of `label` and a random suffix.
fn generate_id(label: &str) -> Arc<str> {
    // slugs are ASCII, so chars are bytes
    let slug: String = slugify(label).chars().take(MAX_SLUG_LEN).collect();
    format!("{slug}_{}", nanoid!(4, &NANOID_ALPHABET)).into()
}

macro_rules! define_id {
    ($(#[$doc:meta])* $name:ident, $max_len:expr) => {
        $(#[$doc])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        pub struct $name(Arc<str>);

        impl $name {
            pub fn parse(id: &str) -> Result<Self> {
                parse_id(id, $max_len).map(Self)
            }

            pub fn generate(label: &str) -> Self {
                Self(generate_id(label))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

define_id!(
    /// Id of a collection, and the name of its directory.
    CollectionId,
    NAME_MAX
);
define_id!(
    /// Id of a secret within its collection, and the stem of its `.gpg` file.
    SecretId,
    NAME_MAX - ".gpg".len()
);

impl SecretId {
    /// An id for a secret without a label.
    pub fn random() -> Self {
        Self(nanoid!(8, &NANOID_ALPHABET).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::hostile_names;

    #[test]
    fn parse_rejects_hostile_names() {
        for name in hostile_names() {
            assert!(CollectionId::parse(&name).is_err(), "{name:?}");
            assert!(SecretId::parse(&name).is_err(), "{name:?}");
        }
    }

    #[test]
    fn parse_accepts_names_up_to_the_file_name_limit() {
        for name in ["Default", "login", "my_keyring_aB3_", "_x1y2", "0"] {
            assert_eq!(CollectionId::parse(name).unwrap().as_str(), name);
            assert_eq!(SecretId::parse(name).unwrap().as_str(), name);
        }
        assert!(CollectionId::parse(&"a".repeat(255)).is_ok());
        assert!(CollectionId::parse(&"a".repeat(256)).is_err());
        assert!(SecretId::parse(&"a".repeat(251)).is_ok());
        assert!(SecretId::parse(&"a".repeat(252)).is_err());
    }

    #[test]
    fn generated_ids_are_valid_for_any_label() {
        for label in hostile_names().iter().map(String::as_str).chain(["Login"]) {
            let id = CollectionId::generate(label);
            assert_eq!(CollectionId::parse(id.as_str()).unwrap(), id, "{label:?}");
            let id = SecretId::generate(label);
            assert_eq!(SecretId::parse(id.as_str()).unwrap(), id, "{label:?}");
            assert!(id.as_str().len() <= MAX_SLUG_LEN + 5);
        }
        assert!(SecretId::parse(SecretId::random().as_str()).is_ok());
    }
}
