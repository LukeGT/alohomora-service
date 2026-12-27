use std::io;

use super::ids::DeviceId;

pub type Result<T> = std::result::Result<T, StoreError>;

/// What can go wrong in the store. No variant ever carries key material or a secret.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("the store's directory: {0}")]
    Io(#[from] io::Error),
    #[error("the store's database: {0}")]
    Database(Box<redb::Error>),
    #[error("the operating system gave no random bytes")]
    Random,
    #[error("no locked memory for a key: {0}")]
    LockedMemory(String),
    #[error("the local key could not be sealed or unsealed: {0}")]
    Seal(String),
    #[error("Argon2id: {0}")]
    Argon2(argon2::Error),
    #[error("could not encrypt")]
    Encrypt,

    #[error("the store's directory must be owned by this user, with mode 0700")]
    UnsafeDirectory,
    #[error("the store is in use by another process")]
    InUse,
    #[error("a store exists already")]
    AlreadyExists,
    #[error("there is no store")]
    Missing,
    /// Changed, swapped or damaged data, or the wrong local key: they look the same.
    #[error("{0} is damaged, or belongs to another store")]
    Damaged(&'static str),

    /// A master key from before a rotation, whether it came from a device or from a grant.
    #[error("this device holds an outdated key; pair it again")]
    OutdatedKey,
    /// What a device returned does not open. There is deliberately no reason in it (6.4).
    #[error("the approval was refused")]
    Refused,

    #[error("no such {0}")]
    NotFound(&'static str),
    #[error("a label must not be empty")]
    EmptyLabel,
    #[error("the alias is in use by another collection")]
    AliasInUse,
    #[error("the device's {0} is not of an accepted kind")]
    UnsuitableKey(&'static str),
    #[error("this device is paired already")]
    DeviceExists,
    #[error("the store has a master key already")]
    AlreadyInitialised,
    #[error("the last device cannot be removed")]
    LastDevice,
    #[error("rotation needs a passphrase for the emergency device {0}")]
    PassphraseNeeded(DeviceId),
    #[error("{0} is not an emergency device")]
    NotAnEmergencyDevice(DeviceId),

    /// The new store is in place and in use, but the disk did not confirm it. After a power cut
    /// either the old or the new one is there, complete.
    #[error("the new store is in use, but could not be confirmed on the disk: {0}")]
    Unconfirmed(io::Error),
}

/// `redb` has one error type for each operation. All of them convert into `redb::Error`.
macro_rules! from_redb {
    ($($error:ty),+) => {
        $(impl From<$error> for StoreError {
            fn from(error: $error) -> Self {
                Self::Database(Box::new(error.into()))
            }
        })+
    };
}

from_redb!(
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError
);
