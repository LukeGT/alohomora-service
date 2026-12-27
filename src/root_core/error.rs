use std::io;

use super::ids::DeviceId;

pub type Result<T> = std::result::Result<T, StoreError>;

/// What can go wrong in the store. No variant ever carries key material or a secret.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("the store's directory: {0}")]
    Io(#[from] io::Error),
    #[error("the store's database: {0}")]
    Database(Box<redb4::Error>),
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
    #[error("could not sign")]
    Sign,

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

    /// The disk did not confirm that the rotated store took the old one's place. One of the two is
    /// there, complete, but anything written now could be lost with the change of name. So the
    /// store is closed, and has to be opened again.
    #[error("the disk did not confirm the rotated store, so it has to be opened again: {0}")]
    Unconfirmed(io::Error),
    #[error("the store is closed, and has to be opened again")]
    Closed,
}

/// `redb` has one error type for each operation. All of them convert into `redb4::Error`.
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
    redb4::DatabaseError,
    redb4::TransactionError,
    redb4::TableError,
    redb4::StorageError,
    redb4::CommitError
);
