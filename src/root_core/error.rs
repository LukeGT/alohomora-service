use std::io;

use super::{
    ids::DeviceId,
    store::{CheckConflict, Problem},
};

pub type Result<T> = std::result::Result<T, StoreError>;

/// What can go wrong in the store. No variant ever carries key material or a secret.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("the store's directory: {0}")]
    Io(#[from] io::Error),
    #[error("{path}: {cause}")]
    File { path: String, cause: io::Error },
    /// The disk failed once something had been changed already. That counts now, but may not after a
    /// power cut, so it is not certain either way.
    #[error("the disk failed after the change had begun, so it may have been done: {0}")]
    MayBeDone(Box<StoreError>),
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

    /// The master key opens no copy of the check value. It is from before a rotation, whether it
    /// came from a device or from a grant, or both copies are damaged. Nothing can tell which.
    #[error(
        "This key does not match the store's check value. The device may be outdated, or the check \
         value damaged. Nothing was read or changed."
    )]
    OutdatedKey,
    /// Nothing can tell which of the two is the current one, so no key is accepted.
    #[error("{0}")]
    ConflictingCheckValues(CheckConflict),
    /// What a device returned does not open. There is deliberately no reason in it (6.4).
    #[error("the approval was refused")]
    Refused,

    #[error("no phone that is paired can approve this")]
    NoPhone,
    #[error("no such {0}")]
    NotFound(&'static str),
    #[error(
        "nothing was found, but not every secret can be read, so it may be there. `sudo alohomora devices` \
         says what is wrong"
    )]
    MayBeUnreadable,
    #[error(
        "more than one collection cannot be read, and any of them may be the default one, so none can be \
         repaired. `sudo alohomora devices` says what is wrong"
    )]
    MayBeDefault,
    #[error("the default collection cannot be deleted while there are others")]
    IsDefault,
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
    #[error(
        "the backup password cannot be read, so the last phone that can approve cannot be removed"
    )]
    LastDevice,
    #[error("the backup password cannot be removed, only replaced")]
    OnlyReplaceable,
    #[error("this device cannot be read, and it may be the backup password, so it stays")]
    MayBePassphrase,
    /// There never was a device.
    #[error("there is no backup password yet")]
    NotSetUp,
    #[error(
        "no phone and no backup password can be read, so nobody could open the secrets in a backup"
    )]
    NothingOpens,
    /// Its record is damaged or missing, or the disk does not give it.
    #[error("the backup password cannot be read")]
    UnreadablePassphrase,
    #[error("rotation needs the backup password for the device {0}")]
    PassphraseNeeded(DeviceId),
    #[error("{0} is not an emergency device")]
    NotAnEmergencyDevice(DeviceId),

    /// A rotation deletes the old folder, so it must not start while something in there cannot be
    /// carried over. Restore each from a backup, delete it, or move it away.
    #[error("the master key cannot be changed yet: {}", list(.0))]
    RotationBlocked(Vec<Problem>),
    #[error("the file system cannot exchange two folders in one step, so nothing was changed")]
    ExchangeUnsupported,
    /// The new device is in place, and the one that it replaces can approve nothing any more, but
    /// that is not finished: a file has to be deleted or renamed. The next start, or the next
    /// device that is added, does it.
    #[error("the new device replaced {device}, but that could not be finished yet: {cause}")]
    NotReplaced {
        device: DeviceId,
        cause: Box<StoreError>,
    },
    /// The disk failed while this new device was stored, and it could not be taken away again. It
    /// counts now, but may not after a power cut. [`Store::confirm_device`] tells once the disk works.
    ///
    /// [`Store::confirm_device`]: super::store::Store::confirm_device
    #[error("{cause}")]
    DeviceUnconfirmed {
        device: DeviceId,
        cause: Box<StoreError>,
    },
    #[error("this is too large to be stored")]
    TooLarge,

    /// The disk did not confirm that the new folder took the old one's place. One of the two is
    /// there, complete, but anything written now could be lost with the change of name. So the
    /// store is closed, and has to be opened again.
    #[error("the disk did not confirm the new folder, so the store has to be opened again: {0}")]
    Unconfirmed(io::Error),
    #[error("the store is closed, and has to be opened again")]
    Closed,
}

impl StoreError {
    pub(super) fn may_be_done(self) -> Self {
        match self {
            Self::MayBeDone(_) => self,
            cause => Self::MayBeDone(Box::new(cause)),
        }
    }
}

fn list(problems: &[Problem]) -> String {
    let problems: Vec<_> = problems.iter().map(ToString::to_string).collect();
    problems.join("; ")
}
