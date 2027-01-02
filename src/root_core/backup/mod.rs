//! A backup: one file with the whole store and the local key, encrypted under a recovery code (10).
//!
//! | Part of the file | What it is |
//! | --- | --- |
//! | [`START`] | What kind of file it is |
//! | Any number of parts | 4 bytes with the length, big-endian, and `AEAD(HKDF("", code, "alohomora backup key"), contents, aad = "alohomora backup" \|\| number)`, where the number counts the parts from 0 in 8 bytes, big-endian |
//!
//! | Number | Contents |
//! | --- | --- |
//! | 0 | The local key |
//! | 1 | [`About`], as JSON |
//! | 2 and on | A file of the store: its path in the store's folder, a zero byte, and the file as it is on the disk |
//! | The last | Nothing. So a file that was cut off is noticed |
//!
//! **The recovery code alone opens no secret.** It gives the local key, but the master key is still inside
//! the layer of a phone or of the backup password (5.3).
//!
//! **A restore works in memory** ([`MemoryDisk`]) until the store is as it has to be: without the devices
//! that the user did not confirm, and with a new master key ([`renew`]). Only then is anything written, and
//! [`install`] puts all of it in place in one step. So a restore that ends early has changed nothing, and no
//! daemon ever runs with a device that should be gone.

mod install;
mod memory;
#[cfg(test)]
pub mod tests;

use std::io::{self, Read};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{
    crypto::{self, label, DerivedKey, OVERHEAD},
    disk::{Disk, MOST_BYTES},
    ids::parse_hex,
    keys::{Argon2Cost, LocalKey, MasterKey, Passphrase},
    locked::Locked,
    store::{
        backup::{make_folder, put_back},
        records, Item, Problem, RotatedPassphrase, Store,
    },
    tasks::BACKUP_PASSWORD,
    Result, StoreError,
};
use crate::boundary::RelayName;

pub use install::{install, require_no_store};
pub use memory::MemoryDisk;

const START: &[u8] = b"Alohomora backup\n";
/// A part holds one file of the store, and its path.
const MOST_IN_A_PART: u64 = MOST_BYTES + 1024;
const CODE_LEN: usize = 16;
/// Of the code's letters, how many are together.
const GROUP: usize = 4;

/// 128 random bits. It is shown once, and stored nowhere.
pub struct RecoveryCode(Locked<CODE_LEN>);

impl RecoveryCode {
    pub fn generate() -> Result<Self> {
        Locked::random().map(Self)
    }

    /// As the user reads it: hexadecimal, in groups.
    pub fn to_text(&self) -> Zeroizing<String> {
        // Room for all of it, so that no copy is left behind.
        let mut text = Zeroizing::new(String::with_capacity(4 * CODE_LEN));
        self.0.expose(|code| {
            for (at, digit) in code
                .iter()
                .flat_map(|byte| [byte >> 4, byte & 15])
                .enumerate()
            {
                if at > 0 && at % GROUP == 0 {
                    text.push('-');
                }
                text.push(char::from_digit(digit.into(), 16).expect("it is below 16"));
            }
        });
        text
    }

    /// However it was typed: spaces, hyphens and capital letters do not matter. `None` if it cannot be one.
    pub fn parse(typed: &str) -> Result<Option<Self>> {
        let mut digits = Zeroizing::new(String::with_capacity(typed.len()));
        digits.extend(
            typed
                .chars()
                .filter(|letter| !letter.is_whitespace() && *letter != '-')
                .map(|letter| letter.to_ascii_lowercase()),
        );
        let code = parse_hex::<CODE_LEN>(&digits).map(Zeroizing::new);
        let code = code.map(|code| Locked::copy_of(&code[..])).transpose()?;
        Ok(code.flatten().map(Self))
    }

    fn key(&self) -> Result<DerivedKey> {
        self.0
            .expose(|code| crypto::derive(code, label::BACKUP_KEY))
    }
}

/// What a backup says of itself, before anything in it is opened.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct About {
    /// The machine's name.
    pub host: String,
    /// In seconds since 1970.
    pub created: i64,
    /// The phones know no other relay than the one that they were paired through.
    pub relay: RelayName,
}

/// Why a file is no backup that can be restored. The texts are for the user.
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("This file is not a backup of Alohomora.")]
    NotABackup,
    /// They look the same.
    #[error(
        "This recovery code does not open the backup: it is another one's, or the file is damaged."
    )]
    WrongCode,
    #[error("The code is right, but the backup is damaged or incomplete.")]
    Damaged,
    #[error("Cannot read the backup: {0}")]
    Io(io::Error),
    #[error("Cannot open the backup: {0}.")]
    Store(#[from] StoreError),
}

fn number(part: u64) -> [u8; 8] {
    part.to_be_bytes()
}

/// Encrypts one part after the other.
struct Parts<W> {
    key: DerivedKey,
    next: u64,
    give: W,
}

impl<W: FnMut(Vec<u8>) -> Result<()>> Parts<W> {
    fn add(&mut self, contents: &[u8]) -> Result<()> {
        let aad = [label::BACKUP.as_bytes(), &number(self.next)];
        let length = contents.len() + OVERHEAD;
        let mut part = vec![0; 4 + length];
        let (head, sealed) = part.split_at_mut(4);
        let length = u32::try_from(length).map_err(|_| StoreError::TooLarge)?;
        head.copy_from_slice(&length.to_be_bytes());
        self.key.seal_into(contents, &aad, sealed)?;
        self.next += 1;
        (self.give)(part)
    }
}

/// Makes a backup, and gives it to `give` piece by piece. Returns what is not in it, because it cannot be
/// read.
pub fn write<D: Disk>(
    store: &Store<D>,
    about: &About,
    code: &RecoveryCode,
    mut give: impl FnMut(Vec<u8>) -> Result<()>,
) -> Result<Vec<Problem>> {
    give(START.to_vec())?;
    let mut parts = Parts {
        key: code.key()?,
        next: 0,
        give,
    };
    store.local_key().expose(|key| parts.add(key))?;
    parts.add(&records::encode(about))?;
    let left_out =
        store.back_up(|path, contents| parts.add(&[path.as_bytes(), &[0], contents].concat()))?;
    parts.add(&[])?;
    Ok(left_out)
}

/// A backup that was read, in memory. Nothing of it is on the disk.
pub struct Backup {
    pub about: About,
    local_key: LocalKey,
    files: MemoryDisk,
    emergency_cost: Argon2Cost,
}

/// Reads one part after the other.
struct Reader<R> {
    key: DerivedKey,
    next: u64,
    from: R,
}

impl<R: Read> Reader<R> {
    fn sealed(&mut self) -> std::result::Result<Vec<u8>, BackupError> {
        let mut length = [0; 4];
        read_exactly(&mut self.from, &mut length)?;
        let length = u32::from_be_bytes(length);
        if u64::from(length) > MOST_IN_A_PART {
            return Err(BackupError::Damaged);
        }
        let mut sealed = Vec::new();
        // Not reserved at once, because nothing has confirmed the length yet.
        let read = (&mut self.from)
            .take(length.into())
            .read_to_end(&mut sealed);
        if read.map_err(BackupError::Io)? != length as usize {
            return Err(BackupError::Damaged);
        }
        Ok(sealed)
    }

    /// Hands the next part to `open`, with what it has to be bound to.
    fn part<T>(
        &mut self,
        open: impl FnOnce(&DerivedKey, &[u8], &[&[u8]]) -> Option<T>,
    ) -> std::result::Result<T, BackupError> {
        let sealed = self.sealed()?;
        let aad = [label::BACKUP.as_bytes(), &number(self.next)];
        self.next += 1;
        open(&self.key, &sealed, &aad).ok_or(BackupError::Damaged)
    }

    fn contents(&mut self) -> std::result::Result<Zeroizing<Vec<u8>>, BackupError> {
        self.part(DerivedKey::open)
    }
}

fn read_exactly(from: &mut impl Read, into: &mut [u8]) -> std::result::Result<(), BackupError> {
    from.read_exact(into).map_err(|error| match error.kind() {
        io::ErrorKind::UnexpectedEof => BackupError::Damaged,
        _ => BackupError::Io(error),
    })
}

impl Backup {
    /// Reads all of it, and opens whatever the local key opens. So a file that was changed or cut off
    /// anywhere is refused.
    pub fn read(from: impl Read, code: &RecoveryCode) -> std::result::Result<Self, BackupError> {
        Self::read_with_cost(from, code, Argon2Cost::STANDARD)
    }

    pub(crate) fn read_with_cost(
        mut from: impl Read,
        code: &RecoveryCode,
        emergency_cost: Argon2Cost,
    ) -> std::result::Result<Self, BackupError> {
        let mut start = [0; START.len()];
        match read_exactly(&mut from, &mut start) {
            Ok(()) if start == START => {}
            Err(error @ BackupError::Io(_)) => return Err(error),
            _ => return Err(BackupError::NotABackup),
        }
        let mut parts = Reader {
            key: code.key()?,
            next: 0,
            from,
        };
        // The first one tells whether the code is right.
        let local_key = parts.part(|key, sealed, aad| {
            LocalKey::filled(|local_key| {
                let opened = key.open_into(sealed, aad, local_key);
                opened.ok_or(StoreError::Refused)
            })
            .ok()
        });
        let local_key = local_key.map_err(|error| match error {
            BackupError::Damaged => BackupError::WrongCode,
            error => error,
        })?;
        let damaged = |_| BackupError::Damaged;
        let about = records::decode(&parts.contents()?, "the backup").map_err(damaged)?;
        let files = MemoryDisk::default();
        make_folder(&files)?;
        loop {
            let file = parts.contents()?;
            if file.is_empty() {
                break;
            }
            let end = file.iter().position(|byte| *byte == 0);
            let (path, contents) = file.split_at(end.ok_or(BackupError::Damaged)?);
            let path = std::str::from_utf8(path).map_err(|_| BackupError::Damaged)?;
            // Also if the same path is there twice.
            put_back(&files, path, &contents[1..]).map_err(damaged)?;
        }
        if parts.from.read(&mut [0]).map_err(BackupError::Io)? != 0 {
            return Err(BackupError::Damaged);
        }
        let backup = Self {
            about,
            local_key,
            files,
            emergency_cost,
        };
        let problems = backup.open().and_then(|store| store.problems());
        // A collection may be missing beside its items, as in the store.
        let is_whole = problems.is_ok_and(|problems| !problems.iter().any(Problem::is_a_loss));
        is_whole.then_some(backup).ok_or(BackupError::Damaged)
    }

    /// The store in it. Whatever is done to that stays in memory, and the backup itself does not change.
    pub fn open(&self) -> Result<Store<MemoryDisk>> {
        open(&self.files, &self.local_key, self.emergency_cost)
    }

    /// A store that is the same as this one of the backup is now, for changes of its own.
    pub fn copy(&self, store: &Store<MemoryDisk>) -> Result<Store<MemoryDisk>> {
        open(store.disk(), &self.local_key, self.emergency_cost)
    }
}

fn open(files: &MemoryDisk, local_key: &LocalKey, cost: Argon2Cost) -> Result<Store<MemoryDisk>> {
    Store::open_with_cost(files.copy(), local_key.copy()?, cost)
}

/// The secrets that this master key does not open, which only a try can tell.
pub fn unreadable_secrets<D: Disk>(store: &Store<D>, master: &MasterKey) -> Result<Vec<Item>> {
    let mut unreadable = vec![];
    for item in store.items()? {
        match store.read_secret(master, &item.id) {
            Ok(_) => {}
            Err(StoreError::Damaged(_)) => unreadable.push(item),
            Err(error) => return Err(error),
        }
    }
    Ok(unreadable)
}

/// Gives a restored store a new master key, with this as the backup password. Whatever a removed device
/// still holds opens nothing after that.
pub fn renew<D: Disk>(
    store: &mut Store<D>,
    master: &MasterKey,
    password: Passphrase,
) -> Result<()> {
    // There may have been none, if its record was damaged.
    store.replace_emergency(master, BACKUP_PASSWORD.to_owned(), &password)?;
    let id = store.emergency_device()?;
    store.rotate(master, &[(id, RotatedPassphrase::Keep(password))].into())
}
