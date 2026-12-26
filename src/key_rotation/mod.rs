//! Replacing `local_key` and the master key, without losing secrets or pairings.
//!
//! Everything encrypted with either key is encrypted again with new ones:
//!
//! - every secret in the store (inner layer: master key, outer layer: local_key)
//! - each device's copy of the master key, and its registration (local_key)
//! - `local_key.bin` itself (sealed by systemd-creds)
//!
//! Devices keep their own RSA keys, so they stay paired. See [`journal`] for
//! how the old files are exchanged for the new ones.

use std::{
    fmt, fs,
    future::Future,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use zeroize::Zeroizing;

use crate::{
    error::{Error, Result},
    key_store::{
        self, DeviceKind, SecureKey, DEVICE_KEYS_DIR, ENC_DEVICE_REGISTRATION_FILE,
        ENC_SECRET_KEY_FILE, LOCAL_KEY_FILE,
    },
    pass::PasswordStore,
    secret_store::PASS_SUBDIR,
};

use files::Attributes;
use journal::{Area, Entry, Journal, Phase, Preparation};

mod backup;
mod files;
mod journal;
pub mod service;
pub mod upgrade;

pub use journal::use_keys;

/// Written by versions from before the master key also encrypted secrets.
const SINGLE_LAYER: &str = "\
old single-layer format, encrypted with the local key only. The service cannot read it either, and \
rotating would lose it for good. Recover its value or discard it first; see \"Secrets in the old \
format\" in the README";

type Plaintext = Zeroizing<Vec<u8>>;

/// The moments at which tests interrupt a rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Before a file is encrypted with the new keys.
    Encrypt,
    /// After a new copy was written, before it is verified.
    Verify,
    Commit,
    /// Before a file is exchanged for its new copy.
    Switch,
    /// The new contents are beside the file, but not yet in its place.
    Replace,
    Finish,
    Erase,
}

/// A rotation of the keys in one key directory.
pub struct Rotation<'a> {
    pub key_dir: PathBuf,
    /// See [`upgrade::UPGRADE_DIR`].
    pub upgrade_dir: PathBuf,
    /// Called at each step.
    pub checkpoint: &'a (dyn Fn(Step) + Sync),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// These files now use new keys.
    Rotated(Vec<PathBuf>),
    /// Only old copies from an earlier rotation were left, and are now erased.
    Erased,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Content {
    LocalKey,
    MasterKey,
    Registration,
    Secret,
}

/// A file that is encrypted with one of the keys.
struct LiveFile {
    content: Content,
    area: Area,
    path: PathBuf,
    full_path: PathBuf,
    encrypted: Vec<u8>,
    attributes: Attributes,
}

impl LiveFile {
    fn read(content: Content, area: Area, root: &Path, path: PathBuf) -> Result<Option<Self>> {
        let full_path = root.join(&path);
        let file = files::read(root, &path)
            .map_err(|err| Error::InvalidState(format!("{}: {err}", full_path.display())))?;
        Ok(file.map(|(encrypted, attributes)| Self {
            content,
            area,
            path,
            full_path,
            encrypted,
            attributes,
        }))
    }

    fn identity(&self) -> (&Path, String) {
        (&self.full_path, files::sha256_hex(&self.encrypted))
    }
}

struct Keys {
    local: SecureKey,
    master: SecureKey,
    store: PasswordStore,
}

fn key_bytes(key: &SecureKey) -> Plaintext {
    key.unlock(|key| Zeroizing::new(key.to_vec()))
}

fn open_store(local_key: &SecureKey) -> Result<PasswordStore> {
    PasswordStore::from_env(None, key_store::key_to_passphrase(local_key))
}

impl Keys {
    fn new(local: SecureKey, master: SecureKey) -> Result<Self> {
        let store = open_store(&local)?;
        Ok(Self {
            local,
            master,
            store,
        })
    }

    fn generate() -> Result<Self> {
        Self::new(
            key_store::generate_random_secret_key()?,
            key_store::generate_random_secret_key()?,
        )
    }

    /// The plaintext a file must have if it holds one of these keys.
    fn held_key(&self, content: Content) -> Option<Plaintext> {
        match content {
            Content::LocalKey => Some(key_bytes(&self.local)),
            Content::MasterKey => Some(key_bytes(&self.master)),
            Content::Registration | Content::Secret => None,
        }
    }

    /// Decrypt `encrypted`, the contents of the file at `path`.
    async fn decrypt(&self, content: Content, path: &Path, encrypted: &[u8]) -> Result<Plaintext> {
        let plaintext = match content {
            Content::LocalKey => key_bytes(&key_store::unseal_local_key(path)?),
            Content::MasterKey | Content::Registration => {
                key_store::decrypt_aes256_gcm(&self.local, encrypted)?
                    .unlock_slice(|plaintext| Zeroizing::new(plaintext.to_vec()))
            }
            Content::Secret => match self.store.decrypt_with_key(encrypted, &self.master).await {
                Ok(value) => Zeroizing::new(value),
                Err(_) if self.store.has_single_layer(encrypted).await => {
                    return Err(Error::InvalidState(SINGLE_LAYER.into()))
                }
                Err(err) => return Err(err),
            },
        };
        match self.held_key(content) {
            Some(key) if key != plaintext => Err(Error::InvalidState(
                "it does not hold the key that is in use".into(),
            )),
            _ => Ok(plaintext),
        }
    }

    async fn encrypt(&self, content: Content, plaintext: &[u8]) -> Result<Vec<u8>> {
        match content {
            Content::LocalKey => key_store::seal_local_key(&self.local),
            Content::MasterKey | Content::Registration => {
                Ok(key_store::encrypt_aes256_gcm(&self.local, plaintext)?
                    .unlock_slice(|encrypted| encrypted.to_vec()))
            }
            Content::Secret => self.store.encrypt_with_key(plaintext, &self.master).await,
        }
    }
}

impl Rotation<'_> {
    /// Rotate the keys, or complete a rotation that was interrupted. `approve`
    /// gets the master key from a registered device, given the local key. The
    /// old keys and store are first copied to the new file `backup`. Neither
    /// happens if the interrupted rotation only has to be completed.
    pub async fn rotate<F, Fut>(&self, backup: &Path, approve: F) -> Result<Outcome>
    where
        F: FnOnce(SecureKey) -> Fut,
        Fut: Future<Output = Result<SecureKey>>,
    {
        let _no_upgrade = upgrade::exclude(&self.upgrade_dir)?;
        let _lock = journal::lock_for_rotation(&self.key_dir)?;
        match Phase::read(&self.key_dir)? {
            Phase::Switching => return self.complete(),
            Phase::Erasing => {
                journal::erase_old_copies(&self.key_dir).map_err(incomplete)?;
                return Ok(Outcome::Erased);
            }
            Phase::Preparing => journal::discard_preparation(&self.key_dir)?,
            Phase::Idle => {}
        }

        let (old, live) = self.unlock(approve).await?;
        backup::create(
            backup,
            &self.key_dir,
            &old.store.directory.join(PASS_SUBDIR),
        )?;
        if let Err(err) = self.prepare(&old, &live).await {
            // The commit itself may be what failed, after it took effect.
            if Phase::read(&self.key_dir)? == Phase::Switching {
                return Err(incomplete(err));
            }
            // Still on the old keys. If this fails too, the next run does it.
            journal::discard_preparation(&self.key_dir)?;
            return Err(err);
        }
        self.complete()
    }

    /// Check that everything can be decrypted, without changing anything.
    /// Returns the files that a rotation would replace.
    pub async fn check<F, Fut>(&self, approve: F) -> Result<Vec<PathBuf>>
    where
        F: FnOnce(SecureKey) -> Fut,
        Fut: Future<Output = Result<SecureKey>>,
    {
        let _no_upgrade = upgrade::exclude(&self.upgrade_dir)?;
        let _lock = use_keys(&self.key_dir)?;
        let (_, live) = self.unlock(approve).await?;
        Ok(live.into_iter().map(|file| file.full_path).collect())
    }

    /// The keys in use and every file that is encrypted with them, all of which decrypt.
    async fn unlock<F, Fut>(&self, approve: F) -> Result<(Keys, Vec<LiveFile>)>
    where
        F: FnOnce(SecureKey) -> Fut,
        Fut: Future<Output = Result<SecureKey>>,
    {
        let local = key_store::unseal_local_key(&self.key_dir.join(LOCAL_KEY_FILE))?;
        // Before asking for approval, find out what can be found out without it.
        let store_dir = open_store(&local)?.directory;
        self.find_files(&store_dir)?;

        let master = approve(local.clone()).await?;
        let keys = Keys::new(local, master)?;
        let live = self.find_files(&store_dir)?;
        let mut problems = vec![];
        for file in &live {
            if let Err(err) = keys
                .decrypt(file.content, &file.full_path, &file.encrypted)
                .await
            {
                problems.push(format!("{}: {err}", file.full_path.display()));
            }
        }
        if problems.is_empty() {
            Ok((keys, live))
        } else {
            Err(Error::InvalidState(format!(
                "nothing was changed, because {} of {} files cannot be decrypted:\n{}",
                problems.len(),
                live.len(),
                problems.join("\n")
            )))
        }
    }

    /// Everything that is encrypted with either key. Files whose keys are about
    /// to be destroyed must not be missed, so anything unclear is an error.
    fn find_files(&self, store_dir: &Path) -> Result<Vec<LiveFile>> {
        let mut found = vec![];
        for path in find_secrets(store_dir, Path::new(PASS_SUBDIR))? {
            found.extend(LiveFile::read(
                Content::Secret,
                Area::Store,
                store_dir,
                path,
            )?);
        }
        if found.is_empty() {
            return Err(Error::InvalidState(format!(
                "there are no secrets in {}, so this may be the wrong store",
                store_dir.join(PASS_SUBDIR).display()
            )));
        }

        for kind in DeviceKind::ALL {
            let kind_dir = Path::new(DEVICE_KEYS_DIR).join(kind.dir_name());
            for (name, file_type) in list(&self.key_dir.join(&kind_dir))? {
                if !file_type.is_dir() {
                    continue;
                }
                for (file, content) in [
                    (ENC_DEVICE_REGISTRATION_FILE, Content::Registration),
                    (ENC_SECRET_KEY_FILE, Content::MasterKey),
                ] {
                    let path = kind_dir.join(&name).join(file);
                    found.extend(LiveFile::read(content, Area::Keys, &self.key_dir, path)?);
                }
            }
        }
        if !found.iter().any(|file| file.content == Content::MasterKey) {
            return Err(Error::InvalidState("no device is registered".into()));
        }

        found.extend(LiveFile::read(
            Content::LocalKey,
            Area::Keys,
            &self.key_dir,
            LOCAL_KEY_FILE.into(),
        )?);
        Ok(found)
    }

    /// Write and verify a new copy of every file, then commit to them.
    async fn prepare(&self, old: &Keys, live: &[LiveFile]) -> Result {
        let new = Keys::generate()?;
        let preparation = Preparation::start(&self.key_dir)?;
        let mut entries = vec![];
        for file in live {
            (self.checkpoint)(Step::Encrypt);
            let current = old
                .decrypt(file.content, &file.full_path, &file.encrypted)
                .await?;
            let plaintext = new.held_key(file.content).unwrap_or(current);
            let encrypted = new.encrypt(file.content, &plaintext).await?;
            let copy = preparation.write(file.area, &file.path, &file.encrypted, &encrypted)?;

            (self.checkpoint)(Step::Verify);
            let written = fs::read(&copy)?;
            if new.decrypt(file.content, &copy, &written).await? != plaintext {
                return Err(Error::InvalidState(format!(
                    "nothing was changed, because the new copy of {} is not correct",
                    file.full_path.display()
                )));
            }
            entries.push(Entry {
                area: file.area,
                path: file.path.clone(),
                old_sha256: files::sha256_hex(&file.encrypted),
                new_sha256: files::sha256_hex(&written),
                attributes: file.attributes.clone(),
            });
        }

        let store_dir = old.store.directory.clone();
        let now = self.find_files(&store_dir)?;
        if !now
            .iter()
            .map(LiveFile::identity)
            .eq(live.iter().map(LiveFile::identity))
        {
            return Err(Error::InvalidState(
                "nothing was changed, because something else is changing the store".into(),
            ));
        }
        (self.checkpoint)(Step::Commit);
        preparation.commit(&Journal { store_dir, entries })
    }

    /// Everything from the commit on. This needs no keys.
    fn complete(&self) -> Result<Outcome> {
        let journal = journal::switch(&self.key_dir, self.checkpoint)
            .and_then(|journal| {
                (self.checkpoint)(Step::Erase);
                journal::erase_old_copies(&self.key_dir)?;
                Ok(journal)
            })
            .map_err(incomplete)?;
        Ok(Outcome::Rotated(
            journal
                .entries
                .iter()
                .map(|entry| match entry.area {
                    Area::Keys => self.key_dir.join(&entry.path),
                    Area::Store => journal.store_dir.join(&entry.path),
                })
                .collect(),
        ))
    }
}

/// Every failure after the commit is reported like this, because the service
/// may not start and the way out is always the same.
fn incomplete(err: Error) -> Error {
    Error::InvalidState(format!(
        "the rotation is not complete, but nothing is lost. Do not run any other setup command. \
         Solve this problem, then run this command again to complete it (no approval needed): {err}"
    ))
}

/// The entries of a directory in a fixed order; none if it does not exist.
fn list(dir: &Path) -> Result<Vec<(PathBuf, fs::FileType)>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(vec![]),
        Err(err) => return Err(err.into()),
    };
    let mut entries = entries
        .map(|entry| {
            let entry = entry?;
            Ok((entry.file_name().into(), entry.file_type()?))
        })
        .collect::<Result<Vec<(PathBuf, fs::FileType)>>>()?;
    entries.sort_by(|(a, _), (b, _)| a.cmp(b));
    Ok(entries)
}

/// Every `.gpg` file below `dir`, including those the service would ignore.
fn find_secrets(store_dir: &Path, dir: &Path) -> Result<Vec<PathBuf>> {
    let mut secrets = vec![];
    for (name, file_type) in list(&store_dir.join(dir))? {
        let path = dir.join(name);
        if file_type.is_dir() {
            secrets.extend(find_secrets(store_dir, &path)?);
        } else if file_type.is_symlink() {
            return Err(Error::InvalidState(format!(
                "{} is a symlink; move it out of the store",
                store_dir.join(path).display()
            )));
        } else if path.extension().is_some_and(|extension| extension == "gpg") {
            secrets.push(path);
        }
    }
    Ok(secrets)
}

/// Copies this tool does not know the exact place of. The old keys still open them.
pub struct StaleCopies;

impl fmt::Display for StaleCopies {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "\
Copies made before this rotation can still be decrypted with the old keys, and restoring one
would mix old and new keys. Restore the backup only as the README describes. Once approvals and secrets work, destroy these yourself if they exist:
  - /var/backups/alohomora-upgrade: upgrade backups of the key directory
  - /opt/alohomora-upgrade/previous: older programs, which may expose the new keys if rolled back to
  - /root/cred-recovery, and any disk image, snapshot or copied home directory of a host migration
  - the backup this command made, and any other backup of the key directory or the store
  - an older store that is no longer used, such as ~/.password-store/secret-service after a move
",
        )
    }
}
