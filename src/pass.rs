use secure_types::SecureString;
use std::{
    collections::{HashMap, HashSet},
    env, fmt,
    fs::{FileType, Metadata},
    io::{self, ErrorKind},
    path::{Component, Path, PathBuf},
    process::Stdio,
};
use tokio::{
    fs::{
        metadata, read, read_dir, read_to_string, remove_dir_all, remove_file, rename, DirBuilder,
        File, OpenOptions,
    },
    io::AsyncWriteExt,
    process::Command,
};
use zeroize::Zeroizing;

use crate::{
    error::{Error, Result},
    key_store::{self, SecureKey},
};

/// `$PASSWORD_STORE_DIR`, or `password-store` in the key directory. The daemon and
/// the setup tool must agree on it.
pub fn default_directory() -> PathBuf {
    env::var_os("PASSWORD_STORE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| key_store::get_key_dir().join("password-store"))
}

pub struct PasswordStore {
    pub directory: PathBuf,
    gpg_opts: Option<String>,
    symmetric_gpg_passphrase: SecureString,
    file_mode: u32,
    dir_mode: u32,
}

impl fmt::Debug for PasswordStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordStore")
            .field("directory", &self.directory)
            .field("gpg_opts", &self.gpg_opts)
            .field("file_mode", &self.file_mode)
            .field("dir_mode", &self.dir_mode)
            .finish_non_exhaustive()
    }
}

/// Write the entries of a directory to disk.
async fn sync_dir(dir: &Path) -> Result {
    Ok(File::open(dir).await?.sync_all().await?)
}

impl PasswordStore {
    /// Initialize this PasswordStore instance from env vars
    pub fn from_env(
        password_store_dir: Option<PathBuf>,
        symmetric_gpg_passphrase: SecureString,
    ) -> Result<Self> {
        let mut env: HashMap<String, String> = env::vars().collect();

        let directory = password_store_dir.unwrap_or_else(default_directory);

        let gpg_opts = env.remove("PASSWORD_STORE_GPG_OPTS");

        let umask = env
            .get("PASSWORD_STORE_UMASK")
            .and_then(|s| u32::from_str_radix(s, 8).ok())
            .unwrap_or(0o077);

        // lower 3 octal digits
        let dir_mode = !umask & 0o777;
        // lower 3 digits without execute bit
        let file_mode = !(umask | 0o111) & 0o777;

        Ok(Self {
            directory,
            gpg_opts,
            symmetric_gpg_passphrase,
            dir_mode,
            file_mode,
        })
    }

    /// Resolve a path relative to the store. Anything that could lead outside
    /// (absolute, `..`) or names the store itself is refused; symlinks are not checked.
    fn resolve(&self, path: impl AsRef<Path>) -> Result<PathBuf> {
        let path = path.as_ref();
        let is_inside = path
            .components()
            .all(|component| matches!(component, Component::Normal(_)));
        if is_inside && !path.as_os_str().is_empty() {
            Ok(self.directory.join(path))
        } else {
            Err(Error::InvalidRequest("path outside the store".into()))
        }
    }

    fn get_full_secret_path(&self, path: impl AsRef<Path>) -> Result<PathBuf> {
        let mut path = self.resolve(path)?;

        // add .gpg to the end if necessary
        if !path.ends_with(".gpg") {
            let os_str = path.as_mut_os_string();
            os_str.push(".gpg");
        };

        Ok(path)
    }

    fn make_gpg_process(&self) -> Command {
        let mut command = Command::new("gpg");

        // apply the gpg opts
        if let Some(opts) = &self.gpg_opts {
            command.args(opts.split_ascii_whitespace());
        }

        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        command
    }

    /// Run gpg with `args`, feeding it `passphrase` and then `input` on stdin, and return its stdout.
    ///
    /// The passphrase must never go in argv or the environment: any local process can read a
    /// process's argv from /proc. With `--passphrase-fd 0`, gpg takes the first line of stdin as the
    /// passphrase and leaves the rest as its input.
    async fn run_symmetric_gpg(
        &self,
        args: &[&str],
        passphrase: &SecureString,
        input: &[u8],
    ) -> Result<Vec<u8>> {
        let passphrase_line = passphrase.unlock_str(|passphrase| {
            if passphrase.contains('\n') {
                return Err(Error::GpgError("passphrase contains a newline".into()));
            }
            // exact capacity: growing would leave an unwiped copy behind
            let mut line = Zeroizing::new(Vec::with_capacity(passphrase.len() + 1));
            line.extend_from_slice(passphrase.as_bytes());
            line.push(b'\n');
            Ok(line)
        })?;

        let mut process = self
            .make_gpg_process()
            .args(["--batch", "--yes", "--pinentry-mode", "loopback"])
            .args(["--passphrase-fd", "0", "--no-symkey-cache"])
            .args(args)
            .arg("-")
            .spawn()?;

        let mut stdin = process.stdin.take().expect("child has stdin");
        // stdin is moved in so that it is closed once everything is written
        let write_stdin = async move {
            stdin.write_all(&passphrase_line).await?;
            drop(passphrase_line);
            stdin.write_all(input).await
        };
        // write while reading the output, so that neither side blocks on a full pipe
        let (write_result, output) = tokio::join!(write_stdin, process.wait_with_output());

        let output = output?;
        // checked before the write result: a failing gpg may exit without reading all its input
        if !output.status.success() {
            return Err(Error::GpgError(
                String::from_utf8_lossy(&output.stderr).into_owned(),
            ));
        }
        write_result?;
        Ok(output.stdout)
    }

    /// Read a single password at the given path
    pub async fn read_password(
        &self,
        path: impl AsRef<Path>,
        _can_prompt: bool,
    ) -> Result<Vec<u8>> {
        self.read_password_with_passphrase(path, &self.symmetric_gpg_passphrase)
            .await
    }

    async fn encrypt_with_passphrase(
        &self,
        value: &[u8],
        passphrase: &SecureString,
    ) -> Result<Vec<u8>> {
        self.run_symmetric_gpg(
            &["--symmetric", "--cipher-algo", "AES256"],
            passphrase,
            value,
        )
        .await
    }

    async fn decrypt_with_passphrase(
        &self,
        encrypted_data: &[u8],
        passphrase: &SecureString,
    ) -> Result<Vec<u8>> {
        self.run_symmetric_gpg(&["--decrypt"], passphrase, encrypted_data)
            .await
    }

    pub async fn read_password_with_key(
        &self,
        path: impl AsRef<Path>,
        key: &SecureKey,
    ) -> Result<Vec<u8>> {
        let encrypted = read(self.get_full_secret_path(path)?).await?;
        self.decrypt_with_key(&encrypted, key).await
    }

    /// Decrypt the contents of a secret's file: the outer layer with local_key
    /// (`self.symmetric_gpg_passphrase`), then the inner one with secret_key.
    pub async fn decrypt_with_key(&self, encrypted: &[u8], key: &SecureKey) -> Result<Vec<u8>> {
        let inner_encrypted = self
            .decrypt_with_passphrase(encrypted, &self.symmetric_gpg_passphrase)
            .await?;
        self.decrypt_with_passphrase(&inner_encrypted, &key_store::key_to_passphrase(key))
            .await
    }

    /// Whether a secret's file has only the local_key layer, with the bare value inside.
    pub async fn has_single_layer(&self, encrypted: &[u8]) -> bool {
        // How gpg starts a passphrase-encrypted message: a version 4 symmetric-key packet.
        const MESSAGE_START: &[u8] = &[0x8c, 0x0d, 0x04];
        self.decrypt_with_passphrase(encrypted, &self.symmetric_gpg_passphrase)
            .await
            .is_ok_and(|inner| !Zeroizing::new(inner).starts_with(MESSAGE_START))
    }

    /// The reverse of `decrypt_with_key`.
    pub async fn encrypt_with_key(&self, value: &[u8], key: &SecureKey) -> Result<Vec<u8>> {
        let inner_encrypted = self
            .encrypt_with_passphrase(value, &key_store::key_to_passphrase(key))
            .await?;
        self.encrypt_with_passphrase(&inner_encrypted, &self.symmetric_gpg_passphrase)
            .await
    }

    async fn read_password_with_passphrase(
        &self,
        path: impl AsRef<Path>,
        passphrase: &SecureString,
    ) -> Result<Vec<u8>> {
        let contents = read(self.get_full_secret_path(path)?).await?;
        self.decrypt_with_passphrase(&contents, passphrase).await
    }

    /// Look for a `.gpg-id` file starting from `dir` up to `self.directory`.
    ///
    /// Some tools, like `gopass` may encrypt a file for multiple recipients and thus contain
    /// multiple IDs in the `.gpg-id` file.
    async fn get_gpg_ids(&self, dir: impl AsRef<Path>) -> Result<Vec<String>> {
        for component in dir.as_ref().ancestors() {
            let gpg_id_path = component.join(".gpg-id");
            match read_to_string(gpg_id_path).await {
                Ok(value) => return Ok(value.trim().lines().map(String::from).collect()),
                // not found, continue
                Err(ref e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => Err(e)?,
            }

            // at the root pass dir
            if component == self.directory {
                break;
            }
        }
        // we couldn't find a gpg key
        return Err(Error::NotInitialized);
    }

    async fn ensure_dirs(&self, dir: impl AsRef<Path>) -> Result {
        // create this dir
        Ok(DirBuilder::new()
            .recursive(true)
            .mode(self.dir_mode)
            .create(dir)
            .await?)
    }

    /// write a single password encrypted with both local_key and secret_key
    pub async fn write_password_with_key(
        &self,
        path: impl AsRef<Path>,
        value: Vec<u8>,
        key: &SecureKey,
    ) -> Result {
        let full_path = self.get_full_secret_path(path)?;
        let dir = full_path.parent().expect("path is a file");
        self.ensure_dirs(dir).await?;

        let encrypted = self.encrypt_with_key(&value, key).await?;

        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(self.file_mode)
            .open(full_path)
            .await?;

        file.write_all(&encrypted).await?;
        // tokio writes in the background: without this, a failed write is never reported.
        file.flush().await?;
        Ok(())
    }

    pub async fn delete_password(&self, path: impl AsRef<Path>) -> Result {
        let full_path = self.get_full_secret_path(path)?;
        match remove_file(full_path).await {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /****** Some useful FS utilities ******/

    /// list the file and directories inside a parent directory
    pub async fn list_items(&self, dir: impl AsRef<Path>) -> Result<Vec<(FileType, String)>> {
        let dir = self.resolve(dir)?;
        self.ensure_dirs(&dir).await?;

        let mut dir_items = read_dir(dir).await?;

        let mut items = vec![];

        while let Some(item) = dir_items.next_entry().await? {
            let file_type = item.file_type().await?;
            let name = item.file_name().to_string_lossy().into_owned();
            items.push((file_type, name));
        }

        Ok(items)
    }

    /// open a file for writing
    pub async fn open_file(&self, file_path: impl AsRef<Path>) -> Result<File> {
        let path = self.resolve(file_path)?;
        self.ensure_dirs(path.parent().expect("path is not a file"))
            .await?;

        Ok(OpenOptions::new()
            .write(true)
            .create(true)
            .read(true)
            .mode(self.file_mode)
            .open(path)
            .await?)
    }

    /// get metadata on a file
    pub async fn stat_file(&self, file_path: impl AsRef<Path>) -> Result<Metadata> {
        let path = self.resolve(file_path)?;
        self.ensure_dirs(path.parent().expect("path is not a file"))
            .await?;

        Ok(metadata(path).await?)
    }

    /// make a dir and all its parents
    pub async fn make_dir(&self, dir: impl AsRef<Path>) -> Result {
        self.ensure_dirs(self.resolve(dir)?).await
    }

    /// rename a dir within its parent, so that it is there after a power loss
    pub async fn rename_dir(&self, from: impl AsRef<Path>, to: impl AsRef<Path>) -> Result {
        let (from, to) = (self.resolve(from)?, self.resolve(to)?);
        sync_dir(&from).await?;
        rename(&from, &to).await?;
        sync_dir(to.parent().expect("path is inside the store")).await
    }

    /// recursively remove a dir
    pub async fn remove_dir(&self, dir: impl AsRef<Path>) -> Result {
        Ok(remove_dir_all(self.resolve(dir)?).await?)
    }

    /// make gpg-agent forget the cached password for the keys associated with the given collections
    pub async fn gpg_forget_cached_password(
        &self,
        collection_dirs: HashSet<impl AsRef<Path>>,
    ) -> Result {
        // all unique GPG key ids to clear cache for
        let mut gpg_ids = HashSet::new();

        for dir in collection_dirs {
            gpg_ids.extend(self.get_gpg_ids(self.resolve(dir)?).await?);
        }

        // get the keygrip for each key
        let gpg_result = self
            .make_gpg_process()
            .arg("--batch")
            .arg("--with-colons")
            .arg("--with-keygrip")
            .arg("--list-key")
            .args(gpg_ids)
            .output()
            .await?;

        // return any errors that occurred
        if !gpg_result.status.success() {
            return Err(Error::GpgError(
                String::from_utf8_lossy(&gpg_result.stderr).into_owned(),
            ));
        }

        let gpg_out =
            String::from_utf8(gpg_result.stdout).expect("gpg colon output is valid UTF-8");

        let mut gpg_line_iter = gpg_out.trim().lines().map(|line| line.split(':'));

        loop {
            // find the (sub)key for encryption
            if gpg_line_iter
                .position(|mut line| {
                    // Field 1: type (index 0)
                    let Some(key_type) = line.nth(0) else {
                        return false;
                    };

                    // public key or subkey
                    if key_type != "pub" && key_type != "sub" {
                        return false;
                    }

                    // Field 12: capabilities (index 11, 10 after type is consumed)
                    let Some(caps) = line.nth(10) else {
                        return false;
                    };

                    // pubkey or subkey that has the 'e' (encryption) capability
                    caps.contains('e')
                })
                .is_none()
            {
                // no more keys with encryption capability found - break
                break;
            }

            // look for the following keygrip
            let Some(keygrip) = gpg_line_iter.find_map(|mut line| {
                let Some(item_type) = line.nth(0) else {
                    return None;
                };

                // keygrip
                if item_type != "grp" {
                    return None;
                }

                // Field 10: keygrip (user id) (index 9, 8 after type is consumed)
                let Some(keygrip) = line.nth(8) else {
                    return None;
                };

                Some(keygrip)
            }) else {
                return Err(Error::GpgError("no keygrip found".into()));
            };

            // make gpg agent forget the passphrase for this key
            let gpg_agent_command = format!("clear_passphrase --mode=normal {}", keygrip);
            let gpg_agent_result = Command::new("gpg-connect-agent")
                .arg(gpg_agent_command)
                .arg("/bye")
                .output()
                .await?;

            if !gpg_agent_result.status.success() {
                return Err(Error::GpgError(
                    String::from_utf8_lossy(&gpg_agent_result.stderr).into_owned(),
                ));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use secure_types::SecureArray;

    #[tokio::test]
    async fn test_write_and_read_password_with_key() {
        let temp_dir = std::env::temp_dir().join(format!("test_pass_{}", nanoid::nanoid!()));
        let local_passphrase = SecureString::from("local-test-passphrase");
        let store = PasswordStore::from_env(Some(temp_dir.clone()), local_passphrase).unwrap();

        let mut key_bytes = [42u8; 32];
        let secret_key = SecureArray::from_slice_mut(&mut key_bytes).unwrap();

        let secret_path = "test/secret";
        let secret_value = b"super-secret-password-123".to_vec();

        store
            .write_password_with_key(secret_path, secret_value.clone(), &secret_key)
            .await
            .unwrap();

        let decrypted = store
            .read_password_with_key(secret_path, &secret_key)
            .await
            .unwrap();

        assert_eq!(decrypted, secret_value);

        // Verify that decrypting with wrong key fails
        let mut wrong_bytes = [99u8; 32];
        let wrong_key = SecureArray::from_slice_mut(&mut wrong_bytes).unwrap();
        let wrong_result = store.read_password_with_key(secret_path, &wrong_key).await;
        assert!(wrong_result.is_err());

        // Cleanup
        let _ = remove_dir_all(&temp_dir).await;
    }

    #[tokio::test]
    async fn paths_outside_the_store_are_refused() {
        let dir = TempDir::new();
        let root = dir.path().join("store");
        let store = PasswordStore::from_env(Some(root.clone()), "unused".into()).unwrap();
        let mut key_bytes = [42u8; 32];
        let key = SecureArray::from_slice_mut(&mut key_bytes).unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("file"), "").unwrap();

        for path in ["../outside", "a/../../outside", outside.to_str().unwrap()] {
            let file = Path::new(path).join("file");
            assert!(store.resolve(path).is_err(), "{path}");
            assert!(store.list_items(path).await.is_err(), "{path}");
            assert!(store.open_file(&file).await.is_err(), "{path}");
            assert!(store.stat_file(&file).await.is_err(), "{path}");
            assert!(store.make_dir(&file).await.is_err(), "{path}");
            assert!(store.remove_dir(path).await.is_err(), "{path}");
            assert!(store.delete_password(&file).await.is_err(), "{path}");
            assert!(store.read_password(&file, false).await.is_err(), "{path}");
            assert!(store
                .write_password_with_key(&file, vec![], &key)
                .await
                .is_err());
            assert!(store
                .gpg_forget_cached_password(HashSet::from([path]))
                .await
                .is_err());
        }

        assert!(outside.join("file").is_file());
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
        assert!(!root.exists(), "nothing was created");
        assert!(store.resolve("").is_err());
        assert_eq!(store.resolve("a/b").unwrap(), root.join("a/b"));
    }
}
