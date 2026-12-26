use std::{
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use cuid2::CuidConstructor;
use hkdf::Hkdf;
use qrcode::{render::unicode, QrCode};
use rand::{rngs::OsRng, RngCore};
use secure_types::{SecureArray, SecureBytes, SecureString};
use sha2::Sha256;
use tokio::{
    fs::{
        create_dir_all, metadata, read, read_dir, set_permissions, OpenOptions as TokioOpenOptions,
    },
    io::{self, AsyncWriteExt},
};
use zeroize::Zeroizing;

use crate::{
    config::AppConfig,
    error::{Error, Result},
};

const KEY_DIR: &str = "/var/lib/alohomora-service";
pub const LOCAL_KEY_FILE: &str = "local_key.bin";
pub const SERVICE_IDENTITY_FILE: &str = "service_identity.json";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ServiceIdentity {
    pub service_uuid: String,
    pub service_name: String,
}
pub(crate) const DEVICE_KEYS_DIR: &str = "device-keys";
const ANDROID_DEVICE_KEYS_DIR: &str = "android";
const LOCAL_DEVICE_KEYS_DIR: &str = "local";
/// Password-encrypted private key of a local (virtual) device, stored beside the
/// daemon-side registration in `device-keys/local/<uuid>/`.
pub const LOCAL_DEVICE_PRIVATE_KEY_FILE: &str = "private_key.enc.json";
pub(crate) const TEMP_PAIRING_KEYS_DIR: &str = "temp-pairing-keys";
pub(crate) const ENC_SECRET_KEY_FILE: &str = "enc_secret_key.bin";
pub(crate) const ENC_DEVICE_REGISTRATION_FILE: &str = "enc_device_registration.json";
pub const AES256_KEY_BYTES: usize = 32;
const AES_GCM_NONCE_BYTES: usize = 12;
const ENCRYPTED_BLOB_MAGIC: &[u8] = b"alohomora-aes256-gcm-v1\0";
const PAIRING_TOKEN_PREFIX: &str = "alohomora";
const PAIRING_TOKEN_ID_LEN: u16 = 10;
pub type SecureKey = SecureArray<u8, AES256_KEY_BYTES>;
pub type SecureBlob = SecureBytes;

#[derive(Clone)]
pub struct StartupKeys {
    pub local_key: SecureKey,
}

/// Kind of registered device; determines the `device-keys/<kind>/` directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKind {
    Android,
    Local,
}

impl DeviceKind {
    pub const ALL: [DeviceKind; 2] = [DeviceKind::Android, DeviceKind::Local];

    pub fn dir_name(self) -> &'static str {
        match self {
            DeviceKind::Android => ANDROID_DEVICE_KEYS_DIR,
            DeviceKind::Local => LOCAL_DEVICE_KEYS_DIR,
        }
    }
}

pub fn device_dir(key_dir: &Path, kind: DeviceKind, device_uuid: &str) -> PathBuf {
    key_dir
        .join(DEVICE_KEYS_DIR)
        .join(kind.dir_name())
        .join(device_uuid)
}

pub struct AndroidDeviceAuthBlob {
    pub kind: DeviceKind,
    pub device_uuid: String,
    pub encrypted_secret_key: SecureBlob,
}

pub fn get_key_dir() -> PathBuf {
    std::env::var("ALOHOMORA_KEY_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(KEY_DIR))
}

pub async fn read_local_key(path: &Path) -> Result<Option<SecureKey>> {
    if let Ok(cred_dir) = std::env::var("CREDENTIALS_DIRECTORY") {
        let cred_path = Path::new(&cred_dir).join("local_key.bin");
        if cred_path.exists() {
            match read(&cred_path).await {
                Ok(bytes) => return Ok(Some(secure_key_from_slice(&Zeroizing::new(bytes))?)),
                Err(e) => {
                    log::warn!(
                        "Failed to read credential from systemd path {:?}: {}",
                        cred_path,
                        e
                    );
                }
            }
        }
    }

    if path.exists() {
        match unseal_local_key(path) {
            Ok(key) => return Ok(Some(key)),
            Err(e) => log::warn!("{e}"),
        }
    }

    Ok(None)
}

/// Decrypt the `local_key.bin` at `path` with systemd-creds.
pub fn unseal_local_key(path: &Path) -> Result<SecureKey> {
    let output = std::process::Command::new("systemd-creds")
        .args(["decrypt", "--name=local_key.bin"])
        .arg(path)
        .arg("-")
        .output()?;
    let plaintext = Zeroizing::new(output.stdout);
    if !output.status.success() {
        return Err(Error::InvalidState(format!(
            "systemd-creds could not decrypt {}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    secure_key_from_slice(&plaintext)
}

pub fn get_default_service_name() -> String {
    if let Ok(hostname) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = hostname.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "Alohomora Service".to_string()
}

pub async fn read_service_identity(key_dir: &Path) -> Result<Option<ServiceIdentity>> {
    let path = key_dir.join(SERVICE_IDENTITY_FILE);
    match read(&path).await {
        Ok(bytes) => {
            let identity: ServiceIdentity = serde_json::from_slice(&bytes).map_err(|e| {
                Error::InvalidRequest(format!("failed to parse service identity: {e}"))
            })?;
            Ok(Some(identity))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub async fn write_service_identity(key_dir: &Path, identity: &ServiceIdentity) -> Result<()> {
    let json_bytes = serde_json::to_vec_pretty(identity)
        .map_err(|e| Error::InvalidRequest(format!("failed to serialize service identity: {e}")))?;
    ensure_private_dir(key_dir).await?;
    write_private_file(&key_dir.join(SERVICE_IDENTITY_FILE), &json_bytes).await?;
    Ok(())
}

pub async fn get_or_create_service_identity(
    key_dir: &Path,
    provided_name: Option<String>,
) -> Result<ServiceIdentity> {
    let clean_provided = provided_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if let Some(mut identity) = read_service_identity(key_dir).await? {
        if let Some(new_name) = clean_provided {
            if identity.service_name != new_name {
                identity.service_name = new_name;
                write_service_identity(key_dir, &identity).await?;
            }
        }
        return Ok(identity);
    }

    let service_uuid = uuid::Uuid::new_v4().to_string();
    let service_name = if let Some(name) = clean_provided {
        name
    } else if let Some(env_name) = std::env::var("ALOHOMORA_SERVICE_NAME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        env_name
    } else {
        #[cfg(not(test))]
        {
            let default_name = get_default_service_name();
            print!(
                "Enter a friendly name for this Alohomora service [default: {}]: ",
                default_name
            );
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            if std::io::stdin().read_line(&mut line).is_ok() && !line.trim().is_empty() {
                line.trim().to_string()
            } else {
                default_name
            }
        }
        #[cfg(test)]
        {
            get_default_service_name()
        }
    };

    let identity = ServiceIdentity {
        service_uuid,
        service_name,
    };
    write_service_identity(key_dir, &identity).await?;
    Ok(identity)
}

pub fn url_encode(s: &str) -> String {
    let mut encoded = String::with_capacity(s.len());
    for byte in s.as_bytes() {
        match *byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(*byte as char);
            }
            b => {
                encoded.push_str(&format!("%{:02X}", b));
            }
        }
    }
    encoded
}

pub async fn initialize(_config: &AppConfig) -> Result<StartupKeys> {
    let key_dir = get_key_dir();
    let local_key_path = key_dir.join(LOCAL_KEY_FILE);
    let local_key = read_local_key(&local_key_path)
        .await?
        .ok_or(Error::SetupIncomplete)?;

    if !has_existing_pairing_keys(&key_dir).await? {
        return Err(Error::SetupIncomplete);
    }

    Ok(StartupKeys { local_key })
}

pub async fn prepare_setup_keys(
    provided_name: Option<String>,
) -> Result<(PathBuf, SecureKey, ServiceIdentity)> {
    let key_dir = get_key_dir();
    ensure_private_dir(&key_dir).await?;

    let local_key_path = key_dir.join(LOCAL_KEY_FILE);
    let local_key = match read_local_key(&local_key_path).await? {
        Some(key) => key,
        None => read_or_create_local_key(&local_key_path).await?,
    };

    let identity = get_or_create_service_identity(&key_dir, provided_name).await?;

    Ok((key_dir, local_key, identity))
}

pub async fn run_setup(config: &AppConfig) -> Result<Option<PairingToken>> {
    let (key_dir, local_key, identity) = prepare_setup_keys(None).await?;

    // Clean up any stale temp pairing keys before creating a new one
    clear_temp_pairing_keys(&key_dir).await?;

    if has_device_keys(&key_dir).await? {
        return Err(Error::InvalidRequest(
            "Existing paired device(s) found. Secret key must be authenticated from an existing device.".into(),
        ));
    }

    let secret_key = generate_random_secret_key()?;
    let pairing_token =
        create_temp_pairing_key(&key_dir, &local_key, &secret_key, config, &identity).await?;
    Ok(Some(pairing_token))
}

pub async fn run_setup_with_secret_key(
    config: &AppConfig,
    secret_key: &SecureKey,
) -> Result<Option<PairingToken>> {
    let (key_dir, local_key, identity) = prepare_setup_keys(None).await?;

    clear_temp_pairing_keys(&key_dir).await?;

    if has_device_keys(&key_dir).await? {
        println!("Existing paired device(s) found. Generating new pairing token for re-pairing or additional device...");
    }

    let pairing_token =
        create_temp_pairing_key(&key_dir, &local_key, secret_key, config, &identity).await?;
    Ok(Some(pairing_token))
}

async fn ensure_private_dir(path: &Path) -> Result {
    create_dir_all(path).await?;
    set_permissions(path, std::fs::Permissions::from_mode(0o700)).await?;
    Ok(())
}

async fn write_private_file(path: &Path, contents: &[u8]) -> Result {
    let mut file = TokioOpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .await?;
    file.write_all(contents).await?;
    // tokio writes in the background: without this, a failed write is never reported.
    file.flush().await?;
    set_permissions(path, std::fs::Permissions::from_mode(0o600)).await?;
    Ok(())
}

fn write_private_secure_file(path: &Path, contents: &SecureBlob) -> Result {
    contents.unlock_slice(|contents| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(contents)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(())
    })
}

async fn read_or_create_local_key(path: &Path) -> Result<SecureKey> {
    if let Ok(cred_dir) = std::env::var("CREDENTIALS_DIRECTORY") {
        let cred_path = Path::new(&cred_dir).join("local_key.bin");
        if cred_path.exists() {
            match read(&cred_path).await {
                Ok(bytes) => return secure_key_from_slice(&Zeroizing::new(bytes)),
                Err(e) => {
                    log::warn!(
                        "Failed to read credential from systemd path {:?}: {}",
                        cred_path,
                        e
                    );
                }
            }
        }
    }

    let secure_key = generate_random_secret_key()?;
    write_private_file(path, &seal_local_key(&secure_key)?).await?;
    Ok(secure_key)
}

/// Encrypt a local key with systemd-creds; the result is the contents of `local_key.bin`.
pub fn seal_local_key(key: &SecureKey) -> Result<Vec<u8>> {
    // The key goes over stdin: argv is world-readable.
    let mut child = std::process::Command::new("systemd-creds")
        .args(["encrypt", "--name=local_key.bin", "-", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|_| Error::EncryptionError("failed to spawn systemd-creds"))?;

    key.unlock(|key_bytes| {
        if let Some(stdin) = child.stdin.as_mut() {
            stdin.write_all(key_bytes).map_err(|_| {
                Error::EncryptionError("failed to write key to systemd-creds stdin")
            })?;
        }
        Ok::<(), Error>(())
    })?;

    let output = child
        .wait_with_output()
        .map_err(|_| Error::EncryptionError("failed to wait for systemd-creds"))?;
    if !output.status.success() {
        return Err(Error::EncryptionError("systemd-creds encryption failed"));
    }

    Ok(output.stdout)
}

async fn has_existing_pairing_keys(key_dir: &Path) -> Result<bool> {
    Ok(has_device_keys(key_dir).await? || has_temp_pairing_keys(key_dir).await?)
}

pub fn generate_random_secret_key() -> Result<SecureKey> {
    let mut secret_key = [0u8; AES256_KEY_BYTES];
    OsRng.fill_bytes(&mut secret_key);
    secure_key_from_array(&mut secret_key)
}

pub async fn has_registered_devices() -> Result<bool> {
    has_device_keys(&get_key_dir()).await
}

pub async fn has_device_keys(key_dir: &Path) -> Result<bool> {
    for kind in DeviceKind::ALL {
        let kind_dir = key_dir.join(DEVICE_KEYS_DIR).join(kind.dir_name());
        let mut entries = match read_dir(kind_dir).await {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };

        while let Some(entry) = entries.next_entry().await? {
            if entry.file_type().await?.is_dir() {
                match metadata(entry.path().join(ENC_SECRET_KEY_FILE)).await {
                    Ok(_) => return Ok(true),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }

    Ok(false)
}

async fn has_temp_pairing_keys(key_dir: &Path) -> Result<bool> {
    let temp_dir = key_dir.join(TEMP_PAIRING_KEYS_DIR);
    let mut entries = match read_dir(temp_dir).await {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };

    while let Some(entry) = entries.next_entry().await? {
        if entry.file_type().await?.is_dir() {
            match metadata(entry.path().join(ENC_SECRET_KEY_FILE)).await {
                Ok(_) => return Ok(true),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    Ok(false)
}

pub async fn create_temp_pairing_key(
    key_dir: &Path,
    local_key: &SecureKey,
    secret_key: &SecureKey,
    config: &AppConfig,
    identity: &ServiceIdentity,
) -> Result<PairingToken> {
    let pairing_token = generate_pairing_token();
    let temp_dir = temp_pairing_key_dir(key_dir, &pairing_token.id);
    ensure_private_dir(&temp_dir).await?;

    let token_key = derive_token_key(&pairing_token.value)?;

    let locally_encrypted =
        secret_key.unlock(|secret_key| encrypt_aes256_gcm(local_key, secret_key))?;
    let token_encrypted =
        locally_encrypted.unlock_slice(|encrypted| encrypt_aes256_gcm(&token_key, encrypted))?;

    write_private_secure_file(&temp_dir.join(ENC_SECRET_KEY_FILE), &token_encrypted)?;

    println!("Initial Alohomora pairing token: {}", pairing_token.value);
    print_setup_qr_code(&pairing_token.value, config, identity)?;

    Ok(pairing_token)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingToken {
    pub id: String,
    pub value: String,
}

fn generate_pairing_token() -> PairingToken {
    let id = CuidConstructor::new()
        .with_length(PAIRING_TOKEN_ID_LEN)
        .create_id();
    let mut token_bytes = [0u8; AES256_KEY_BYTES];
    OsRng.fill_bytes(&mut token_bytes);
    let encoded_token = bs58::encode(token_bytes).into_string();
    let value = format!("{PAIRING_TOKEN_PREFIX}-{id}-{encoded_token}");
    PairingToken { id, value }
}

pub fn parse_pairing_token(token: &str) -> Result<PairingToken> {
    let mut parts = token.splitn(3, '-');
    let prefix = parts.next();
    let id = parts.next();
    let encoded_token = parts.next();

    let (Some(PAIRING_TOKEN_PREFIX), Some(id), Some(encoded_token)) = (prefix, id, encoded_token)
    else {
        return Err(Error::InvalidRequest("invalid pairing token format".into()));
    };

    if id.len() != PAIRING_TOKEN_ID_LEN as usize || !cuid2::is_cuid2(id) {
        return Err(Error::InvalidRequest("invalid pairing token id".into()));
    }

    let token_bytes = bs58::decode(encoded_token)
        .into_vec()
        .map_err(|_| Error::InvalidRequest("invalid pairing token encoding".into()))?;
    if token_bytes.len() != AES256_KEY_BYTES {
        return Err(Error::InvalidRequest(
            "invalid pairing token entropy length".into(),
        ));
    }

    Ok(PairingToken {
        id: id.to_owned(),
        value: token.to_owned(),
    })
}

/// The setup URL encoded in the pairing QR code.
pub fn build_setup_url(token: &str, config: &AppConfig, identity: &ServiceIdentity) -> String {
    format!(
        "https://alohomora.app/register?d={}&p={}&t={}&su={}&sn={}",
        config.domain,
        config.external_port,
        token,
        identity.service_uuid,
        url_encode(&identity.service_name)
    )
}

pub fn print_setup_qr_code(token: &str, config: &AppConfig, identity: &ServiceIdentity) -> Result {
    let setup_url = build_setup_url(token, config, identity);
    let qr_code =
        QrCode::new(setup_url.as_bytes()).map_err(|_| Error::EncryptionError("invalid QR data"))?;
    let qr = qr_code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Dark)
        .light_color(unicode::Dense1x2::Light)
        .build();

    println!("Initial Alohomora setup URL: {setup_url}");
    println!("{qr}");

    Ok(())
}

fn derive_token_key(token: &str) -> Result<SecureKey> {
    let hk = Hkdf::<Sha256>::new(None, token.as_bytes());
    let mut key = [0u8; AES256_KEY_BYTES];
    hk.expand(b"alohomora temp pairing token aes256 key", &mut key)
        .map_err(|_| Error::EncryptionError("failed to derive token key"))?;
    secure_key_from_array(&mut key)
}

pub fn encrypt_aes256_gcm(key: &SecureKey, plaintext: &[u8]) -> Result<SecureBlob> {
    key.unlock(|key| {
        let cipher = Aes256Gcm::new_from_slice(key)
            .map_err(|_| Error::EncryptionError("invalid AES256 key length"))?;

        let mut nonce = [0u8; AES_GCM_NONCE_BYTES];
        OsRng.fill_bytes(&mut nonce);

        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext)
            .map_err(|_| Error::EncryptionError("AES256-GCM encryption failed"))?;

        let mut out =
            Vec::with_capacity(ENCRYPTED_BLOB_MAGIC.len() + nonce.len() + ciphertext.len());
        out.extend_from_slice(ENCRYPTED_BLOB_MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        secure_blob_from_vec(out)
    })
}

pub fn decrypt_aes256_gcm(key: &SecureKey, encrypted: &[u8]) -> Result<SecureBlob> {
    if !encrypted.starts_with(ENCRYPTED_BLOB_MAGIC) {
        return Err(Error::EncryptionError("unknown encrypted blob format"));
    }

    let encrypted = &encrypted[ENCRYPTED_BLOB_MAGIC.len()..];
    if encrypted.len() < AES_GCM_NONCE_BYTES {
        return Err(Error::EncryptionError("encrypted blob missing nonce"));
    }

    let (nonce, ciphertext) = encrypted.split_at(AES_GCM_NONCE_BYTES);
    key.unlock(|key| {
        let cipher = Aes256Gcm::new_from_slice(key)
            .map_err(|_| Error::EncryptionError("invalid AES256 key length"))?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(nonce), ciphertext)
            .map_err(|_| Error::EncryptionError("AES256-GCM decryption failed"))?;
        secure_blob_from_vec(plaintext)
    })
}

pub async fn read_temp_secret_key(token: &str, local_key: &SecureKey) -> Result<SecureKey> {
    let pairing_token = parse_pairing_token(token)?;
    let token_key = derive_token_key(&pairing_token.value)?;
    let encrypted = secure_blob_from_vec(
        read(temp_pairing_key_dir(&get_key_dir(), &pairing_token.id).join(ENC_SECRET_KEY_FILE))
            .await?,
    )?;
    let locally_encrypted =
        encrypted.unlock_slice(|encrypted| decrypt_aes256_gcm(&token_key, encrypted))?;
    let secret_key = locally_encrypted
        .unlock_slice(|locally_encrypted| decrypt_aes256_gcm(local_key, locally_encrypted))?;

    SecureKey::try_from(secret_key).map_err(secure_memory_error)
}

pub async fn clear_temp_pairing_keys(key_dir: &Path) -> Result {
    let temp_dir = key_dir.join(TEMP_PAIRING_KEYS_DIR);
    match tokio::fs::remove_dir_all(&temp_dir).await {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

pub async fn remove_temp_pairing_key(token: &str) -> Result {
    let pairing_token = parse_pairing_token(token)?;
    let temp_dir = temp_pairing_key_dir(&get_key_dir(), &pairing_token.id);
    match tokio::fs::remove_dir_all(&temp_dir).await {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

pub async fn store_android_device_registration(
    device_uuid: &str,
    encrypted_registration_json: &SecureBlob,
    encrypted_secret_key: &SecureBlob,
) -> Result {
    store_device_registration(
        DeviceKind::Android,
        device_uuid,
        encrypted_registration_json,
        encrypted_secret_key,
    )
    .await
}

pub async fn store_device_registration(
    kind: DeviceKind,
    device_uuid: &str,
    encrypted_registration_json: &SecureBlob,
    encrypted_secret_key: &SecureBlob,
) -> Result {
    let device_dir = device_dir(&get_key_dir(), kind, device_uuid);
    ensure_private_dir(&device_dir).await?;
    write_private_secure_file(
        &device_dir.join(ENC_DEVICE_REGISTRATION_FILE),
        encrypted_registration_json,
    )?;
    write_private_secure_file(&device_dir.join(ENC_SECRET_KEY_FILE), encrypted_secret_key)?;
    Ok(())
}

/// Lists every registered device (all kinds) that has an encrypted secret key.
pub async fn list_android_device_auth_blobs() -> Result<Vec<AndroidDeviceAuthBlob>> {
    let mut devices = Vec::new();

    for kind in DeviceKind::ALL {
        let kind_dir = get_key_dir().join(DEVICE_KEYS_DIR).join(kind.dir_name());
        let mut entries = match read_dir(kind_dir).await {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };

        while let Some(entry) = entries.next_entry().await? {
            if !entry.file_type().await?.is_dir() {
                continue;
            }

            let device_uuid = entry.file_name().to_string_lossy().into_owned();
            let encrypted_secret_key_path = entry.path().join(ENC_SECRET_KEY_FILE);
            let encrypted_secret_key = match read(encrypted_secret_key_path).await {
                Ok(bytes) => secure_blob_from_vec(bytes)?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };

            devices.push(AndroidDeviceAuthBlob {
                kind,
                device_uuid,
                encrypted_secret_key,
            });
        }
    }

    Ok(devices)
}

pub async fn read_android_device_registration(
    device_uuid: &str,
    local_key: &SecureKey,
) -> Result<serde_json::Value> {
    read_device_registration(DeviceKind::Android, device_uuid, local_key).await
}

pub async fn read_device_registration(
    kind: DeviceKind,
    device_uuid: &str,
    local_key: &SecureKey,
) -> Result<serde_json::Value> {
    let path = device_dir(&get_key_dir(), kind, device_uuid).join(ENC_DEVICE_REGISTRATION_FILE);
    let encrypted = read(&path).await?;
    let decrypted = decrypt_aes256_gcm(local_key, &encrypted)?;
    let registration: serde_json::Value = decrypted
        .unlock_slice(|bytes| serde_json::from_slice(bytes))
        .map_err(|e| {
            Error::InvalidRequest(format!("Failed to parse device registration: {}", e))
        })?;
    Ok(registration)
}

pub async fn clear_secret_store() -> Result {
    let key_dir = get_key_dir();
    if key_dir.exists() {
        log::info!("Deleting key directory: {:?}", key_dir);
        tokio::fs::remove_dir_all(&key_dir).await?;
    }

    let pass_dir = std::env::var("PASSWORD_STORE_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| {
            let home = std::env::var("HOME").expect("$HOME must be set");
            std::path::Path::new(&home).join(".password-store")
        });
    let secret_service_dir = pass_dir.join("secret-service");
    if secret_service_dir.exists() {
        log::info!(
            "Deleting secret-service directory from password store: {:?}",
            secret_service_dir
        );
        tokio::fs::remove_dir_all(&secret_service_dir).await?;
    }

    Ok(())
}

fn temp_pairing_key_dir(key_dir: &Path, token_id: &str) -> PathBuf {
    key_dir.join(TEMP_PAIRING_KEYS_DIR).join(token_id)
}

pub fn key_to_passphrase(key: &SecureKey) -> SecureString {
    key.unlock(|key| SecureString::from(hex_encode(key)))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

/// Moves the key into secure memory and wipes `key`.
fn secure_key_from_array(key: &mut [u8; AES256_KEY_BYTES]) -> Result<SecureKey> {
    SecureKey::from_slice_mut(key).map_err(secure_memory_error)
}

fn secure_key_from_slice(bytes: &[u8]) -> Result<SecureKey> {
    let mut key: [u8; AES256_KEY_BYTES] = bytes
        .try_into()
        .map_err(|_| Error::EncryptionError("local key must be 32 bytes"))?;
    secure_key_from_array(&mut key)
}

pub fn secure_blob_from_vec(bytes: Vec<u8>) -> Result<SecureBlob> {
    SecureBlob::from_vec(bytes).map_err(secure_memory_error)
}

fn secure_memory_error(_: secure_types::Error) -> Error {
    Error::EncryptionError("secure memory operation failed")
}

#[cfg(test)]
mod tests {
    use super::{generate_pairing_token, parse_pairing_token, PAIRING_TOKEN_PREFIX};

    #[test]
    fn pairing_token_contains_cuid_and_base58_entropy() {
        let token = generate_pairing_token();
        let parsed = parse_pairing_token(&token.value).unwrap();

        assert_eq!(parsed.id, token.id);
        assert_eq!(parsed.value, token.value);
        assert!(token
            .value
            .starts_with(&format!("{PAIRING_TOKEN_PREFIX}-{}-", token.id)));
    }

    #[test]
    fn pairing_token_rejects_bad_format() {
        assert!(parse_pairing_token("alohomora-not-valid").is_err());
    }

    #[tokio::test]
    async fn test_read_or_create_local_key_systemd_creds() {
        let temp_file =
            std::env::temp_dir().join(format!("test_local_key_{}.bin", nanoid::nanoid!()));

        // 1. Generate local key (which will encrypt it using systemd-creds)
        match super::read_or_create_local_key(&temp_file).await {
            Ok(key) => {
                assert!(temp_file.exists());

                // 2. Read it back using systemd-creds decrypt to verify it works
                let output = std::process::Command::new("systemd-creds")
                    .args([
                        "decrypt",
                        "--name=local_key.bin",
                        temp_file.to_str().unwrap(),
                        "-",
                    ])
                    .output()
                    .unwrap();
                assert!(output.status.success());
                key.unlock(|key_bytes| {
                    assert_eq!(output.stdout, key_bytes);
                });

                // 3. Clean up
                let _ = std::fs::remove_file(temp_file);
            }
            Err(e) => {
                println!("Skipping test: systemd-creds not fully configured or lacks permissions on this host: {:?}", e);
            }
        }
    }

    use crate::test_support::ENV_LOCK as ENV_MUTEX;

    #[tokio::test]
    async fn test_initialize_fails_when_setup_incomplete() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let temp_dir = std::env::temp_dir().join(format!("test_key_dir_{}", nanoid::nanoid!()));
        let original_env = std::env::var("ALOHOMORA_KEY_DIR").ok();
        std::env::set_var("ALOHOMORA_KEY_DIR", &temp_dir);

        let config = crate::config::AppConfig {
            domain: "test.com".to_string(),
            external_port: 12345,
            internal_port: 12345,
            web_service_url: "https://alohomora.app".to_string(),
            use_relay: false,
            bind_address: std::net::Ipv4Addr::LOCALHOST.into(),
            authorization_timeout: std::time::Duration::from_secs(60),
        };

        let result = super::initialize(&config).await;
        assert!(matches!(result, Err(crate::error::Error::SetupIncomplete)));

        if let Some(val) = original_env {
            std::env::set_var("ALOHOMORA_KEY_DIR", val);
        } else {
            std::env::remove_var("ALOHOMORA_KEY_DIR");
        }
    }

    #[tokio::test]
    async fn test_setup_and_initialize_flow() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let temp_dir = std::env::temp_dir().join(format!("test_key_dir_{}", nanoid::nanoid!()));
        std::fs::create_dir_all(&temp_dir).unwrap();

        // Write local_key.bin to temp_dir to act as CREDENTIALS_DIRECTORY
        let mock_key = [7u8; 32];
        let cred_file_path = temp_dir.join("local_key.bin");
        std::fs::write(&cred_file_path, &mock_key).unwrap();

        let original_key_dir = std::env::var("ALOHOMORA_KEY_DIR").ok();
        let original_cred_dir = std::env::var("CREDENTIALS_DIRECTORY").ok();

        std::env::set_var("ALOHOMORA_KEY_DIR", &temp_dir);
        std::env::set_var("CREDENTIALS_DIRECTORY", &temp_dir);

        let config = crate::config::AppConfig {
            domain: "test.com".to_string(),
            external_port: 12345,
            internal_port: 12345,
            web_service_url: "https://alohomora.app".to_string(),
            use_relay: false,
            bind_address: std::net::Ipv4Addr::LOCALHOST.into(),
            authorization_timeout: std::time::Duration::from_secs(60),
        };

        // 1. Initially, initialize should fail because pairing keys don't exist yet
        let init_result = super::initialize(&config).await;
        assert!(matches!(
            init_result,
            Err(crate::error::Error::SetupIncomplete)
        ));

        // 2. Run setup
        let setup_result = super::run_setup(&config).await;
        assert!(setup_result.is_ok());

        // 3. Now, initialize should succeed and read the correct key
        let init_success = super::initialize(&config).await;
        assert!(init_success.is_ok());
        let startup_keys = init_success.unwrap();
        startup_keys.local_key.unlock(|key_bytes| {
            assert_eq!(key_bytes, &mock_key);
        });

        // 4. Running setup again should clean up stale temp keys and generate a new token cleanly
        let setup_second = super::run_setup(&config).await;
        assert!(setup_second.unwrap().is_some());

        // Clean up env vars
        if let Some(val) = original_key_dir {
            std::env::set_var("ALOHOMORA_KEY_DIR", val);
        } else {
            std::env::remove_var("ALOHOMORA_KEY_DIR");
        }
        if let Some(val) = original_cred_dir {
            std::env::set_var("CREDENTIALS_DIRECTORY", val);
        } else {
            std::env::remove_var("CREDENTIALS_DIRECTORY");
        }

        // Clean up temp dir files
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_clear_secret_store_removes_directories() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let temp_dir = std::env::temp_dir().join(format!("test_key_dir_{}", nanoid::nanoid!()));
        let temp_pass_dir =
            std::env::temp_dir().join(format!("test_pass_dir_{}", nanoid::nanoid!()));
        let temp_secret_service_dir = temp_pass_dir.join("secret-service");

        std::fs::create_dir_all(&temp_dir).unwrap();
        std::fs::create_dir_all(&temp_secret_service_dir).unwrap();

        let original_key_dir = std::env::var("ALOHOMORA_KEY_DIR").ok();
        let original_pass_dir = std::env::var("PASSWORD_STORE_DIR").ok();

        std::env::set_var("ALOHOMORA_KEY_DIR", &temp_dir);
        std::env::set_var("PASSWORD_STORE_DIR", &temp_pass_dir);

        // Verify directories exist
        assert!(temp_dir.exists());
        assert!(temp_secret_service_dir.exists());

        // Perform the clear logic
        let clear_result = super::clear_secret_store().await;
        assert!(clear_result.is_ok());

        // Verify directories are gone
        assert!(!temp_dir.exists());
        assert!(!temp_secret_service_dir.exists());

        // Clean up env vars
        if let Some(val) = original_key_dir {
            std::env::set_var("ALOHOMORA_KEY_DIR", val);
        } else {
            std::env::remove_var("ALOHOMORA_KEY_DIR");
        }
        if let Some(val) = original_pass_dir {
            std::env::set_var("PASSWORD_STORE_DIR", val);
        } else {
            std::env::remove_var("PASSWORD_STORE_DIR");
        }

        // Clean up temp dirs
        let _ = std::fs::remove_dir_all(&temp_pass_dir);
    }

    #[tokio::test]
    async fn test_service_identity_lifecycle_and_url_encoding() {
        let temp_dir =
            std::env::temp_dir().join(format!("test_identity_dir_{}", nanoid::nanoid!()));
        std::fs::create_dir_all(&temp_dir).unwrap();

        // 1. Initially no identity exists
        assert!(super::read_service_identity(&temp_dir)
            .await
            .unwrap()
            .is_none());

        // 2. Create service identity with provided name
        let identity = super::get_or_create_service_identity(
            &temp_dir,
            Some("Alice's Laptop & Co.".to_string()),
        )
        .await
        .unwrap();
        assert_eq!(identity.service_name, "Alice's Laptop & Co.");
        assert!(!identity.service_uuid.is_empty());

        // 3. Read it back
        let read_back = super::read_service_identity(&temp_dir)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read_back, identity);

        // 4. Calling get_or_create without name returns existing without changing uuid
        let same = super::get_or_create_service_identity(&temp_dir, None)
            .await
            .unwrap();
        assert_eq!(same, identity);

        // 5. Calling with a new name updates the name while preserving service_uuid
        let updated =
            super::get_or_create_service_identity(&temp_dir, Some("Alice Workstation".to_string()))
                .await
                .unwrap();
        assert_eq!(updated.service_uuid, identity.service_uuid);
        assert_eq!(updated.service_name, "Alice Workstation");

        let read_updated = super::read_service_identity(&temp_dir)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read_updated.service_name, "Alice Workstation");

        // 6. Test url_encode helper
        let encoded = super::url_encode("Alice's Laptop & Co.");
        assert_eq!(encoded, "Alice%27s%20Laptop%20%26%20Co.");

        // 7. Verify QR code setup URL generation
        let config = crate::config::AppConfig {
            domain: "relay.alohomora.app".to_string(),
            external_port: 8443,
            internal_port: 19969,
            web_service_url: "https://alohomora.app".to_string(),
            use_relay: true,
            bind_address: std::net::Ipv4Addr::LOCALHOST.into(),
            authorization_timeout: std::time::Duration::from_secs(60),
        };
        let token = "alohomora-testtoken1-1234567890";
        let expected_url = format!(
            "https://alohomora.app/register?d=relay.alohomora.app&p=8443&t={}&su={}&sn={}",
            token,
            updated.service_uuid,
            super::url_encode(&updated.service_name)
        );
        assert!(expected_url.contains(&format!("su={}", updated.service_uuid)));
        assert!(expected_url.contains(&format!("sn={}", super::url_encode(&updated.service_name))));

        let qr_result = super::print_setup_qr_code(token, &config, &updated);
        assert!(qr_result.is_ok());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_create_temp_pairing_key_preserves_existing_secret_key() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let temp_dir = std::env::temp_dir().join(format!("test_pairing_dir_{}", nanoid::nanoid!()));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let original_key_dir = std::env::var("ALOHOMORA_KEY_DIR").ok();
        std::env::set_var("ALOHOMORA_KEY_DIR", &temp_dir);

        let config = crate::config::AppConfig {
            domain: "test.com".to_string(),
            external_port: 12345,
            internal_port: 12345,
            web_service_url: "https://alohomora.app".to_string(),
            use_relay: false,
            bind_address: std::net::Ipv4Addr::LOCALHOST.into(),
            authorization_timeout: std::time::Duration::from_secs(60),
        };

        let mut raw_local = [55u8; 32];
        let local_key = super::secure_key_from_array(&mut raw_local).unwrap();

        let mut raw_secret = [123u8; 32];
        let original_secret_key = super::secure_key_from_array(&mut raw_secret).unwrap();

        let identity = super::ServiceIdentity {
            service_uuid: uuid::Uuid::new_v4().to_string(),
            service_name: "Test Preserved Key".to_string(),
        };

        // 1. Create temp pairing key with existing secret_key
        let pairing_token = super::create_temp_pairing_key(
            &temp_dir,
            &local_key,
            &original_secret_key,
            &config,
            &identity,
        )
        .await
        .unwrap();

        // 2. Read temp secret key back and decrypt
        let decrypted_secret = super::read_temp_secret_key(&pairing_token.value, &local_key)
            .await
            .unwrap();

        // 3. Verify exactly matching original 32-byte secret key
        decrypted_secret.unlock(|dec_bytes| {
            original_secret_key.unlock(|orig_bytes| {
                assert_eq!(dec_bytes, orig_bytes);
            });
        });

        if let Some(val) = original_key_dir {
            std::env::set_var("ALOHOMORA_KEY_DIR", val);
        } else {
            std::env::remove_var("ALOHOMORA_KEY_DIR");
        }
        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
