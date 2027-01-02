//! The old daemon's store and keys, which this only ever reads. **Nothing else knows this format.**
//!
//! | File | Contents |
//! | --- | --- |
//! | `<keys>/local_key.bin` | The old local key, sealed by `systemd-creds` |
//! | `<keys>/device-keys/<kind>/<device>/enc_secret_key.bin` | The old master key under the local key |
//! | `<store>/secret-service/collections.redb` | Labels and aliases of the collections |
//! | `<store>/secret-service/<collection>/attributes.redb` | Labels and attributes of its secrets |
//! | `<store>/secret-service/<collection>/<secret>.gpg` | The value, encrypted by gpg with the master key, and that again with the local key |
//!
//! It is written from the old daemon's code and not with it, so that nothing else has to stay for its
//! sake. The tests make their stores with the old daemon's own code.

use std::{
    any::type_name,
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use redb::{
    backends::InMemoryBackend, Database, ReadTransaction, ReadableTable, StorageBackend,
    TableDefinition, TableError, TypeName, Value,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::super::{failed, show::escape, ToolError};

/// Below the password store's directory.
const STORE: &str = "secret-service";
const COLLECTIONS: &str = "collections.redb";
const ATTRIBUTES: &str = "attributes.redb";
const SECRET: &str = ".gpg";
/// How a redb file starts. The library takes any other file for a new database.
const REDB_MAGIC: &[u8] = b"redb\x1A\x0A\xA9\x0D\x0A";

pub const LOCAL_KEY: &str = "local_key.bin";
const DEVICES: &str = "device-keys";
const MASTER_KEY: &str = "enc_secret_key.bin";
const SEALED_MAGIC: &[u8] = b"alohomora-aes256-gcm-v1\0";
const NONCE: usize = 12;
const KEY: usize = 32;
/// A rotation of the old keys that is under way has such a name.
const KEY_ROTATION: &str = "key-rotation.";

/// Of a collection in [`COLLECTIONS`], and of a secret in [`ATTRIBUTES`].
const LABELS: TableDefinition<&str, &str> = TableDefinition::new("labels");
/// From an alias to a collection.
const ALIASES: TableDefinition<&str, &str> = TableDefinition::new("aliases");
/// From a secret to its attributes.
const ATTRIBUTES_OF: TableDefinition<&str, Attributes> = TableDefinition::new("attributes-reverse");

/// Times are in milliseconds since 1970.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Times {
    pub created: u64,
    pub modified: u64,
}

impl Times {
    fn of(file: &Path) -> io::Result<Self> {
        let about = fs::metadata(file)?;
        let modified = milliseconds(about.modified()?);
        // Not every file system has it, and a file that was copied is newer than its contents.
        let created = about.created().map_or(modified, milliseconds);
        Ok(Self {
            created: created.min(modified),
            modified,
        })
    }
}

fn milliseconds(time: SystemTime) -> u64 {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
}

#[derive(Debug)]
pub struct OldItem {
    pub id: String,
    /// `None` if it has none, or an empty one.
    pub label: Option<String>,
    pub attributes: BTreeMap<String, String>,
    pub times: Times,
    /// Its value as it is on the disk.
    sealed: Vec<u8>,
}

#[derive(Debug)]
pub struct OldCollection {
    pub id: String,
    /// `None` if it has none, or an empty one.
    pub label: Option<String>,
    pub aliases: BTreeSet<String>,
    pub times: Times,
    pub items: Vec<OldItem>,
}

/// Everything but the values, which need the keys.
#[derive(Debug)]
pub struct OldStore {
    pub collections: Vec<OldCollection>,
    /// What the old daemon ignores too.
    pub left_out: Vec<String>,
}

fn refused(path: &Path, why: impl std::fmt::Display) -> ToolError {
    failed(format!(
        "{}: {why}",
        escape(path.as_os_str().as_encoded_bytes())
    ))
}

/// An id is a file name there, and nothing else was ever one.
fn is_id(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn not_empty(label: Option<String>) -> Option<String> {
    label.filter(|label| !label.is_empty())
}

/// The names in it, in order, and whether each is a real file (`Some(false)`) or directory (`Some(true)`).
fn entries(directory: &Path) -> Result<BTreeMap<String, Option<bool>>, ToolError> {
    let read = || {
        fs::read_dir(directory)?
            .map(|entry| {
                let entry = entry?;
                let kind = entry.file_type()?;
                let kind = (kind.is_dir() || kind.is_file()).then(|| kind.is_dir());
                Ok((entry.file_name().to_string_lossy().into_owned(), kind))
            })
            .collect::<io::Result<_>>()
    };
    read().map_err(|error| refused(directory, error))
}

impl OldStore {
    /// `password_store` is what the old daemon calls `PASSWORD_STORE_DIR`.
    pub fn read(password_store: &Path) -> Result<Self, ToolError> {
        let store = password_store.join(STORE);
        let index = Index::read(store.join(COLLECTIONS))?;
        let mut labels = index.table(LABELS)?;
        let aliases = index.table(ALIASES)?;
        let mut collections = Vec::new();
        let mut left_out = Vec::new();
        for (name, is_directory) in entries(&store)? {
            let path = store.join(&name);
            match is_directory {
                _ if name == COLLECTIONS => {}
                Some(true) if is_id(&name) => {
                    let aliases = aliases.iter().filter(|(_, target)| **target == name);
                    collections.push(OldCollection {
                        label: not_empty(labels.remove(&name)),
                        aliases: aliases.map(|(alias, _)| alias.clone()).collect(),
                        times: Times::of(&path.join(ATTRIBUTES))
                            .map_err(|error| refused(&path.join(ATTRIBUTES), error))?,
                        items: read_items(&path, &mut left_out)?,
                        id: name,
                    });
                }
                _ => left_out.push(path.to_string_lossy().into_owned()),
            }
        }
        // Names that were never a directory are from an older version, and the daemon ignores them.
        let named = labels.into_keys().chain(aliases.into_values());
        let missing = named.filter(|id| is_id(id));
        let missing: BTreeSet<_> = missing
            .filter(|id| collections.iter().all(|collection| collection.id != *id))
            .collect();
        if let Some(id) = missing.first() {
            return Err(refused(&store.join(id), "this collection is missing"));
        }
        Ok(Self {
            collections,
            left_out,
        })
    }

    pub fn items(&self) -> impl Iterator<Item = (&OldCollection, &OldItem)> {
        let of = |collection| move |item| (collection, item);
        self.collections
            .iter()
            .flat_map(move |collection: &OldCollection| collection.items.iter().map(of(collection)))
    }

    /// What can be compared without the keys.
    pub fn outline(&self) -> Outline {
        let items = self.items().map(|(collection, item)| {
            let about = ItemOutline {
                label: item.label.clone(),
                attributes: item.attributes.clone(),
                sealed: Sha256::digest(&item.sealed).into(),
            };
            (format!("{}/{}", collection.id, item.id), about)
        });
        let collections = self.collections.iter();
        Outline {
            items: items.collect(),
            collections: collections
                .map(|one| (one.id.clone(), (one.label.clone(), one.aliases.clone())))
                .collect(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ItemOutline {
    pub label: Option<String>,
    attributes: BTreeMap<String, String>,
    /// Each time that a value is saved, it is encrypted anew. So another hash means that it was saved.
    sealed: [u8; 32],
}

/// The labels and attributes of an old store, and which values are the same.
#[derive(Debug, PartialEq, Eq)]
pub struct Outline {
    pub items: BTreeMap<String, ItemOutline>,
    pub collections: BTreeMap<String, (Option<String>, BTreeSet<String>)>,
}

fn read_items(collection: &Path, left_out: &mut Vec<String>) -> Result<Vec<OldItem>, ToolError> {
    let index = Index::read(collection.join(ATTRIBUTES))?;
    let mut labels = index.table(LABELS)?;
    let mut attributes = index.attributes()?;
    let mut items = Vec::new();
    for (name, is_directory) in entries(collection)? {
        let path = collection.join(&name);
        let id = name.strip_suffix(SECRET).filter(|id| is_id(id));
        match id {
            _ if name == ATTRIBUTES => {}
            Some(id) if is_directory == Some(false) => items.push(OldItem {
                label: not_empty(labels.remove(id)),
                attributes: attributes.remove(id).unwrap_or_default(),
                times: Times::of(&path).map_err(|error| refused(&path, error))?,
                sealed: fs::read(&path).map_err(|error| refused(&path, error))?,
                id: id.to_owned(),
            }),
            // It should be a secret.
            Some(_) => return Err(refused(&path, "it is not a file")),
            None => left_out.push(path.to_string_lossy().into_owned()),
        }
    }
    // A label stays behind when a secret is deleted, but its attributes do not.
    if let Some(id) = attributes.keys().next() {
        let path = collection.join(format!("{}{SECRET}", escape(id.as_bytes())));
        return Err(refused(
            &path,
            "the store knows this secret, but it is missing",
        ));
    }
    Ok(items)
}

/// One redb file, opened in memory: to open it in its place could change it.
struct Index {
    path: PathBuf,
    transaction: ReadTransaction,
    _database: Database,
}

impl Index {
    fn read(path: PathBuf) -> Result<Self, ToolError> {
        let open = || -> Result<_, Box<dyn std::error::Error>> {
            let contents = fs::read(&path)?;
            if !contents.starts_with(REDB_MAGIC) {
                return Err("it is not a redb file".into());
            }
            let memory = InMemoryBackend::new();
            memory.set_len(contents.len() as u64)?;
            memory.write(0, &contents)?;
            let database = redb::Builder::new().create_with_backend(memory)?;
            let transaction = database.begin_read()?;
            Ok((transaction, database))
        };
        let (transaction, _database) = open().map_err(|error| refused(&path, error))?;
        Ok(Self {
            path,
            transaction,
            _database,
        })
    }

    /// A table that was never written to is not there.
    fn rows<V: Value + 'static, T>(
        &self,
        table: TableDefinition<&'static str, V>,
        convert: impl Fn(V::SelfType<'_>) -> Result<T, &'static str>,
    ) -> Result<BTreeMap<String, T>, ToolError> {
        let read = || -> Result<_, Box<dyn std::error::Error>> {
            let table = match self.transaction.open_table(table) {
                Err(TableError::TableDoesNotExist(_)) => return Ok(BTreeMap::new()),
                table => table?,
            };
            let mut rows = BTreeMap::new();
            for row in table.iter()? {
                let (key, value) = row?;
                rows.insert(key.value().to_owned(), convert(value.value())?);
            }
            Ok(rows)
        };
        read().map_err(|error| refused(&self.path, error))
    }

    fn table(
        &self,
        table: TableDefinition<&'static str, &'static str>,
    ) -> Result<BTreeMap<String, String>, ToolError> {
        self.rows(table, |text| Ok(text.to_owned()))
    }

    fn attributes(&self) -> Result<BTreeMap<String, BTreeMap<String, String>>, ToolError> {
        self.rows(ATTRIBUTES_OF, |attributes| {
            attributes.ok_or("the attributes of a secret are damaged")
        })
    }
}

/// The old daemon's own type for a row of attributes: how many there are, and then each name and value
/// after its length.
#[derive(Debug)]
struct Attributes;

impl Attributes {
    fn parse(mut data: &[u8]) -> Option<BTreeMap<String, String>> {
        let count = length(&mut data)?;
        let mut attributes = BTreeMap::new();
        for _ in 0..count {
            let name = text(&mut data)?;
            attributes.insert(name, text(&mut data)?);
        }
        (data.is_empty() && attributes.len() == count).then_some(attributes)
    }
}

/// One byte, or a mark and two or four bytes, the lowest first.
fn length(data: &mut &[u8]) -> Option<usize> {
    let long = match take(data, 1)?[0] {
        254 => 2,
        255 => 4,
        short => return Some(short.into()),
    };
    let bytes = take(data, long)?.iter().rev();
    Some(bytes.fold(0, |length, byte| (length << 8) | usize::from(*byte)))
}

fn text(data: &mut &[u8]) -> Option<String> {
    let length = length(data)?;
    String::from_utf8(take(data, length)?.to_vec()).ok()
}

fn take<'a>(data: &mut &'a [u8], length: usize) -> Option<&'a [u8]> {
    let (taken, rest) = data.split_at_checked(length)?;
    *data = rest;
    Some(taken)
}

impl Value for Attributes {
    type SelfType<'a> = Option<BTreeMap<String, String>>;
    type AsBytes<'a> = Vec<u8>;

    fn fixed_width() -> Option<usize> {
        None
    }

    fn from_bytes<'a>(data: &'a [u8]) -> Self::SelfType<'a>
    where
        Self: 'a,
    {
        Self::parse(data)
    }

    fn as_bytes<'a, 'b: 'a>(_: &'a Self::SelfType<'b>) -> Self::AsBytes<'a>
    where
        Self: 'b,
    {
        unreachable!("an old store is never written to")
    }

    /// The library compares it with what is in the file.
    fn type_name() -> TypeName {
        let text = type_name::<&str>();
        TypeName::new(&format!("HashMap<{text}, {text}>"))
    }
}

// ---- Keys and values ----

/// The two old keys, in the form in which gpg gets them: a line of lower-case hexadecimal.
pub struct OldKeys {
    local: Zeroizing<Vec<u8>>,
    master: Zeroizing<Vec<u8>>,
}

fn as_line(key: &[u8]) -> Zeroizing<Vec<u8>> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    // Room for all of it, so that no copy is left behind.
    let mut line = Zeroizing::new(Vec::with_capacity(2 * key.len() + 1));
    for byte in key {
        line.push(DIGITS[usize::from(byte >> 4)]);
        line.push(DIGITS[usize::from(byte & 15)]);
    }
    line.push(b'\n');
    line
}

fn unseal(key: &[u8], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let sealed = sealed.strip_prefix(SEALED_MAGIC)?;
    let (nonce, sealed) = sealed.split_at_checked(NONCE)?;
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    let opened = cipher.decrypt(Nonce::from_slice(nonce), sealed).ok()?;
    Some(Zeroizing::new(opened))
}

impl OldKeys {
    /// `local` is what [`LOCAL_KEY`] holds. Every device has to hold the same master key.
    pub fn open(keys: &Path, local: &[u8]) -> Result<Self, ToolError> {
        if local.len() != KEY {
            return Err(refused(&keys.join(LOCAL_KEY), "it does not hold a key"));
        }
        let names = entries(keys)?;
        if let Some(name) = names.keys().find(|name| name.starts_with(KEY_ROTATION)) {
            let why =
                "a change of the old keys was cut short. Finish it with the old version first";
            return Err(refused(&keys.join(name), why));
        }
        let mut master: Option<Zeroizing<Vec<u8>>> = None;
        let devices = keys.join(DEVICES);
        for kind in entries(&devices)?.into_keys() {
            for device in entries(&devices.join(&kind))?.into_keys() {
                let path = devices.join(&kind).join(device).join(MASTER_KEY);
                let sealed = match fs::read(&path) {
                    // A registration that was never finished.
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    sealed => sealed.map_err(|error| refused(&path, error))?,
                };
                let key = unseal(local, &sealed).filter(|key| key.len() == KEY);
                let key =
                    key.ok_or_else(|| refused(&path, "the old local key does not open it"))?;
                if master.as_ref().is_some_and(|other| *other != key) {
                    return Err(refused(
                        &path,
                        "it holds another key than the other devices",
                    ));
                }
                master = Some(key);
            }
        }
        let master = master.ok_or_else(|| refused(&devices, "no device is paired"))?;
        Ok(Self {
            local: as_line(local),
            master: as_line(&master),
        })
    }
}

/// gpg with a home directory of its own, so that it neither reads nor changes root's or the old daemon's.
pub struct Gpg {
    home: PathBuf,
}

impl Gpg {
    /// `home` must not exist, and is gone afterwards.
    pub fn new(home: PathBuf) -> io::Result<Self> {
        fs::DirBuilder::new().mode(0o700).create(&home)?;
        Ok(Self { home })
    }

    /// The key is the first line of the input, and never an argument.
    fn decrypt(&self, key: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let mut child = Command::new("gpg")
            .arg("--homedir")
            .arg(&self.home)
            .args([
                "--no-options",
                "--batch",
                "--quiet",
                "--pinentry-mode",
                "loopback",
            ])
            .args([
                "--passphrase-fd",
                "0",
                "--no-symkey-cache",
                "--decrypt",
                "-",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("gpg: {error}"))?;
        let mut input = child.stdin.take().expect("it is piped");
        let output = std::thread::scope(|scope| {
            // If gpg stops reading, its exit status says why.
            scope.spawn(move || input.write_all(key).and_then(|()| input.write_all(sealed)));
            child.wait_with_output()
        });
        let output = output.map_err(|error| format!("gpg: {error}"))?;
        let opened = Zeroizing::new(output.stdout);
        match output.status.success() {
            true => Ok(opened),
            false => Err(format!("gpg: {}", escape(output.stderr.trim_ascii()))),
        }
    }

    pub fn open(&self, keys: &OldKeys, item: &OldItem) -> Result<Zeroizing<Vec<u8>>, String> {
        let inner = self.decrypt(&keys.local, &item.sealed)?;
        self.decrypt(&keys.master, &inner)
    }
}

impl Drop for Gpg {
    fn drop(&mut self) {
        // gpg starts an agent, which would stay.
        let _ = Command::new("gpgconf")
            .arg("--homedir")
            .arg(&self.home)
            .args(["--kill", "all"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = fs::remove_dir_all(&self.home);
    }
}
