//! Making the store, which `setup` does the first time (5.1).
//!
//! **It is not made when the package is installed.** An image of a machine that has the package, but was
//! never set up, can so be copied: each copy makes keys of its own. A store that is there is never
//! replaced ([`Store::create`]).

use std::{
    fs::DirBuilder,
    io::{self, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use zeroize::Zeroizing;

use super::{failed, programs, systemctl, ToolError};
use crate::root_core::{
    disk::PrivateDirectory,
    keys::{LocalKey, LocalKeySealer},
    store::{Store, STORE},
    StoreError,
};

/// `StateDirectory=` of the core's unit, and the store in it.
pub const STATE: &str = "/var/lib/alohomora";
pub const DIRECTORY: &str = "/var/lib/alohomora/current";
/// As the core's unit has it.
const NAME: &str = "--name=local_key";

const WITHOUT_TPM: &str =
    "Note: this machine has no TPM that systemd can use. So whoever copies its disk can read the names \
     of your secrets, though not the secrets, and can pretend to your phone to be this machine.\n";

/// Makes the store if there is none, and starts the service. Returns what the user should know.
///
/// The programs of whoever ran the first setup may ask from then on, if there is no other keyring.
pub fn prepare(caller: Option<&str>) -> Result<String, ToolError> {
    require_systemd()?;
    let mut note = String::new();
    let mut asks = None;
    if !exists() {
        for directory in [STATE, DIRECTORY] {
            make_directory(directory)?;
        }
        let sealer = SystemdCreds::of_this_machine()?;
        let store = PrivateDirectory::open(DIRECTORY.as_ref())
            .and_then(|directory| Store::create(directory, &sealer));
        // The core opens it next, and the directory is locked while it is open.
        drop(store.map_err(|error| failed(format!("Cannot make the store: {error}")))?);
        (note, asks) = choose_programs(caller, sealer);
    }
    systemctl(&["start", "alohomora-core.service"]).map_err(|_| ToolError::NoCore)?;
    Ok(note + &start_others(asks))
}

/// Starts the service with a store that a restore has just put in place. Otherwise as [`prepare`].
pub fn start_restored(caller: Option<&str>, sealer: SystemdCreds) -> Result<String, ToolError> {
    let (note, asks) = choose_programs(caller, sealer);
    // One may still run with a store that was moved away.
    systemctl(&["restart", "alohomora-core.service"])?;
    Ok(note + &start_others(asks))
}

pub fn require_systemd() -> Result<(), ToolError> {
    let runs = Path::new("/run/systemd/system").exists();
    runs.then_some(()).ok_or_else(|| {
        failed("Alohomora needs systemd, which does not run here. Nothing was done.")
    })
}

/// [`STATE`], which is made if it is missing.
pub fn state_directory() -> io::Result<PathBuf> {
    make_directory(STATE)?;
    Ok(STATE.into())
}

fn make_directory(path: &str) -> io::Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        made => made,
    }
}

/// Whose programs may ask a new store, and what the user should know of it.
fn choose_programs(caller: Option<&str>, sealer: SystemdCreds) -> (String, Option<u32>) {
    let note = if sealer.has_tpm { "" } else { WITHOUT_TPM };
    let Some(user) = caller.filter(|_| programs::is_there()) else {
        return (note.to_owned(), None);
    };
    match programs::choose_if_there_is_no_other(user) {
        Ok(uid) => (note.to_owned(), Some(uid)),
        Err(why) => (format!("{note}Note: {why}\n"), None),
    }
}

/// What works beside the core. Returns what the user should know.
fn start_others(asks: Option<u32>) -> String {
    // The core starts it too, but does not wait until it is ready. Without it, `setup` says so.
    let _ = systemctl(&["start", "alohomora-network.service"]);
    match asks.map(programs::start) {
        Some(Err(why)) => format!("Note: programs cannot ask for their secrets yet: {why}\n"),
        _ => String::new(),
    }
}

/// Also if it is there but cannot be used, so that nothing is made beside it.
pub fn exists() -> bool {
    std::fs::symlink_metadata(Path::new(DIRECTORY).join(STORE)).is_ok()
}

pub struct SystemdCreds {
    has_tpm: bool,
}

impl SystemdCreds {
    pub fn of_this_machine() -> io::Result<Self> {
        // It ends well only if firmware, driver and systemd can all use it.
        let answer = Command::new("systemd-creds")
            .args(["has-tpm2", "--quiet"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        Ok(Self {
            has_tpm: answer.success(),
        })
    }
}

/// The key goes through pipes, and is never an argument or a file.
fn systemd_creds(arguments: &[&str], input: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut child = Command::new("systemd-creds")
        .args(arguments)
        .args([NAME, "-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // It is far less than a pipe holds.
    child.stdin.take().unwrap().write_all(input)?;
    let output = child.wait_with_output()?;
    let written = Zeroizing::new(output.stdout);
    if output.status.success() {
        Ok(written)
    } else {
        let why = String::from_utf8_lossy(output.stderr.trim_ascii()).into_owned();
        Err(io::Error::other(format!("systemd-creds: {why}")))
    }
}

impl LocalKeySealer for SystemdCreds {
    fn seal(&self, local_key: &LocalKey) -> Result<Vec<u8>, StoreError> {
        // No PCRs, or an update of the firmware would lock the user out. systemd takes some by itself
        // if it is not told.
        let with: &[&str] = if self.has_tpm {
            &[
                "encrypt",
                "--with-key=host+tpm2",
                "--tpm2-pcrs=",
                "--tpm2-public-key-pcrs=",
            ]
        } else {
            &["encrypt", "--with-key=host"]
        };
        let sealed = local_key.expose(|key| systemd_creds(with, key));
        Ok(sealed.map_err(as_seal)?.to_vec())
    }

    fn unseal(&self, sealed: &[u8]) -> Result<LocalKey, StoreError> {
        LocalKey::from_unsealed(systemd_creds(&["decrypt"], sealed).map_err(as_seal)?)
    }
}

fn as_seal(error: io::Error) -> StoreError {
    StoreError::Seal(error.to_string())
}
