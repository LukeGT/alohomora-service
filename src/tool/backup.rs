//! `alohomora backup` and `alohomora restore` (10).
//!
//! **A backup is made by the core**, which has the keys. What arrives here is encrypted already, and this
//! only writes it to a file and reads it back.
//!
//! **A restore runs here**, because there is no core yet. Everything happens in memory until the questions
//! are answered and the master key is new. Then the store is put in place in one step, and the core is
//! started. So whatever ends a restore before that has changed nothing. The questions are the devices that
//! may stay, and who proves that the secrets may be opened: the backup password, or a phone that chooses a
//! new one ([`super::network`]).

use std::{
    fmt,
    fs::File,
    io::{self, BufReader, BufWriter, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};

use argh::FromArgs;
use jiff::Timestamp;

use super::{failed, network, show, store, Console, Core, ToolError};
use crate::{
    control::{Ask, Reply},
    root_core::{
        backup::{self, About, RecoveryCode},
        disk::{Disk, PrivateDirectory},
        ids::DeviceId,
        keys::{LocalKeySealer, MasterKey, Passphrase},
        store::{apart, Device, Item, Phone, Store},
        StoreError,
    },
};

/// Write all secrets and paired phones to an encrypted file. Prints a recovery code, which is shown only
/// once.
#[derive(FromArgs)]
#[argh(subcommand, name = "backup")]
pub struct BackUp {
    /// the file to write. It must not exist yet
    #[argh(positional)]
    file: PathBuf,
}

/// Put a backup in place on a machine without a store. Asks for the recovery code, which phones to keep, and
/// the backup password. Without a terminal, each answer is a line of standard input.
#[derive(FromArgs)]
#[argh(subcommand, name = "restore")]
pub struct Restore {
    /// the backup
    #[argh(positional)]
    file: PathBuf,
    /// only say whether the backup can be read. Changes nothing
    #[argh(switch)]
    check: bool,
    /// if you lost the backup password: a phone that you keep chooses a new one
    #[argh(switch)]
    new_backup_password: bool,
}

const NOTHING_CHANGED: &str = "Nothing was changed.";

/// With what it means for the machine.
fn unchanged(why: impl fmt::Display) -> ToolError {
    failed(format!("{why} {NOTHING_CHANGED}"))
}

fn store_failed(error: StoreError) -> ToolError {
    match error {
        StoreError::Refused => unchanged("That is not the backup password of this backup."),
        StoreError::MayBeDone(_) => failed(format!(
            "The disk failed while the store was put in place: {error}. Restart the computer, and then \
             see whether it is there: sudo alohomora devices"
        )),
        error => unchanged(format!("The backup was not restored: {error}.")),
    }
}

// ---- Backup ----

pub(super) async fn back_up(core: &mut Core, BackUp { file }: BackUp) -> Result<String, ToolError> {
    let shown = show::escape(file.as_os_str().as_encoded_bytes());
    let created = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&file)
        .map_err(|error| match error.kind() {
            io::ErrorKind::AlreadyExists => {
                failed(format!("{shown} is there already. Choose another name."))
            }
            _ => failed(format!("Cannot write {shown}: {error}")),
        })?;
    let written = fill(core, created, &file).await;
    if written.is_err() {
        // It is of no use without the code.
        let _ = std::fs::remove_file(&file);
    }
    let Written {
        code,
        about,
        left_out,
    } = written?;
    let mut lines = vec![
        format!("Backup written: {shown} ({about}). It was read back."),
        String::new(),
        "The recovery code, which is shown only now:".to_owned(),
        format!("  {}", *code.to_text()),
        "Nobody can open the backup without it. Keep it in another place than the file.".to_owned(),
        "To restore, you also need the backup password of today, or a phone that is paired now."
            .to_owned(),
    ];
    if !left_out.is_empty() {
        lines.push("Warning: these cannot be read, so they are not in the backup:".to_owned());
        let problems = left_out.iter();
        lines.extend(problems.map(|problem| format!("  {}", show::escape(problem.as_bytes()))));
    }
    Ok(lines.join("\n"))
}

struct Written {
    code: RecoveryCode,
    /// Of what was read back.
    about: String,
    left_out: Vec<String>,
}

async fn fill(core: &mut Core, file: File, path: &Path) -> Result<Written, ToolError> {
    let mut file = BufWriter::new(file);
    let mut reply = core.ask(&Ask::Backup).await?;
    let (code, left_out) = loop {
        match reply {
            Reply::BackupPart(part) => file.write_all(&part)?,
            Reply::BackupEnd { code, left_out } => break (code, left_out),
            _ => return Err(ToolError::OutOfPlace),
        }
        reply = core.next_reply().await?;
    };
    let file = file.into_inner().map_err(io::IntoInnerError::into_error)?;
    file.sync_all()?;
    let parent = path.parent().filter(|parent| *parent != Path::new(""));
    File::open(parent.unwrap_or(Path::new(".")))?.sync_all()?;

    let code = RecoveryCode::parse(&code.0).map_err(|error| failed(error.to_string()))?;
    let code = code.ok_or(ToolError::OutOfPlace)?;
    let read = backup::Backup::read(BufReader::new(File::open(path)?), &code);
    let read = read.map_err(|error| failed(format!("The backup came back wrong. {error}")))?;
    let about = contents(&read.open().map_err(store_failed)?)?;
    Ok(Written {
        code,
        about,
        left_out,
    })
}

// ---- Restore ----

/// How much is in a store.
fn contents<D: Disk>(store: &Store<D>) -> Result<String, ToolError> {
    let secrets = store.items().map_err(store_failed)?.len();
    let phones = phones(store)?.len();
    let count = |number, what: &str| match number {
        1 => format!("1 {what}"),
        _ => format!("{number} {what}s"),
    };
    Ok(format!(
        "{}, {}",
        count(secrets, "secret"),
        count(phones, "phone")
    ))
}

fn phones<D: Disk>(store: &Store<D>) -> Result<Vec<(DeviceId, Phone)>, ToolError> {
    let devices = store.devices().map_err(store_failed)?.into_iter();
    let phones = devices.filter_map(|(id, device)| match device {
        Device::Phone { phone, .. } => Some((id, phone)),
        Device::Emergency { .. } => None,
    });
    Ok(phones.collect())
}

fn summary<D: Disk>(about: &About, store: &Store<D>) -> Result<String, ToolError> {
    let created = Timestamp::from_second(about.created);
    let created = created.map_or_else(
        |_| "an unknown time".to_owned(),
        |created| created.strftime("%Y-%m-%d %H:%M UTC").to_string(),
    );
    Ok(format!(
        "Backup of {}, made on {created}: {}.",
        show::escape(about.host.as_bytes()),
        contents(store)?
    ))
}

/// Asks for the recovery code and reads the whole backup.
async fn read(console: &Console, file: File) -> Result<backup::Backup, ToolError> {
    let typed = console.hidden("Recovery code:").await?;
    let typed = typed.ok_or_else(|| unchanged("No recovery code was given."))?;
    let code = RecoveryCode::parse(&typed).map_err(store_failed)?;
    let code = code.ok_or_else(|| {
        unchanged("A recovery code has 32 letters and digits, from 0 to 9 and from a to f.")
    })?;
    backup::Backup::read(BufReader::new(file), &code).map_err(unchanged)
}

pub(super) async fn restore(
    Restore {
        file,
        check,
        new_backup_password,
    }: Restore,
    socket: &Path,
    console: &Console,
) -> Result<String, ToolError> {
    let shown = show::escape(file.as_os_str().as_encoded_bytes());
    let open = || File::open(&file).map_err(|error| unchanged(format!("{shown}: {error}.")));
    if check {
        return check_backup(&read(console, open()?).await?, console).await;
    }
    store::require_systemd()?;
    let state = store::state_directory()?;
    let disk = PrivateDirectory::open(&state).map_err(store_failed)?;
    backup::require_no_store(&disk).map_err(|error| match error {
        StoreError::AlreadyExists => failed(THERE_IS_A_STORE),
        error => store_failed(error),
    })?;
    let backup = read(console, open()?).await?;
    let sealer = store::SystemdCreds::of_this_machine()?;
    let approver = if new_backup_password {
        Approver::Phone(network::Network::start)
    } else {
        Approver::Password
    };
    let restored = restore_to(disk, &sealer, backup, approver, console).await?;
    // The core opens it next, and the directory was locked until here.
    let note = store::start_restored(console.caller.as_deref(), sealer).map_err(|error| {
        failed(format!(
            "The backup was restored, but the service does not start: {error}\nSee: sudo journalctl -u \
             alohomora-core -n 20"
        ))
    })?;
    let mut lines = restored.lines;
    lines.extend(note.lines().map(str::to_owned));
    if let Some(warning) = other_relay(socket, &restored.about).await {
        lines.push(warning);
    }
    Ok(lines.join("\n"))
}

const THERE_IS_A_STORE: &str =
    "There is a store on this machine already, and it is never replaced. Nothing was changed.\n\
     If you want the backup in its place, move the store away, and run this again:\n  \
     sudo mv /var/lib/alohomora/current /var/lib/alohomora/before-restore";

/// The phones look for the machine at the relay that they were paired through.
async fn other_relay(socket: &Path, about: &About) -> Option<String> {
    let mut core = Core::connect(socket).await.ok()?;
    let Reply::Relay(relay) = core.ask(&Ask::Relay).await.ok()? else {
        return None;
    };
    let expected = about.relay.as_str();
    (relay != expected).then(|| {
        format!(
            "Warning: your phones use the relay {expected}, but this machine uses {}. Set \
             ALOHOMORA_RELAY={expected} in /etc/alohomora.conf, and then run: sudo systemctl restart \
             alohomora-core",
            show::escape(relay.as_bytes())
        )
    })
}

/// Who proves that the secrets may be opened.
pub(crate) enum Approver<N> {
    Password,
    /// Starts what a phone needs to be reached.
    Phone(N),
}

pub(crate) struct Restored {
    pub about: About,
    /// What the user should know.
    pub lines: Vec<String>,
}

/// Asks everything, and puts the store in place on `disk`.
pub(crate) async fn restore_to<D, S, N>(
    disk: D,
    sealer: &S,
    backup: backup::Backup,
    approver: Approver<N>,
    console: &Console,
) -> Result<Restored, ToolError>
where
    D: Disk,
    S: LocalKeySealer,
    N: FnOnce() -> Result<network::Network, ToolError>,
{
    let store = backup.open().map_err(store_failed)?;
    console.say(&summary(&backup.about, &store)?)?;
    let removed = confirm_phones(&store, console).await?;

    let store = match approver {
        Approver::Password => {
            let (master, password) = type_password(&store, console, true)
                .await?
                .ok_or_else(|| unchanged("No backup password was given."))?;
            leave_out_damaged(&store, &master, console).await?;
            let renewed = renew(store, master, password).await?;
            backup::install(&disk, &renewed, sealer).map_err(store_failed)?;
            renewed
        }
        Approver::Phone(start) => {
            if phones(&store)?.is_empty() {
                return Err(unchanged(
                    "You kept no phone that could choose a new backup password.",
                ));
            }
            console.say(ON_THE_PHONE)?;
            let store = Arc::new(store);
            let network = start()?;
            let relay = &backup.about.relay;
            network
                .choose_password(&store, relay, console, async |master, password| {
                    // What the phone said of itself meanwhile is in it.
                    let copy = backup.copy(&store).map_err(store_failed)?;
                    leave_out_damaged(&copy, &master, console).await?;
                    let renewed = renew(copy, master, password).await?;
                    backup::install(&disk, &renewed, sealer).map_err(store_failed)?;
                    Ok(renewed)
                })
                .await?
        }
    };
    let mut lines = vec![format!("Restored: {}.", contents(&store)?)];
    if !removed.is_empty() {
        let removed = removed.join(", ");
        lines.push(format!(
            "Removed: {removed}. It can approve nothing any more."
        ));
    }
    lines.extend(AFTERWARDS.map(str::to_owned));
    Ok(Restored {
        about: backup.about,
        lines,
    })
}

const AFTERWARDS: [&str; 3] = [
    "This backup is outdated now. Make a new one, and delete this one: sudo alohomora backup <file>",
    "If the old machine still has Alohomora, remove it there. Your phones cannot tell the two apart.",
    "If sudo should ask your phone here too: sudo alohomora sudo on",
];

const ON_THE_PHONE: &str =
    "Now choose a new backup password on your phone. Open the app if there is no notification. The old \
     machine must be off, or your phone may reach that one. You have 15 minutes (Ctrl+C stops).";

/// Each phone stays only if the user says so, because it may have been removed after the backup was made.
/// Returns the names of those that are gone.
async fn confirm_phones<D: Disk>(
    store: &Store<D>,
    console: &Console,
) -> Result<Vec<String>, ToolError> {
    let mut removed = vec![];
    for (id, phone) in phones(store)? {
        let name = show::phone_name(&phone.name, &phone.model);
        let question = format!(
            "Keep the phone {name}, id {}? Not if you lost or removed it since. [y/N]",
            super::short(&id)
        );
        if !console.agrees(&question).await? {
            store.revoke_device(&id).map_err(store_failed)?;
            removed.push(name);
        }
    }
    Ok(removed)
}

/// The master key, and the password that opened it. `None` if none was typed.
async fn type_password<D: Disk>(
    store: &Store<D>,
    console: &Console,
    has_to: bool,
) -> Result<Option<(MasterKey, Passphrase)>, ToolError> {
    let mut question = if has_to {
        "The backup password that you had then:"
    } else {
        "The backup password that you had then, to try every secret (Enter: don't):"
    };
    loop {
        let typed = console.hidden(question).await?;
        let Some(typed) = typed.filter(|typed| !typed.trim().is_empty()) else {
            return Ok(None);
        };
        let password = Passphrase::new(typed);
        match store.open_with_password(&password) {
            Ok((_, master)) => return Ok(Some((master, password))),
            Err(StoreError::Refused) if console.can_ask_again() => {
                question = "That is not the backup password. Try again:";
            }
            Err(error) => return Err(store_failed(error)),
        }
    }
}

fn labels(items: &[Item]) -> String {
    let labels = items.iter().map(|item| {
        let label = item.metadata.label.as_ref();
        let label = label.map_or("no label", |label| label.as_str());
        format!("\n  {}, id {}", show::escape(label.as_bytes()), item.id)
    });
    labels.collect()
}

/// A secret that does not open would stop the new master key. Nothing is dropped without asking.
async fn leave_out_damaged<D: Disk>(
    store: &Store<D>,
    master: &MasterKey,
    console: &Console,
) -> Result<(), ToolError> {
    let damaged = backup::unreadable_secrets(store, master).map_err(store_failed)?;
    if damaged.is_empty() {
        return Ok(());
    }
    let question = format!(
        "These secrets are damaged in the backup:{}\nRestore everything else? [y/N]",
        labels(&damaged)
    );
    if !console.agrees(&question).await? {
        return Err(unchanged("The backup was not restored."));
    }
    for item in damaged {
        store.delete_item(&item.id).map_err(store_failed)?;
    }
    Ok(())
}

/// It takes some seconds, in which a phone that waits for the end has to be answered.
async fn renew<D: Disk + Send + Sync + 'static>(
    mut store: Store<D>,
    master: MasterKey,
    password: Passphrase,
) -> Result<Store<D>, ToolError> {
    let renewed = apart(move || {
        backup::renew(&mut store, &master, password)?;
        Ok(store)
    });
    renewed.await.map_err(store_failed)
}

pub(super) async fn check_backup(
    backup: &backup::Backup,
    console: &Console,
) -> Result<String, ToolError> {
    let store = backup.open().map_err(store_failed)?;
    console.say(&summary(&backup.about, &store)?)?;
    let Some((master, _)) = type_password(&store, console, false).await? else {
        return Ok(format!(
            "The backup can be read. Whether each secret opens was not tried. {NOTHING_CHANGED}"
        ));
    };
    let damaged = backup::unreadable_secrets(&store, &master).map_err(store_failed)?;
    if !damaged.is_empty() {
        return Err(unchanged(format!(
            "These secrets are damaged in the backup:{}\nEverything else can be read.",
            labels(&damaged)
        )));
    }
    Ok(format!(
        "The backup can be read, and every secret opens with the backup password. {NOTHING_CHANGED}"
    ))
}

#[cfg(test)]
mod tests;
