//! The core's end of the `alohomora` command (7.5): one connection for each time that it is run.
//!
//! Whoever may connect is root, and may do all of this. A connection remembers nothing. What takes
//! longer than an answer is one of the [`Tasks`].

use std::{convert::Infallible, io, path::Path, sync::Arc};

use alohomora_protocol::{ChainEnd, Outcome, Process, Requester};
use log::warn;
use rustix::process::Pid;
use tokio::{
    net::{UnixListener, UnixStream},
    sync::mpsc,
    task::JoinSet,
};

use super::{
    backup::{self, About, RecoveryCode},
    disk::Disk,
    keys::Passphrase,
    pairing::{is_name, open_emergency, Approver, Pairing, PairingError, Wanted},
    requests::{text, RequestNumber, Settlement},
    store::{apart, Device, Store},
    sudo::ApprovedSudos,
    tasks::{minutes_left, phones, NotStarted, Tasks},
    StoreError,
};
use crate::control::{
    self, Ask, Devices, PasswordState, PhoneInfo, Reply, Settled, Standing, Typed, Waiting,
};

const MAX_CONNECTIONS: usize = 16;

/// Opens the socket. Its directory has to be reachable for root alone, as `RuntimeDirectory=` with
/// mode 0700 makes it.
pub fn listen(directory: &Path) -> io::Result<UnixListener> {
    let path = directory.join(control::SOCKET_NAME);
    match std::fs::remove_file(&path) {
        // Left by a core that was killed.
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    UnixListener::bind(path)
}

/// Serves every command that this user runs, forever.
pub async fn serve<D: Disk + Send + Sync + 'static>(
    listener: &UnixListener,
    user: u32,
    pairing: Arc<Pairing<D>>,
    approved: ApprovedSudos,
) -> Infallible {
    let tasks = Arc::new(Tasks::default());
    let mut connections = JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        if connections.len() >= MAX_CONNECTIONS {
            connections.join_next().await;
        }
        match listener.accept().await {
            Ok((stream, _)) => {
                let (pairing, tasks) = (pairing.clone(), tasks.clone());
                let approved = approved.clone();
                connections.spawn(async move {
                    if let Err(error) = converse(stream, user, &pairing, &tasks, &approved).await {
                        warn!("A command's connection ended: {error}");
                    }
                });
            }
            Err(error) => {
                warn!("Cannot accept a command: {error}");
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
    }
}

async fn converse<D: Disk + Send + Sync + 'static>(
    mut stream: UnixStream,
    user: u32,
    pairing: &Arc<Pairing<D>>,
    tasks: &Tasks,
    approved: &ApprovedSudos,
) -> io::Result<()> {
    let peer = stream.peer_cred()?;
    if peer.uid() != user {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let command = peer.pid().and_then(Pid::from_raw);
    let command = command.ok_or_else(|| io::Error::other("it does not say which process it is"))?;
    while let Some(ask) = control::read::<Ask>(&mut stream).await? {
        let reply = match ask {
            Ask::Backup => back_up(pairing, &mut stream).await?.map_err(Into::into),
            ask => reply_to(pairing, tasks, approved, command, ask).await,
        };
        let reply = reply.unwrap_or_else(|error| match error {
            NotStarted::Store(StoreError::Refused) => Reply::WrongPassword,
            NotStarted::Store(error) | NotStarted::Pairing(PairingError::Store(error)) => {
                Reply::Failed(explain(&error))
            }
            error => Reply::Failed(sentence(&error.to_string())),
        });
        control::write(&mut stream, &reply).await?;
    }
    Ok(())
}

async fn reply_to<D: Disk + Send + Sync + 'static>(
    pairing: &Arc<Pairing<D>>,
    tasks: &Tasks,
    approved: &ApprovedSudos,
    command: Pid,
    ask: Ask,
) -> Result<Reply, NotStarted> {
    let Pairing {
        store, requests, ..
    } = &**pairing;
    let pair = |host_name: String, replaces, approver| {
        let wanted = Wanted {
            host_name,
            replaces,
            requester: requester(command),
        };
        async move {
            if !is_name(&wanted.host_name) {
                let text = "This name cannot be shown on a phone.";
                return Ok(Reply::Failed(text.to_owned()));
            }
            tasks
                .pair(pairing.clone(), wanted, approver)
                .await
                .map(Reply::Link)
        }
    };
    Ok(match ask {
        Ask::Devices => devices(store)?,
        Ask::SetUp { host_name } => match store.emergency_device() {
            Err(StoreError::NotSetUp) => pair(host_name, None, Approver::First).await?,
            Ok(_) => Reply::Failed(
                "Alohomora is set up already. To pair another phone, run: sudo alohomora pair"
                    .into(),
            ),
            Err(error) => return Err(error.into()),
        },
        Ask::Pair {
            host_name,
            replaces,
            by_password,
        } => {
            if let Some(old) = &replaces {
                let Device::Phone { .. } = store.device(old)? else {
                    return Err(StoreError::NotFound("phone").into());
                };
            }
            // There has to be one, whoever approves.
            store.emergency_device()?;
            let approver = if by_password {
                Approver::BackupPassword
            } else {
                phones(store, replaces)?;
                Approver::Phone
            };
            pair(host_name, replaces, approver).await?
        }
        Ask::Code { digits, password } => {
            let password = password.map(|typed| Passphrase::new(typed.0));
            Reply::Code(tasks.code(digits, password).await)
        }
        Ask::Status => {
            Reply::Status(
                tasks
                    .progress(store)
                    .await
                    .map(|(task, progress)| Standing {
                        task,
                        step: progress.step,
                        minutes_left: progress.until.map(minutes_left),
                    }),
            )
        }
        Ask::NewPassword => {
            if matches!(store.emergency_device(), Err(StoreError::NotSetUp)) {
                return Err(StoreError::NotSetUp.into());
            }
            tasks
                .new_password(store.clone(), requests, requester(command))
                .await?;
            Reply::Done
        }
        Ask::Revoke { device } => {
            store.revoke_device(&device)?;
            requests.removed(device).await;
            Reply::Done
        }
        // It has more than one reply ([`back_up`]).
        Ask::Backup => unreachable!("it is answered already"),
        Ask::Relay => Reply::Relay(pairing.settings.relay.as_str().to_owned()),
        Ask::Approved => Reply::Approved(approved.above(command)),
        Ask::Requests => {
            let requests = requests.list().await?.into_iter();
            let waiting = requests.map(|listed| Waiting {
                number: listed.number,
                request: listed.request,
            });
            Reply::Requests(waiting.collect())
        }
        Ask::Approve { request, password } => {
            approve(pairing, request, Passphrase::new(password.0)).await?
        }
    })
}

/// With the way out, if there is one that is not plain from the error itself.
fn explain(error: &StoreError) -> String {
    let what = sentence(&error.to_string());
    let way_out = match error {
        StoreError::NotSetUp => "Run: sudo alohomora setup",
        StoreError::NoPhone => {
            "To pair a phone with your backup password, run: sudo alohomora pair --backup-password"
        }
        StoreError::UnreadablePassphrase | StoreError::MayBePassphrase | StoreError::LastDevice => {
            control::REPAIR
        }
        StoreError::OnlyReplaceable => "Run: sudo alohomora backup-password",
        _ => return what,
    };
    format!("{what} {way_out}")
}

/// With a capital letter and a full stop.
fn sentence(text: &str) -> String {
    let mut letters = text.chars();
    let first: String = letters
        .next()
        .into_iter()
        .flat_map(char::to_uppercase)
        .collect();
    let end = if text.ends_with('.') { "" } else { "." };
    format!("{first}{}{end}", letters.as_str())
}

fn devices<D: Disk>(store: &Store<D>) -> Result<Reply, StoreError> {
    let password = match store.emergency_device() {
        Ok(_) => PasswordState::Set,
        Err(StoreError::NotSetUp) => PasswordState::NotSetUp,
        Err(StoreError::UnreadablePassphrase) => PasswordState::Unreadable,
        Err(error) => return Err(error),
    };
    let phones = store
        .devices()?
        .into_iter()
        .filter_map(|(id, device)| match device {
            Device::Phone { phone, .. } => Some(PhoneInfo {
                id,
                name: phone.name,
                model: phone.model,
                attestation: phone.attestation,
            }),
            Device::Emergency { .. } => None,
        });
    let problems = store.problems()?;
    Ok(Reply::Devices(Devices {
        password,
        phones: phones.collect(),
        problems: problems.iter().map(ToString::to_string).collect(),
    }))
}

async fn approve<D: Disk + Send + Sync + 'static>(
    pairing: &Pairing<D>,
    request: RequestNumber,
    password: Passphrase,
) -> Result<Reply, NotStarted> {
    let (device, master) = open_emergency(&pairing.store, password).await?;
    let requests = &pairing.requests;
    let settlement = requests.approve_here(request, device, master).await?;
    Ok(Reply::Settled(match settlement {
        Settlement::Settled(Outcome::Approved) => Settled::Approved,
        Settlement::Settled(Outcome::Refused) => Settled::Refused,
        Settlement::Settled(Outcome::Failed) => Settled::Failed,
        Settlement::Settled(_) => Settled::Cancelled,
        Settlement::NotWaiting => Settled::NotWaiting,
    }))
}

/// Sends a backup, and returns what ends it. An error of the stream ends the work too.
async fn back_up<D: Disk + Send + Sync + 'static>(
    pairing: &Pairing<D>,
    stream: &mut UnixStream,
) -> io::Result<Result<Reply, StoreError>> {
    let store = pairing.store.clone();
    let about = About {
        host: machine_name(),
        created: jiff::Timestamp::now().as_second(),
        relay: pairing.settings.relay.clone(),
    };
    // One at a time, so that a command that does not read costs no memory.
    let (give, mut parts) = mpsc::channel(1);
    let work = tokio::spawn(apart(move || {
        let code = RecoveryCode::generate()?;
        let left_out = backup::write(&store, &about, &code, |part| {
            let gone = |_| io::Error::from(io::ErrorKind::BrokenPipe).into();
            give.blocking_send(part).map_err(gone)
        })?;
        Ok(Reply::BackupEnd {
            code: Typed(code.to_text()),
            left_out: left_out.iter().map(ToString::to_string).collect(),
        })
    }));
    while let Some(part) = parts.recv().await {
        for piece in part.chunks(control::BACKUP_PART_BYTES) {
            control::write(stream, &Reply::BackupPart(piece.to_vec())).await?;
        }
    }
    Ok(work.await.unwrap_or(Err(StoreError::Closed)))
}

pub fn machine_name() -> String {
    let name = rustix::system::uname().nodename().to_owned();
    name.to_string_lossy().into_owned()
}

/// Root's command, as a phone shows it.
pub fn requester(command: Pid) -> Requester {
    let pid = command.as_raw_nonzero().get().unsigned_abs();
    let read = |file: &str| std::fs::read(format!("/proc/{pid}/{file}")).unwrap_or_default();
    let arguments = read("cmdline");
    let arguments = arguments.strip_suffix(&[0]).unwrap_or(&arguments);
    let line: Vec<_> = arguments
        .iter()
        .map(|byte| if *byte == 0 { b' ' } else { *byte })
        .collect();
    Requester {
        uid: 0,
        username: "root".to_owned(),
        chain: vec![Process {
            pid,
            comm: String::from_utf8_lossy(&read("comm")).trim_end().to_owned(),
            command_line: Some(text(&line)),
            spoof: None,
        }],
        // The programs that started it are not looked up.
        chain_end: ChainEnd::DepthLimit.into(),
    }
}
