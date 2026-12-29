//! The core's end of the `alohomora` command (7.5): one connection for each time that it is run.
//!
//! Whoever may connect is root, and may do all of this. A connection remembers nothing. What a pairing
//! remembers is in [`Pairing::run`], and ends with the connection.

use std::{convert::Infallible, io, path::Path, sync::Arc};

use log::warn;
use rustix::process::Pid;
use tokio::{
    net::{unix::OwnedWriteHalf, UnixListener, UnixStream},
    sync::mpsc,
    task::JoinSet,
};

use alohomora_protocol::Outcome;

use super::{
    disk::Disk,
    keys::Passphrase,
    pairing::{
        is_name, open_emergency, Found, Paired, Pairing, PairingError, Progress, Typed, Wanted,
    },
    requests::{RequestNumber, Settlement},
    store::{apart, Device, NewDevice, Store},
    StoreError,
};
use crate::control::{self, Ask, Devices, PassphraseState, PhoneInfo, Reply, Settled, Waiting};

/// How the emergency device is called wherever the user sees who approved something.
const PASSPHRASE_NAME: &str = "Emergency passphrase";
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
) -> Infallible {
    let mut connections = JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        if connections.len() >= MAX_CONNECTIONS {
            connections.join_next().await;
        }
        match listener.accept().await {
            Ok((stream, _)) => {
                let pairing = pairing.clone();
                connections.spawn(async move {
                    if let Err(error) = converse(stream, user, &pairing).await {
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

fn passphrase(control::Typed(typed): control::Typed) -> Passphrase {
    Passphrase::new(typed)
}

async fn converse<D: Disk + Send + Sync + 'static>(
    stream: UnixStream,
    user: u32,
    pairing: &Pairing<D>,
) -> io::Result<()> {
    let peer = stream.peer_cred()?;
    if peer.uid() != user {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let command = peer.pid().and_then(Pid::from_raw);
    let command = command.ok_or_else(|| io::Error::other("it does not say which process it is"))?;
    let (mut reader, mut writer) = stream.into_split();
    // Read by a task of its own, so that a pairing also notices when the command ends.
    let (give, mut asked) = mpsc::channel(8);
    let mut reading = JoinSet::new();
    reading.spawn(async move {
        while let Ok(Some(ask)) = control::read::<Ask>(&mut reader).await {
            if give.send(ask).await.is_err() {
                return;
            }
        }
    });
    while let Some(ask) = asked.recv().await {
        let (reply, is_stopped) = match ask {
            Ask::Pair {
                host_name,
                replaces,
            } => {
                let wanted = Wanted {
                    host_name,
                    replaces,
                    command,
                };
                pair(pairing, wanted, &mut asked, &mut writer).await?
            }
            // Nothing is in progress any more.
            Ask::Stop => (Reply::Stopped, false),
            ask => (reply_to(pairing, ask).await, false),
        };
        control::write(&mut writer, &reply).await?;
        if is_stopped {
            control::write(&mut writer, &Reply::Stopped).await?;
        }
    }
    Ok(())
}

async fn reply_to<D: Disk + Send + Sync + 'static>(pairing: &Pairing<D>, ask: Ask) -> Reply {
    let Pairing {
        store, requests, ..
    } = pairing;
    let result = match ask {
        Ask::Devices => devices(store),
        Ask::SetUp { passphrase: typed } => set_up(store, passphrase(typed)).await,
        Ask::Revoke { device } => match store.revoke_device(&device) {
            Ok(()) => {
                requests.removed(device).await;
                Ok(Reply::Done { note: None })
            }
            Err(error) => Err(error),
        },
        Ask::ReplacePassphrase { present, new } => {
            replace_passphrase(store, passphrase(present), passphrase(new)).await
        }
        Ask::Requests => {
            let requests = requests.list().await.into_iter();
            let waiting = requests.map(|listed| Waiting {
                number: listed.number,
                request: listed.request,
            });
            Ok(Reply::Requests(waiting.collect()))
        }
        Ask::Approve {
            request,
            passphrase: typed,
        } => approve(pairing, request, passphrase(typed)).await,
        // It came too late, or there never was a pairing.
        Ask::ApprovePairing { .. } | Ask::Pair { .. } | Ask::Stop => {
            Ok(Reply::Failed("No pairing is in progress.".to_owned()))
        }
    };
    result.unwrap_or_else(|error| match error {
        StoreError::Refused => Reply::WrongPassphrase,
        error => Reply::Failed(explain(&error)),
    })
}

/// With the way out, if there is one that is not plain from the error itself.
fn explain(error: &StoreError) -> String {
    let what = sentence(&error.to_string());
    match error {
        StoreError::NotSetUp => PassphraseState::NotSetUp.problem().unwrap_or(what),
        StoreError::UnreadablePassphrase => PassphraseState::Unreadable.problem().unwrap_or(what),
        StoreError::MayBePassphrase | StoreError::LastDevice => {
            format!("{what} {}", control::REPAIR)
        }
        StoreError::OnlyReplaceable => format!("{what} Run: sudo alohomora passphrase"),
        _ => what,
    }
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
    let passphrase = match store.emergency_device() {
        Ok(_) => PassphraseState::Set,
        Err(StoreError::NotSetUp) => PassphraseState::NotSetUp,
        Err(StoreError::UnreadablePassphrase) => PassphraseState::Unreadable,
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
        passphrase,
        phones: phones.collect(),
        problems: problems.iter().map(ToString::to_string).collect(),
    }))
}

fn emergency(passphrase: Passphrase) -> NewDevice {
    NewDevice::Emergency {
        name: PASSPHRASE_NAME.to_owned(),
        passphrase,
    }
}

async fn set_up<D: Disk + Send + Sync + 'static>(
    store: &Arc<Store<D>>,
    passphrase: Passphrase,
) -> Result<Reply, StoreError> {
    let store = store.clone();
    apart(move || store.enrol_first_device(emergency(passphrase))).await?;
    Ok(Reply::Done { note: None })
}

async fn replace_passphrase<D: Disk + Send + Sync + 'static>(
    store: &Arc<Store<D>>,
    present: Passphrase,
    new: Passphrase,
) -> Result<Reply, StoreError> {
    let store = store.clone();
    apart(move || {
        let old = store.emergency_device()?;
        let master = store.open_emergency(&old, &present)?;
        match store.add_device(&master, emergency(new), Some(&old)) {
            Ok(_) => Ok(Reply::Done { note: None }),
            Err(error @ StoreError::NotReplaced { .. }) => Ok(Reply::Done {
                note: Some(sentence(&error.to_string())),
            }),
            Err(error) => Err(error),
        }
    })
    .await
}

async fn approve<D: Disk + Send + Sync + 'static>(
    pairing: &Pairing<D>,
    request: RequestNumber,
    passphrase: Passphrase,
) -> Result<Reply, StoreError> {
    let (device, master) = open_emergency(&pairing.store, passphrase).await?;
    let settlement = pairing.requests.approve_here(request, device, master).await;
    Ok(Reply::Settled(match settlement {
        Settlement::Settled(Outcome::Approved) => Settled::Approved,
        Settlement::Settled(Outcome::Refused) => Settled::Refused,
        Settlement::Settled(_) => Settled::Cancelled,
        Settlement::NotWaiting => Settled::NotWaiting,
    }))
}

/// Runs one pairing, and tells the command what happens. The last reply is for the caller to send,
/// and whether the command asked to stop.
async fn pair<D: Disk + Send + Sync + 'static>(
    pairing: &Pairing<D>,
    wanted: Wanted,
    asked: &mut mpsc::Receiver<Ask>,
    writer: &mut OwnedWriteHalf,
) -> io::Result<(Reply, bool)> {
    if !is_name(&wanted.host_name) {
        let text = "This name cannot be shown on a phone.";
        return Ok((Reply::Failed(text.to_owned()), false));
    }
    if let Err(error) = pairing.store.emergency_device() {
        return Ok((Reply::Failed(explain(&error)), false));
    }
    let (tell, mut told) = mpsc::channel(8);
    let (give, typed) = mpsc::channel(1);
    let mut running = std::pin::pin!(pairing.run(wanted, tell, typed));
    let end = loop {
        tokio::select! {
            // What was said before the end goes out before it.
            biased;
            Some(progress) = told.recv() => control::write(writer, &report(progress)).await?,
            result = &mut running => break Ok(result),
            ask = asked.recv() => match ask {
                Some(Ask::ApprovePairing { code, passphrase: typed }) => {
                    let typed = Typed { code, passphrase: passphrase(typed) };
                    // If one waits already, the command is not the one that belongs here.
                    give.try_send(typed).map_err(|_| io::ErrorKind::InvalidData)?;
                }
                other => break Err(other),
            },
        }
    };
    let (result, is_stopped) = match end {
        Ok(result) => (result, false),
        Err(ask) => {
            // It ends in its own way, because the phone may be stored already.
            told.close();
            let result = running.await;
            match ask {
                Some(Ask::Stop) => (result, true),
                Some(_) => return Err(io::ErrorKind::InvalidData.into()),
                None => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
    };
    while let Ok(progress) = told.try_recv() {
        control::write(writer, &report(progress)).await?;
    }
    let reply = match result {
        Ok(Paired { id, unfinished }) => Reply::Paired {
            id,
            note: unfinished.map(|note| sentence(&note)),
        },
        Err(PairingError::Store(error)) => Reply::Failed(explain(&error)),
        Err(error) => Reply::Failed(sentence(&error.to_string())),
    };
    Ok((reply, is_stopped))
}

fn report(progress: Progress) -> Reply {
    match progress {
        Progress::Link(link) => Reply::Link(link),
        Progress::Found(Found {
            name,
            model,
            attestation,
            asked,
        }) => Reply::Found {
            name,
            model,
            attestation,
            asked,
        },
        Progress::Asked(status) => Reply::Asked(status),
        Progress::WrongPassphrase => Reply::WrongPassphrase,
        Progress::Approved(by) => Reply::Approved { by },
    }
}
