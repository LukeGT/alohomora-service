//! Asking the phones for sudo (6.14). A helper of sudo's connects, and the core looks at the sudo
//! process itself: nothing that a request shows comes from the helper.
//!
//! | Module | What it does |
//! | --- | --- |
//! | [`reading`] | Reads the sudo process, for the phone and for the second check |
//! | [`options`] | sudo's own options |
//! | [`runs`] | Which files decide what the command does |
//! | [`files`] | Files as that process sees them |
//! | [`processes`], [`accounts`] | Who asks, and who writes to its input |
//! | [`password`] | The backup password in the place of the Linux password |
//! | [`sudoers`] | Two settings of the sudoers file |

mod accounts;
mod files;
pub mod options;
mod password;
mod processes;
mod reading;
mod runs;
mod sudoers;

use std::{convert::Infallible, future::pending, io, sync::Arc, time::Duration};

use log::{info, warn};
use rustix::process::{geteuid, Pid};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        unix::{OwnedReadHalf, OwnedWriteHalf},
        UnixListener, UnixStream,
    },
    sync::{oneshot, watch},
    task::JoinSet,
    time::{sleep, timeout},
};
use zeroize::Zeroizing;

use self::{password::Passwords, reading::Reading};
use super::requests::{
    claim::Claim, Action, Ended, NotAsked, Question, RequesterProcess, Requests, Status, Ticket,
    TooMany,
};
use super::{disk::Disk, store::Store};
use crate::{
    process_tree::ProcTree,
    sudo_socket::{End, FromHelper, ToHelper, Token, MAX_PASSWORD_BYTES},
};

/// More than there can be requests. Whoever comes next waits.
const MAX_CONNECTIONS: usize = 100;
/// Longer than any claim.
const MOST_BYTES: usize = 64 * 1024;
/// How long a helper may take to say what it wants.
const SAY_TIMEOUT: Duration = Duration::from_secs(5);
/// How long reading a sudo process may take, for example if a file is on a network that hangs.
const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// The same for the second check, for which every other request waits.
const CHECK_TIMEOUT: Duration = Duration::from_secs(1);

/// Serves every helper that connects, forever.
pub async fn serve<D: Disk + Send + Sync + 'static>(
    listener: &UnixListener,
    requests: &Requests,
    store: Arc<Store<D>>,
) -> Infallible {
    let passwords = Arc::new(Passwords::new(store));
    let mut helpers = JoinSet::new();
    loop {
        while helpers.try_join_next().is_some() {}
        if helpers.len() >= MAX_CONNECTIONS {
            helpers.join_next().await;
        }
        match listener.accept().await {
            Ok((stream, _)) => {
                let (requests, passwords) = (requests.clone(), passwords.clone());
                helpers.spawn(async move {
                    match converse(stream, &requests, &passwords).await {
                        // It has gone, which is how most requests are cancelled.
                        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {}
                        Err(error) => warn!("sudo's helper: {error}"),
                        Ok(()) => {}
                    }
                });
            }
            Err(error) => {
                warn!("Cannot accept a helper of sudo's: {error}");
                sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

async fn converse<D: Disk + Send + Sync + 'static>(
    stream: UnixStream,
    requests: &Requests,
    passwords: &Passwords<D>,
) -> io::Result<()> {
    let peer = stream.peer_cred()?;
    // The core runs as root, and so do sudo's helpers.
    if peer.uid() != geteuid().as_raw() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let helper = peer.pid().and_then(Pid::from_raw);
    let helper = helper.ok_or_else(|| io::Error::other("it does not say which process it is"))?;
    let (mut reader, mut writer) = stream.into_split();
    let line = timeout(SAY_TIMEOUT, read_line(&mut reader)).await??;
    let claim = match serde_json::from_slice(&line)? {
        FromHelper::Ask => None,
        FromHelper::AskAgain(Token(token)) => Some(serde_json::from_str::<Claim>(&token)?),
        FromHelper::Password { length } => {
            if length > MAX_PASSWORD_BYTES {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut typed = Zeroizing::new(vec![0; length]);
            timeout(SAY_TIMEOUT, reader.read_exact(&mut typed)).await??;
            let (sudo, process) = sudo_of(helper)?;
            let uid = processes::real_uid(sudo)?;
            let end = passwords.check(uid, typed).await;
            // It was for this sudo and for no other.
            let end = if process.is_running() {
                end
            } else {
                End::Cancelled
            };
            return say(&mut writer, &ToHelper::Ended(end)).await;
        }
    };
    // Nobody could answer, and the password works at once. One that waited since before a restart may
    // still be on a phone that was removed, which finds out by itself.
    if !passwords.has_phone().map_err(io::Error::other)? {
        return say(&mut writer, &ToHelper::Ended(End::NoPhone)).await;
    }

    let ended = match ask(helper, requests, claim.clone()).await {
        Ok(ticket) => match wait(ticket, &mut reader, &mut writer).await? {
            Some(ended) => ended,
            None => return Ok(()),
        },
        Err(NotAsked::Stopping) => Ended::Interrupted,
        Err(error) => {
            info!("Nobody was asked for sudo: {error}");
            // Its notification may still be on a phone.
            if let Some(claim) = claim {
                requests.withdraw(claim).await;
            }
            let end = match error {
                NotAsked::TooMany(TooMany::Requests) => End::TooMany,
                NotAsked::TooMany(TooMany::Blocked) => End::Blocked,
                NotAsked::NotTheSame => End::Changed,
                NotAsked::Expired => End::Expired,
                NotAsked::Message(_)
                | NotAsked::Store(_)
                | NotAsked::Process(_)
                | NotAsked::Stopping => End::Failed,
            };
            return say(&mut writer, &ToHelper::Ended(end)).await;
        }
    };
    let end = match ended {
        Ended::Approved(_) => End::Approved,
        Ended::Denied => End::Denied,
        Ended::Expired => End::Expired,
        Ended::Cancelled => End::Cancelled,
        Ended::Refused => End::Changed,
        // The connection has to stay open until this process has ended. The helper then finds the
        // next core, and not this one again.
        Ended::Interrupted => pending().await,
    };
    say(&mut writer, &ToHelper::Ended(end)).await
}

/// One byte after the other, so that nothing that follows the line is in a buffer.
async fn read_line(reader: &mut OwnedReadHalf) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        match reader.read_u8().await? {
            b'\n' => return Ok(line),
            _ if line.len() >= MOST_BYTES => return Err(io::ErrorKind::InvalidData.into()),
            byte => line.push(byte),
        }
    }
}

async fn say(writer: &mut OwnedWriteHalf, message: &ToHelper) -> io::Result<()> {
    let line = serde_json::to_string(message)? + "\n";
    writer.write_all(line.as_bytes()).await
}

async fn ask(helper: Pid, requests: &Requests, claim: Option<Claim>) -> Result<Ticket, NotAsked> {
    let (tell, told) = oneshot::channel();
    // Not a task of the runtime, which would wait for it when the core stops.
    std::thread::spawn(move || tell.send(question(helper)).is_ok());
    let question = timeout(READ_TIMEOUT, told).await;
    let question = question.map_err(io::Error::from)?;
    let question = question.map_err(io::Error::other)??;
    match claim {
        None => requests.ask(question).await,
        Some(claim) => requests.ask_again(question, claim).await,
    }
}

/// Everything about the sudo process that started this helper.
fn question(helper: Pid) -> io::Result<Question> {
    let helper_process = RequesterProcess::open(helper)?;
    let (sudo, process) = sudo_of(helper)?;
    let reading = Reading::of(sudo)?;
    let seen = reading.seen();
    let writers = match reading.reads_a_pipe() {
        true => processes::writers(sudo),
        false => Vec::new(),
    };
    let question = Question {
        requester: processes::requester(sudo, reading.uid),
        action: Action::Sudo(reading.to_request(writers)),
        process,
        is_unchanged: Box::new(move || is_still(sudo, seen)),
        seen: Some(seen),
    };
    // All of that was about one process, if it still runs and still is the parent.
    let is_same = helper_process.is_running()
        && ProcTree::system().parent_pid(number(helper)) == Some(sudo)
        && question.process.is_running();
    is_same
        .then_some(question)
        .ok_or_else(|| io::ErrorKind::NotFound.into())
}

/// The process that started this helper.
fn sudo_of(helper: Pid) -> io::Result<(u32, RequesterProcess)> {
    let gone = || io::Error::from(io::ErrorKind::NotFound);
    let sudo = ProcTree::system()
        .parent_pid(number(helper))
        .ok_or_else(gone)?;
    let pid = i32::try_from(sudo).ok().and_then(Pid::from_raw);
    Ok((sudo, RequesterProcess::open(pid.ok_or_else(gone)?)?))
}

fn number(pid: Pid) -> u32 {
    pid.as_raw_nonzero().get().unsigned_abs()
}

/// The second check (6.6). What cannot be read in time counts as changed.
fn is_still(sudo: u32, seen: [u8; 32]) -> bool {
    let (tell, told) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let now = Reading::of(sudo).map(|reading| reading.seen());
        // Nobody listens any more if it took too long.
        let _ = tell.send(now.is_ok_and(|now| now == seen));
    });
    told.recv_timeout(CHECK_TIMEOUT).unwrap_or(false)
}

/// Tells the helper everything until the request has ended. `None` if the helper has gone, which ends
/// the request.
async fn wait(
    ticket: Ticket,
    reader: &mut OwnedReadHalf,
    writer: &mut OwnedWriteHalf,
) -> io::Result<Option<Ended>> {
    let mut status = ticket.status();
    let mut claim = ticket.claim().ok_or_else(|| io::Error::other("no claim"))?;
    let ended = ticket.ended();
    tokio::pin!(ended);
    // First, so that the request can come back from now on.
    keep(writer, &mut claim).await?;
    // And always the status, since the helper may just have said that Alohomora is restarting.
    let now = *status.borrow_and_update();
    say(writer, &ToHelper::Is(now)).await?;
    let mut nothing = [0; 1];
    loop {
        tokio::select! {
            biased;
            ended = &mut ended => return Ok(Some(ended)),
            Ok(()) = claim.changed() => keep(writer, &mut claim).await?,
            Ok(()) = status.changed() => {
                let status: Status = *status.borrow_and_update();
                say(writer, &ToHelper::Is(status)).await?;
            }
            read = reader.read(&mut nothing) => {
                read?;
                // Dropping the ticket cancels the request.
                return Ok(None);
            }
        }
    }
}

async fn keep(writer: &mut OwnedWriteHalf, claim: &mut watch::Receiver<Claim>) -> io::Result<()> {
    let token = serde_json::to_string(&*claim.borrow_and_update())?;
    say(writer, &ToHelper::Keep(Token(token))).await
}

#[cfg(test)]
mod tests;
