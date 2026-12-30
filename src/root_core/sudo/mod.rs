//! Asking the phones for sudo (6.14). A helper of sudo's reads the sudo process and passes on what it
//! found. The core compares that with what it can see itself ([`report`]).
//!
//! | Module | What it does |
//! | --- | --- |
//! | [`report`] | What the helper passes to the core |
//! | [`reading`] | Reads the sudo process, for the phone and for the second check |
//! | [`arguments`] | A list of arguments that is too long for a request |
//! | [`options`] | sudo's own options |
//! | [`runs`] | Which files decide what the command does |
//! | [`files`] | Files as that process sees them |
//! | [`processes`], [`accounts`] | Who asks, and who writes to its input |
//! | [`password`] | The backup password in the place of the Linux password |
//! | [`sudoers`] | Two settings of the sudoers file |

mod accounts;
mod arguments;
mod files;
pub mod options;
mod password;
mod processes;
mod reading;
pub mod report;
mod runs;
pub mod sudoers;

use std::{
    convert::Infallible,
    future::pending,
    io,
    os::fd::OwnedFd,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use log::{info, warn};
use rustix::process::{Pid, Uid};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, Interest},
    net::{
        unix::{OwnedReadHalf, OwnedWriteHalf},
        UnixListener, UnixStream,
    },
    sync::watch,
    task::JoinSet,
    time::{sleep, timeout},
};
use zeroize::Zeroizing;

use self::{password::Passwords, report::Report};
use super::requests::{
    claim::Claim, Action, Approval, Ended, NotAsked, Question, RequesterProcess, Requests, Status,
    Ticket, TooMany,
};
use super::{disk::Disk, store::Store};
use crate::{
    process_tree::ProcTree,
    sudo_socket::{self, End, FromHelper, ToHelper, Token, MAX_PASSWORD_BYTES},
};

/// More than there can be requests. Whoever comes next waits.
const MAX_CONNECTIONS: usize = 100;
/// Longer than any claim.
const MOST_BYTES: usize = 64 * 1024;
/// How long a helper may take to say what it wants.
const SAY_TIMEOUT: Duration = Duration::from_secs(5);

/// The sudo processes that still run after a phone approved their request. Nothing else knows that, and
/// `alohomora sudo on` has to: only that proves that sudo asks the phones. A password does not. Each entry
/// ends with its process, and all of them with the core.
#[derive(Clone, Default)]
pub struct ApprovedSudos(Arc<Mutex<Vec<RequesterProcess>>>);

impl ApprovedSudos {
    fn running(&self) -> std::sync::MutexGuard<'_, Vec<RequesterProcess>> {
        let mut sudos = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        sudos.retain(RequesterProcess::is_running);
        sudos
    }

    /// The nearest of them that is an ancestor of this process.
    pub fn above(&self, process: Pid) -> Option<u32> {
        let sudos = self.running();
        let tree = ProcTree::system();
        let ancestors = tree.ancestors(process.as_raw_nonzero().get().unsigned_abs());
        let is_sudo = |pid: &u32| sudos.iter().any(|sudo| sudo.number() == *pid);
        ancestors.map(|ancestor| ancestor.pid).find(is_sudo)
    }
}

/// Serves every helper that connects, forever. They have to run as `user`, who is root but for tests.
pub async fn serve<D: Disk + Send + Sync + 'static>(
    listener: &UnixListener,
    requests: &Requests,
    store: Arc<Store<D>>,
    user: Uid,
    approved: &ApprovedSudos,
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
                let approved = approved.clone();
                helpers.spawn(async move {
                    match converse(stream, &requests, &passwords, user, &approved).await {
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
    user: Uid,
    approved: &ApprovedSudos,
) -> io::Result<()> {
    let peer = stream.peer_cred()?;
    // The socket is closed to everybody else already.
    if peer.uid() != user.as_raw() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let helper = peer.pid().and_then(Pid::from_raw);
    let helper = helper.ok_or_else(|| io::Error::other("it does not say which process it is"))?;
    // It may have gone while there was no core. What it said still has to be heard.
    let helper = RequesterProcess::open(helper);
    let (first, descriptors) = timeout(SAY_TIMEOUT, first_byte(&stream)).await??;
    let (mut reader, mut writer) = stream.into_split();
    let line = timeout(SAY_TIMEOUT, read_line(first, &mut reader)).await??;
    let claim = match serde_json::from_slice(&line)? {
        FromHelper::Ask => None,
        FromHelper::AskAgain(Token(token)) => Some(serde_json::from_str::<Claim>(&token)?),
        FromHelper::Password { sudo, length } => {
            if length > MAX_PASSWORD_BYTES {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut typed = Zeroizing::new(vec![0; length]);
            timeout(SAY_TIMEOUT, reader.read_exact(&mut typed)).await??;
            let process = sudo_of(&helper?, sudo)?;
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

    let ended = match ask(helper, descriptors, requests, claim.clone()).await {
        Ok((ticket, sudo)) => match wait(ticket, &mut reader, &mut writer).await? {
            Some(ended) => {
                if matches!(ended, Ended::Approved(Approval::Decision)) {
                    approved.running().push(sudo);
                }
                ended
            }
            None => return Ok(()),
        },
        Err(NotAsked::Stopping(_)) => Ended::Interrupted,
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
                | NotAsked::Stopping(_) => End::Failed,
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
async fn read_line(first: u8, reader: &mut OwnedReadHalf) -> io::Result<Vec<u8>> {
    let mut line = vec![first];
    while line.last() != Some(&b'\n') {
        if line.len() >= MOST_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        line.push(reader.read_u8().await?);
    }
    Ok(line)
}

/// The descriptors that the helper passes come with the first byte.
async fn first_byte(stream: &UnixStream) -> io::Result<(u8, Vec<OwnedFd>)> {
    loop {
        stream.readable().await?;
        match stream.try_io(Interest::READABLE, || sudo_socket::receive(stream)) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            received => return received,
        }
    }
}

async fn say(writer: &mut OwnedWriteHalf, message: &ToHelper) -> io::Result<()> {
    let line = serde_json::to_string(message)? + "\n";
    writer.write_all(line.as_bytes()).await
}

async fn ask(
    helper: io::Result<RequesterProcess>,
    descriptors: Vec<OwnedFd>,
    requests: &Requests,
    claim: Option<Claim>,
) -> Result<(Ticket, RequesterProcess), NotAsked> {
    let question = question(&helper?, descriptors)?;
    let sudo = question.process.try_clone()?;
    let ticket = match claim {
        None => requests.ask(question).await,
        Some(claim) => requests.ask_again(question, claim).await,
    };
    Ok((ticket?, sudo))
}

fn question(helper: &RequesterProcess, descriptors: Vec<OwnedFd>) -> io::Result<Question> {
    let [report, channel] = <[OwnedFd; 2]>::try_from(descriptors)
        .map_err(|_| io::Error::other("it passed no report"))?;
    let report = Report::from_file(report)?;
    let channel = std::os::unix::net::UnixStream::from(channel);
    let process = sudo_of(helper, report.sudo)?;
    let (requester, sudo) = report.check()?;
    // All of that was about one process, if it still runs. `Requests` checks that when it makes the id.
    let seen = report.seen;
    Ok(Question {
        requester,
        action: Action::Sudo(sudo),
        process,
        is_unchanged: Box::new(move || report::is_still(&channel, &seen)),
        seen: Some(seen),
        except: None,
    })
}

/// The sudo process that a helper says is its own. **It has to be the helper's parent**, once it is
/// certain which process has that number.
fn sudo_of(helper: &RequesterProcess, sudo: u32) -> io::Result<RequesterProcess> {
    let pid = i32::try_from(sudo).ok().and_then(Pid::from_raw);
    let process = RequesterProcess::open(pid.ok_or(io::ErrorKind::InvalidData)?)?;
    let parent = ProcTree::system().parent_pid(helper.number());
    let is_own = parent == Some(sudo) && helper.is_running();
    is_own
        .then_some(process)
        .ok_or_else(|| io::ErrorKind::NotFound.into())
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
