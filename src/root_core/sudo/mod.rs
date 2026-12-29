//! Asking the phones for sudo (6.14). A helper of sudo's connects, and the core looks at the sudo
//! process itself: nothing that a request shows comes from the helper.
//!
//! | Module | What it does |
//! | --- | --- |
//! | [`reading`] | Reads the sudo process, for the phone and for the second check |
//! | [`options`] | sudo's own options |
//! | [`files`] | Files as that process sees them |
//! | [`processes`], [`accounts`] | Who asks, and who writes to its input |
//! | [`sudoers`] | Two settings of the sudoers file |

mod accounts;
mod files;
pub mod options;
mod processes;
mod reading;
mod sudoers;

use std::{convert::Infallible, future::pending, io, time::Duration};

use log::{info, warn};
use rustix::process::{geteuid, Pid};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{
        unix::{OwnedReadHalf, OwnedWriteHalf},
        UnixListener, UnixStream,
    },
    sync::{oneshot, watch},
    task::JoinSet,
    time::{sleep, timeout},
};

use self::reading::Reading;
use super::requests::{
    claim::Claim, Action, Ended, NotAsked, Question, RequesterProcess, Requests, Status, Ticket,
    TooMany,
};
use crate::{
    process_tree::ProcTree,
    sudo_socket::{End, FromHelper, ToHelper, Token},
};

/// More than there can be requests. Whoever comes next waits.
const MAX_CONNECTIONS: usize = 100;
/// Longer than any claim.
const MOST_BYTES: u64 = 64 * 1024;
/// How long a helper may take to say what it wants.
const SAY_TIMEOUT: Duration = Duration::from_secs(5);
/// How long reading a sudo process may take, for example if a file is on a network that hangs.
const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// The same for the second check, for which every other request waits.
const CHECK_TIMEOUT: Duration = Duration::from_secs(1);

/// Serves every helper that connects, forever.
pub async fn serve(listener: &UnixListener, requests: &Requests) -> Infallible {
    let mut helpers = JoinSet::new();
    loop {
        while helpers.try_join_next().is_some() {}
        if helpers.len() >= MAX_CONNECTIONS {
            helpers.join_next().await;
        }
        match listener.accept().await {
            Ok((stream, _)) => {
                let requests = requests.clone();
                helpers.spawn(async move {
                    match converse(stream, &requests).await {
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

async fn converse(stream: UnixStream, requests: &Requests) -> io::Result<()> {
    let peer = stream.peer_cred()?;
    // The core runs as root, and so do sudo's helpers.
    if peer.uid() != geteuid().as_raw() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let helper = peer.pid().and_then(Pid::from_raw);
    let helper = helper.ok_or_else(|| io::Error::other("it does not say which process it is"))?;
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader.take(MOST_BYTES));
    let mut line = String::new();
    timeout(SAY_TIMEOUT, reader.read_line(&mut line)).await??;
    let claim = match serde_json::from_str(&line)? {
        FromHelper::Ask => None,
        FromHelper::AskAgain(Token(token)) => Some(serde_json::from_str::<Claim>(&token)?),
    };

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
    let tree = ProcTree::system();
    let gone = || io::Error::from(io::ErrorKind::NotFound);
    let parent = || tree.parent_pid(number(helper)).ok_or_else(gone);
    let helper_process = RequesterProcess::open(helper)?;
    let sudo = parent()?;
    let pid = i32::try_from(sudo).ok().and_then(Pid::from_raw);
    let process = RequesterProcess::open(pid.ok_or_else(gone)?)?;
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
    let is_same = helper_process.is_running() && parent()? == sudo && question.process.is_running();
    is_same.then_some(question).ok_or_else(gone)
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
    reader: &mut BufReader<tokio::io::Take<OwnedReadHalf>>,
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
