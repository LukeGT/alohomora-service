//! Programs that want secrets (6.16). They ask on their session bus, where a go-between passes it on
//! ([`crate::go_between`]). The core itself is on no bus.
//!
//! **The go-between runs as the programs' user, so nothing that it says is trusted.** Any program of that
//! user can take its place here. What the core checks itself:
//!
//! - which user asks. The kernel says it, and the socket belongs to that user;
//! - that the program that is said to ask runs as that user, by its pidfd. Its command line and what led
//!   to it are read from `/proc` here;
//! - every label and attribute, which come from the store;
//! - that an approval is used for what was approved, once, on the connection that asked, and soon.
//!
//! What such a program gains is what the session bus gives it anyway: it can ask in the name of another
//! program of its user. **An approval is for the user and not for the program** (3.1).
//!
//! **An approval that waits to be used is the master key in this task**, for [`GRANT`]. It ends with the
//! connection and with the program.

mod wanted;

use std::{convert::Infallible, future::pending, io, os::fd::OwnedFd, sync::Arc, time::Duration};

use alohomora_protocol::{approval_request::Action, ApprovalRequest};
use log::{info, warn};
use prost::Message;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        unix::{OwnedReadHalf, OwnedWriteHalf},
        UnixListener, UnixStream,
    },
    task::JoinSet,
    time::{sleep, timeout},
};
use zeroize::Zeroizing;

use super::{
    crypto,
    disk::Disk,
    keys::MasterKey,
    processes::{self, Disguise},
    requests::{
        self, claim::Claim, Approval, Ended, NotAsked, RequesterProcess, Requests, Stopping,
        Ticket, Unstored,
    },
    store::{self, apart, Store},
    StoreError,
};
use crate::{
    local_socket::{first_byte, read_line, say},
    program_socket::{
        self as wire, Answer, Question, Refusal, Target, Token, Use, Wanted, GRANT,
        MOST_QUESTION_BYTES, MOST_SECRET_BYTES,
    },
    wording,
};

/// More than there can be requests. Whoever comes next waits, but nobody who asks for sudo does.
const MAX_CONNECTIONS: usize = 60;
/// How long the go-between may take to say what it has begun to say.
const SAY_TIMEOUT: Duration = Duration::from_secs(5);

/// Whose programs may ask: the owner of the socket, who is the only one but root that can connect to it.
/// `None` if that is root, which means that nobody was set up for it.
pub fn user_of(listener: &UnixListener) -> io::Result<Option<u32>> {
    let owner = super::network_link::owner(listener)?;
    Ok(Some(owner).filter(|owner| *owner != 0))
}

/// Serves every go-between that connects, forever.
pub async fn serve<D: Disk + Send + Sync + 'static>(
    listener: &UnixListener,
    requests: &Requests,
    store: Arc<Store<D>>,
    user: Option<u32>,
) -> Infallible {
    let mut connections = JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        if connections.len() >= MAX_CONNECTIONS {
            connections.join_next().await;
        }
        match listener.accept().await {
            Ok((stream, _)) => {
                let (requests, store) = (requests.clone(), store.clone());
                connections.spawn(async move {
                    match converse(stream, &requests, &store, user).await {
                        // It has gone, which is how requests are cancelled.
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof
                            ) => {}
                        Err(error) => warn!("The go-between of the programs: {error}"),
                        Ok(()) => {}
                    }
                });
            }
            Err(error) => {
                warn!("Cannot accept the go-between of the programs: {error}");
                sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

async fn converse<D: Disk + Send + Sync + 'static>(
    stream: UnixStream,
    requests: &Requests,
    store: &Arc<Store<D>>,
    user: Option<u32>,
) -> io::Result<()> {
    let uid = stream.peer_cred()?.uid();
    if Some(uid) != user {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("user {uid} may not ask"),
        ));
    }
    let (first, descriptors) = timeout(SAY_TIMEOUT, first_byte(&stream)).await??;
    let (mut reader, mut writer) = stream.into_split();
    let line = read_line(first, &mut reader, MOST_QUESTION_BYTES);
    let question: Question = read(&timeout(SAY_TIMEOUT, line).await??)?;
    let (wanted, disguises, token) = match question {
        Question::Withdraw(token) => {
            requests.withdraw(claim(&token)?).await;
            return Ok(());
        }
        Question::Ask {
            wanted,
            disguises,
            token,
        } => (wanted, disguises, token),
        question => {
            let answer = look(store, &question).unwrap_or_else(|error| Answer::No(refusal(&error)));
            return say(&mut writer, &answer).await;
        }
    };
    let claim = token.map(|token| claim(&token)).transpose()?;
    let mut asking = Asking {
        uid,
        wanted: Arc::new(wanted),
        store: store.clone(),
        reader: &mut reader,
        writer: &mut writer,
    };
    let answer = asking.run(requests, descriptors, &disguises, claim).await?;
    match answer {
        Some(Answer::Secrets(_)) | None => Ok(()),
        Some(answer) => say(&mut writer, &answer).await,
    }
}

/// serde's own error would quote what it could not read.
fn read<'a, M: serde::Deserialize<'a>>(line: &'a [u8]) -> io::Result<M> {
    let malformed = |_| io::Error::new(io::ErrorKind::InvalidData, "a malformed message");
    serde_json::from_slice(line).map_err(malformed)
}

fn claim(token: &Token) -> io::Result<Claim> {
    read(token.0.as_bytes())
}

fn refusal(error: &StoreError) -> Refusal {
    match error {
        StoreError::NotFound(_) => Refusal::NotFound,
        StoreError::NotSetUp => Refusal::NotSetUp,
        error => Refusal::Failed(error.to_string()),
    }
}

/// Before the setup there is nothing to be found, and that must not look like an empty store.
fn require_set_up<D: Disk>(store: &Store<D>) -> Result<(), StoreError> {
    if !store.is_set_up()? {
        return Err(StoreError::NotSetUp);
    }
    wanted::make_default(store)
}

/// What needs no approval: labels, attributes and times (8).
fn look<D: Disk>(store: &Store<D>, question: &Question) -> Result<Answer, StoreError> {
    require_set_up(store)?;
    let items = match question {
        Question::Find { attributes, within } => {
            if let Some(within) = within {
                let (readable, unreadable) = store.all_collections()?;
                if !unreadable.contains(within) && readable.iter().all(|one| one.id != *within) {
                    return Err(StoreError::NotFound("collection"));
                }
            }
            store.find(attributes, within.as_ref())?
        }
        Question::Item(id) => vec![store.item(id)?],
        Question::Collections | Question::Ask { .. } | Question::Withdraw(_) => {
            let (readable, unreadable) = store.all_collections()?;
            return Ok(Answer::Collections {
                readable: readable.into_iter().map(collection).collect(),
                unreadable: unreadable.into_iter().collect(),
            });
        }
    };
    Ok(Answer::Items(items.into_iter().map(item).collect()))
}

fn collection(store::Collection { id, info }: store::Collection) -> wire::Collection {
    wire::Collection {
        id,
        label: info.label.into(),
        aliases: info.aliases.into_iter().collect(),
        created: info.created,
        modified: info.modified,
    }
}

fn item(item: store::Item) -> wire::Item {
    let metadata = item.metadata;
    wire::Item {
        id: item.id,
        collection: item.collection,
        label: metadata.label.map(Into::into),
        attributes: metadata.attributes,
        item_type: metadata.item_type,
        created: metadata.created,
        modified: metadata.modified,
    }
}

/// One thing that a program wants, from the question to its end.
struct Asking<'a, D: Disk> {
    uid: u32,
    wanted: Arc<Wanted>,
    store: Arc<Store<D>>,
    reader: &'a mut OwnedReadHalf,
    writer: &'a mut OwnedWriteHalf,
}

impl<D: Disk + Send + Sync + 'static> Asking<'_, D> {
    /// The last answer, or `None` if there is nobody to hear it. Secrets were sent already.
    async fn run(
        &mut self,
        requests: &Requests,
        descriptors: Vec<OwnedFd>,
        disguises: &[Disguise],
        claim: Option<Claim>,
    ) -> io::Result<Option<Answer>> {
        let action =
            require_set_up(&self.store).and_then(|()| wanted::action(&self.store, &self.wanted));
        let action = match action {
            Ok(action) if wanted::is_nothing(&action) => return Ok(Some(Answer::Done(None))),
            Ok(action) => Ok(action),
            Err(error) => Err(refusal(&error)),
        };
        let asked = match action {
            Ok(action) => match program(self.uid, descriptors) {
                Ok(process) => {
                    let question = self.question(&process, disguises, action.clone());
                    let ticket = match (question, claim.clone()) {
                        (Err(error), _) => Err(NotAsked::Process(error)),
                        (Ok(question), None) => requests.ask(question).await,
                        (Ok(question), Some(claim)) => requests.ask_again(question, claim).await,
                    };
                    ticket.map(|ticket| (ticket, process, action))
                }
                Err(error) => Err(NotAsked::Process(error)),
            }
            .map_err(|error| match error {
                NotAsked::Stopping(Stopping) => None,
                error => {
                    info!("Nobody was asked for a program: {error}");
                    Some(not_asked(&error))
                }
            }),
            Err(refusal) => Err(Some(refusal)),
        };
        let (ticket, process, action) = match asked {
            Ok(asked) => asked,
            // The next core hears it. This one is about to end.
            Err(None) => return pending().await,
            Err(Some(refusal)) => {
                // Its notification may still be on a phone.
                if let Some(claim) = claim {
                    requests.withdraw(claim).await;
                }
                return Ok(Some(Answer::No(refusal)));
            }
        };
        let (approval, mut unstored) = match self.wait(ticket).await? {
            None => return Ok(None),
            Some(Ended::Approved(approval)) => (approval, None),
            Some(Ended::ToStore(approval, unstored)) => (approval, Some(unstored)),
            // As above.
            Some(Ended::Interrupted) => return pending().await,
            Some(ended) => {
                let why = wording::ended(&ended).to_owned();
                return Ok(Some(Answer::No(Refusal::NotApproved(why))));
            }
        };
        let master = match approval {
            Approval::Release(master) => Some(master),
            Approval::Decision | Approval::DecisionByPassword => None,
            Approval::NewPassword(..) => return Ok(None),
        };
        let answer = self.once(master, &mut unstored, process, &action).await;
        // Nothing was stored if it is still here.
        if let Some(unstored) = unstored {
            match &answer {
                Ok(Some(Answer::No(Refusal::NotApproved(_)))) => unstored.changed(),
                Ok(Some(_)) => drop(unstored),
                // The program or the go-between has gone, or it was too late for them.
                Ok(None) | Err(_) => unstored.unwanted(),
            }
        }
        answer
    }

    fn question(
        &self,
        process: &RequesterProcess,
        disguises: &[Disguise],
        action: Action,
    ) -> io::Result<requests::Question> {
        let (store, wanted, shown) = (self.store.clone(), self.wanted.clone(), action.clone());
        // Only the action: everything else in a request is made anew.
        let bytes = ApprovalRequest {
            action: Some(action.clone()),
            ..ApprovalRequest::default()
        };
        let requester = processes::requester(process.number(), self.uid, disguises);
        Ok(requests::Question {
            requester,
            seen: Some(crypto::hash(&bytes.encode_to_vec())),
            action,
            process: process.try_clone()?,
            is_unchanged: Box::new(move || {
                wanted::action(&store, &wanted).is_ok_and(|now| now == shown)
            }),
            except: None,
        })
    }

    /// `None` if the go-between has gone, which ends the request.
    async fn wait(&mut self, ticket: Ticket) -> io::Result<Option<Ended>> {
        let mut claim = ticket.claim().ok_or_else(|| io::Error::other("no claim"))?;
        let ended = ticket.ended();
        tokio::pin!(ended);
        let mut nothing = [0; 1];
        loop {
            // Also at once, so that the request can come back from now on.
            let token = serde_json::to_string(&*claim.borrow_and_update())?;
            say(self.writer, &Answer::Keep(Token(token))).await?;
            tokio::select! {
                biased;
                ended = &mut ended => return Ok(Some(ended)),
                Ok(()) = claim.changed() => {}
                read = self.reader.read(&mut nothing) => {
                    read?;
                    // Dropping the ticket cancels the request.
                    return Ok(None);
                }
            }
        }
    }

    /// Uses the approval for one thing, if that comes in time. The master key is wiped after this.
    /// `unstored` is taken for whatever stores something.
    async fn once(
        &mut self,
        master: Option<MasterKey>,
        unstored: &mut Option<Unstored>,
        process: RequesterProcess,
        shown: &Action,
    ) -> io::Result<Option<Answer>> {
        say(self.writer, &Answer::Approved).await?;
        let line = async {
            let first = self.reader.read_u8().await?;
            read_line(first, self.reader, MOST_QUESTION_BYTES).await
        };
        let line = tokio::select! {
            line = timeout(GRANT, line) => match line {
                Ok(line) => line?,
                // Nobody claimed it.
                Err(_) => return Ok(None),
            },
            () = process.ended() => return Ok(None),
        };
        let used: Use = read(&line)?;
        let approved = |target: &Target| match &*self.wanted {
            Wanted::Unlock(targets) => targets.iter().any(|one| one.covers(target)),
            _ => false,
        };
        let is_approved = match (&used, &*self.wanted) {
            (Use::Write { write, .. }, Wanted::Write(wanted)) => write == wanted,
            (Use::Write { write, .. }, _) => approved(&match write {
                wire::Write::Create { collection, .. } => Target {
                    collection: *collection,
                    item: None,
                },
                wire::Write::Replace(target) => *target,
            }),
            (Use::Read(targets), _) => targets.iter().all(approved),
            (Use::CarryOut, Wanted::Unlock(_) | Wanted::Write(_)) => false,
            (Use::CarryOut, _) => true,
        };
        // What the phone showed has to be so still.
        let is_unchanged =
            || wanted::action(&self.store, &self.wanted).is_ok_and(|now| now == *shown);
        if !is_approved || !is_unchanged() {
            let why = wording::CHANGED.to_owned();
            return Ok(Some(Answer::No(Refusal::NotApproved(why))));
        }
        let store = self.store.clone();
        let done = match (used, master) {
            (Use::CarryOut, master) => {
                return Ok(Some(self.carry_out(master, unstored.take()).await));
            }
            // The kind of the approval follows from the action.
            (Use::Read(_) | Use::Write { .. }, None) => Err(StoreError::Refused),
            (Use::Read(targets), Some(master)) => {
                let secrets = apart(move || wanted::read(&store, &master, &targets)).await;
                match secrets {
                    Ok(secrets) => return self.hand_over(&secrets).await,
                    Err(error) => Err(error),
                }
            }
            (Use::Write { write, length }, Some(master)) => {
                if length > MOST_SECRET_BYTES {
                    return Ok(Some(Answer::No(refusal(&StoreError::TooLarge))));
                }
                let mut value = Zeroizing::new(vec![0; length]);
                timeout(SAY_TIMEOUT, self.reader.read_exact(&mut value)).await??;
                let unstored = unstored.take();
                apart(move || {
                    let written = wanted::write(&store, &master, &write, &value);
                    then_say(written, unstored)
                })
                .await
            }
        };
        Ok(Some(match done {
            Ok(written) => written,
            Err(error) => Answer::No(refusal(&error)),
        }))
    }

    async fn hand_over(&mut self, secrets: &[Zeroizing<Vec<u8>>]) -> io::Result<Option<Answer>> {
        let lengths: Vec<_> = secrets.iter().map(|secret| secret.len()).collect();
        if lengths.iter().sum::<usize>() > MOST_SECRET_BYTES {
            return Ok(Some(Answer::No(refusal(&StoreError::TooLarge))));
        }
        let answer = Answer::Secrets(lengths);
        say(self.writer, &answer).await?;
        for secret in secrets {
            self.writer.write_all(secret).await?;
        }
        Ok(Some(answer))
    }

    /// Everything that needs nothing more from the program.
    async fn carry_out(&self, master: Option<MasterKey>, unstored: Option<Unstored>) -> Answer {
        let (store, wanted) = (self.store.clone(), self.wanted.clone());
        let change = move || match (&*wanted, master) {
            (
                Wanted::Change {
                    item,
                    label,
                    attributes,
                },
                Some(master),
            ) => wanted::change(&store, &master, item, label.as_deref(), attributes.as_ref())
                .map(|()| None),
            (Wanted::Delete(target), None) => wanted::delete(&store, target).map(|()| None),
            (Wanted::CreateCollection { label }, None) => {
                let created = wanted::create_collection(&store, label, &[]);
                created.map(Some)
            }
            (Wanted::RenameCollection { collection, label }, None) => {
                wanted::rename_collection(&store, collection, label).map(|()| None)
            }
            // The kind of the approval follows from the action.
            _ => Err(StoreError::Refused),
        };
        match apart(move || then_say(change(), unstored)).await {
            Ok(created) => Answer::Done(created),
            Err(error) => Answer::No(refusal(&error)),
        }
    }
}

/// The phones hear how the storing went. **This is right after it**, whatever becomes of who asked.
fn then_say<T>(stored: Result<T, StoreError>, unstored: Option<Unstored>) -> Result<T, StoreError> {
    if let Err(error) = &stored {
        // The phones and the program hear it as well, but the phones not why.
        warn!("A change for a program failed: {error}");
    }
    match (&stored, unstored) {
        (Ok(_), Some(unstored)) => unstored.stored(),
        // Dropping it says that it failed. Without one, the phones have heard of an unlock already.
        (Err(_), Some(_)) | (_, None) => {}
    }
    stored
}

/// The program that asks, by the pidfd that came with the question. It has to be the user's own.
fn program(uid: u32, descriptors: Vec<OwnedFd>) -> io::Result<RequesterProcess> {
    let [pidfd] = <[OwnedFd; 1]>::try_from(descriptors)
        .map_err(|_| io::Error::other("the go-between did not say which program asks"))?;
    let process = RequesterProcess::from_pidfd(pidfd)?;
    let is_own = processes::real_uid(process.number())? == uid;
    // All of that was about one process, if it still runs. `Requests` checks that when it makes the id.
    is_own
        .then_some(process)
        .ok_or_else(|| io::Error::other("the program that asks belongs to another user"))
}

fn not_asked(error: &NotAsked) -> Refusal {
    match error {
        NotAsked::TooMany(_) => Refusal::NotApproved(error.to_string()),
        NotAsked::NotTheSame => Refusal::NotApproved(wording::CHANGED.to_owned()),
        NotAsked::Expired => Refusal::NotApproved(wording::EXPIRED.to_owned()),
        NotAsked::Message(_)
        | NotAsked::Store(_)
        | NotAsked::Process(_)
        | NotAsked::Stopping(_) => Refusal::Failed(format!("{}: {error}", wording::NOT_ASKED)),
    }
}

#[cfg(test)]
mod tests;
