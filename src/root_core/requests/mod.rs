//! Asking phones: requests, their answers, and what the requester sees (6, 9.3).
//!
//! | Module | What it holds |
//! | --- | --- |
//! | [`message`] | How a request is made, hashed, signed and compressed |
//! | [`approval`] | The key made for one version of a request, and opening an answer with it |
//! | [`claim`] | What a requester keeps, to ask again under the same id after a restart |
//! | [`state`] | Requests, limits and push messages, as a pure state machine |
//! | [`clock`], [`process`] | Time, and the process that asks |
//!
//! One task ([`Requests::new`]) owns the state, and does one thing after the other. **What arrives
//! from the network process is hostile**, and only what is sealed in an answer can approve ([`judge`]).
//!
//! While a pairing window is open, connections of unknown phones go to whoever opened it
//! ([`Requests::open_window`]). Pairing itself is in [`super::pairing`].

pub(super) mod approval;
pub mod claim;
pub(crate) mod clock;
pub(super) mod message;
mod process;
mod state;
#[cfg(test)]
pub(crate) mod tests;

use std::{
    collections::{BTreeMap, VecDeque},
    convert::Infallible,
    future::Future,
    io,
    sync::Arc,
    time::Duration,
};

use alohomora_protocol::{
    answer, host_message::Body, load, phone_message, AllPendingSent, Answer, Outcome, PhoneMessage,
    Received, Requester, Settled,
};
use log::{error, info, warn};
use rustix::process::getpid;
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinSet,
};

use self::{
    approval::Returned,
    claim::{Claim, Phones as KnownBy, Subject},
    clock::{sleep_until, unix_time, until_next_day, BootTime},
    message::{payload, Kind, Lasting, Opens, Prepared},
    state::{Effect, Event, Origin, RequestsState},
};
pub use self::{
    message::{text, MessageError},
    process::RequesterProcess,
    state::{RequestNumber, Settings, Status, TooMany},
};
use super::{
    disk::Disk,
    ids::{DeviceId, RequestHash, RequestId},
    keys::{MasterKey, Passphrase},
    network_link::{self, Link, PhoneConnection, Phones},
    store::{Device, Store},
    StoreError,
};
use crate::boundary::{
    Admission, AdmittedPhone, FirebaseId, Payload, PhonePin, PushId, RelayToken, WakeId,
    WakeOutcome, MAX_PHONES,
};

pub use alohomora_protocol::approval_request::Action;

/// How many calls and events may wait. Whoever comes next waits too, and so does a network process
/// that sends too much.
const QUEUE: usize = 32;

/// Something to ask the phones.
pub struct Question {
    /// `uid` is who the limits count it for.
    pub requester: Requester,
    pub action: Action,
    pub process: RequesterProcess,
    /// Runs once more before an approval counts, and says whether everything that the phone showed
    /// is still so (6.6). It must not take long.
    pub is_unchanged: Box<dyn Fn() -> bool + Send>,
    /// For a requester that asks again if the core is restarted: a hash of all that `is_unchanged`
    /// compares. Without it, the request ends with the core.
    pub seen: Option<[u8; 32]>,
    /// A device that is not asked, because it is about to be replaced (7.5).
    pub except: Option<DeviceId>,
}

impl Question {
    /// For a command of root's that does not wait for the answer. The core itself waits, so the
    /// request ends with whoever has the [`Ticket`].
    pub fn by_root(
        requester: Requester,
        action: Action,
        except: Option<DeviceId>,
    ) -> Result<Self, StoreError> {
        Ok(Self {
            requester,
            action,
            process: RequesterProcess::open(getpid())?,
            is_unchanged: Box::new(|| true),
            // Nobody would be there to ask again, and what it is for ends with the core.
            seen: None,
            except,
        })
    }
}

/// Why nobody was asked.
#[derive(Debug, thiserror::Error)]
pub enum NotAsked {
    #[error(transparent)]
    TooMany(#[from] TooMany),
    #[error(transparent)]
    Message(#[from] MessageError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("cannot watch the process that asks: {0}")]
    Process(#[from] io::Error),
    /// The claim is not for this process and this question, or this core has had the request.
    #[error("what was asked has changed since")]
    NotTheSame,
    #[error("the request has expired")]
    Expired,
    #[error(transparent)]
    Stopping(#[from] Stopping),
}

/// What an approval is good for. It is for the one thing that was asked, and for now.
pub enum Approval {
    /// The master key. Dropping it wipes it.
    Release(MasterKey),
    /// By a phone.
    Decision,
    /// With the backup password, which says nothing of the phones.
    DecisionByPassword,
    /// It is strong enough.
    NewPassword(MasterKey, Passphrase),
}

/// Something that has to be stored before the phones hear that a request was approved. **Dropping it
/// says that it was not stored**, and the request ends as failed.
#[must_use]
pub struct Unstored(oneshot::Sender<Outcome>);

impl Unstored {
    /// It is on the disk, and a power cut would not undo it.
    pub fn stored(self) {
        self.end(Outcome::Approved);
    }

    /// Nobody wants it stored any more, so nothing failed.
    pub fn unwanted(self) {
        self.end(Outcome::Cancelled);
    }

    /// What the phone showed has changed since.
    pub fn changed(self) {
        self.end(Outcome::Refused);
    }

    fn end(self, outcome: Outcome) {
        // If the core is stopping, the phones have gone.
        let _ = self.0.send(outcome);
    }
}

/// How a request ended.
pub enum Ended {
    Approved(Approval),
    /// It was approved, and the phones hear that only once it is stored. For every action that
    /// [`message::is_stored`] names, and no other.
    ToStore(Approval, Unstored),
    Denied,
    Expired,
    Cancelled,
    /// A phone approved, but what it showed had changed by then, or its new password is too weak.
    Refused,
    /// The core is stopping, and the next one takes the request in again ([`Requests::ask_again`]).
    Interrupted,
}

/// Why no pairing window was opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NoWindow {
    #[error("another pairing is in progress")]
    Busy,
    #[error("the network part of Alohomora is not running. Try again in a few seconds")]
    NoNetwork,
    #[error(transparent)]
    Stopping(#[from] Stopping),
}

/// What happens on the connections of phones that are not paired, with the link to answer on.
/// It ends if too much happens at once. **Dropping it closes the window.**
pub type Window = mpsc::Receiver<(Link, network_link::Event)>;

/// A request that waits, for the backup password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub number: RequestNumber,
    /// The serialised `ApprovalRequest`.
    pub request: Vec<u8>,
}

/// Requests that can come back have not ended with this core.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the Alohomora service is stopping. If it is only restarting, try again in a few seconds")]
pub struct Stopping;

/// What became of an approval by the backup password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settlement {
    Settled(Outcome),
    /// It ended in the meantime, or was never listed.
    NotWaiting,
}

/// A request that waits. **Dropping it cancels the request.**
pub struct Ticket {
    status: watch::Receiver<Status>,
    claim: Option<watch::Receiver<Claim>>,
    ended: oneshot::Receiver<(Ended, Option<DeviceId>)>,
    _present: oneshot::Sender<Infallible>,
}

impl Ticket {
    /// Closes when the request has ended.
    pub fn status(&self) -> watch::Receiver<Status> {
        self.status.clone()
    }

    /// What to keep for [`Requests::ask_again`], and whenever it changes. Only for a question with
    /// [`Question::seen`].
    pub fn claim(&self) -> Option<watch::Receiver<Claim>> {
        self.claim.clone()
    }

    pub async fn ended(mut self) -> Ended {
        self.ended_by().await.0
    }

    /// The same, with the device that answered. It can be dropped while it waits, but not be called
    /// again after it has returned.
    pub async fn ended_by(&mut self) -> (Ended, Option<DeviceId>) {
        // Without an answer, the core is stopping.
        let ended = (&mut self.ended).await;
        ended.unwrap_or_else(|_| match self.claim {
            Some(_) => (Ended::Interrupted, None),
            None => (Ended::Cancelled, None),
        })
    }
}

enum Call {
    Ask(
        Box<Question>,
        Option<Claim>,
        oneshot::Sender<Result<Ticket, NotAsked>>,
    ),
    Withdraw(KnownBy),
    Unblock(u32, oneshot::Sender<Unblocked>),
    Blocked(oneshot::Sender<Vec<(u32, BootTime)>>),
    Stop,
    Network(Link, network_link::Event),
    OpenWindow(RelayToken, oneshot::Sender<Result<Window, NoWindow>>),
    Paired(Link, PhoneConnection),
    Removed(DeviceId),
    List(oneshot::Sender<Vec<Listed>>),
    ApproveHere {
        request: RequestNumber,
        device: DeviceId,
        master: MasterKey,
        reply: oneshot::Sender<Settlement>,
    },
}

/// What [`Requests::unblock`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unblocked {
    pub was_blocked: bool,
    /// How many requests waited.
    pub cancelled: usize,
}

/// Asks the task that has the requests. Clones ask the same one.
#[derive(Clone)]
pub struct Requests(mpsc::Sender<Call>);

impl Requests {
    /// The second value does the work and has to be run along. It ends after [`Self::stop`], or if
    /// the clock fails.
    pub fn new<D: Disk + Send + Sync>(
        store: Arc<Store<D>>,
        settings: Settings,
    ) -> (Self, impl Future<Output = io::Result<()>> + Send) {
        let (calls, waiting) = mpsc::channel(QUEUE);
        let worker = Worker {
            store,
            lifetime: settings.lifetime,
            state: RequestsState::new(settings, BootTime::now()),
            link: None,
            window: None,
            leaving: JoinSet::new(),
            had: BTreeMap::new(),
            storing: JoinSet::new(),
        };
        (Self(calls), worker.run(waiting))
    }

    /// Returns as soon as the request is made, or refused by a limit.
    pub async fn ask(&self, question: Question) -> Result<Ticket, NotAsked> {
        self.ask_with(question, None).await
    }

    /// For a request that an earlier core made, which has ended since. The request keeps its id, its
    /// place and its hour, and does not count as a new one. **No answer to the version before counts for this
    /// one**, because it has a key of its own.
    ///
    /// The question has to be of the same process and have the same [`Question::seen`]. Anyone who may
    /// call this may present an id, so nobody else must reach it than those who may ask for others.
    pub async fn ask_again(&self, question: Question, claim: Claim) -> Result<Ticket, NotAsked> {
        self.ask_with(question, Some(claim)).await
    }

    /// The requester with this claim has gone while there was no core. Phones that show its request
    /// are told that it is over, as after any other end (9.3).
    pub async fn withdraw(&self, claim: Claim) {
        let _ = self.0.send(Call::Withdraw(claim.phones)).await;
    }

    async fn ask_with(&self, question: Question, claim: Option<Claim>) -> Result<Ticket, NotAsked> {
        let (reply, answer) = oneshot::channel();
        let call = Call::Ask(Box::new(question), claim, reply);
        self.hears(call, answer).await?
    }

    /// Ends a user's block, and cancels the user's requests (6.7). For root only.
    pub async fn unblock(&self, uid: u32) -> Result<Unblocked, Stopping> {
        let (reply, answer) = oneshot::channel();
        self.hears(Call::Unblock(uid, reply), answer).await
    }

    /// The users who are blocked, and until when.
    pub async fn blocked(&self) -> Result<Vec<(u32, BootTime)>, Stopping> {
        let (reply, answer) = oneshot::channel();
        self.hears(Call::Blocked(reply), answer).await
    }

    /// Lets phones that are not paired connect if they show this token, until the window is dropped.
    /// There is only one at a time.
    pub async fn open_window(&self, token: RelayToken) -> Result<Window, NoWindow> {
        let (reply, answer) = oneshot::channel();
        let call = Call::OpenWindow(token, reply);
        self.hears(call, answer).await?
    }

    /// This phone was stored just now. From here on its connection is that of a paired phone.
    pub async fn paired(&self, link: Link, phone: PhoneConnection) {
        let _ = self.0.send(Call::Paired(link, phone)).await;
    }

    /// This device was removed from the store. Its connections end.
    pub async fn removed(&self, device: DeviceId) {
        let _ = self.0.send(Call::Removed(device)).await;
    }

    /// What the backup password can approve now: everything but what only a phone can do (7.2, 7.5).
    pub async fn list(&self) -> Result<Vec<Listed>, Stopping> {
        let (reply, answer) = oneshot::channel();
        self.hears(Call::List(reply), answer).await
    }

    /// Approves one request of [`Self::list`]. That the caller has the master key is the proof, and
    /// `device` is the emergency device that it came from. It returns once the request has ended, so
    /// for something to be stored only after that.
    pub async fn approve_here(
        &self,
        request: RequestNumber,
        device: DeviceId,
        master: MasterKey,
    ) -> Result<Settlement, Stopping> {
        let (reply, answer) = oneshot::channel();
        let call = Call::ApproveHere {
            request,
            device,
            master,
            reply,
        };
        self.hears(call, answer).await
    }

    async fn hears<T>(&self, call: Call, answer: oneshot::Receiver<T>) -> Result<T, Stopping> {
        self.0.send(call).await.map_err(|_| Stopping)?;
        answer.await.map_err(|_| Stopping)
    }

    /// Ends the connections of the phones, and then the work, for which the caller has to set a limit.
    /// Requests that can come back do not end, and the phones are not told anything of them. All
    /// others are cancelled (6.8).
    pub async fn stop(&self) {
        let _ = self.0.send(Call::Stop).await;
    }
}

impl Phones for Requests {
    async fn handle(&self, link: &Link, event: network_link::Event) {
        let _ = self.0.send(Call::Network(link.clone(), event)).await;
    }
}

/// What is kept for a request while it waits.
struct Waiting {
    prepared: Prepared,
    process: RequesterProcess,
    is_unchanged: Box<dyn Fn() -> bool + Send>,
    status: watch::Sender<Status>,
    /// If it can come back.
    claim: Option<watch::Sender<Claim>>,
    /// `None` once an approval was passed on with [`Ended::ToStore`].
    ended: Option<oneshot::Sender<(Ended, Option<DeviceId>)>>,
}

impl Waiting {
    /// To the requester. It is false if that has gone.
    fn tell_end(&mut self, ended: Ended, by: Option<DeviceId>) -> bool {
        let tell = self.ended.take();
        tell.is_some_and(|tell| tell.send((ended, by)).is_ok())
    }

    /// The second check of 6.6. The approval is dropped, and so wiped, unless it holds.
    fn second_check(&self, approval: Approval) -> (Outcome, Option<Approval>) {
        if !self.process.is_running() {
            (Outcome::Cancelled, None)
        } else if !(self.is_unchanged)() {
            (Outcome::Refused, None)
        } else {
            (Outcome::Approved, Some(approval))
        }
    }
}

/// The pairing window that is open. It lives as long as the receiver of `tell`.
struct OpenWindow {
    token: RelayToken,
    tell: mpsc::Sender<(Link, network_link::Event)>,
}

struct Worker<D: Disk> {
    store: Arc<Store<D>>,
    lifetime: Duration,
    state: RequestsState<Waiting>,
    /// The present network process, if there is one.
    link: Option<Link>,
    window: Option<OpenWindow>,
    /// One for each request: ends when its requester has gone.
    leaving: JoinSet<RequestNumber>,
    /// The ids that this core has had in the last hour, with when they were first asked. Each comes back
    /// only to another core. Otherwise a program could ask again and again under the id of a request that
    /// was denied, past every limit (6.7).
    had: BTreeMap<RequestId, BootTime>,
    /// One for each approval that is being stored: ends with [`Event::Stored`].
    storing: JoinSet<Event<Waiting>>,
}

/// What an answer comes to.
struct Verdict {
    request: RequestNumber,
    outcome: Outcome,
    blocks: bool,
    approval: Option<Approval>,
}

impl<D: Disk + Send + Sync> Worker<D> {
    async fn run(mut self, mut calls: mpsc::Receiver<Call>) -> io::Result<()> {
        loop {
            let deadline = self.state.next_deadline(BootTime::now());
            let due = async {
                match deadline {
                    Some(deadline) => sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            };
            let window = self.window.as_ref().map(|window| window.tell.clone());
            let window_closed = async {
                match window {
                    Some(tell) => tell.closed().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = window_closed => self.close_window().await,
                Some(call) = calls.recv() => match call {
                    Call::Ask(question, claim, reply) => {
                        // If nobody takes it any more, that cancels the request.
                        let _ = reply.send(self.ask(*question, claim).await);
                    }
                    Call::Withdraw(phones) => {
                        let fetched = phones.into_iter().filter(|(_, known)| known.shown().is_some());
                        let devices = fetched.map(|(device, _)| device).collect();
                        self.step(Event::Withdrawn(devices)).await;
                    }
                    Call::Unblock(uid, reply) => {
                        let mut blocked = self.state.blocked(BootTime::now());
                        let unblocked = Unblocked {
                            was_blocked: blocked.any(|(blocked, _)| blocked == uid),
                            cancelled: self.state.waiting_of(uid),
                        };
                        drop(blocked);
                        self.step(Event::Unblock(uid)).await;
                        let _ = reply.send(unblocked);
                    }
                    Call::Blocked(reply) => {
                        drop(reply.send(self.state.blocked(BootTime::now()).collect()));
                    }
                    Call::OpenWindow(token, reply) => {
                        // If nobody takes it any more, that closes it.
                        let _ = reply.send(self.open_window(token).await);
                    }
                    Call::Paired(link, phone) => {
                        // If it has gone already, nobody would say so again.
                        if link.phones().contains(&phone) {
                            self.hear(link, network_link::Event::PhoneConnected(phone)).await;
                        }
                    }
                    Call::Removed(device) => self.step(Event::Removed(device)).await,
                    Call::List(reply) => drop(reply.send(self.list())),
                    Call::ApproveHere { request, device, master, reply } => {
                        self.approve_here(request, device, master, reply).await;
                    }
                    Call::Stop => {
                        self.window = None;
                        self.step(Event::Stop).await;
                        self.until_phones_are_gone(calls).await;
                        return Ok(());
                    }
                    Call::Network(link, event) => self.hear(link, event).await,
                },
                Some(Ok(request)) = self.leaving.join_next() => {
                    self.step(Event::Ended(request, Outcome::Cancelled, None)).await;
                }
                Some(Ok(stored)) = self.storing.join_next() => self.step(stored).await,
                due = due => {
                    due?;
                    self.step(Event::Time).await;
                }
            }
        }
    }

    /// They have been told everything by then, also of what is still being stored. Whoever still asks
    /// finds nobody.
    async fn until_phones_are_gone(mut self, mut calls: mpsc::Receiver<Call>) {
        while self.state.has_connections() {
            tokio::select! {
                call = calls.recv() => match call {
                    Some(Call::Network(link, event)) => self.hear(link, event).await,
                    Some(_) => {}
                    None => return,
                },
                Some(Ok(stored)) = self.storing.join_next() => self.step(stored).await,
            }
        }
    }

    async fn open_window(&mut self, token: RelayToken) -> Result<Window, NoWindow> {
        let is_open = |window: &OpenWindow| !window.tell.is_closed();
        if self.window.as_ref().is_some_and(is_open) {
            return Err(NoWindow::Busy);
        }
        let link = self.link.as_ref().ok_or(NoWindow::NoNetwork)?;
        // What came to a window before this one has no part in it.
        for phone in link.phones() {
            if self.state.device_of(phone.id).is_none() {
                let _ = link.close_phone(phone.id).await;
            }
        }
        let (tell, window) = mpsc::channel(QUEUE);
        self.window = Some(OpenWindow { token, tell });
        self.step(Event::WindowChanged).await;
        Ok(window)
    }

    async fn close_window(&mut self) {
        self.window = None;
        self.step(Event::WindowChanged).await;
    }

    /// For the pairing that is open, if there is one. It never waits: whoever pairs may be waiting
    /// for an answer from this task.
    async fn tell_window(&mut self, link: Link, event: network_link::Event) -> bool {
        let Some(window) = &self.window else {
            return false;
        };
        let is_told = window.tell.try_send((link, event)).is_ok();
        if !is_told {
            self.close_window().await;
        }
        is_told
    }

    fn list(&self) -> Vec<Listed> {
        let waiting = self.state.waiting(BootTime::now());
        let waiting = waiting.filter(|(_, waiting)| !waiting.prepared.is_for_phones);
        waiting
            .map(|(number, waiting)| Listed {
                number,
                request: waiting.prepared.request.as_bytes().to_vec(),
            })
            .collect()
    }

    async fn approve_here(
        &mut self,
        request: RequestNumber,
        device: DeviceId,
        master: MasterKey,
        reply: oneshot::Sender<Settlement>,
    ) {
        let is_it = |(number, waiting): &(RequestNumber, &Waiting)| {
            *number == request && !waiting.prepared.is_for_phones
        };
        let found = self.state.waiting(BootTime::now()).find(is_it);
        let approval = match found.map(|(_, waiting)| (waiting, waiting.prepared.kind)) {
            Some((waiting, Kind::Release)) => waiting.second_check(Approval::Release(master)),
            Some((waiting, Kind::Decision)) => waiting.second_check(Approval::DecisionByPassword),
            // The last is not one of those that are listed.
            None | Some((_, Kind::NewPassword)) => {
                let _ = reply.send(Settlement::NotWaiting);
                return;
            }
        };
        let (outcome, approval) = approval;
        let tell = |outcome| drop(reply.send(Settlement::Settled(outcome)));
        self.settle(request, device, outcome, approval, tell).await;
    }

    /// The end of a request that was not denied. `tell` hears it too.
    async fn settle(
        &mut self,
        request: RequestNumber,
        by: DeviceId,
        outcome: Outcome,
        approval: Option<Approval>,
        tell: impl FnOnce(Outcome) + Send + 'static,
    ) {
        let waiting = self.state.prepared(request);
        let is_stored = waiting.is_some_and(|waiting| waiting.prepared.is_stored);
        match approval {
            Some(approval) if is_stored => self.store(request, by, approval, tell).await,
            approval => {
                let event = Event::Ended(request, outcome, Some(by));
                self.step_with(event, approval).await;
                tell(outcome);
            }
        }
    }

    /// The id of a request, and when it was first asked.
    fn identify(
        &self,
        question: &Question,
        claim: Option<&Claim>,
        now: BootTime,
    ) -> Result<(RequestId, BootTime), NotAsked> {
        let asked_at = claim.map_or(now, |claim| claim.asked_at);
        let Some(seen) = question.seen else {
            return match claim {
                None => Ok((RequestId::generate()?, asked_at)),
                Some(_) => Err(NotAsked::NotTheSame),
            };
        };
        let key = self.store.request_id_key()?;
        let subject = Subject {
            process: question.process.identity()?,
            asked_at,
            seen,
        };
        let Some(Claim { id, .. }) = claim else {
            return Ok((subject.new_id(&key)?, asked_at));
        };
        if !subject.has(&key, id)? || self.had.contains_key(id) {
            return Err(NotAsked::NotTheSame);
        }
        if asked_at + self.lifetime <= now {
            return Err(NotAsked::Expired);
        }
        Ok((*id, asked_at))
    }

    async fn ask(&mut self, question: Question, claim: Option<Claim>) -> Result<Ticket, NotAsked> {
        let now = BootTime::now();
        if claim.is_none() {
            self.state.may_ask(question.requester.uid, now)?;
        }
        let (id, asked_at) = self.identify(&question, claim.as_ref(), now)?;
        if claim.is_some() {
            self.state.may_return(question.requester.uid)?;
        }
        self.had
            .retain(|_, asked_at| *asked_at + self.lifetime > now);
        self.had.insert(id, asked_at);
        let Question {
            requester,
            action,
            process,
            is_unchanged,
            seen,
            except,
        } = question;
        let uid = requester.uid;
        let mut devices = self.store.devices()?;
        devices.retain(|(id, _)| Some(*id) != except);
        let host_key = self.store.host_key();
        let lasting = Lasting {
            id,
            created_at: unix_time().saturating_sub(now.since(asked_at)),
            lifetime: self.lifetime,
        };
        let prepared = Prepared::new(requester, action, &lasting, host_key, &devices)?;
        let watched = process.try_clone()?;
        let (tell_status, status) = watch::channel(Status::Asking);
        let (tell_end, ended) = oneshot::channel();
        let origin = match claim {
            None => Origin::New,
            Some(Claim { phones, .. }) => Origin::Returned { asked_at, phones },
        };
        let (tell_claim, claim) = seen
            .map(|_| {
                watch::channel(Claim {
                    id,
                    asked_at,
                    phones: KnownBy::new(),
                })
            })
            .unzip();
        let (present, absent) = oneshot::channel::<Infallible>();
        let asked = Event::Asked {
            uid,
            origin,
            can_return: seen.is_some(),
            devices: prepared.copies.keys().copied().collect(),
            prepared: Waiting {
                prepared,
                process,
                is_unchanged,
                status: tell_status,
                claim: tell_claim,
                ended: Some(tell_end),
            },
        };
        self.step(asked).await;
        let request = self.state.newest();
        self.leaving.spawn(async move {
            tokio::select! {
                () = watched.ended() => {}
                _ = absent => {}
            }
            request
        });
        info!("Asked the phones: {request} of user {uid}");
        Ok(Ticket {
            status,
            claim,
            ended,
            _present: present,
        })
    }

    async fn step(&mut self, event: Event<Waiting>) {
        self.step_with(event, None).await;
    }

    /// `approval` is for the request that the event ends.
    async fn step_with(&mut self, event: Event<Waiting>, mut approval: Option<Approval>) {
        let is_pairing = self.window.is_some();
        let step = |state: &mut RequestsState<Waiting>, event| {
            state.step(event, is_pairing, BootTime::now())
        };
        let mut effects = VecDeque::from(step(&mut self.state, event));
        while let Some(effect) = effects.pop_front() {
            if let Some(event) = self.perform(effect, &mut approval).await {
                effects.extend(step(&mut self.state, event));
            }
        }
        for (_, waiting, status) in self.state.statuses(BootTime::now()) {
            waiting.status.send_if_modified(|told| {
                let is_new = *told != status;
                *told = status;
                is_new
            });
        }
        for (waiting, phones) in self.state.phones() {
            let Some(claim) = &waiting.claim else {
                continue;
            };
            claim.send_if_modified(|kept| {
                let is_new = kept.phones != phones;
                kept.phones = phones;
                is_new
            });
        }
    }

    /// Without a network process nothing here has an effect, except that wakes fail. The next one is
    /// told everything anew.
    async fn perform(
        &mut self,
        effect: Effect<Waiting>,
        approval: &mut Option<Approval>,
    ) -> Option<Event<Waiting>> {
        match effect {
            Effect::Listen => {
                let link = self.link.as_ref()?;
                match self.admission() {
                    Ok(admission) => link.listen(admission).await.ok()?,
                    Err(error) => error!("Cannot tell which phones may connect: {error}"),
                }
            }
            Effect::Disconnect => self.link.as_ref()?.disconnect().await.ok()?,
            Effect::Close(connection) => {
                warn!("A phone sent too many answers that do not hold");
                self.link.as_ref()?.close_phone(connection).await.ok()?;
            }
            Effect::SendPending {
                connection,
                device,
                request,
                remaining,
            } => {
                let prepared = &self.state.prepared(request)?.prepared;
                let message = prepared.pending_for(&device, remaining)?;
                self.link.as_ref()?.send(connection, message).await.ok()?;
            }
            Effect::SendAllPendingSent(connection) => {
                let message = payload(Body::AllPendingSent(AllPendingSent {}))?;
                self.link.as_ref()?.send(connection, message).await.ok()?;
            }
            Effect::Wake {
                wake,
                device,
                ttl,
                urgency,
            } => {
                let (push_id, firebase_id) = match self.address_of(&device) {
                    Ok(address) => address,
                    Err(error) => {
                        warn!("Cannot wake a phone: {error}");
                        return Some(Event::WakeResult(wake, WakeOutcome::Failed));
                    }
                };
                let ttl = u32::try_from(ttl.as_millis().div_ceil(1000)).unwrap_or(u32::MAX);
                let sent = match &self.link {
                    Some(link) => {
                        link.wake(wake, push_id, firebase_id, ttl.max(1), urgency)
                            .await
                    }
                    None => Err(network_link::NoNetwork),
                };
                if sent.is_err() {
                    return Some(Event::WakeResult(wake, WakeOutcome::NotSent));
                }
            }
            Effect::Ended {
                request,
                prepared: mut waiting,
                outcome,
                by,
                told,
            } => {
                let name = by.and_then(|by| Some(self.store.device(&by).ok()?.name().to_owned()));
                let name = name.unwrap_or_default();
                info!("{request} ended: {} {name:?}", outcome.as_str_name());
                // The requester first. Nobody need be waiting any more.
                let ended = match (outcome, approval.take()) {
                    (Outcome::Approved, Some(approval)) => Ended::Approved(approval),
                    (Outcome::Denied, _) => Ended::Denied,
                    (Outcome::Expired, _) => Ended::Expired,
                    (Outcome::Refused, _) => Ended::Refused,
                    // The requester knows of a failure already: the storing was its own.
                    (
                        Outcome::Cancelled
                        | Outcome::Failed
                        | Outcome::Approved
                        | Outcome::Unspecified,
                        _,
                    ) => Ended::Cancelled,
                };
                waiting.tell_end(ended, by);
                for (connection, device) in told {
                    let hash = &waiting.prepared.copies.get(&device)?.hash;
                    let settled = payload(Body::Settled(Settled {
                        request_hash: hash.as_bytes().to_vec(),
                        outcome: outcome.into(),
                        answered_by: name.clone(),
                    }))?;
                    self.link.as_ref()?.send(connection, settled).await.ok()?;
                }
            }
        }
        None
    }

    /// Every phone that is paired now.
    fn admission(&self) -> Result<Admission, StoreError> {
        let mut phones: Vec<_> = self
            .store
            .devices()?
            .into_iter()
            .filter_map(|(_, device)| match device {
                Device::Phone { phone, .. } => Some(AdmittedPhone {
                    pin: PhonePin(phone.transport_key.pin()),
                    relay_token: RelayToken::new(phone.relay_token),
                }),
                Device::Emergency { .. } => None,
            })
            .collect();
        if phones.len() > MAX_PHONES {
            warn!("Only {MAX_PHONES} of {} phones can connect", phones.len());
            phones.truncate(MAX_PHONES);
        }
        let pairing = self.window.as_ref().map(|window| window.token.clone());
        Ok(Admission::new(phones, pairing).expect("there are no more than are allowed"))
    }

    fn address_of(&self, device: &DeviceId) -> Result<(PushId, FirebaseId), StoreError> {
        let Device::Phone { phone, .. } = self.store.device(device)? else {
            return Err(StoreError::NotFound("phone"));
        };
        Ok((PushId::new(phone.push_id), self.store.push_address(device)?))
    }

    fn device_with(&self, pin: PhonePin) -> Result<Option<DeviceId>, StoreError> {
        let devices = self.store.devices()?.into_iter();
        Ok(devices
            .filter(|(_, device)| has_pin(device, pin))
            .map(|(id, _)| id)
            .next())
    }

    async fn hear(&mut self, link: Link, event: network_link::Event) {
        use network_link::Event as Heard;
        match event {
            Heard::LinkUp => {
                self.link = Some(link);
                self.step(Event::LinkUp).await;
            }
            Heard::LinkDown => {
                self.tell_window(link, Heard::LinkDown).await;
                self.link = None;
                self.step(Event::LinkDown).await;
            }
            Heard::PhoneConnected(phone) => match self.device_with(phone.pin) {
                Ok(Some(device)) => self.step(Event::Connected(phone.id, device)).await,
                Ok(None) => {
                    if !self.tell_window(link, Heard::PhoneConnected(phone)).await {
                        self.close(phone, "its key is not paired").await;
                    }
                }
                Err(error) => self.close(phone, &error.to_string()).await,
            },
            Heard::PhoneGone(phone) => {
                self.tell_window(link, Heard::PhoneGone(phone)).await;
                self.step(Event::Gone(phone.id)).await;
            }
            Heard::PhoneMessage(phone, message) => {
                // The core may have closed it while this was on its way.
                if let Some(device) = self.state.device_of(phone.id) {
                    self.take(phone, device, &message).await;
                } else {
                    let event = Heard::PhoneMessage(phone, message);
                    self.tell_window(link, event).await;
                }
            }
            Heard::WakeResult(wake, WakeOutcome::DayUsedUp) => {
                let until = BootTime::now() + until_next_day(unix_time());
                warn!("The relay sends no more push messages today");
                self.step(Event::WakesUsedUp(wake, until)).await;
            }
            Heard::WakeResult(wake, outcome) => self.wake_ended(wake, outcome).await,
            Heard::WakeUnanswered(wake) => self.wake_ended(wake, WakeOutcome::Failed).await,
        }
    }

    async fn wake_ended(&mut self, wake: WakeId, outcome: WakeOutcome) {
        // One that the relay never got is tried again, until there is something to say.
        if !matches!(outcome, WakeOutcome::Sent | WakeOutcome::NotSent) {
            warn!("A phone was not woken: {outcome:?}");
        }
        self.step(Event::WakeResult(wake, outcome)).await;
    }

    async fn close(&mut self, phone: PhoneConnection, reason: &str) {
        warn!("Closing a phone's connection: {reason}");
        if let Some(link) = &self.link {
            let _ = link.close_phone(phone.id).await;
        }
        self.step(Event::Gone(phone.id)).await;
    }

    async fn take(&mut self, phone: PhoneConnection, device: DeviceId, message: &Payload) {
        let message = match load::<PhoneMessage>(message.as_bytes()) {
            Ok(message) => message,
            Err(error) => return self.close(phone, &error.to_string()).await,
        };
        match message.body {
            Some(phone_message::Body::Answer(answer)) => self.answer(phone, device, answer).await,
            Some(phone_message::Body::Received(received)) => {
                let shown = received.shown();
                let Received { request_hash, .. } = received;
                // It may just have ended.
                if let Some((request, _)) = self.find(&device, &request_hash) {
                    self.step(Event::Received(phone.id, request, shown)).await;
                }
            }
            Some(phone_message::Body::PhoneHello(hello)) => {
                let noted = FirebaseId::try_from(hello.firebase_id)
                    .map_err(|error| error.to_string())
                    .and_then(|id| {
                        let noted = self.store.set_push_address(&device, &id);
                        noted.map_err(|error| error.to_string())
                    });
                if let Err(error) = noted {
                    warn!("Where a phone gets its push messages is not noted: {error}");
                }
            }
            Some(phone_message::Body::PairRequest(_)) | None => {
                self.close(phone, "it is paired already").await;
            }
        }
    }

    /// The request that waits for this device and has this hash, which covers the device too.
    fn find(&self, device: &DeviceId, hash: &[u8]) -> Option<(RequestNumber, &Waiting)> {
        let hash = RequestHash::from_bytes(hash.try_into().ok()?);
        self.state.waiting(BootTime::now()).find(|(_, waiting)| {
            let copy = waiting.prepared.copies.get(device);
            copy.is_some_and(|copy| copy.hash == hash)
        })
    }

    async fn answer(&mut self, phone: PhoneConnection, device: DeviceId, answer: Answer) {
        let verdict = match self.judge(phone, &device, &answer) {
            Ok(verdict) => verdict,
            Err(error) => {
                warn!("An answer does not count: {error}");
                let request = self.find(&device, &answer.request_hash);
                let event = match (error, request) {
                    (StoreError::OutdatedKey, Some((request, _))) => {
                        Event::OutdatedKey(phone.id, request)
                    }
                    _ => Event::AnswerRefused(phone.id),
                };
                return self.step(event).await;
            }
        };
        let Verdict {
            request,
            outcome,
            blocks,
            approval,
        } = verdict;
        if blocks {
            self.step(Event::DeniedAndBlocked(request, device)).await;
        } else {
            self.settle(request, device, outcome, approval, |_| {})
                .await;
        }
    }

    /// The requester does the storing, in its own time, and this task goes on meanwhile.
    async fn store(
        &mut self,
        request: RequestNumber,
        by: DeviceId,
        approval: Approval,
        tell: impl FnOnce(Outcome) + Send + 'static,
    ) {
        let (unstored, ended) = oneshot::channel();
        self.step(Event::Storing(request)).await;
        let waiting = self.state.storing_mut(request);
        let approved = Ended::ToStore(approval, Unstored(unstored));
        let is_taken = waiting.is_some_and(|waiting| waiting.tell_end(approved, Some(by)));
        self.storing.spawn(async move {
            let outcome = match ended.await {
                Ok(outcome) => outcome,
                Err(_) if is_taken => Outcome::Failed,
                // The requester went away just before the answer came.
                Err(_) => Outcome::Cancelled,
            };
            tell(outcome);
            Event::Stored(request, outcome, by)
        });
    }

    /// The checks of 6.5, in that order. The first that fails refuses the answer, and leaves the
    /// request waiting. The caller settles the request right after this, before anything else.
    fn judge(
        &self,
        phone: PhoneConnection,
        device: &DeviceId,
        answer: &Answer,
    ) -> Result<Verdict, StoreError> {
        let refused = || StoreError::Refused;
        // 1. The device is paired now, and it is the one that is connected.
        if !has_pin(&self.store.device(device)?, phone.pin) {
            return Err(refused());
        }
        // 2. It was asked this, and still is.
        let found = self.find(device, &answer.request_hash);
        let (request, waiting) = found.ok_or_else(refused)?;
        let copy = waiting.prepared.copies.get(device).ok_or_else(refused)?;
        let verdict = |outcome, blocks, approval| Verdict {
            request,
            outcome,
            blocks,
            approval,
        };
        let sealed = match answer.answer.as_ref().ok_or_else(refused)? {
            answer::Answer::Deny(deny) => return Ok(verdict(Outcome::Denied, deny.block, None)),
            answer::Answer::SealedApproval(sealed) => sealed,
        };
        // 3. It opens with this request's key, and is of the kind that was asked for.
        let prepared = &waiting.prepared;
        let returned = prepared
            .answer_key
            .open(&copy.hash, prepared.kind, sealed)?;
        // 4. It is what only this device could have opened.
        let approval = match (returned, &copy.opens) {
            (Returned::Nonce(nonce), Opens::Challenge(challenge)) if challenge.nonce.is(&nonce) => {
                Approval::Decision
            }
            (Returned::InnerBlob(blob), Opens::SealedMaster(_)) => {
                Approval::Release(self.store.open_inner_blob(device, &blob)?)
            }
            (Returned::NewPassword(blob, password), Opens::SealedMaster(_)) => {
                let master = self.store.open_inner_blob(device, &blob)?;
                match Passphrase::chosen(password) {
                    Some(password) => Approval::NewPassword(master, password),
                    None => return Ok(verdict(Outcome::Refused, false, None)),
                }
            }
            _ => return Err(refused()),
        };
        let (outcome, approval) = waiting.second_check(approval);
        Ok(verdict(outcome, false, approval))
    }
}

fn has_pin(device: &Device, pin: PhonePin) -> bool {
    matches!(device, Device::Phone { phone, .. } if phone.transport_key.pin() == pin.0)
}
