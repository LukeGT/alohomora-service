//! What the core remembers about requests, users and phones, and what follows from each event. It
//! does nothing itself: [`RequestsState::step`] takes an event and the time, and returns what to do.
//!
//! **A request** is `Waiting → Approved | Denied | Expired | Cancelled | Refused` (6.8). It is here
//! for as long as it waits. Every end is final, and takes it out.
//!
//! **An approval that has something stored** ends its request only when that is on the disk, or has
//! failed: `Waiting → Storing → Approved | Failed`. It is `Cancelled` if the requester had gone just
//! before the approval came. Nothing else ends or changes it meanwhile, and
//! no phone is asked any more. Until then the phones hear nothing.
//!
//! "Sent" and "reached your phone" are no states. They are worked out from what is here ([`Status`]).
//!
//! **A restart of the core** is no end of a request that can come back ([`super::claim`]). The core that
//! stops says nothing of it to anybody. The next one begins with nothing, and takes it in again
//! ([`Origin::Returned`]).

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::Duration,
};

use alohomora_protocol::{Outcome, Shown};
use serde::{Deserialize, Serialize};

use super::{
    claim::{Known, Phones},
    clock::BootTime,
};
use crate::{
    boundary::{ConnectionId, Urgency, WakeId, WakeOutcome},
    root_core::ids::DeviceId,
    wording,
};

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(60 * 60);

/// Pending requests (6.7).
const MAX_PENDING: usize = 30;
const MAX_PENDING_PER_USER: usize = 10;
/// After "Deny and block" on a phone. **Nothing else blocks a user**, however often they deny.
const BLOCK: Duration = Duration::from_secs(10 * 60);
/// Push messages to one phone for one user's requests, in a minute (9.3). The limit on new requests
/// is not enough: up to ten of them may have waited for the relay, and would go out together. The
/// relay sends a phone ten in a minute, and two of those may be farewells.
const MAX_PUSHES: usize = 5;
/// After as many refused answers, a phone's connection is closed (6.5).
const MAX_REFUSED_ANSWERS: u32 = 5;
/// As long as the relay lets a push message wait for a phone.
const LONGEST_TTL: Duration = HOUR;

/// What the owner may change (6.7, 6.1), and the times of 9.3.
#[derive(Clone, Debug)]
pub struct Settings {
    pub requests_per_minute: usize,
    pub lifetime: Duration,
    pub times: Times,
}

/// Not for configuration. Tests cannot wait for the real ones.
#[derive(Clone, Debug)]
pub struct Times {
    /// Before the push message, so that a request that is cancelled at once sends none. Also before
    /// one that the relay never got is tried again, which is when the relay is back.
    pub push: Duration,
    /// From the end of a request that a phone had fetched until the phone is told, together with all
    /// that end in between. So there are at most 90 of these an hour, which with the 300 requests
    /// of one user stay below the 400 pushes that the relay sends a phone.
    pub farewell: Duration,
    /// How long a phone has to fetch a request, before the requester is told that it has not been
    /// reached.
    pub not_reached: Duration,
    /// How long the host can still be reached after the last request ended.
    pub linger: Duration,
    /// After its start, the core tells no phone that this was all: requests from before may still be
    /// coming back, and a phone takes away the notification of any that is missing.
    pub gather: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            requests_per_minute: 5,
            lifetime: HOUR,
            times: Times {
                push: Duration::from_secs(1),
                farewell: Duration::from_secs(40),
                not_reached: MINUTE,
                linger: MINUTE,
                gather: Duration::from_secs(3),
            },
        }
    }
}

/// One request. The core counts them, and never uses a number twice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RequestNumber(u64);

impl std::fmt::Display for RequestNumber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "request {}", self.0)
    }
}

/// What the requester is told while it waits (9.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Nothing has come of it yet.
    Asking,
    /// Firebase has accepted a push message.
    Sent,
    /// A phone fetched the request and posted a notification. Nobody need have looked at it.
    Reached,
    /// A phone fetched it, but its notifications are turned off.
    NotificationsOff,
    /// No phone has fetched it for a minute, or no push message can reach one. It is still there if
    /// the app is opened.
    NotReached,
    /// It takes opening the app, because no more push messages may be sent.
    PushLimit,
    /// A phone approved with a key from before a rotation, and has to be paired again (5.3).
    OutdatedKey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TooMany {
    #[error("{}", wording::TOO_MANY)]
    Requests,
    #[error("{}", wording::blocked(until.unix_time(), wording::unblock(*uid)))]
    Blocked { uid: u32, until: BootTime },
}

/// Where a request comes from.
pub enum Origin {
    /// Only after [`RequestsState::may_ask`].
    New,
    /// Only after [`RequestsState::may_return`]. It was asked at that time, of a core that has ended.
    Returned { asked_at: BootTime, phones: Phones },
}

pub enum Event<P> {
    /// `prepared` is what the caller needs for the request.
    Asked {
        uid: u32,
        origin: Origin,
        /// Whether its requester can ask again after a restart.
        can_return: bool,
        devices: BTreeSet<DeviceId>,
        prepared: P,
    },
    /// A device answered, or the requester is gone.
    Ended(RequestNumber, Outcome, Option<DeviceId>),
    /// It was approved, and what follows from that is being stored.
    Storing(RequestNumber),
    /// The end of [`Event::Storing`].
    Stored(RequestNumber, Outcome, DeviceId),
    /// A denial that also blocks the user.
    DeniedAndBlocked(RequestNumber, DeviceId),
    /// The requester went away while there was no core. These phones may still show its request.
    Withdrawn(BTreeSet<DeviceId>),
    Unblock(u32),
    /// The pairing window opened or closed (7.1), as [`RequestsState::step`] is told.
    WindowChanged,
    /// This device is not paired any more.
    Removed(DeviceId),
    LinkUp,
    LinkDown,
    /// The core is stopping, and nobody can connect any more. Requests that can come back do not
    /// end, and nobody is told anything of them.
    Stop,
    Connected(ConnectionId, DeviceId),
    Gone(ConnectionId),
    Received(ConnectionId, RequestNumber, Shown),
    /// It leaves the request as it is.
    AnswerRefused(ConnectionId),
    OutdatedKey(ConnectionId, RequestNumber),
    WakeResult(WakeId, WakeOutcome),
    /// The relay sends no more push messages until then.
    WakesUsedUp(WakeId, BootTime),
    /// [`RequestsState::next_deadline`] has come.
    Time,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Effect<P> {
    /// Be reachable for the phones that are paired now.
    Listen,
    Disconnect,
    SendPending {
        connection: ConnectionId,
        device: DeviceId,
        request: RequestNumber,
        remaining: Duration,
    },
    SendAllPendingSent(ConnectionId),
    Close(ConnectionId),
    Wake {
        wake: WakeId,
        device: DeviceId,
        ttl: Duration,
        urgency: Urgency,
    },
    /// The request is over. `told` are the connected phones that were asked.
    Ended {
        request: RequestNumber,
        prepared: P,
        outcome: Outcome,
        by: Option<DeviceId>,
        told: Vec<(ConnectionId, DeviceId)>,
    },
}

struct Request<P> {
    uid: u32,
    can_return: bool,
    asked_at: BootTime,
    expires_at: BootTime,
    /// What each phone that was asked has done with it.
    copies: BTreeMap<DeviceId, CopyState>,
    prepared: P,
}

#[derive(Clone, Copy)]
struct CopyState {
    /// What the phone did with it. `None` until it has said so.
    fetched: Option<Shown>,
    /// When its push message is due. `None` while it is on its way, and once it was sent.
    push_at: Option<BootTime>,
    /// What became of it, or of the last attempt.
    push_outcome: Option<WakeOutcome>,
    has_outdated_key: bool,
}

impl CopyState {
    fn known(&self) -> Option<Known> {
        match (self.fetched, self.push_at) {
            (Some(shown), _) => Some(Known::of(shown)),
            (None, None) => Some(Known::Pushed),
            (None, Some(_)) => None,
        }
    }
}

struct ConnectionState {
    device: DeviceId,
    refused_answers: u32,
    /// Whether it was told that it has the whole list.
    is_listed: bool,
}

#[derive(Default)]
struct UserState {
    /// The requests of the last minute, whatever became of them.
    asked: VecDeque<BootTime>,
    /// The push messages of the last minute, to all phones. Not those that were never sent.
    pushed: VecDeque<(BootTime, DeviceId, WakeId)>,
    blocked_until: Option<BootTime>,
    /// How many requests this core has taken back, whatever became of them.
    returned: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reach {
    Nobody,
    WhilePending,
    Until(BootTime),
}

pub struct RequestsState<P> {
    settings: Settings,
    last_request: u64,
    last_wake: u32,
    requests: BTreeMap<RequestNumber, Request<P>>,
    /// Those that do not wait any more, and have not ended.
    storing: BTreeMap<RequestNumber, Request<P>>,
    /// The phones that have been greeted with their requests.
    connections: BTreeMap<ConnectionId, ConnectionState>,
    /// The phones that should notice that requests have ended, and when they are told.
    farewells: BTreeMap<DeviceId, BootTime>,
    users: BTreeMap<u32, UserState>,
    /// For which request, and to which phone, each wake is that has no answer yet. Nobody asks what
    /// became of a farewell.
    wakes: BTreeMap<WakeId, (RequestNumber, DeviceId)>,
    no_wakes_until: Option<BootTime>,
    reach: Reach,
    /// Until when requests from before the start may come back.
    gathers_until: BootTime,
}

fn forget_before<T>(
    times: &mut VecDeque<T>,
    at: impl Fn(&T) -> BootTime,
    now: BootTime,
    age: Duration,
) {
    while times.front().is_some_and(|time| at(time) + age <= now) {
        times.pop_front();
    }
}

impl<P> RequestsState<P> {
    pub fn new(settings: Settings, now: BootTime) -> Self {
        Self {
            gathers_until: now + settings.times.gather,
            settings,
            last_request: 0,
            last_wake: 0,
            requests: BTreeMap::new(),
            storing: BTreeMap::new(),
            connections: BTreeMap::new(),
            farewells: BTreeMap::new(),
            users: BTreeMap::new(),
            wakes: BTreeMap::new(),
            no_wakes_until: None,
            reach: Reach::Nobody,
        }
    }

    /// Whether this user may ask now (6.7).
    pub fn may_ask(&self, uid: u32, now: BootTime) -> Result<(), TooMany> {
        let user = self.users.get(&uid);
        let blocked_until = user.and_then(|user| user.blocked_until);
        if let Some(until) = blocked_until.filter(|until| *until > now) {
            return Err(TooMany::Blocked { uid, until });
        }
        let lately = user.map_or(0, |user| {
            let asked = user.asked.iter();
            asked.filter(|asked| **asked + MINUTE > now).count()
        });
        let own = self.requests.values().filter(|request| request.uid == uid);
        let too_many = lately >= self.settings.requests_per_minute
            || own.count() >= MAX_PENDING_PER_USER
            || self.requests.len() >= MAX_PENDING;
        (!too_many).then_some(()).ok_or(TooMany::Requests)
    }

    /// The users whose requests are refused now, and until when.
    pub fn blocked(&self, now: BootTime) -> impl Iterator<Item = (u32, BootTime)> + '_ {
        let users = self.users.iter();
        let until = users.filter_map(|(uid, user)| Some((*uid, user.blocked_until?)));
        until.filter(move |(_, until)| *until > now)
    }

    /// How many requests of this user wait.
    pub fn waiting_of(&self, uid: u32) -> usize {
        let requests = self.requests.values();
        requests.filter(|request| request.uid == uid).count()
    }

    /// Whether a request of this user can still come back (6.7). It passed the limits on new requests
    /// when it was asked. **No more can come back than could wait**: a program can keep the ids of
    /// requests that it has cancelled, and would present them all to the next core. They are counted apart
    /// from new requests, which may be here first and must not take their places.
    pub fn may_return(&self, uid: u32) -> Result<(), TooMany> {
        let own = self.users.get(&uid).map_or(0, |user| user.returned);
        let all: usize = self.users.values().map(|user| user.returned).sum();
        let has_room = own < MAX_PENDING_PER_USER && all < MAX_PENDING;
        has_room.then_some(()).ok_or(TooMany::Requests)
    }

    /// The number of the last request that was asked.
    pub fn newest(&self) -> RequestNumber {
        RequestNumber(self.last_request)
    }

    pub fn device_of(&self, connection: ConnectionId) -> Option<DeviceId> {
        Some(self.connections.get(&connection)?.device)
    }

    pub fn has_connections(&self) -> bool {
        !self.connections.is_empty()
    }

    /// The requests that wait and have not expired, with what the caller prepared for each.
    pub fn waiting(&self, now: BootTime) -> impl Iterator<Item = (RequestNumber, &P)> {
        self.requests
            .iter()
            .filter(move |(_, request)| request.expires_at > now)
            .map(|(number, request)| (*number, &request.prepared))
    }

    pub fn prepared(&self, request: RequestNumber) -> Option<&P> {
        Some(&self.requests.get(&request)?.prepared)
    }

    /// What the caller prepared for a request that is [`Event::Storing`].
    pub fn storing_mut(&mut self, request: RequestNumber) -> Option<&mut P> {
        Some(&mut self.storing.get_mut(&request)?.prepared)
    }

    /// While a pairing window is open (`is_pairing`), the host has to be reachable as if a request
    /// waited.
    pub fn step(&mut self, event: Event<P>, is_pairing: bool, now: BootTime) -> Vec<Effect<P>> {
        let mut effects = Vec::new();
        self.forget(now);
        self.apply(event, is_pairing, now, &mut effects);
        self.expire(now, &mut effects);
        self.complete_lists(now, &mut effects);
        self.wake(now, &mut effects);
        self.say_farewell(now, &mut effects);
        self.change_reach(is_pairing, now, &mut effects);
        effects
    }

    /// Lets go of what no limit needs any more.
    fn forget(&mut self, now: BootTime) {
        for user in self.users.values_mut() {
            forget_before(&mut user.asked, |at| *at, now, MINUTE);
            forget_before(&mut user.pushed, |(at, _, _)| *at, now, MINUTE);
            user.blocked_until = user.blocked_until.filter(|until| *until > now);
        }
        self.users.retain(|_, user| {
            !user.asked.is_empty()
                || !user.pushed.is_empty()
                || user.blocked_until.is_some()
                || user.returned > 0
        });
        self.no_wakes_until = self.no_wakes_until.filter(|until| *until > now);
    }

    fn apply(
        &mut self,
        event: Event<P>,
        is_pairing: bool,
        now: BootTime,
        effects: &mut Vec<Effect<P>>,
    ) {
        match event {
            Event::Asked {
                uid,
                origin,
                can_return,
                devices,
                prepared,
            } => {
                let request = self.request(uid, origin, can_return, devices, prepared, now);
                self.ask(request, now, effects);
            }
            Event::Ended(request, outcome, by) => {
                self.end(request, outcome, by, now, effects);
            }
            Event::Storing(number) => {
                if let Some(request) = self.requests.remove(&number) {
                    self.storing.insert(number, request);
                }
            }
            Event::Stored(number, outcome, by) => {
                if let Some(request) = self.storing.remove(&number) {
                    self.conclude(number, request, outcome, Some(by), now, effects);
                }
            }
            Event::DeniedAndBlocked(request, by) => {
                if let Some(uid) = self.uid_of(request) {
                    self.users.entry(uid).or_default().blocked_until = Some(now + BLOCK);
                }
                self.end(request, Outcome::Denied, Some(by), now, effects);
            }
            Event::Withdrawn(devices) => {
                for device in devices {
                    self.owe_farewell(device, now);
                }
                if self.reach != Reach::WhilePending {
                    self.reach = Reach::Until(now + self.settings.times.linger);
                }
                effects.push(Effect::Listen);
            }
            Event::Unblock(uid) => {
                if let Some(user) = self.users.get_mut(&uid) {
                    user.blocked_until = None;
                }
                self.end_all(
                    |request| request.uid == uid,
                    Outcome::Cancelled,
                    now,
                    effects,
                );
            }
            Event::WindowChanged => {
                if is_pairing {
                    self.reach = Reach::WhilePending;
                }
                if self.reach != Reach::Nobody {
                    effects.push(Effect::Listen);
                }
            }
            Event::Removed(device) => {
                let connections = self.connections.iter();
                let own = connections.filter(|(_, state)| state.device == device);
                for connection in own.map(|(id, _)| *id).collect::<Vec<_>>() {
                    self.connections.remove(&connection);
                    effects.push(Effect::Close(connection));
                }
                self.farewells.remove(&device);
                let storing = self.storing.values_mut();
                for request in self.requests.values_mut().chain(storing) {
                    request.copies.remove(&device);
                }
                if self.reach != Reach::Nobody {
                    effects.push(Effect::Listen);
                }
            }
            Event::LinkUp => {
                if self.reach != Reach::Nobody {
                    effects.push(Effect::Listen);
                }
            }
            Event::LinkDown => self.connections.clear(),
            Event::Stop => {
                self.end_all(
                    |request| !request.can_return,
                    Outcome::Cancelled,
                    now,
                    effects,
                );
                self.reach = Reach::Until(now);
            }
            Event::Connected(connection, device) => {
                let state = ConnectionState {
                    device,
                    refused_answers: 0,
                    is_listed: false,
                };
                self.connections.insert(connection, state);
                // It gets the whole list now.
                self.farewells.remove(&device);
                for number in self.requests.keys() {
                    effects.extend(self.pending(connection, device, *number, now));
                }
            }
            Event::Gone(connection) => {
                self.connections.remove(&connection);
            }
            Event::Received(connection, request, shown) => {
                if let Some(copy) = self.copy_of(connection, request) {
                    copy.fetched = Some(shown);
                }
            }
            Event::OutdatedKey(connection, request) => {
                if let Some(copy) = self.copy_of(connection, request) {
                    copy.has_outdated_key = true;
                }
                self.refuse_answer(connection, effects);
            }
            Event::AnswerRefused(connection) => self.refuse_answer(connection, effects),
            Event::WakeResult(wake, outcome) => self.wake_answered(wake, outcome, now),
            Event::WakesUsedUp(wake, until) => {
                self.no_wakes_until = Some(until);
                self.wake_answered(wake, WakeOutcome::DayUsedUp, now);
            }
            Event::Time => {}
        }
    }

    fn request(
        &mut self,
        uid: u32,
        origin: Origin,
        can_return: bool,
        devices: BTreeSet<DeviceId>,
        prepared: P,
        now: BootTime,
    ) -> Request<P> {
        let (asked_at, phones) = match origin {
            Origin::New => {
                self.users.entry(uid).or_default().asked.push_back(now);
                (now, Phones::new())
            }
            Origin::Returned { asked_at, phones } => {
                self.users.entry(uid).or_default().returned += 1;
                (asked_at, phones)
            }
        };
        let copy = |known: Option<&Known>| {
            let known = known.copied();
            CopyState {
                fetched: known.and_then(Known::shown),
                // There is only one.
                push_at: match known {
                    Some(_) => None,
                    None => Some(now + self.settings.times.push),
                },
                push_outcome: known.map(|_| WakeOutcome::Sent),
                has_outdated_key: false,
            }
        };
        Request {
            uid,
            can_return,
            asked_at,
            expires_at: asked_at + self.settings.lifetime,
            copies: devices
                .into_iter()
                .map(|id| (id, copy(phones.get(&id))))
                .collect(),
            prepared,
        }
    }

    fn ask(&mut self, request: Request<P>, now: BootTime, effects: &mut Vec<Effect<P>>) {
        self.last_request += 1;
        let number = RequestNumber(self.last_request);
        self.requests.insert(number, request);
        self.reach = Reach::WhilePending;
        // Every time, because the paired phones may be others than before.
        effects.push(Effect::Listen);
        for (connection, state) in &self.connections {
            effects.extend(self.pending(*connection, state.device, number, now));
        }
    }

    fn uid_of(&self, request: RequestNumber) -> Option<u32> {
        Some(self.requests.get(&request)?.uid)
    }

    fn copy_of(
        &mut self,
        connection: ConnectionId,
        request: RequestNumber,
    ) -> Option<&mut CopyState> {
        let device = self.device_of(connection)?;
        self.requests.get_mut(&request)?.copies.get_mut(&device)
    }

    fn pending(
        &self,
        connection: ConnectionId,
        device: DeviceId,
        number: RequestNumber,
        now: BootTime,
    ) -> Option<Effect<P>> {
        let request = self.requests.get(&number)?;
        let remaining = request.expires_at.since(now);
        let was_asked = request.copies.contains_key(&device);
        (was_asked && !remaining.is_zero()).then_some(Effect::SendPending {
            connection,
            device,
            request: number,
            remaining,
        })
    }

    /// Nothing happens if it has ended already: the first end counts.
    fn end(
        &mut self,
        number: RequestNumber,
        outcome: Outcome,
        by: Option<DeviceId>,
        now: BootTime,
        effects: &mut Vec<Effect<P>>,
    ) {
        if let Some(request) = self.requests.remove(&number) {
            self.conclude(number, request, outcome, by, now, effects);
        }
    }

    /// Tells everybody of the end of a request that has just been taken out.
    fn conclude(
        &mut self,
        number: RequestNumber,
        request: Request<P>,
        outcome: Outcome,
        by: Option<DeviceId>,
        now: BootTime,
        effects: &mut Vec<Effect<P>>,
    ) {
        let connections = self.connections.iter();
        let told: Vec<_> = connections
            .map(|(connection, state)| (*connection, state.device))
            .filter(|(_, device)| request.copies.contains_key(device))
            .collect();
        for (device, copy) in &request.copies {
            let is_connected = told.iter().any(|(_, connected)| connected == device);
            if copy.fetched.is_some() && !is_connected {
                self.owe_farewell(*device, now);
            }
        }
        effects.push(Effect::Ended {
            request: number,
            prepared: request.prepared,
            outcome,
            by,
            told,
        });
    }

    fn owe_farewell(&mut self, device: DeviceId, now: BootTime) {
        let due = now + self.settings.times.farewell;
        self.farewells.entry(device).or_insert(due);
    }

    /// Tells each phone once that it has the whole list, but not before that is certain.
    fn complete_lists(&mut self, now: BootTime, effects: &mut Vec<Effect<P>>) {
        if now < self.gathers_until {
            return;
        }
        let connections = self.connections.iter_mut();
        for (connection, state) in connections.filter(|(_, state)| !state.is_listed) {
            state.is_listed = true;
            effects.push(Effect::SendAllPendingSent(*connection));
        }
    }

    fn refuse_answer(&mut self, connection: ConnectionId, effects: &mut Vec<Effect<P>>) {
        let Some(state) = self.connections.get_mut(&connection) else {
            return;
        };
        state.refused_answers += 1;
        if state.refused_answers >= MAX_REFUSED_ANSWERS {
            self.connections.remove(&connection);
            effects.push(Effect::Close(connection));
        }
    }

    fn wake_answered(&mut self, wake: WakeId, outcome: WakeOutcome, now: BootTime) {
        let Some((request, device)) = self.wakes.remove(&wake) else {
            return;
        };
        if outcome == WakeOutcome::NotSent {
            for user in self.users.values_mut() {
                user.pushed.retain(|(_, _, pushed)| *pushed != wake);
            }
        }
        let request = self.requests.get_mut(&request);
        let Some(copy) = request.and_then(|request| request.copies.get_mut(&device)) else {
            return;
        };
        copy.push_outcome = Some(outcome);
        copy.push_at = match outcome {
            WakeOutcome::NotSent => Some(now + self.settings.times.push),
            WakeOutcome::RateLimited | WakeOutcome::DayUsedUp => Some(now + MINUTE),
            // It was sent, or may have been: there is only one. Google keeps it for the phone.
            WakeOutcome::Sent | WakeOutcome::Unregistered | WakeOutcome::Failed => None,
        };
    }

    fn end_all(
        &mut self,
        is_over: impl Fn(&Request<P>) -> bool,
        outcome: Outcome,
        now: BootTime,
        effects: &mut Vec<Effect<P>>,
    ) {
        let over = self.requests.iter().filter(|(_, request)| is_over(request));
        for number in over.map(|(number, _)| *number).collect::<Vec<_>>() {
            self.end(number, outcome, None, now, effects);
        }
    }

    fn expire(&mut self, now: BootTime, effects: &mut Vec<Effect<P>>) {
        self.end_all(
            |request| request.expires_at <= now,
            Outcome::Expired,
            now,
            effects,
        );
    }

    fn is_connected(&self, device: DeviceId) -> bool {
        let mut connections = self.connections.values();
        connections.any(|connection| connection.device == device)
    }

    /// When the push message for this phone's copy of a request is due, if no limit holds it back.
    fn push_due_at(&self, device: DeviceId, copy: &CopyState) -> Option<BootTime> {
        let needs_push = copy.fetched.is_none() && !self.is_connected(device);
        copy.push_at.filter(|_| needs_push)
    }

    /// Until when a limit holds back this user's push messages to this phone.
    fn held_until(&self, uid: u32, device: DeviceId) -> Option<BootTime> {
        let pushed = self.users.get(&uid).into_iter().flat_map(|user| {
            let to_the_phone = user.pushed.iter().rev().filter(|(_, to, _)| *to == device);
            to_the_phone.map(|(at, _, _)| *at + MINUTE)
        });
        // `None` is less than any time.
        self.no_wakes_until.max(pushed.skip(MAX_PUSHES - 1).next())
    }

    /// When the push message for this phone's copy of a request goes out.
    fn push_at(&self, uid: u32, device: DeviceId, copy: &CopyState) -> Option<BootTime> {
        let due = self.push_due_at(device, copy)?;
        self.held_until(uid, device).max(Some(due))
    }

    fn wake(&mut self, now: BootTime, effects: &mut Vec<Effect<P>>) {
        // The core is stopping. What is due goes out from the next one.
        if self.reach != Reach::WhilePending {
            return;
        }
        // One after the other, because each counts for the limit.
        while let Some((number, device)) = self.next_to_wake(now) {
            let wake = self.new_wake();
            let Some(request) = self.requests.get_mut(&number) else {
                return;
            };
            if let Some(copy) = request.copies.get_mut(&device) {
                copy.push_at = None;
            }
            let user = self.users.entry(request.uid).or_default();
            user.pushed.push_back((now, device, wake));
            self.wakes.insert(wake, (number, device));
            effects.push(Effect::Wake {
                wake,
                device,
                ttl: request.expires_at.since(now).min(LONGEST_TTL),
                urgency: Urgency::High,
            });
        }
    }

    fn next_to_wake(&self, now: BootTime) -> Option<(RequestNumber, DeviceId)> {
        self.requests.iter().find_map(|(number, request)| {
            let is_due = |device, copy| {
                let at = self.push_at(request.uid, device, copy);
                at.is_some_and(|at| at <= now)
            };
            let mut copies = request.copies.iter();
            let (device, _) = copies.find(|(device, copy)| is_due(**device, copy))?;
            Some((*number, *device))
        })
    }

    fn new_wake(&mut self) -> WakeId {
        self.last_wake = self.last_wake.wrapping_add(1);
        WakeId(self.last_wake)
    }

    /// Lets phones notice that a request which they had fetched has ended. It alerts nobody.
    fn say_farewell(&mut self, now: BootTime, effects: &mut Vec<Effect<P>>) {
        let farewells = self.farewells.iter();
        let due = farewells.filter(|(_, at)| **at <= now);
        for device in due.map(|(device, _)| *device).collect::<Vec<_>>() {
            self.farewells.remove(&device);
            if self.no_wakes_until.is_none() {
                effects.push(Effect::Wake {
                    wake: self.new_wake(),
                    device,
                    ttl: LONGEST_TTL,
                    urgency: Urgency::Normal,
                });
            }
        }
    }

    fn change_reach(&mut self, is_pairing: bool, now: BootTime, effects: &mut Vec<Effect<P>>) {
        self.reach = match self.reach {
            // The phones have not heard yet how that ended. Not even a stop comes before it.
            reach if !self.storing.is_empty() => reach,
            Reach::WhilePending if self.requests.is_empty() && !is_pairing => {
                Reach::Until(now + self.settings.times.linger)
            }
            Reach::Until(until) if until <= now => {
                effects.push(Effect::Disconnect);
                Reach::Nobody
            }
            reach => reach,
        };
    }

    /// What every requester has to keep now, in case that the core ends.
    pub fn phones(&self) -> impl Iterator<Item = (&P, Phones)> {
        self.requests.values().map(|request| {
            let copies = request.copies.iter();
            let known = copies.filter_map(|(device, copy)| Some((*device, copy.known()?)));
            (&request.prepared, known.collect())
        })
    }

    /// What every requester is to be told now.
    pub fn statuses(&self, now: BootTime) -> impl Iterator<Item = (RequestNumber, &P, Status)> {
        self.requests.iter().map(move |(number, request)| {
            let status = self.status_of(request, now);
            (*number, &request.prepared, status)
        })
    }

    fn status_of(&self, request: &Request<P>, now: BootTime) -> Status {
        let copies = request.copies.values();
        let shown: Vec<_> = copies.filter_map(|copy| copy.fetched).collect();
        if request.copies.values().any(|copy| copy.has_outdated_key) {
            return Status::OutdatedKey;
        }
        if !shown.is_empty() {
            let is_off = shown.iter().all(|shown| *shown == Shown::NotificationsOff);
            return if is_off {
                Status::NotificationsOff
            } else {
                Status::Reached
            };
        }
        let has = |outcomes: &[WakeOutcome], copy: &CopyState| {
            let outcome = copy.push_outcome;
            outcome.is_some_and(|outcome| outcomes.contains(&outcome))
        };
        let mut copies = request.copies.values();
        let is_sent = copies.any(|copy| has(&[WakeOutcome::Sent], copy));
        let is_limited = request.copies.iter().any(|(device, copy)| {
            has(&[WakeOutcome::RateLimited, WakeOutcome::DayUsedUp], copy)
                || self.push_at(request.uid, *device, copy) > self.push_due_at(*device, copy)
        });
        // There is no other push message. Also if there is no phone.
        let mut copies = request.copies.values();
        let is_lost =
            copies.all(|copy| has(&[WakeOutcome::Failed, WakeOutcome::Unregistered], copy));
        if !is_sent && is_limited {
            Status::PushLimit
        } else if is_lost || self.not_reached_at(request) <= now {
            Status::NotReached
        } else if is_sent {
            Status::Sent
        } else {
            Status::Asking
        }
    }

    fn not_reached_at(&self, request: &Request<P>) -> BootTime {
        request.asked_at + self.settings.times.not_reached
    }

    /// When something happens by itself. `None` if nothing will.
    pub fn next_deadline(&self, now: BootTime) -> Option<BootTime> {
        let requests = self.requests.values().flat_map(|request| {
            let copies = request.copies.iter();
            let pushes =
                copies.filter_map(|(device, copy)| self.push_at(request.uid, *device, copy));
            let not_reached = Some(self.not_reached_at(request)).filter(|at| *at > now);
            pushes.chain(not_reached).chain([request.expires_at])
        });
        let farewells = self.farewells.values().copied();
        let reach = match self.reach {
            Reach::Until(until) => Some(until).filter(|_| self.storing.is_empty()),
            Reach::Nobody | Reach::WhilePending => None,
        };
        let is_owed_a_list = self.connections.values().any(|state| !state.is_listed);
        let lists = is_owed_a_list.then_some(self.gathers_until);
        requests.chain(farewells).chain(reach).chain(lists).min()
    }
}
