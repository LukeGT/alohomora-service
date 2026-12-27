//! What the core remembers about requests, users and phones, and what follows from each event. It
//! does nothing itself: [`RequestsState::step`] takes an event and the time, and returns what to do.
//!
//! **A request** is `Waiting → Approved | Denied | Expired | Cancelled | Refused` (6.8). It is here
//! for as long as it waits. Every end is final, and takes it out.
//!
//! "Sent" and "reached your phone" are no states. They are worked out from what is here ([`Status`]).

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::Duration,
};

use alohomora_protocol::{Outcome, Shown};

use super::clock::BootTime;
use crate::{
    boundary::{ConnectionId, Urgency, WakeId, WakeOutcome},
    root_core::ids::DeviceId,
};

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(60 * 60);

/// Pending requests (6.7).
const MAX_PENDING: usize = 30;
const MAX_PENDING_PER_USER: usize = 10;
const DENIALS_THAT_BLOCK: usize = 3;
const BLOCK: Duration = Duration::from_secs(10 * 60);
/// Push messages to one phone in an hour (9.3).
const MAX_PUSHES: usize = 400;
const MAX_PUSHES_PER_USER: usize = 300;
/// And in a minute. The relay sends a phone ten in a minute, and the rest are for the other users.
const MAX_PUSHES_PER_USER_A_MINUTE: usize = 7;
/// Push messages to one phone for one request (9.3).
const MAX_PUSHES_PER_REQUEST: usize = 2;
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
    /// Before the first push message, so that a request that is cancelled at once sends none.
    pub first_push: Duration,
    /// How long a phone has to fetch a request, before the requester is told that it has not been
    /// reached, and the second push message is sent. One that was never sent is also tried again
    /// after this.
    pub not_reached: Duration,
    /// How long the host can still be reached after the last request ended.
    pub linger: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            requests_per_minute: 5,
            lifetime: HOUR,
            times: Times {
                first_push: Duration::from_secs(1),
                not_reached: MINUTE,
                linger: MINUTE,
            },
        }
    }
}

/// One request. The core counts them, and never uses a number twice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RequestNumber(u64);

impl std::fmt::Display for RequestNumber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "request {}", self.0)
    }
}

/// What the requester is told while it waits (9.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Nothing has come of it yet.
    Asking,
    /// Firebase has accepted a push message.
    Sent,
    /// A phone fetched the request and posted a notification. Nobody need have looked at it.
    Reached,
    /// A phone fetched it, but its notifications are turned off.
    NotificationsOff,
    /// No phone has fetched it for a minute. It is still there if the app is opened.
    NotReached,
    /// It takes opening the app, because no more push messages may be sent.
    PushLimit,
    /// A phone approved with a key from before a rotation, and has to be paired again (5.3).
    OutdatedKey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TooMany {
    #[error("too many requests")]
    Requests,
    #[error("requests of this user are blocked for a while, because they were denied")]
    Blocked,
}

pub enum Event<P> {
    /// Only after [`RequestsState::may_ask`]. `prepared` is what the caller needs for the request.
    Asked {
        uid: u32,
        devices: BTreeSet<DeviceId>,
        prepared: P,
    },
    /// A device answered, or the requester is gone.
    Ended(RequestNumber, Outcome, Option<DeviceId>),
    /// A denial that also blocks the user.
    DeniedAndBlocked(RequestNumber, DeviceId),
    Unblock(u32),
    LinkUp,
    LinkDown,
    /// The core is stopping: every request ends, and nobody can connect any more.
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
    Status(RequestNumber, Status),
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
    asked_at: BootTime,
    expires_at: BootTime,
    /// What each phone that was asked has done with it.
    copies: BTreeMap<DeviceId, CopyState>,
    /// As last told.
    status: Status,
    prepared: P,
}

#[derive(Clone, Copy)]
struct CopyState {
    /// What the phone did with it. `None` until it has said so.
    fetched: Option<Shown>,
    /// How many push messages for it the phone may have got.
    pushes: usize,
    /// When the next is due. `None` while one is on its way, and after the last.
    next_push: Option<BootTime>,
    /// What became of the last one.
    push_outcome: Option<WakeOutcome>,
    has_outdated_key: bool,
}

struct ConnectionState {
    device: DeviceId,
    refused_answers: u32,
}

#[derive(Default)]
struct PhoneState {
    /// A request that it had fetched has ended, and it should notice: when, whose and which.
    farewell: Option<(BootTime, u32, RequestNumber)>,
    /// In the last hour.
    pushes: VecDeque<Push>,
}

struct Push {
    at: BootTime,
    uid: u32,
    wake: WakeId,
}

#[derive(Default)]
struct UserState {
    /// The requests of the last minute, whatever became of them.
    asked: VecDeque<BootTime>,
    denied: VecDeque<BootTime>,
    blocked_until: Option<BootTime>,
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
    /// The phones that have been greeted with their requests.
    connections: BTreeMap<ConnectionId, ConnectionState>,
    phones: BTreeMap<DeviceId, PhoneState>,
    users: BTreeMap<u32, UserState>,
    /// For which request, and to which phone, each wake is that has no answer yet.
    wakes: BTreeMap<WakeId, (RequestNumber, DeviceId)>,
    no_wakes_until: Option<BootTime>,
    reach: Reach,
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

impl PhoneState {
    fn may_push(&self, uid: u32, now: BootTime) -> bool {
        let own = || self.pushes.iter().filter(|push| push.uid == uid);
        self.pushes.len() < MAX_PUSHES
            && own().count() < MAX_PUSHES_PER_USER
            && own().filter(|push| push.at + MINUTE > now).count() < MAX_PUSHES_PER_USER_A_MINUTE
    }
}

impl<P> RequestsState<P> {
    pub fn new(settings: Settings) -> Self {
        Self {
            settings,
            last_request: 0,
            last_wake: 0,
            requests: BTreeMap::new(),
            connections: BTreeMap::new(),
            phones: BTreeMap::new(),
            users: BTreeMap::new(),
            wakes: BTreeMap::new(),
            no_wakes_until: None,
            reach: Reach::Nobody,
        }
    }

    /// Whether this user may ask now (6.7).
    pub fn may_ask(&self, uid: u32, now: BootTime) -> Result<(), TooMany> {
        let user = self.users.get(&uid);
        if user.is_some_and(|user| user.blocked_until.is_some_and(|until| until > now)) {
            return Err(TooMany::Blocked);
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

    pub fn step(&mut self, event: Event<P>, now: BootTime) -> Vec<Effect<P>> {
        let mut effects = Vec::new();
        self.forget(now);
        self.apply(event, now, &mut effects);
        self.expire(now, &mut effects);
        self.wake(now, &mut effects);
        self.say_farewell(now, &mut effects);
        self.change_reach(now, &mut effects);
        self.tell_statuses(now, &mut effects);
        effects
    }

    /// Lets go of what no limit needs any more.
    fn forget(&mut self, now: BootTime) {
        for phone in self.phones.values_mut() {
            forget_before(&mut phone.pushes, |push| push.at, now, HOUR);
        }
        self.phones
            .retain(|_, phone| phone.farewell.is_some() || !phone.pushes.is_empty());
        for user in self.users.values_mut() {
            forget_before(&mut user.asked, |at| *at, now, MINUTE);
            forget_before(&mut user.denied, |at| *at, now, BLOCK);
            user.blocked_until = user.blocked_until.filter(|until| *until > now);
        }
        self.users.retain(|_, user| {
            !user.asked.is_empty() || !user.denied.is_empty() || user.blocked_until.is_some()
        });
        self.no_wakes_until = self.no_wakes_until.filter(|until| *until > now);
    }

    fn apply(&mut self, event: Event<P>, now: BootTime, effects: &mut Vec<Effect<P>>) {
        match event {
            Event::Asked {
                uid,
                devices,
                prepared,
            } => self.ask(uid, devices, prepared, now, effects),
            Event::Ended(request, outcome, by) => {
                if let (Outcome::Denied, Some(uid)) = (outcome, self.uid_of(request)) {
                    self.deny(uid, false, now);
                }
                self.end(request, outcome, by, now, effects);
            }
            Event::DeniedAndBlocked(request, by) => {
                if let Some(uid) = self.uid_of(request) {
                    self.deny(uid, true, now);
                }
                self.end(request, Outcome::Denied, Some(by), now, effects);
            }
            Event::Unblock(uid) => {
                if let Some(user) = self.users.get_mut(&uid) {
                    user.blocked_until = None;
                    user.denied.clear();
                }
                self.end_all(
                    |request| request.uid == uid,
                    Outcome::Cancelled,
                    now,
                    effects,
                );
            }
            Event::LinkUp => {
                if self.reach != Reach::Nobody {
                    effects.push(Effect::Listen);
                }
            }
            Event::LinkDown => self.connections.clear(),
            Event::Stop => {
                self.end_all(|_| true, Outcome::Cancelled, now, effects);
                self.reach = Reach::Until(now);
            }
            Event::Connected(connection, device) => {
                let state = ConnectionState {
                    device,
                    refused_answers: 0,
                };
                self.connections.insert(connection, state);
                // It gets the whole list now.
                if let Some(phone) = self.phones.get_mut(&device) {
                    phone.farewell = None;
                }
                for number in self.requests.keys() {
                    effects.extend(self.pending(connection, device, *number, now));
                }
                effects.push(Effect::SendAllPendingSent(connection));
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

    fn ask(
        &mut self,
        uid: u32,
        devices: BTreeSet<DeviceId>,
        prepared: P,
        now: BootTime,
        effects: &mut Vec<Effect<P>>,
    ) {
        self.last_request += 1;
        let number = RequestNumber(self.last_request);
        let user = self.users.entry(uid).or_default();
        user.asked.push_back(now);
        let copy = CopyState {
            fetched: None,
            pushes: 0,
            next_push: Some(now + self.settings.times.first_push),
            push_outcome: None,
            has_outdated_key: false,
        };
        let copies = devices.into_iter().map(|id| (id, copy));
        let request = Request {
            uid,
            asked_at: now,
            expires_at: now + self.settings.lifetime,
            copies: copies.collect(),
            status: Status::Asking,
            prepared,
        };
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

    fn deny(&mut self, uid: u32, block: bool, now: BootTime) {
        let user = self.users.entry(uid).or_default();
        user.denied.push_back(now);
        if block || user.denied.len() >= DENIALS_THAT_BLOCK {
            user.denied.clear();
            user.blocked_until = Some(now + BLOCK);
        }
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
        let Some(request) = self.requests.remove(&number) else {
            return;
        };
        let connections = self.connections.iter();
        let told: Vec<_> = connections
            .map(|(connection, state)| (*connection, state.device))
            .filter(|(_, device)| request.copies.contains_key(device))
            .collect();
        for (device, copy) in &request.copies {
            let is_connected = told.iter().any(|(_, connected)| connected == device);
            if copy.fetched.is_some() && !is_connected {
                // Together with others that end about now.
                let due = now + self.settings.times.first_push;
                let phone = self.phones.entry(*device).or_default();
                phone.farewell.get_or_insert((due, request.uid, number));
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
        if let (WakeOutcome::NotSent, Some(phone)) = (outcome, self.phones.get_mut(&device)) {
            phone.pushes.retain(|push| push.wake != wake);
        }
        let request = self.requests.get_mut(&request);
        let Some(copy) = request.and_then(|request| request.copies.get_mut(&device)) else {
            return;
        };
        copy.push_outcome = Some(outcome);
        copy.pushes += match outcome {
            // Only what certainly did not reach the phone is tried again without being counted.
            WakeOutcome::NotSent | WakeOutcome::RateLimited | WakeOutcome::DayUsedUp => 0,
            WakeOutcome::Sent | WakeOutcome::Unregistered | WakeOutcome::Failed => 1,
        };
        let next = now + self.settings.times.not_reached;
        copy.next_push = (copy.pushes < MAX_PUSHES_PER_REQUEST).then_some(next);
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

    /// When the next push message for this phone's copy of a request is due.
    fn push_at(&self, device: DeviceId, copy: &CopyState) -> Option<BootTime> {
        if copy.fetched.is_some() || self.is_connected(device) {
            return None;
        }
        let due = copy.next_push?;
        Some(self.no_wakes_until.map_or(due, |until| due.max(until)))
    }

    fn wake(&mut self, now: BootTime, effects: &mut Vec<Effect<P>>) {
        let requests = self.requests.iter();
        let copies = requests.flat_map(|(number, request)| {
            let copies = request.copies.iter();
            copies.map(move |(device, copy)| (*number, request, *device, copy))
        });
        let mut due: Vec<_> = copies
            .filter(|(_, _, device, copy)| self.push_at(*device, copy).is_some_and(|at| at <= now))
            .map(|(number, request, device, copy)| {
                let ttl = request.expires_at.since(now);
                (copy.pushes, number, device, request.uid, ttl)
            })
            .collect();
        // Under a limit, the requests that the phone knows nothing of come first.
        due.sort();
        for (_, number, device, uid, ttl) in due {
            let is_sent = self.push(device, number, uid, ttl, Urgency::High, now, effects);
            let request = self.requests.get_mut(&number);
            if let Some(copy) = request.and_then(|request| request.copies.get_mut(&device)) {
                if is_sent {
                    copy.next_push = None;
                } else {
                    copy.push_outcome = Some(WakeOutcome::RateLimited);
                    copy.next_push = Some(now + self.settings.times.not_reached);
                }
            }
        }
    }

    /// Lets phones notice that a request which they had fetched has ended. It alerts nobody.
    fn say_farewell(&mut self, now: BootTime, effects: &mut Vec<Effect<P>>) {
        let due: Vec<_> = self
            .phones
            .iter_mut()
            .filter_map(|(device, phone)| {
                let (_, uid, request) = phone.farewell.take_if(|(at, _, _)| *at <= now)?;
                Some((*device, uid, request))
            })
            .collect();
        for (device, uid, request) in due {
            if self.no_wakes_until.is_none() && !self.is_connected(device) {
                let urgency = Urgency::Normal;
                self.push(device, request, uid, LONGEST_TTL, urgency, now, effects);
            }
        }
    }

    /// `false` if this user may not send the phone any more for now.
    #[allow(clippy::too_many_arguments)] // One place counts and orders every push message.
    fn push(
        &mut self,
        device: DeviceId,
        request: RequestNumber,
        uid: u32,
        ttl: Duration,
        urgency: Urgency,
        now: BootTime,
        effects: &mut Vec<Effect<P>>,
    ) -> bool {
        let phone = self.phones.entry(device).or_default();
        if !phone.may_push(uid, now) {
            return false;
        }
        self.last_wake = self.last_wake.wrapping_add(1);
        let wake = WakeId(self.last_wake);
        phone.pushes.push_back(Push { at: now, uid, wake });
        self.wakes.insert(wake, (request, device));
        effects.push(Effect::Wake {
            wake,
            device,
            ttl: ttl.min(LONGEST_TTL),
            urgency,
        });
        true
    }

    fn change_reach(&mut self, now: BootTime, effects: &mut Vec<Effect<P>>) {
        self.reach = match self.reach {
            Reach::WhilePending if self.requests.is_empty() => {
                Reach::Until(now + self.settings.times.linger)
            }
            Reach::Until(until) if until <= now => {
                effects.push(Effect::Disconnect);
                Reach::Nobody
            }
            reach => reach,
        };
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
        let copies = request.copies.values();
        let results: Vec<_> = copies.filter_map(|copy| copy.push_outcome).collect();
        let is_sent = results.contains(&WakeOutcome::Sent);
        let limits = [WakeOutcome::RateLimited, WakeOutcome::DayUsedUp];
        let is_limited =
            self.no_wakes_until.is_some() || results.iter().any(|result| limits.contains(result));
        if !is_sent && is_limited {
            Status::PushLimit
        } else if request.copies.is_empty() || self.not_reached_at(request) <= now {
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

    fn tell_statuses(&mut self, now: BootTime, effects: &mut Vec<Effect<P>>) {
        let requests = self.requests.iter();
        let changed: Vec<_> = requests
            .map(|(number, request)| (*number, request.status, self.status_of(request, now)))
            .filter(|(_, old, new)| old != new)
            .collect();
        for (number, _, status) in changed {
            if let Some(request) = self.requests.get_mut(&number) {
                request.status = status;
                effects.push(Effect::Status(number, status));
            }
        }
    }

    /// When something happens by itself. `None` if nothing will.
    pub fn next_deadline(&self, now: BootTime) -> Option<BootTime> {
        let requests = self.requests.values().flat_map(|request| {
            let copies = request.copies.iter();
            let pushes = copies.filter_map(|(device, copy)| self.push_at(*device, copy));
            let not_reached = Some(self.not_reached_at(request)).filter(|at| *at > now);
            pushes.chain(not_reached).chain([request.expires_at])
        });
        let phones = self.phones.values();
        let farewells = phones.filter_map(|phone| Some(phone.farewell?.0));
        let reach = match self.reach {
            Reach::Until(until) => Some(until),
            Reach::Nobody | Reach::WhilePending => None,
        };
        requests.chain(farewells).chain(reach).min()
    }
}
