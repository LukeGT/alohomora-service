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
const MAX_REPEATS: usize = 20;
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
    /// Before a phone is woken, so that a request that is cancelled at once wakes nobody.
    pub first_wake: Duration,
    /// Later wakes, counted from the first.
    pub repeats: [Duration; 4],
    /// From when a phone fetched a request until it is reminded.
    pub reminder: Duration,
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
                first_wake: Duration::from_secs(1),
                repeats: [15, 60, 5 * 60, 20 * 60].map(Duration::from_secs),
                reminder: Duration::from_secs(20 * 60),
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
    /// No phone has fetched it for a minute. The core goes on trying.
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
        remind: bool,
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

#[derive(Clone, Copy, Default)]
struct CopyState {
    fetched: Option<(BootTime, Shown)>,
    reminder: Reminder,
    has_outdated_key: bool,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Reminder {
    #[default]
    NotDue,
    /// The next time that the phone gets the request, it alerts again.
    Due,
    Given,
}

struct ConnectionState {
    device: DeviceId,
    refused_answers: u32,
}

#[derive(Default)]
struct PhoneState {
    /// While the phone has requests that it has not fetched.
    round: Option<Round>,
    /// A request that it had fetched has ended, and it should notice: when, and whose it was.
    farewell: Option<(BootTime, u32)>,
    /// In the last hour.
    pushes: VecDeque<(BootTime, u32, Push)>,
}

/// One schedule of wakes for one phone (9.3).
struct Round {
    first: BootTime,
    /// How many of its wakes are over, whether or not they were sent.
    done: usize,
    last: Option<BootTime>,
    result: Option<WakeOutcome>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Push {
    First,
    /// A repeat or a reminder.
    Again,
    Farewell,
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
    /// Whom each wake without an answer is for.
    wakes: BTreeMap<WakeId, DeviceId>,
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
    fn may_push(&self, uid: u32, push: Push) -> bool {
        let count = |counts: &dyn Fn(u32, Push) -> bool| {
            let sent = self.pushes.iter();
            sent.filter(|(_, uid, push)| counts(*uid, *push)).count()
        };
        count(&|_, _| true) < MAX_PUSHES
            && count(&|other, _| other == uid) < MAX_PUSHES_PER_USER
            && (push != Push::Again || count(&|_, other| other == Push::Again) < MAX_REPEATS)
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
        self.remind(now, &mut effects);
        self.plan_rounds(now);
        self.wake(now, &mut effects);
        self.change_reach(now, &mut effects);
        self.tell_statuses(now, &mut effects);
        effects
    }

    /// Lets go of what no limit needs any more.
    fn forget(&mut self, now: BootTime) {
        for phone in self.phones.values_mut() {
            forget_before(&mut phone.pushes, |push| push.0, now, HOUR);
        }
        self.phones.retain(|_, phone| {
            phone.round.is_some() || phone.farewell.is_some() || !phone.pushes.is_empty()
        });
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
                let own = self.requests.iter().filter(|(_, own)| own.uid == uid);
                for request in own.map(|(number, _)| *number).collect::<Vec<_>>() {
                    self.end(request, Outcome::Cancelled, None, now, effects);
                }
            }
            Event::LinkUp => {
                if self.reach != Reach::Nobody {
                    effects.push(Effect::Listen);
                }
            }
            Event::LinkDown => self.connections.clear(),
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
                    let at = copy.fetched.map_or(now, |(at, _)| at);
                    copy.fetched = Some((at, shown));
                    if copy.reminder == Reminder::Due {
                        copy.reminder = Reminder::Given;
                    }
                }
            }
            Event::OutdatedKey(connection, request) => {
                if let Some(copy) = self.copy_of(connection, request) {
                    copy.has_outdated_key = true;
                }
                self.refuse_answer(connection, effects);
            }
            Event::AnswerRefused(connection) => self.refuse_answer(connection, effects),
            Event::WakeResult(wake, outcome) => self.wake_answered(wake, outcome),
            Event::WakesUsedUp(wake, until) => {
                self.no_wakes_until = Some(until);
                self.wake_answered(wake, WakeOutcome::DayUsedUp);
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
        let copies = devices.into_iter().map(|id| (id, CopyState::default()));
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
        let copy = request.copies.get(&device)?;
        let remaining = request.expires_at.since(now);
        (!remaining.is_zero()).then_some(Effect::SendPending {
            connection,
            device,
            request: number,
            remaining,
            remind: copy.reminder == Reminder::Due,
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
                let due = now + self.settings.times.first_wake;
                let phone = self.phones.entry(*device).or_default();
                phone.farewell.get_or_insert((due, request.uid));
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

    fn wake_answered(&mut self, wake: WakeId, outcome: WakeOutcome) {
        let phone = self.wakes.remove(&wake);
        let phone = phone.and_then(|device| self.phones.get_mut(&device));
        if let Some(round) = phone.and_then(|phone| phone.round.as_mut()) {
            round.result = Some(outcome);
        }
    }

    fn expire(&mut self, now: BootTime, effects: &mut Vec<Effect<P>>) {
        let over = self.requests.iter();
        let over = over.filter(|(_, request)| request.expires_at <= now);
        for number in over.map(|(number, _)| *number).collect::<Vec<_>>() {
            self.end(number, Outcome::Expired, None, now, effects);
        }
    }

    fn is_connected(&self, device: DeviceId) -> bool {
        let mut connections = self.connections.values();
        connections.any(|connection| connection.device == device)
    }

    /// When a phone that has fetched a request is to be reminded of it.
    fn reminder_at(&self, copy: &CopyState) -> Option<BootTime> {
        let (fetched_at, _) = copy.fetched?;
        (copy.reminder == Reminder::NotDue).then_some(fetched_at + self.settings.times.reminder)
    }

    fn remind(&mut self, now: BootTime, effects: &mut Vec<Effect<P>>) {
        let due: Vec<_> = self
            .requests
            .iter()
            .flat_map(|(number, request)| request.copies.iter().map(move |copy| (*number, copy)))
            .filter(|(_, (_, copy))| self.reminder_at(copy).is_some_and(|at| at <= now))
            .map(|(number, (device, _))| (number, *device))
            .collect();
        let mut woken = BTreeSet::new();
        for (number, device) in due {
            let Some(request) = self.requests.get_mut(&number) else {
                continue;
            };
            if let Some(copy) = request.copies.get_mut(&device) {
                copy.reminder = Reminder::Due;
            }
            let (uid, ttl) = (request.uid, request.expires_at.since(now));
            if self.is_connected(device) {
                for (connection, state) in &self.connections {
                    if state.device == device {
                        effects.extend(self.pending(*connection, device, number, now));
                    }
                }
            } else if self.no_wakes_until.is_none() && woken.insert(device) {
                self.push(device, &[uid], Push::Again, ttl, now, effects);
            }
        }
    }

    /// The requests that a phone has not fetched, from the oldest.
    fn unfetched(&self, device: DeviceId) -> impl Iterator<Item = &Request<P>> {
        self.requests.values().filter(move |request| {
            let copy = request.copies.get(&device);
            copy.is_some_and(|copy| copy.fetched.is_none())
        })
    }

    /// A phone has a round while it has something to fetch. Requests that arrive during a round are
    /// covered by its later wakes. If there are none left, the request begins a new one.
    fn plan_rounds(&mut self, now: BootTime) {
        let asked = self
            .requests
            .values()
            .flat_map(|request| request.copies.keys());
        let devices: BTreeSet<_> = self.phones.keys().chain(asked).copied().collect();
        for device in devices {
            let newest = self
                .unfetched(device)
                .map(|request| request.asked_at)
                .last();
            let is_connected = self.is_connected(device);
            let phone = self.phones.entry(device).or_default();
            let covered = match (&phone.round, newest) {
                (None, _) => false,
                (Some(round), Some(newest)) => {
                    round.done <= self.settings.times.repeats.len()
                        || round.last.is_some_and(|last| newest <= last)
                }
                (Some(_), None) => true,
            };
            if newest.is_none() {
                phone.round = None;
            } else if !covered && !is_connected {
                phone.round = Some(Round {
                    first: now + self.settings.times.first_wake,
                    done: 0,
                    last: None,
                    result: None,
                });
            }
        }
    }

    /// When each wake of a round is due.
    fn wake_times(&self, round: &Round) -> impl Iterator<Item = BootTime> {
        let first = round.first;
        let repeats = self.settings.times.repeats;
        std::iter::once(first).chain(repeats.into_iter().map(move |after| first + after))
    }

    fn next_wake(&self, device: DeviceId, phone: &PhoneState) -> Option<BootTime> {
        if self.is_connected(device) {
            return None;
        }
        let round = phone.round.as_ref()?;
        let due = self.wake_times(round).nth(round.done)?;
        Some(self.no_wakes_until.map_or(due, |until| due.max(until)))
    }

    fn wake(&mut self, now: BootTime, effects: &mut Vec<Effect<P>>) {
        let due: Vec<_> = self
            .phones
            .iter()
            .filter(|(device, phone)| self.next_wake(**device, phone).is_some_and(|at| at <= now))
            .map(|(device, _)| *device)
            .collect();
        for device in due {
            let uids: Vec<_> = self.unfetched(device).map(|request| request.uid).collect();
            let left = self
                .unfetched(device)
                .map(|each| each.expires_at.since(now));
            let ttl = left.max().unwrap_or_default();
            let Some(round) = self
                .phones
                .get(&device)
                .and_then(|phone| phone.round.as_ref())
            else {
                continue;
            };
            let push = if round.done == 0 {
                Push::First
            } else {
                Push::Again
            };
            // Those that were missed, during a suspend for example, are one wake.
            let done = self.wake_times(round).filter(|at| *at <= now).count();
            let is_sent = self.push(device, &uids, push, ttl, now, effects);
            let phone = self.phones.get_mut(&device);
            if let Some(round) = phone.and_then(|phone| phone.round.as_mut()) {
                round.done = done;
                round.last = Some(now);
                if !is_sent {
                    round.result = Some(WakeOutcome::RateLimited);
                }
            }
        }
        self.say_farewell(now, effects);
    }

    /// Lets phones notice that a request which they had fetched has ended.
    fn say_farewell(&mut self, now: BootTime, effects: &mut Vec<Effect<P>>) {
        let due: Vec<_> = self
            .phones
            .iter_mut()
            .filter_map(|(device, phone)| {
                let (_, uid) = phone.farewell.take_if(|(at, _)| *at <= now)?;
                Some((*device, uid))
            })
            .collect();
        for (device, uid) in due {
            if self.no_wakes_until.is_none() && !self.is_connected(device) {
                self.push(device, &[uid], Push::Farewell, LONGEST_TTL, now, effects);
            }
        }
    }

    /// Counts it for the first of the users who may still send one. `false` if none may.
    fn push(
        &mut self,
        device: DeviceId,
        uids: &[u32],
        push: Push,
        ttl: Duration,
        now: BootTime,
        effects: &mut Vec<Effect<P>>,
    ) -> bool {
        let phone = self.phones.entry(device).or_default();
        let Some(uid) = uids.iter().find(|uid| phone.may_push(**uid, push)) else {
            return false;
        };
        phone.pushes.push_back((now, *uid, push));
        self.last_wake = self.last_wake.wrapping_add(1);
        let wake = WakeId(self.last_wake);
        // What became of a farewell matters to nobody.
        if push != Push::Farewell {
            self.wakes.insert(wake, device);
        }
        effects.push(Effect::Wake {
            wake,
            device,
            ttl: ttl.min(LONGEST_TTL),
            urgency: match push {
                Push::First | Push::Again => Urgency::High,
                Push::Farewell => Urgency::Normal,
            },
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
        let shown: Vec<_> = copies.filter_map(|copy| Some(copy.fetched?.1)).collect();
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
        let phones = request.copies.keys().filter_map(|id| self.phones.get(id));
        let results: Vec<_> = phones
            .filter_map(|phone| phone.round.as_ref()?.result)
            .collect();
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
            let reminders = request.copies.values();
            let reminders = reminders.filter_map(|copy| self.reminder_at(copy));
            let not_reached = Some(self.not_reached_at(request)).filter(|at| *at > now);
            reminders.chain(not_reached).chain([request.expires_at])
        });
        let phones = self.phones.iter().flat_map(|(device, phone)| {
            let farewell = phone.farewell.map(|(at, _)| at);
            [self.next_wake(*device, phone), farewell]
        });
        let reach = match self.reach {
            Reach::Until(until) => Some(until),
            Reach::Nobody | Reach::WhilePending => None,
        };
        requests.chain(phones.flatten()).chain(reach).min()
    }
}
