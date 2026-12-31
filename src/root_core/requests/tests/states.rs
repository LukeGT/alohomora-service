//! The state machine by itself, at times that the test chooses.

use std::time::Duration;

use alohomora_protocol::{Outcome, Shown};

use super::super::{
    claim::{Known, Phones},
    clock::BootTime,
    state::{Effect, Event, Origin, RequestNumber, RequestsState, Settings, Status, TooMany},
};
use crate::{
    boundary::{ConnectionId, Urgency, WakeId, WakeOutcome},
    root_core::ids::DeviceId,
};

const PHONE: DeviceId = DeviceId::from_bytes([1; 32]);
const TABLET: DeviceId = DeviceId::from_bytes([2; 32]);
const ALICE: u32 = 1000;
const BOB: u32 = 1001;
const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;

fn seconds(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

fn at(time: u64) -> BootTime {
    BootTime::at(seconds(1_000_000 + time))
}

/// The state, and everything that it wanted done, with the time in seconds.
struct Run {
    state: RequestsState<()>,
    is_pairing: bool,
    now: u64,
    done: Vec<(u64, Effect<()>)>,
    /// Whenever a requester was told something new.
    told: Vec<(u64, RequestNumber, Status)>,
    firebase: WakeOutcome,
    /// When the relay sent something to the phone. It lets ten a minute and 400 an hour through.
    relayed: Vec<u64>,
}

impl Run {
    fn new() -> Self {
        Self::with(Settings::default())
    }

    fn with(settings: Settings) -> Self {
        Self {
            state: RequestsState::new(settings, BootTime::at(Duration::ZERO)),
            is_pairing: false,
            now: 0,
            done: Vec::new(),
            told: Vec::new(),
            firebase: WakeOutcome::Sent,
            relayed: Vec::new(),
        }
    }

    fn relay(&mut self) -> WakeOutcome {
        let now = self.now;
        let since = |age| self.relayed.iter().filter(move |at| **at + age > now);
        if since(MINUTE).count() >= 10 || since(HOUR).count() >= 400 {
            return WakeOutcome::RateLimited;
        }
        if self.firebase == WakeOutcome::Sent {
            self.relayed.push(self.now);
        }
        self.firebase
    }

    fn step(&mut self, event: Event<()>) {
        let effects = self.state.step(event, self.is_pairing, at(self.now));
        for effect in effects {
            let wake = match effect {
                Effect::Wake { wake, .. } => Some(wake),
                _ => None,
            };
            self.done.push((self.now, effect));
            if let Some(wake) = wake {
                let outcome = self.relay();
                self.step(Event::WakeResult(wake, outcome));
            }
        }
        for (number, (), status) in self.state.statuses(at(self.now)) {
            let told = self.told.iter().rev().find(|(_, told, _)| *told == number);
            if told.map_or(Status::Asking, |(_, _, status)| *status) != status {
                self.told.push((self.now, number, status));
            }
        }
    }

    /// Lets the time pass, and stops wherever the state wants to.
    fn until(&mut self, time: u64) {
        while let Some(deadline) = self.state.next_deadline(at(self.now)) {
            let due = deadline.since(at(0)).as_secs();
            if due > time {
                break;
            }
            self.now = self.now.max(due);
            self.step(Event::Time);
            let next = self.state.next_deadline(at(self.now));
            assert!(next.is_none_or(|next| next > at(self.now)), "it would spin");
        }
        self.now = time;
    }

    fn ask_of(&mut self, uid: u32, devices: &[DeviceId]) -> Result<RequestNumber, TooMany> {
        self.state.may_ask(uid, at(self.now))?;
        self.step(Event::Asked {
            uid,
            origin: Origin::New,
            can_return: false,
            devices: devices.iter().copied().collect(),
            prepared: (),
        });
        Ok(self.state.newest())
    }

    fn ask(&mut self) -> RequestNumber {
        self.ask_of(ALICE, &[PHONE]).unwrap()
    }

    fn end(&mut self, request: RequestNumber, outcome: Outcome) {
        self.step(Event::Ended(request, outcome, Some(PHONE)));
    }

    /// The phone connects, fetches a request and goes.
    fn fetch(&mut self, connection: u32, request: RequestNumber, shown: Shown) {
        let connection = ConnectionId(connection);
        self.step(Event::Connected(connection, PHONE));
        self.step(Event::Received(connection, request, shown));
        self.step(Event::Gone(connection));
    }

    fn wakes(&self) -> Vec<(u64, Urgency)> {
        let wakes = self.done.iter().filter_map(|(time, effect)| match effect {
            Effect::Wake { urgency, .. } => Some((*time, *urgency)),
            _ => None,
        });
        wakes.collect()
    }

    fn urgent_wakes(&self) -> Vec<u64> {
        let wakes = self.wakes().into_iter();
        let urgent = wakes.filter(|(_, urgency)| *urgency == Urgency::High);
        urgent.map(|(time, _)| time).collect()
    }

    fn statuses(&self) -> Vec<(u64, Status)> {
        let told = self.told.iter();
        told.map(|(time, _, status)| (*time, *status)).collect()
    }

    fn statuses_of(&self, wanted: RequestNumber) -> Vec<(u64, Status)> {
        let told = self.told.iter().filter(|(_, number, _)| *number == wanted);
        told.map(|(time, _, status)| (*time, *status)).collect()
    }

    fn outcomes(&self) -> Vec<(u64, Outcome)> {
        let ends = self.done.iter().filter_map(|(time, effect)| match effect {
            Effect::Ended { outcome, .. } => Some((*time, *outcome)),
            _ => None,
        });
        ends.collect()
    }

    fn times_of(&self, wanted: &Effect<()>) -> Vec<u64> {
        let done = self.done.iter().filter(|(_, effect)| effect == wanted);
        done.map(|(time, _)| *time).collect()
    }
}

#[test]
fn a_phone_that_stays_away_gets_one_push() {
    let mut run = Run::new();
    run.ask();
    run.until(3 * HOUR);
    assert_eq!(run.urgent_wakes(), [1]);
    assert_eq!(
        run.statuses(),
        [(1, Status::Sent), (60, Status::NotReached)]
    );
    assert_eq!(run.outcomes(), [(HOUR, Outcome::Expired)]);
    // It never had it, so nothing has to go from its screen.
    assert_eq!(run.wakes().len(), 1);
    assert_eq!(run.times_of(&Effect::Listen), [0]);
    assert_eq!(run.times_of(&Effect::Disconnect), [HOUR + MINUTE]);
}

#[test]
fn a_wake_may_wait_for_the_phone_as_long_as_the_request_lives() {
    let mut run = Run::new();
    run.ask();
    run.until(HOUR);
    let ttls = run.done.iter().filter_map(|(_, effect)| match effect {
        Effect::Wake { ttl, .. } => Some(ttl.as_secs()),
        _ => None,
    });
    assert_eq!(ttls.collect::<Vec<_>>(), [3599]);
}

#[test]
fn a_request_that_is_cancelled_at_once_wakes_nobody() {
    let mut run = Run::new();
    let request = run.ask();
    run.end(request, Outcome::Cancelled);
    run.until(HOUR);
    assert_eq!(run.wakes(), []);
    assert_eq!(run.times_of(&Effect::Disconnect), [MINUTE]);
}

#[test]
fn every_request_has_its_own_push() {
    let mut run = Run::new();
    run.ask();
    run.until(30);
    run.ask();
    run.until(HOUR);
    assert_eq!(run.urgent_wakes(), [1, 31]);

    // And every phone.
    let mut run = Run::new();
    let request = run.ask_of(ALICE, &[PHONE, TABLET]).unwrap();
    run.until(1);
    run.fetch(1, request, Shown::Notified);
    run.until(HOUR - 1);
    let to_the_tablet = run.done.iter().filter_map(|(time, effect)| match effect {
        Effect::Wake { device, .. } => (*device == TABLET).then_some(*time),
        _ => None,
    });
    assert_eq!(to_the_tablet.collect::<Vec<_>>(), [1]);
    assert_eq!(run.wakes().len(), 2);
}

#[test]
fn a_phone_that_has_a_request_hears_no_more_of_it() {
    let mut run = Run::new();
    let request = run.ask();
    run.until(5);
    run.fetch(1, request, Shown::Notified);
    run.until(HOUR - 1);
    assert_eq!(run.urgent_wakes(), [1]);
}

#[test]
fn a_connected_phone_gets_requests_without_a_push() {
    let mut run = Run::new();
    let connection = ConnectionId(1);
    let first = run.ask();
    run.step(Event::Connected(connection, PHONE));
    let sent = |request| Effect::SendPending {
        connection,
        device: PHONE,
        request,
        remaining: seconds(HOUR),
    };
    let order: Vec<_> = run.done.drain(..).map(|(_, effect)| effect).collect();
    assert_eq!(
        order[1..],
        [sent(first), Effect::SendAllPendingSent(connection)]
    );
    run.step(Event::Received(connection, first, Shown::OnScreen));
    run.until(10);
    let second = run.ask();
    run.step(Event::Received(connection, second, Shown::OnScreen));
    assert_eq!(run.times_of(&sent(second)), [10]);
    run.until(HOUR - 1);
    assert_eq!(run.wakes(), []);
    // Each only once.
    let sends = run.done.iter();
    let sends = sends.filter(|(_, effect)| matches!(effect, Effect::SendPending { .. }));
    assert_eq!(sends.count(), 1);
}

#[test]
fn only_a_push_that_certainly_was_not_sent_is_tried_again() {
    use WakeOutcome::{DayUsedUp, Failed, NotSent, RateLimited, Sent, Unregistered};
    for (outcome, pause) in [
        (Sent, None),
        (Failed, None),
        (Unregistered, None),
        (NotSent, Some(1)),
        (RateLimited, Some(60)),
        (DayUsedUp, Some(60)),
    ] {
        let mut run = Run::new();
        run.firebase = outcome;
        run.ask();
        run.until(5 * MINUTE);
        let tried = run.urgent_wakes();
        let expected: Vec<u64> = match pause {
            None => vec![1],
            Some(pause) => (1..=300).step_by(pause).collect(),
        };
        assert_eq!(tried, expected, "{outcome:?}");
        // The relay is back.
        run.firebase = Sent;
        run.until(HOUR - 1);
        let later = usize::from(pause.is_some());
        assert_eq!(run.urgent_wakes().len(), tried.len() + later, "{outcome:?}");
    }
}

/// The app was opened while the relay sent no pushes.
#[test]
fn a_request_that_was_fetched_without_a_push_needs_none_later() {
    let mut run = Run::new();
    run.firebase = WakeOutcome::NotSent;
    let request = run.ask();
    run.until(5);
    run.fetch(1, request, Shown::OnScreen);
    let before = run.wakes().len();
    run.firebase = WakeOutcome::Sent;
    run.until(HOUR - 1);
    assert_eq!(run.wakes().len(), before);
}

#[test]
fn a_connected_phone_is_not_woken_whatever_it_says() {
    let mut run = Run::new();
    run.step(Event::Connected(ConnectionId(1), PHONE));
    run.ask();
    run.until(30);
    assert_eq!(run.wakes(), []);
    // It went without a word, so it may not have the request.
    run.step(Event::Gone(ConnectionId(1)));
    assert_eq!(run.urgent_wakes(), [30]);
}

/// An outage must not use up what may be sent after it.
#[test]
fn what_was_never_sent_is_not_held_against_the_user() {
    let mut run = Run::new();
    run.firebase = WakeOutcome::NotSent;
    let old = run.ask();
    run.until(HOUR - 10);
    assert!(run.urgent_wakes().len() > 400);
    run.end(old, Outcome::Cancelled);
    run.firebase = WakeOutcome::Sent;
    let next = run.ask();
    run.until(HOUR);
    assert_eq!(run.statuses_of(next), [(HOUR - 9, Status::Sent)]);
}

/// A user who asks all the time, and never answers, leaves room for the others.
#[test]
fn one_user_cannot_keep_the_wakes_of_another_away() {
    // If the phone has fetched a request, its end causes a push as well.
    for (gives_up_after, is_fetched) in [(2, false), (2, true), (30, true), (119, false)] {
        let mut run = Run::new();
        let mut waiting = std::collections::VecDeque::new();
        for time in 0..2 * HOUR {
            run.until(time);
            while waiting.front().is_some_and(|(end, _)| *end <= time) {
                let (_, request) = waiting.pop_front().unwrap();
                if is_fetched {
                    run.fetch(1, request, Shown::Notified);
                }
                run.end(request, Outcome::Cancelled);
            }
            if let Ok(request) = run.ask_of(ALICE, &[PHONE]) {
                waiting.push_back((time + gives_up_after, request));
            }
            if time % (10 * MINUTE) == 5 {
                let request = run.ask_of(BOB, &[PHONE]).unwrap();
                run.until(time + 1);
                let sent = [(time + 1, Status::Sent)];
                assert_eq!(run.statuses_of(request), sent, "{gives_up_after}");
                run.end(request, Outcome::Cancelled);
            }
        }
    }
}

#[test]
fn a_phone_that_vanishes_before_it_said_so_has_not_fetched_the_request() {
    let mut run = Run::new();
    run.ask();
    run.until(2);
    run.step(Event::Connected(ConnectionId(1), PHONE));
    run.until(30);
    run.step(Event::Gone(ConnectionId(1)));
    run.until(62);
    assert_eq!(run.urgent_wakes(), [1]);
    assert_eq!(run.statuses().last(), Some(&(60, Status::NotReached)));
}

#[test]
fn a_phone_that_had_a_request_hears_quietly_that_it_is_over() {
    let mut run = Run::new();
    let requests = [run.ask(), run.ask()];
    run.until(1);
    for (connection, request) in (1..).zip(requests) {
        run.fetch(connection, request, Shown::Notified);
    }
    run.until(10);
    for request in requests {
        run.end(request, Outcome::Cancelled);
    }
    run.until(HOUR);
    // One for both.
    let high = (1, Urgency::High);
    assert_eq!(run.wakes(), [high, high, (50, Urgency::Normal)]);
    assert_eq!(run.times_of(&Effect::Disconnect), [70]);
}

/// What the app does when a farewell brings it to a new request: that push may not alert anybody, so
/// it takes the list, does not say `Received`, and leaves the alert to the request's own push.
#[test]
fn a_request_that_a_quiet_push_finds_still_gets_its_own() {
    // Its own push may be due after the visit, or in the middle of it.
    for leaves_at in [50, 52] {
        let mut run = Run::new();
        let old = run.ask();
        run.until(1);
        run.fetch(1, old, Shown::Notified);
        run.until(10);
        run.end(old, Outcome::Cancelled);
        run.until(49);
        let new = run.ask();
        // The quiet push of before is in time for that, or it was late.
        run.step(Event::Connected(ConnectionId(2), PHONE));
        run.until(leaves_at);
        run.step(Event::Gone(ConnectionId(2)));
        run.until(HOUR);
        assert_eq!(run.urgent_wakes(), [1, leaves_at]);
        assert_eq!(run.statuses_of(new)[0], (leaves_at, Status::Sent));
    }
}

#[test]
fn farewells_to_a_phone_are_forty_seconds_apart() {
    let mut run = Run::new();
    let requests = [(); 5].map(|()| run.ask());
    run.until(1);
    for request in requests {
        run.fetch(1, request, Shown::Notified);
    }
    for (time, request) in [10, 49, 51, 60, 92].into_iter().zip(requests) {
        run.until(time);
        run.end(request, Outcome::Cancelled);
    }
    run.until(HOUR);
    let quiet = [50, 91, 132].map(|time| (time, Urgency::Normal));
    assert_eq!(run.wakes()[5..], quiet);

    // A phone that has come by itself knows.
    let mut run = Run::new();
    let request = run.ask();
    run.fetch(1, request, Shown::OnScreen);
    run.end(request, Outcome::Cancelled);
    run.step(Event::Connected(ConnectionId(2), PHONE));
    run.step(Event::Gone(ConnectionId(2)));
    run.until(HOUR);
    assert_eq!(run.wakes(), []);
}

#[test]
fn statuses_say_what_became_of_the_request() {
    let shown = |shown| {
        let mut run = Run::new();
        let request = run.ask();
        run.until(2);
        run.fetch(1, request, shown);
        run.statuses().last().unwrap().1
    };
    assert_eq!(shown(Shown::Notified), Status::Reached);
    assert_eq!(shown(Shown::OnScreen), Status::Reached);
    assert_eq!(shown(Shown::NotificationsOff), Status::NotificationsOff);

    let refused = |outcome| {
        let mut run = Run::new();
        run.firebase = outcome;
        run.ask();
        run.until(2);
        run.statuses()
    };
    assert_eq!(refused(WakeOutcome::RateLimited), [(1, Status::PushLimit)]);
    // There will be no other push, so there is nothing to wait for.
    assert_eq!(refused(WakeOutcome::Failed), [(1, Status::NotReached)]);
    assert_eq!(
        refused(WakeOutcome::Unregistered),
        [(1, Status::NotReached)]
    );
    // This one still goes out.
    assert_eq!(refused(WakeOutcome::NotSent), []);

    // There is nobody to ask.
    let mut run = Run::new();
    run.ask_of(ALICE, &[]).unwrap();
    assert_eq!(run.statuses(), [(0, Status::NotReached)]);
}

#[test]
fn one_lost_push_says_nothing_about_the_other_phone() {
    let mut state = RequestsState::new(Settings::default(), BootTime::at(Duration::ZERO));
    state.step(
        Event::Asked {
            uid: ALICE,
            origin: Origin::New,
            can_return: false,
            devices: [PHONE, TABLET].into(),
            prepared: (),
        },
        false,
        at(0),
    );
    let mut steps = vec![(Event::Time, Status::Asking)];
    let results = [
        (WakeOutcome::Failed, Status::Asking),
        (WakeOutcome::Sent, Status::Sent),
    ];
    steps.extend((1..).zip(results).map(|(wake, (outcome, status))| {
        let result = Event::WakeResult(WakeId(wake), outcome);
        (result, status)
    }));
    for (event, expected) in steps {
        state.step(event, false, at(1));
        let told: Vec<_> = state.statuses(at(1)).map(|(_, (), told)| told).collect();
        assert_eq!(told, [expected]);
    }
}

#[test]
fn the_relay_is_left_alone_until_midnight_once_the_day_is_used_up() {
    let mut run = Run::new();
    let midnight = 40 * MINUTE;
    run.ask();
    run.state
        .step(Event::WakesUsedUp(WakeId(77), at(midnight)), false, at(0));
    run.until(30 * MINUTE);
    run.ask();
    run.until(midnight - 1);
    assert_eq!(run.wakes(), []);
    assert!(run
        .statuses()
        .iter()
        .all(|(_, status)| *status == Status::PushLimit));
    run.until(midnight);
    assert_eq!(run.urgent_wakes(), [midnight; 2]);
}

#[test]
fn stopping_ends_every_request_and_the_connection() {
    let mut run = Run::new();
    let connection = ConnectionId(1);
    run.step(Event::Connected(connection, PHONE));
    let requests = [run.ask(), run.ask_of(BOB, &[PHONE, TABLET]).unwrap()];
    run.done.clear();
    run.step(Event::Stop);
    let cancelled = requests.map(|request| Effect::Ended {
        request,
        prepared: (),
        outcome: Outcome::Cancelled,
        by: None,
        told: vec![(connection, PHONE)],
    });
    let done: Vec<_> = run.done.drain(..).map(|(_, effect)| effect).collect();
    assert_eq!(done[..2], cancelled);
    assert_eq!(done[2..], [Effect::Disconnect]);
}

#[test]
fn a_new_network_process_is_told_who_may_connect() {
    let mut run = Run::new();
    run.step(Event::LinkUp);
    assert_eq!(run.done, []);
    run.ask();
    run.step(Event::Connected(ConnectionId(9), PHONE));
    run.step(Event::LinkDown);
    assert!(run.state.device_of(ConnectionId(9)).is_none());
    run.until(5);
    run.step(Event::LinkUp);
    assert_eq!(run.times_of(&Effect::Listen), [0, 5]);
}

#[test]
fn five_new_requests_a_minute_whatever_became_of_them() {
    let mut run = Run::new();
    for _ in 0..5 {
        let request = run.ask();
        run.end(request, Outcome::Cancelled);
    }
    assert_eq!(run.ask_of(ALICE, &[PHONE]), Err(TooMany::Requests));
    assert!(run.ask_of(BOB, &[PHONE]).is_ok());
    run.until(59);
    assert_eq!(run.ask_of(ALICE, &[PHONE]), Err(TooMany::Requests));
    run.until(60);
    assert!(run.ask_of(ALICE, &[PHONE]).is_ok());

    let settings = Settings {
        requests_per_minute: 1,
        ..Settings::default()
    };
    let mut run = Run::with(settings);
    run.ask();
    assert_eq!(run.ask_of(ALICE, &[PHONE]), Err(TooMany::Requests));
}

#[test]
fn ten_requests_of_a_user_and_thirty_in_all_may_wait() {
    let settings = Settings {
        requests_per_minute: 100,
        ..Settings::default()
    };
    let mut run = Run::with(settings);
    for uid in 0..3 {
        for _ in 0..10 {
            run.ask_of(uid, &[PHONE]).unwrap();
        }
        assert_eq!(run.ask_of(uid, &[PHONE]), Err(TooMany::Requests));
    }
    assert_eq!(run.ask_of(3, &[PHONE]), Err(TooMany::Requests));
}

#[test]
fn denials_never_block_anybody_however_many_there_are() {
    let mut run = Run::with(Settings {
        requests_per_minute: 1000,
        ..Settings::default()
    });
    for time in 0..100 {
        run.until(time);
        let request = run.ask();
        run.end(request, Outcome::Denied);
        assert!(run.state.may_ask(ALICE, at(time)).is_ok());
    }
    assert_eq!(run.outcomes().len(), 100);
}

fn blocked_until(time: u64) -> TooMany {
    let until = at(time);
    TooMany::Blocked { uid: ALICE, until }
}

#[test]
fn a_block_holds_at_once_until_root_ends_it() {
    let mut run = Run::new();
    let (other, denied) = (run.ask(), run.ask());
    run.step(Event::DeniedAndBlocked(denied, PHONE));
    assert_eq!(run.ask_of(ALICE, &[PHONE]), Err(blocked_until(10 * MINUTE)));
    let blocked: Vec<_> = run.state.blocked(at(0)).collect();
    assert_eq!(blocked, [(ALICE, at(10 * MINUTE))]);
    assert!(run.ask_of(BOB, &[PHONE]).is_ok());
    assert_eq!(run.outcomes(), [(0, Outcome::Denied)]);
    assert_eq!(run.state.waiting_of(ALICE), 1);
    run.step(Event::Unblock(ALICE));
    assert_eq!(run.state.waiting_of(ALICE), 0);
    assert_eq!(run.state.blocked(at(0)).count(), 0);
    assert_eq!(run.outcomes()[1..], [(0, Outcome::Cancelled)]);
    assert!(run.state.prepared(other).is_none());
    assert!(run.ask_of(ALICE, &[PHONE]).is_ok());

    // By itself after ten minutes.
    let denied = run.ask();
    run.step(Event::DeniedAndBlocked(denied, PHONE));
    run.until(10 * MINUTE - 1);
    assert_eq!(run.ask_of(ALICE, &[PHONE]), Err(blocked_until(10 * MINUTE)));
    run.until(10 * MINUTE);
    assert!(run.ask_of(ALICE, &[PHONE]).is_ok());
}

#[test]
fn only_the_first_end_counts() {
    let mut run = Run::new();
    let request = run.ask();
    run.end(request, Outcome::Approved);
    for outcome in [Outcome::Denied, Outcome::Cancelled, Outcome::Approved] {
        run.end(request, outcome);
    }
    run.until(2 * HOUR);
    assert_eq!(run.outcomes(), [(0, Outcome::Approved)]);
    // And a block that came too late blocks nobody.
    run.step(Event::DeniedAndBlocked(request, PHONE));
    assert!(run.ask_of(ALICE, &[PHONE]).is_ok());
}

#[test]
fn every_connected_phone_that_was_asked_hears_the_end() {
    let mut run = Run::new();
    let (first, second, other) = (ConnectionId(1), ConnectionId(2), ConnectionId(3));
    run.step(Event::Connected(first, PHONE));
    run.step(Event::Connected(second, TABLET));
    run.step(Event::Connected(other, DeviceId::from_bytes([3; 32])));
    let request = run.ask_of(ALICE, &[PHONE, TABLET]).unwrap();
    run.end(request, Outcome::Approved);
    let ended = Effect::Ended {
        request,
        prepared: (),
        outcome: Outcome::Approved,
        by: Some(PHONE),
        told: vec![(first, PHONE), (second, TABLET)],
    };
    assert_eq!(run.times_of(&ended), [0]);
}

#[test]
fn the_fifth_refused_answer_closes_the_connection() {
    let mut run = Run::new();
    let connection = ConnectionId(1);
    run.step(Event::Connected(connection, PHONE));
    let request = run.ask();
    for _ in 0..4 {
        run.step(Event::AnswerRefused(connection));
    }
    assert!(run.times_of(&Effect::Close(connection)).is_empty());
    run.step(Event::OutdatedKey(connection, request));
    assert_eq!(run.times_of(&Effect::Close(connection)), [0]);
    assert_eq!(run.statuses(), [(0, Status::OutdatedKey)]);
    assert_eq!(run.outcomes(), []);
}

#[test]
fn a_user_who_asks_and_cancels_stays_below_the_relays_limit_for_an_hour() {
    let mut run = Run::new();
    for minute in (0..HOUR).step_by(60) {
        run.until(minute);
        let requests = [(); 5].map(|()| run.ask());
        run.until(minute + 1);
        for request in requests {
            run.fetch(1, request, Shown::Notified);
        }
        // As soon as the phone has heard of the one before, if that took twenty seconds.
        for (second, request) in [2, 23, 44, 50, 50].into_iter().zip(requests) {
            run.until(minute + second);
            run.end(request, Outcome::Cancelled);
        }
    }
    assert_eq!(run.urgent_wakes().len(), 300);
    assert!(run.wakes().len() < 400, "{}", run.wakes().len());
}

/// Ten requests may have waited for the relay, which are more than a user may ask in a minute.
#[test]
fn what_waited_for_the_relay_leaves_room_for_the_others() {
    let mut run = Run::new();
    run.firebase = WakeOutcome::NotSent;
    let mut waiting = Vec::new();
    for time in [0, 60] {
        run.until(time);
        waiting.extend([(); 5].map(|()| run.ask()));
    }
    let back = 121;
    run.until(back - 1);
    run.firebase = WakeOutcome::Sent;
    run.until(back);
    let sent = |run: &Run| {
        let wakes = run.urgent_wakes().into_iter();
        wakes.filter(|time| *time >= back).collect::<Vec<_>>()
    };
    assert_eq!(sent(&run), [back; 5]);
    for request in &waiting[5..] {
        let last = run.statuses_of(*request).pop();
        assert_eq!(last, Some((back, Status::PushLimit)));
    }
    // Giving up the first ones does not make room for more of them.
    for request in &waiting[..5] {
        run.end(*request, Outcome::Cancelled);
    }
    run.ask();
    let other = run.ask_of(BOB, &[PHONE]).unwrap();
    // What goes to another phone does not count for this one.
    let tablet = run.ask_of(ALICE, &[TABLET]).unwrap();
    run.until(back + 59);
    for request in [other, tablet] {
        assert_eq!(run.statuses_of(request), [(back + 1, Status::Sent)]);
    }
    assert_eq!(sent(&run)[5..], [back + 1; 2]);
    // The new one is after those that have waited longer.
    run.until(HOUR - 1);
    assert_eq!(sent(&run)[7..12], [back + 60; 5]);
    assert_eq!(sent(&run)[12..], [back + 120]);
}

/// Even if the core has not come round to ending it.
#[test]
fn a_request_can_be_answered_only_while_it_lives() {
    let mut run = Run::new();
    let request = run.ask();
    let waiting = |time| {
        run.state
            .waiting(at(time))
            .map(|(number, ())| number)
            .next()
    };
    assert_eq!(waiting(HOUR - 1), Some(request));
    assert_eq!(waiting(HOUR), None);
}

// ---- After a restart (6.6) ----

impl Run {
    /// The next core, this long after its start.
    fn restarted(now: u64, age: u64) -> Self {
        let mut run = Self::new();
        run.state = RequestsState::new(Settings::default(), at(now - age));
        run.now = now;
        run
    }

    fn ask_lasting(&mut self, origin: Origin) -> RequestNumber {
        self.step(Event::Asked {
            uid: ALICE,
            origin,
            can_return: true,
            devices: [PHONE, TABLET].into(),
            prepared: (),
        });
        self.state.newest()
    }

    fn take_back(&mut self, asked_at: u64, phones: &[(DeviceId, Known)]) -> RequestNumber {
        self.ask_lasting(Origin::Returned {
            asked_at: at(asked_at),
            phones: phones.iter().copied().collect(),
        })
    }

    fn phones(&self) -> Phones {
        self.state.phones().next().unwrap().1
    }

    fn woken(&self, phone: DeviceId) -> Vec<u64> {
        let wakes = self.done.iter().filter_map(|(time, effect)| match effect {
            Effect::Wake { device, .. } => (*device == phone).then_some(*time),
            _ => None,
        });
        wakes.collect()
    }
}

#[test]
fn a_request_that_comes_back_wakes_only_phones_that_were_not_woken() {
    for known in [Known::Pushed, Known::Notified, Known::OnScreen] {
        let mut run = Run::restarted(100, 0);
        run.take_back(50, &[(PHONE, known)]);
        run.until(HOUR);
        assert!(run.woken(PHONE).is_empty(), "{known:?}");
        assert_eq!(run.woken(TABLET), [101], "{known:?}");
    }
}

#[test]
fn its_hour_counts_from_the_first_time() {
    let mut run = Run::restarted(100, 0);
    run.take_back(50, &[(PHONE, Known::Notified)]);
    // And once more.
    let mut run = Run::restarted(3000, 0);
    run.take_back(50, &[(PHONE, Known::Notified)]);
    run.until(2 * HOUR);
    assert_eq!(run.outcomes(), [(HOUR + 50, Outcome::Expired)]);
}

#[test]
fn what_the_requester_is_told_goes_on() {
    let both = |known| [(PHONE, known), (TABLET, known)];
    for (known, expected) in [
        (Known::Notified, vec![(70, Status::Reached)]),
        (
            Known::NotificationsOff,
            vec![(70, Status::NotificationsOff)],
        ),
        (
            Known::Pushed,
            vec![(70, Status::Sent), (110, Status::NotReached)],
        ),
    ] {
        let mut run = Run::restarted(70, 0);
        run.take_back(50, &both(known));
        run.until(1000);
        assert_eq!(run.statuses(), expected);
    }
}

#[test]
fn what_a_phone_knows_is_kept_as_it_happens() {
    let mut run = Run::new();
    let request = run.ask_lasting(Origin::New);
    assert_eq!(run.phones(), Phones::new());
    run.until(1);
    let mut expected: Phones = [(PHONE, Known::Pushed), (TABLET, Known::Pushed)].into();
    assert_eq!(run.phones(), expected);
    run.fetch(1, request, Shown::OnScreen);
    expected.insert(PHONE, Known::OnScreen);
    assert_eq!(run.phones(), expected);

    // One that was certainly not sent is still due, also from the next core.
    let mut run = Run::new();
    run.firebase = WakeOutcome::NotSent;
    run.ask_lasting(Origin::New);
    run.until(30);
    assert_eq!(run.phones(), Phones::new());
}

#[test]
fn as_many_come_back_as_can_wait() {
    let mut run = Run::restarted(100, 0);
    // One that is asked first takes no place away from those that waited already.
    let new = run.ask();
    for _ in 0..10 {
        assert_eq!(run.state.may_return(ALICE), Ok(()));
        run.take_back(50, &[(PHONE, Known::Notified), (TABLET, Known::Notified)]);
    }
    // They fill the user's places for new ones.
    run.end(new, Outcome::Cancelled);
    assert_eq!(run.ask_of(ALICE, &[PHONE]), Err(TooMany::Requests));
    run.end(run.state.newest(), Outcome::Cancelled);
    assert!(run.ask_of(ALICE, &[PHONE]).is_ok());

    // Whatever became of them, no more come back, however long this takes.
    assert_eq!(run.state.may_return(ALICE), Err(TooMany::Requests));
    run.until(50 + HOUR);
    assert_eq!(run.state.may_return(ALICE), Err(TooMany::Requests));
    for uid in [BOB, BOB + 1] {
        for _ in 0..10 {
            assert_eq!(run.state.may_return(uid), Ok(()));
            run.step(Event::Asked {
                uid,
                origin: Origin::Returned {
                    asked_at: at(run.now),
                    phones: Phones::new(),
                },
                can_return: true,
                devices: [PHONE].into(),
                prepared: (),
            });
        }
    }
    assert_eq!(run.state.may_return(BOB + 2), Err(TooMany::Requests));
}

#[test]
fn no_list_is_complete_while_requests_may_still_come_back() {
    let connection = ConnectionId(1);
    let complete = Effect::SendAllPendingSent(connection);
    let mut run = Run::restarted(100, 1);
    let first = run.take_back(50, &[(PHONE, Known::Notified)]);
    run.step(Event::Connected(connection, PHONE));
    let second = run.take_back(60, &[(PHONE, Known::Notified)]);
    let sent = |run: &Run, request| {
        let sent = run.done.iter().any(|(_, effect)| {
            matches!(effect, Effect::SendPending { request: sent, .. } if *sent == request)
        });
        sent
    };
    // The requests themselves do not wait.
    assert!(sent(&run, first) && sent(&run, second));
    assert!(run.times_of(&complete).is_empty());
    run.until(200);
    assert_eq!(run.times_of(&complete), [102]);

    // Later there is nothing to wait for.
    let late = ConnectionId(2);
    run.step(Event::Connected(late, PHONE));
    assert_eq!(run.times_of(&Effect::SendAllPendingSent(late)), [200]);
}

#[test]
fn a_core_that_stops_ends_only_what_cannot_come_back() {
    let connection = ConnectionId(1);
    let mut run = Run::new();
    let lasting = run.ask_lasting(Origin::New);
    let other = run.ask();
    run.step(Event::Connected(connection, PHONE));
    run.done.clear();
    run.step(Event::Stop);
    let [(_, ended), (_, disconnect)] = &run.done[..] else {
        panic!("{:?}", run.done);
    };
    assert!(matches!(
        ended,
        Effect::Ended { request, outcome: Outcome::Cancelled, .. } if *request == other
    ));
    assert_eq!(*disconnect, Effect::Disconnect);
    // No push goes out any more, although it was due. An answer that is on its way still counts.
    run.now += 1;
    run.step(Event::Time);
    assert_eq!(run.wakes(), []);
    assert_eq!(run.phones(), Phones::new());
    run.end(lasting, Outcome::Approved);
    assert_eq!(run.outcomes().last(), Some(&(1, Outcome::Approved)));
}

#[test]
fn a_requester_that_went_away_meanwhile_is_taken_off_the_phone() {
    let mut run = Run::restarted(100, 0);
    run.step(Event::Withdrawn([PHONE].into()));
    assert_eq!(run.times_of(&Effect::Listen), [100]);
    run.until(HOUR);
    assert_eq!(run.wakes(), [(140, Urgency::Normal)]);
    // The phone has time to come and look.
    assert_eq!(run.times_of(&Effect::Disconnect), [160]);

    // One that is there gets the whole list anyway.
    let mut run = Run::restarted(100, 0);
    run.step(Event::Withdrawn([PHONE].into()));
    run.step(Event::Connected(ConnectionId(1), PHONE));
    run.until(HOUR);
    assert_eq!(run.wakes(), []);
}

#[test]
fn a_pairing_window_keeps_the_host_reachable_and_a_while_after() {
    let mut run = Run::new();
    run.is_pairing = true;
    run.step(Event::WindowChanged);
    run.until(5 * MINUTE);
    assert_eq!(run.done, [(0, Effect::Listen)]);
    // Who may connect has changed with it.
    run.is_pairing = false;
    run.step(Event::WindowChanged);
    run.until(HOUR);
    let end = 5 * MINUTE;
    let expected = [(end, Effect::Listen), (end + 60, Effect::Disconnect)];
    assert_eq!(run.done[1..], expected);

    // A request that ends in the meantime changes nothing.
    let mut run = Run::new();
    run.is_pairing = true;
    run.step(Event::WindowChanged);
    let request = run.ask_of(ALICE, &[]).unwrap();
    run.step(Event::Ended(request, Outcome::Cancelled, None));
    run.until(5 * MINUTE);
    assert!(!run.done.iter().any(|(_, done)| *done == Effect::Disconnect));
    // Nor does a stop leave it open. Whoever has the window closes it before that.
    run.is_pairing = false;
    run.step(Event::Stop);
    assert!(run.done.iter().any(|(_, done)| *done == Effect::Disconnect));
}

/// What was left by the core before does not close the window of this one.
#[test]
fn a_pairing_window_and_what_comes_back_do_not_disturb_each_other() {
    let mut run = Run::restarted(100, 0);
    run.step(Event::Withdrawn([PHONE].into()));
    run.is_pairing = true;
    run.step(Event::WindowChanged);
    let request = run.take_back(50, &[(PHONE, Known::Notified), (TABLET, Known::Notified)]);
    run.until(200);
    run.step(Event::Ended(request, Outcome::Cancelled, None));
    run.until(100 + 10 * MINUTE);
    assert!(run.times_of(&Effect::Disconnect).is_empty());
    // A new request to a phone that is there does not wait for the list to be complete.
    let mut run = Run::restarted(100, 0);
    run.step(Event::Connected(ConnectionId(1), PHONE));
    run.done.clear();
    run.ask();
    assert!(run
        .done
        .iter()
        .any(|(time, effect)| *time == 100 && matches!(effect, Effect::SendPending { .. })));
    assert!(run
        .times_of(&Effect::SendAllPendingSent(ConnectionId(1)))
        .is_empty());
}

#[test]
fn a_removed_device_is_thrown_out_and_forgotten() {
    let mut run = Run::new();
    let request = run.ask_of(ALICE, &[PHONE, TABLET]).unwrap();
    let (phone, tablet) = (ConnectionId(1), ConnectionId(2));
    run.step(Event::Connected(phone, PHONE));
    run.step(Event::Connected(tablet, TABLET));
    run.done.clear();
    run.step(Event::Removed(PHONE));
    assert_eq!(run.done, [(0, Effect::Close(phone)), (0, Effect::Listen)]);
    assert_eq!(run.state.device_of(phone), None);
    // What it had done with the request does not count, and it gets no push message.
    run.done.clear();
    run.until(30);
    assert_eq!(run.done, []);
    // The other one still has it.
    run.step(Event::Ended(request, Outcome::Approved, Some(TABLET)));
    let told = run.done.iter().find_map(|(_, done)| match done {
        Effect::Ended { told, .. } => Some(told.clone()),
        _ => None,
    });
    assert_eq!(told, Some(vec![(tablet, TABLET)]));
}

#[test]
fn what_is_being_stored_ends_only_with_that() {
    let mut run = Run::new();
    let (phone, tablet) = (ConnectionId(1), ConnectionId(2));
    let request = run.ask_of(ALICE, &[PHONE, TABLET]).unwrap();
    run.step(Event::Connected(phone, PHONE));
    run.step(Event::Connected(tablet, TABLET));
    for connection in [phone, tablet] {
        run.step(Event::Received(connection, request, Shown::Notified));
    }
    run.step(Event::Storing(request));
    run.done.clear();
    // It waits for no answer any more, and nothing takes it back.
    assert_eq!(run.state.waiting(at(run.now)).count(), 0);
    run.end(request, Outcome::Cancelled);
    run.step(Event::DeniedAndBlocked(request, TABLET));
    run.step(Event::Unblock(ALICE));
    run.step(Event::Gone(tablet));
    run.until(2 * HOUR);
    // Not even that the core stops.
    run.step(Event::Stop);
    run.until(2 * HOUR + 1);
    assert_eq!(run.done, []);

    run.step(Event::Stored(request, Outcome::Approved, PHONE));
    let ended = Effect::Ended {
        request,
        prepared: (),
        outcome: Outcome::Approved,
        by: Some(PHONE),
        told: vec![(phone, PHONE)],
    };
    let now = run.now;
    assert_eq!(run.done, [(now, ended), (now, Effect::Disconnect)]);
}

#[test]
fn a_phone_that_left_while_it_was_stored_is_told_to_look() {
    let mut run = Run::new();
    let request = run.ask();
    run.fetch(1, request, Shown::Notified);
    run.step(Event::Storing(request));
    run.until(10);
    run.step(Event::Stored(request, Outcome::Approved, PHONE));
    run.until(HOUR);
    assert_eq!(run.wakes(), [(50, Urgency::Normal)]);
    assert_eq!(run.times_of(&Effect::Disconnect), [10 + MINUTE]);
}

#[test]
fn a_phone_that_is_removed_while_it_is_stored_is_left_alone() {
    let mut run = Run::new();
    let request = run.ask();
    run.fetch(1, request, Shown::Notified);
    run.step(Event::Storing(request));
    run.step(Event::Removed(PHONE));
    run.step(Event::Stored(request, Outcome::Approved, PHONE));
    run.until(HOUR);
    assert_eq!(run.outcomes(), [(0, Outcome::Approved)]);
    assert_eq!(run.wakes(), []);
}
