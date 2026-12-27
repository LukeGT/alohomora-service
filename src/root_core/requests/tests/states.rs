//! The state machine by itself, at times that the test chooses.

use std::time::Duration;

use alohomora_protocol::{Outcome, Shown};

use super::super::{
    clock::BootTime,
    state::{Effect, Event, RequestNumber, RequestsState, Settings, Status, TooMany},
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
    now: u64,
    done: Vec<(u64, Effect<()>)>,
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
            state: RequestsState::new(settings),
            now: 0,
            done: Vec::new(),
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
        let effects = self.state.step(event, at(self.now));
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
        let statuses = self.done.iter().filter_map(|(time, effect)| match effect {
            Effect::Status(_, status) => Some((*time, *status)),
            _ => None,
        });
        statuses.collect()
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
fn a_phone_that_stays_away_gets_one_push_and_one_more() {
    let mut run = Run::new();
    run.ask();
    run.until(3 * HOUR);
    assert_eq!(run.urgent_wakes(), [1, 61]);
    assert_eq!(
        run.statuses(),
        [(1, Status::Sent), (60, Status::NotReached)]
    );
    assert_eq!(run.outcomes(), [(HOUR, Outcome::Expired)]);
    // It never had it, so nothing has to go from its screen.
    assert_eq!(run.wakes().len(), 2);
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
    assert_eq!(ttls.collect::<Vec<_>>(), [3599, 3539]);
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
fn every_request_has_its_own_push_messages() {
    let mut run = Run::new();
    run.ask();
    run.until(30);
    run.ask();
    run.until(HOUR);
    assert_eq!(run.urgent_wakes(), [1, 31, 61, 91]);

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
    assert_eq!(to_the_tablet.collect::<Vec<_>>(), [1, 61]);
    assert_eq!(run.wakes().len(), 3);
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
fn only_a_push_that_may_have_arrived_counts() {
    use WakeOutcome::{DayUsedUp, Failed, NotSent, RateLimited, Sent, Unregistered};
    for (outcome, counts) in [
        (Sent, true),
        (Failed, true),
        (Unregistered, true),
        (NotSent, false),
        (RateLimited, false),
        (DayUsedUp, false),
    ] {
        let mut run = Run::new();
        run.firebase = outcome;
        run.ask();
        run.until(5 * MINUTE);
        let tried: &[u64] = if counts {
            &[1, 61]
        } else {
            &[1, 61, 121, 181, 241]
        };
        assert_eq!(run.urgent_wakes(), tried, "{outcome:?}");
        // The relay is back.
        run.firebase = Sent;
        run.until(HOUR - 1);
        let sent = &run.urgent_wakes()[tried.len()..];
        let expected: &[u64] = if counts { &[] } else { &[301, 361] };
        assert_eq!(sent, expected, "{outcome:?}");
    }
}

#[test]
fn under_a_limit_the_requests_that_were_never_heard_of_come_first() {
    let settings = Settings {
        requests_per_minute: 100,
        ..Settings::default()
    };
    let mut run = Run::with(settings);
    let ask = |run: &mut Run, count| (0..count).map(|_| run.ask()).collect::<Vec<_>>();
    ask(&mut run, 3);
    run.until(60);
    let new = ask(&mut run, 5);
    run.until(61);
    // Three are due again, five for the first time, and seven may go.
    assert_eq!(run.urgent_wakes(), [&[1; 3][..], &[61; 7]].concat());
    for request in new {
        assert_eq!(run.times_of(&Effect::Status(request, Status::Sent)), [61]);
    }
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
    let first = run.ask();
    for time in [0, MINUTE] {
        run.until(time);
        for _ in 0..4 {
            run.ask();
        }
    }
    run.until(HOUR - 10);
    assert!(run.urgent_wakes().len() > 400);
    run.firebase = WakeOutcome::Sent;
    let before = run.urgent_wakes().len();
    run.end(first, Outcome::Cancelled);
    let next = run.ask();
    run.until(HOUR - 8);
    assert_eq!(run.urgent_wakes().len(), before + 1);
    assert!(run
        .done
        .iter()
        .any(|(_, effect)| *effect == Effect::Status(next, Status::Sent)));
}

/// A user who asks all the time, and never answers, leaves room for the others.
#[test]
fn one_user_cannot_keep_the_wakes_of_another_away() {
    for gives_up_after in [2, 30, 61, 119] {
        let mut run = Run::new();
        let mut waiting = std::collections::VecDeque::new();
        for time in 0..2 * HOUR {
            run.until(time);
            while waiting.front().is_some_and(|(end, _)| *end <= time) {
                let (_, request) = waiting.pop_front().unwrap();
                run.end(request, Outcome::Cancelled);
            }
            if let Ok(request) = run.ask_of(ALICE, &[PHONE]) {
                waiting.push_back((time + gives_up_after, request));
            }
            if time % (10 * MINUTE) == 5 {
                let request = run.ask_of(BOB, &[PHONE]).unwrap();
                run.until(time + 1);
                let sent = Effect::Status(request, Status::Sent);
                assert_eq!(run.times_of(&sent), [time + 1], "{gives_up_after}");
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
    assert_eq!(run.urgent_wakes(), [1, 61]);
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
    assert_eq!(run.wakes(), [high, high, (11, Urgency::Normal)]);
    assert_eq!(run.times_of(&Effect::Disconnect), [70]);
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
    assert_eq!(refused(WakeOutcome::Failed), []);
    assert_eq!(refused(WakeOutcome::Unregistered), []);

    // There is nobody to ask.
    let mut run = Run::new();
    run.ask_of(ALICE, &[]).unwrap();
    assert_eq!(run.statuses(), [(0, Status::NotReached)]);
}

#[test]
fn the_relay_is_left_alone_until_midnight_once_the_day_is_used_up() {
    let mut run = Run::new();
    let midnight = 40 * MINUTE;
    run.ask();
    run.state
        .step(Event::WakesUsedUp(WakeId(77), at(midnight)), at(0));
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
fn a_user_who_is_denied_too_often_is_blocked_for_ten_minutes() {
    let mut run = Run::new();
    for time in [0, 200, 599] {
        run.until(time);
        let request = run.ask();
        run.end(request, Outcome::Denied);
    }
    assert_eq!(run.ask_of(ALICE, &[PHONE]), Err(TooMany::Blocked));
    assert!(run.ask_of(BOB, &[PHONE]).is_ok());
    run.until(599 + 10 * MINUTE - 1);
    assert_eq!(run.ask_of(ALICE, &[PHONE]), Err(TooMany::Blocked));
    run.until(599 + 10 * MINUTE);
    assert!(run.ask_of(ALICE, &[PHONE]).is_ok());

    // Not if they are further apart.
    let mut run = Run::new();
    for time in [0, 200, 600] {
        run.until(time);
        let request = run.ask();
        run.end(request, Outcome::Denied);
    }
    assert!(run.ask_of(ALICE, &[PHONE]).is_ok());
}

#[test]
fn a_block_holds_at_once_until_root_ends_it() {
    let mut run = Run::new();
    let (other, denied) = (run.ask(), run.ask());
    run.step(Event::DeniedAndBlocked(denied, PHONE));
    assert_eq!(run.ask_of(ALICE, &[PHONE]), Err(TooMany::Blocked));
    assert_eq!(run.outcomes(), [(0, Outcome::Denied)]);
    run.step(Event::Unblock(ALICE));
    assert_eq!(run.outcomes()[1..], [(0, Outcome::Cancelled)]);
    assert!(run.state.prepared(other).is_none());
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
    // And a denial that came too late is not held against the user.
    let next = run.ask();
    run.end(next, Outcome::Denied);
    run.until(2 * HOUR + 1);
    let next = run.ask();
    run.end(next, Outcome::Denied);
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
fn one_user_cannot_use_up_a_phones_push_messages() {
    let settings = Settings {
        requests_per_minute: 1000,
        ..Settings::default()
    };
    let mut run = Run::with(settings);
    let ask_and_fetch = |run: &mut Run, uid, pause| {
        run.until(run.now + pause);
        let request = run.ask_of(uid, &[PHONE]).unwrap();
        run.until(run.now + 1);
        run.fetch(1, request, Shown::Notified);
        run.step(Event::Connected(ConnectionId(2), PHONE));
        run.end(request, Outcome::Approved);
        run.step(Event::Gone(ConnectionId(2)));
    };
    for _ in 0..7 {
        ask_and_fetch(&mut run, ALICE, 7);
    }
    // Eight in a minute are too many.
    let request = run.ask_of(ALICE, &[PHONE]).unwrap();
    run.until(run.now + 1);
    assert_eq!(run.wakes().len(), 7);
    run.end(request, Outcome::Approved);
    for _ in 0..303 {
        ask_and_fetch(&mut run, ALICE, 8);
    }
    assert_eq!(run.wakes().len(), 300);
    assert_eq!(run.statuses().last().unwrap().1, Status::Reached);
    let limited = run.statuses().into_iter();
    let limited = limited.filter(|(_, status)| *status == Status::PushLimit);
    assert_eq!(limited.count(), 11);
    for uid in 2000..2110 {
        ask_and_fetch(&mut run, uid, 0);
    }
    assert_eq!(run.wakes().len(), 400);
    // An hour later the first ones no longer count.
    run.until(HOUR + 5);
    ask_and_fetch(&mut run, ALICE, 60);
    assert_eq!(run.wakes().len(), 401);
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
