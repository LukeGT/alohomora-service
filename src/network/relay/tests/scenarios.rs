use std::{future::Future, sync::atomic::Ordering, time::Duration};

use alohomora_protocol::Outcome;
use tokio::{
    io::AsyncWriteExt,
    time::{sleep, timeout, Instant},
};

use super::{phone::NoWay, reaches, relays::Relay, settings, with_each_relay, Kind, World};
use crate::root_core::{
    requests::{
        tests::questions::{read_one, sudo},
        Approval, Ended, Settings, Status,
    },
    tests::support::{Sample, TestPhone, OTHER_PHONE, PHONE},
};

pub async fn within_time(scenario: impl Future<Output = ()>) {
    timeout(Duration::from_secs(180), scenario)
        .await
        .expect("it took too long");
}

with_each_relay!(
    a_secret_is_released_after_a_wake,
    sudo_is_approved_on_a_later_connection,
    a_denial_ends_the_request,
    a_denial_ends_only_its_own_request,
    a_request_expires,
    a_cancelled_request_leaves_the_phone,
    a_request_that_the_phone_says_nothing_about_gets_its_push,
    a_phone_that_vanished_is_woken_soon_and_once,
    a_stranger_reaches_nobody,
    an_answer_cannot_be_replayed_or_moved,
    of_two_phones_the_first_answer_counts,
    a_request_outlives_the_relay,
    a_phone_that_vanishes_while_it_answers_can_answer_again,
    nobody_is_reached,
    a_push_waits_until_the_relay_is_back,
    the_day_of_the_relay_is_used_up,
    the_last_thing_that_a_phone_says_arrives,
    a_stopping_core_says_goodbye,
);

/// The two phones of a host, each with a key of its own.
fn two_phones() -> (Sample, TestPhone) {
    let sample = Sample::new();
    let master = PHONE.unlock(&sample.store).unwrap();
    let other = OTHER_PHONE.with_another_transport_key();
    let add = sample.store.add_device(&master, other.new_device(), None);
    add.unwrap();
    (sample, other)
}

async fn only_push(relay: &Relay, phone: &TestPhone) {
    let pushes = relay.pushed(1).await;
    assert_eq!(pushes.len(), 1);
    assert_eq!(pushes[0].push_id, phone.phone.push_id);
    assert_eq!(pushes[0].firebase_id, phone.firebase_id.as_str());
    assert!(pushes[0].is_urgent && pushes[0].ttl_seconds > 3590);
}

async fn a_secret_is_released_after_a_wake(kind: Kind) {
    let world = World::new(kind).await;
    let ticket = world.ask(read_one()).await;
    let mut status = ticket.status();
    only_push(&world.relay, &PHONE).await;
    reaches(&mut status, Status::Sent).await;

    let mut session = world.way.connect(&PHONE).await.unwrap();
    let shows = session.fetch().await;
    reaches(&mut status, Status::Reached).await;
    let answer = shows.approve(&PHONE);
    assert_eq!(session.answer(answer).await, Outcome::Approved);
    let Ended::Approved(Approval::Release(master)) = ticket.ended().await else {
        panic!("no master key");
    };
    let item = &world
        .store
        .search(&[("service".into(), "one".into())].into());
    let item = &item.as_ref().unwrap()[0].id;
    let secret = world.store.read_secret(&master, item).unwrap();
    assert_eq!(&secret[..], b"secret value one");

    if let Kind::StandIn = kind {
        // The relay has to know which attempts came to something, or it gives them up under a flood.
        for _ in 0..100 {
            if world.relay.established.load(Ordering::Relaxed) == 1 {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(world.relay.established.load(Ordering::Relaxed), 1);
    }

    // Once nothing is pending any more, the host can no longer be reached.
    assert!(session.next().await.is_none());
}

async fn sudo_is_approved_on_a_later_connection(kind: Kind) {
    let world = World::new(kind).await;
    let ticket = world.ask(sudo()).await;
    let mut session = world.way.connect(&PHONE).await.unwrap();
    let first = session.fetch().await;
    session.leave().await;
    // The fingerprint may be given while the phone is not connected.
    let answer = first.approve(&PHONE);
    let mut session = world.way.connect(&PHONE).await.unwrap();
    let again = session.fetch().await;
    assert_eq!((&again.fixed, again.hash), (&first.fixed, first.hash));
    assert!(again.remaining_ms < first.remaining_ms);
    assert_eq!(session.answer(answer).await, Outcome::Approved);
    let ended = ticket.ended().await;
    assert!(matches!(ended, Ended::Approved(Approval::Decision)));
}

async fn a_denial_ends_the_request(kind: Kind) {
    let world = World::new(kind).await;
    let ticket = world.ask(sudo()).await;
    let mut session = world.way.connect(&PHONE).await.unwrap();
    let shows = session.fetch().await;
    assert_eq!(session.answer(shows.deny()).await, Outcome::Denied);
    assert!(matches!(ticket.ended().await, Ended::Denied));
    // Nothing but the limits on requests refuses the next one (6.7).
    assert!(world.requests.ask(sudo()).await.is_ok());
}

/// Both are of the same user.
async fn a_denial_ends_only_its_own_request(kind: Kind) {
    let world = World::new(kind).await;
    let (denied, other) = (world.ask(sudo()).await, world.ask(sudo()).await);
    let mut session = world.way.connect(&PHONE).await.unwrap();
    let list = session.list().await;
    assert_eq!(session.answer(list[0].deny()).await, Outcome::Denied);
    assert!(matches!(denied.ended().await, Ended::Denied));
    assert_eq!(world.requests.list().await.unwrap().len(), 1);
    let answer = list[1].approve(&PHONE);
    assert_eq!(session.answer(answer).await, Outcome::Approved);
    let ended = other.ended().await;
    assert!(matches!(ended, Ended::Approved(Approval::Decision)));
}

async fn a_request_expires(kind: Kind) {
    let settings = Settings {
        lifetime: Duration::from_secs(3),
        ..settings()
    };
    let world = World::with(kind, Sample::new().store, settings, None).await;
    let ticket = world.ask(sudo()).await;
    let mut session = world.way.connect(&PHONE).await.unwrap();
    let shows = session.fetch().await;
    assert!(shows.remaining_ms <= 3000);
    assert_eq!(session.settled().await.outcome(), Outcome::Expired);
    assert!(matches!(ticket.ended().await, Ended::Expired));
    session.say(shows.approve(&PHONE)).await;
    assert!(session.next().await.is_none());
}

async fn a_cancelled_request_leaves_the_phone(kind: Kind) {
    let world = World::new(kind).await;
    let ticket = world.ask(sudo()).await;
    let mut session = world.way.connect(&PHONE).await.unwrap();
    session.fetch().await;
    reaches(&mut ticket.status(), Status::Reached).await;
    session.leave().await;
    sleep(Duration::from_millis(300)).await;
    let before = world.relay.pushes.lock().unwrap().len();
    drop(ticket);
    // It is woken without haste, and finds nothing.
    let pushes = world.relay.pushed(before + 1).await;
    assert!(!pushes[before].is_urgent);
    let mut session = world.way.connect(&PHONE).await.unwrap();
    assert!(session.list().await.is_empty());
}

/// The phone may have come for a quiet push, which must not alert anybody.
async fn a_request_that_the_phone_says_nothing_about_gets_its_push(kind: Kind) {
    let mut settings = settings();
    settings.times.push = Duration::from_secs(2);
    let world = World::with(kind, Sample::new().store, settings, None).await;
    let ticket = world.ask(sudo()).await;
    let mut session = world.way.connect(&PHONE).await.unwrap();
    assert_eq!(session.list().await.len(), 1);
    // The push is due in the middle of this, and waits.
    sleep(Duration::from_secs(3)).await;
    assert!(world.relay.pushes.lock().unwrap().is_empty());
    session.leave().await;
    only_push(&world.relay, &PHONE).await;
    reaches(&mut ticket.status(), Status::Sent).await;
}

/// The connection does not end, it only falls silent, as when a phone loses its network.
async fn a_phone_that_vanished_is_woken_soon_and_once(kind: Kind) {
    let world = World::new(kind).await;
    let first = world.ask(sudo()).await;
    let mut lost = world.way.connect(&PHONE).await.unwrap();
    lost.fetch().await;
    reaches(&mut first.status(), Status::Reached).await;
    // A push may just have been on its way.
    sleep(Duration::from_millis(500)).await;
    let before = world.relay.pushes.lock().unwrap().len();
    world.relay.lose_phones();
    let start = Instant::now();
    let second = world.ask(sudo()).await;
    let pushes = world.relay.pushed(before + 1).await;
    let took = start.elapsed();
    assert!(took < Duration::from_secs(12), "{took:?}");
    assert!(pushes[before].is_urgent);

    // The phone comes back, and loses its network again and again. Nothing wakes it a second time.
    for _ in 0..2 {
        let mut session = world.way.connect(&PHONE).await.unwrap();
        assert_eq!(session.list().await.len(), 2);
        world.relay.lose_phones();
        sleep(Duration::from_secs(11)).await;
    }
    assert_eq!(world.relay.pushes.lock().unwrap().len(), before + 1);
    let mut session = world.way.connect(&PHONE).await.unwrap();
    for shows in session.list().await {
        assert_eq!(session.answer(shows.deny()).await, Outcome::Denied);
    }
    assert!(matches!(first.ended().await, Ended::Denied));
    assert!(matches!(second.ended().await, Ended::Denied));
}

async fn a_stranger_reaches_nobody(kind: Kind) {
    let world = World::new(kind).await;
    let ticket = world.ask(sudo()).await;
    // Without a token that the host knows, the relay is the end.
    let mut stranger = OTHER_PHONE.with_another_transport_key();
    let end = world.way.connect(&stranger).await;
    assert!(matches!(end, Err(NoWay::Relay(_))));
    // With a stolen token, TLS is.
    stranger.phone.relay_token = PHONE.phone.relay_token;
    let end = world.way.connect(&stranger).await;
    assert!(!matches!(end, Err(NoWay::Relay(_))));
    if let Ok(mut session) = end {
        assert!(session.next().await.is_none());
    }
    // The real phone does not notice any of it.
    let mut session = world.way.connect(&PHONE).await.unwrap();
    let shows = session.fetch().await;
    let answer = shows.approve(&PHONE);
    assert_eq!(session.answer(answer).await, Outcome::Approved);
    assert!(matches!(ticket.ended().await, Ended::Approved(_)));
}

async fn an_answer_cannot_be_replayed_or_moved(kind: Kind) {
    let world = World::new(kind).await;
    let tickets = [world.ask(sudo()).await, world.ask(sudo()).await];
    let mut session = world.way.connect(&PHONE).await.unwrap();
    let list = session.list().await;
    let answer = list[0].approve(&PHONE);
    let mut moved = answer.clone();
    moved.request_hash = list[1].hash.as_bytes().to_vec();
    session.say(moved).await;
    // The first that is settled is the one whose answer it was.
    assert_eq!(session.answer(answer.clone()).await, Outcome::Approved);
    session.say(answer.clone()).await;
    session.leave().await;

    let mut session = world.way.connect(&PHONE).await.unwrap();
    session.fetch().await;
    session.say(answer).await;
    assert_eq!(session.answer(list[1].deny()).await, Outcome::Denied);
    let [first, second] = tickets;
    assert!(matches!(first.ended().await, Ended::Approved(_)));
    assert!(matches!(second.ended().await, Ended::Denied));
}

async fn of_two_phones_the_first_answer_counts(kind: Kind) {
    let (sample, other) = two_phones();
    let world = World::with(kind, sample.store, settings(), None).await;
    let ticket = world.ask(read_one()).await;
    let connect = tokio::join!(world.way.connect(&PHONE), world.way.connect(&other));
    let (mut first, mut second) = (connect.0.unwrap(), connect.1.unwrap());
    let shown = tokio::join!(first.fetch(), second.fetch());
    let answers = (shown.0.approve(&PHONE), shown.1.approve(&other));
    let (first_settled, second_settled) = tokio::join!(
        async {
            first.say(answers.0).await;
            first.settled().await
        },
        async {
            second.say(answers.1).await;
            second.settled().await
        },
    );
    assert_eq!(
        (first_settled.outcome(), second_settled.outcome()),
        (Outcome::Approved, Outcome::Approved)
    );
    assert_eq!(first_settled.answered_by, second_settled.answered_by);
    assert_ne!(
        first_settled.by_another_device,
        second_settled.by_another_device
    );
    let expected_winner = match first_settled.by_another_device {
        false => &PHONE.phone.name,
        true => &other.phone.name,
    };
    assert_eq!(first_settled.answered_by, *expected_winner);
    let ended = ticket.ended().await;
    assert!(matches!(ended, Ended::Approved(Approval::Release(_))));
    // Nothing else comes, but the end of both connections.
    assert!(first.next().await.is_none() && second.next().await.is_none());
}

async fn a_request_outlives_the_relay(kind: Kind) {
    let mut world = World::new(kind).await;
    let ticket = world.ask(read_one()).await;
    let mut session = world.way.connect(&PHONE).await.unwrap();
    let first = session.fetch().await;
    world.relay.restart().await;
    assert!(session.next().await.is_none());

    // The host comes back by itself. The phone may have to try more than once, as a real one does.
    let mut session = loop {
        match world.way.connect(&PHONE).await {
            Ok(session) => break session,
            Err(NoWay::Relay(_)) => sleep(Duration::from_millis(500)).await,
            Err(other) => panic!("{other:?}"),
        }
    };
    let again = session.fetch().await;
    assert_eq!(again.fixed, first.fixed);
    let answer = first.approve(&PHONE);
    assert_eq!(session.answer(answer).await, Outcome::Approved);
    assert!(matches!(ticket.ended().await, Ended::Approved(_)));
}

async fn a_phone_that_vanishes_while_it_answers_can_answer_again(kind: Kind) {
    let world = World::new(kind).await;
    let ticket = world.ask(sudo()).await;
    let mut session = world.way.connect(&PHONE).await.unwrap();
    let first = session.fetch().await;
    let answer = first.approve(&PHONE);
    // Half of a WebSocket frame, and then every connection breaks.
    let mut stream = session.socket.into_inner();
    let header = [0x82, 0x80 | 126, 4, 0, 0, 0, 0, 0];
    let half = [&header[..], &[7; 500]].concat();
    stream.get_mut().write_all(&half).await.unwrap();
    stream.get_mut().flush().await.unwrap();
    world.relay.cut();

    let mut session = loop {
        match world.way.connect(&PHONE).await {
            Ok(session) => break session,
            Err(NoWay::Relay(_)) => sleep(Duration::from_millis(500)).await,
            Err(other) => panic!("{other:?}"),
        }
    };
    // The fingerprint that was given is still good.
    assert_eq!(session.fetch().await.fixed, first.fixed);
    assert_eq!(session.answer(answer).await, Outcome::Approved);
    assert!(matches!(ticket.ended().await, Ended::Approved(_)));
}

async fn nobody_is_reached(kind: Kind) {
    let mut settings = settings();
    settings.times.not_reached = Duration::from_secs(2);
    let world = World::with(kind, Sample::new().store, settings, None).await;
    let ticket = world.ask(sudo()).await;
    let mut status = ticket.status();
    reaches(&mut status, Status::Sent).await;
    reaches(&mut status, Status::NotReached).await;
    // There is only one push, and Google keeps it.
    sleep(Duration::from_secs(5)).await;
    assert_eq!(world.relay.pushed(1).await.len(), 1);
    // It still can be.
    let mut session = world.way.connect(&PHONE).await.unwrap();
    session.fetch().await;
    reaches(&mut status, Status::Reached).await;
}

async fn a_push_waits_until_the_relay_is_back(kind: Kind) {
    let mut world = World::new(kind).await;
    world.relay.stop();
    let ticket = world.ask(sudo()).await;
    sleep(Duration::from_secs(3)).await;
    world.relay.restart().await;
    reaches(&mut ticket.status(), Status::Sent).await;
    sleep(Duration::from_secs(2)).await;
    assert_eq!(world.relay.pushed(1).await.len(), 1);
}

async fn the_day_of_the_relay_is_used_up(kind: Kind) {
    let world = World::with(kind, Sample::new().store, settings(), Some(1)).await;
    let first = world.ask(sudo()).await;
    reaches(&mut first.status(), Status::Sent).await;
    drop(first);
    let ticket = world.ask(sudo()).await;
    let mut status = ticket.status();
    reaches(&mut status, Status::PushLimit).await;
    // The later wakes stay away.
    sleep(Duration::from_secs(4)).await;
    if let Kind::StandIn = kind {
        assert_eq!(world.relay.refused_wakes.load(Ordering::Relaxed), 1);
    }
    // The host is still there for a phone whose app is opened.
    let mut session = loop {
        match world.way.connect(&PHONE).await {
            Ok(session) => break session,
            Err(NoWay::Relay(_)) => sleep(Duration::from_millis(500)).await,
            Err(other) => panic!("{other:?}"),
        }
    };
    let answer = session.fetch().await.approve(&PHONE);
    assert_eq!(session.answer(answer).await, Outcome::Approved);
    assert_eq!(world.relay.pushes.lock().unwrap().len(), 1);
}

/// Most phones fetch a request, say so and leave at once.
async fn the_last_thing_that_a_phone_says_arrives(kind: Kind) {
    let settings = Settings {
        requests_per_minute: 100,
        ..settings()
    };
    let world = World::with(kind, Sample::new().store, settings, None).await;
    for _ in 0..10 {
        let ticket = world.ask(sudo()).await;
        let mut session = world.way.connect(&PHONE).await.unwrap();
        session.fetch().await;
        session.leave().await;
        reaches(&mut ticket.status(), Status::Reached).await;
    }
}

async fn a_stopping_core_says_goodbye(kind: Kind) {
    let mut world = World::new(kind).await;
    let mut tickets = Vec::new();
    for _ in 0..5 {
        tickets.push(world.ask(sudo()).await);
    }
    let mut session = world.way.connect(&PHONE).await.unwrap();
    assert_eq!(session.list().await.len(), 5);
    world.requests.stop().await;
    for ticket in tickets {
        assert_eq!(session.settled().await.outcome(), Outcome::Cancelled);
        assert!(matches!(ticket.ended().await, Ended::Cancelled));
    }
    assert!(session.next().await.is_none());
    // The work is done once the phone is gone, and nobody can ask any more.
    let end = timeout(Duration::from_secs(5), &mut world.worker).await;
    end.expect("it went on").unwrap().unwrap();
    assert!(world.requests.ask(sudo()).await.is_err());
}
