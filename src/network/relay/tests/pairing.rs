//! Pairing from the user's terminal to the phone: the command, the core, the network process, the relay
//! and a simulated phone.

use std::{future::Future, time::Duration};

use alohomora_protocol::{approval_request::Action, host_message::Body, Outcome, PairTrial};
use tokio::time::{sleep, timeout};

use super::{
    phone::{NoWay, Session},
    settings, with_each_relay, Kind, World,
};
use crate::{
    root_core::{
        pairing::{
            tests::phone::{NewPhone, Sent},
            WINDOW,
        },
        requests::{
            tests::questions::{read_one, sudo},
            Approval, Ended,
        },
        store::Device,
        tests::support::*,
    },
    tool::{tests::User, ToolError},
};

async fn within_time(scenario: impl Future<Output = ()>) {
    timeout(Duration::from_secs(180), scenario)
        .await
        .expect("it took too long");
}

with_each_relay!(
    setting_up_pairs_the_first_phone,
    a_phone_approves_another_one,
    the_passphrase_approves_when_no_phone_is_at_hand,
    a_wrong_code_ends_it_wherever_it_is_typed,
    a_second_device_in_the_window_is_refused,
    a_connection_that_drops_ends_it_at_every_step,
    a_command_that_ends_closes_the_window,
    an_interrupted_command_says_what_was_paired,
    what_a_phone_does_leaves_the_passphrase_alone,
    a_passphrase_that_cannot_be_read_is_never_lost,
    a_core_that_restarts_ends_it,
    a_phone_that_does_not_hear_the_end_finds_out,
    a_phone_replaces_another_one,
    a_key_may_take_half_a_minute,
    it_ends_after_its_time,
    the_passphrase_approves_a_request,
    the_passphrase_can_be_replaced,
    a_phone_can_be_removed,
);

/// A phone that has scanned the code, connected and proved it.
struct Joined<'a> {
    new: NewPhone<'a>,
    session: Session<'a>,
    sent: Sent,
    code: String,
}

impl World {
    fn runs(&self, words: &[&str]) -> User {
        User::runs(words, &self.commands)
    }

    /// The host may still be on its way to the relay, for which a phone waits.
    async fn connects<'a>(&self, new: &NewPhone<'a>) -> Session<'a> {
        loop {
            let token = new.pair_token();
            match self.way.connect_to_pair(new.phone, &token).await {
                Ok(session) => return session,
                Err(NoWay::Relay(_)) => sleep(Duration::from_millis(200)).await,
                Err(other) => panic!("{other:?}"),
            }
        }
    }

    async fn joins<'a>(&self, phone: &'a TestPhone, link: &str) -> Joined<'a> {
        let new = NewPhone::new(phone, &self.maker, link);
        let mut session = self.connects(&new).await;
        let Some(Body::PairCommit(commit)) = session.next().await else {
            panic!("no commitment");
        };
        let sent = new.request(&commit);
        session.say(sent.request.clone()).await;
        let Some(Body::PairReveal(reveal)) = session.next().await else {
            panic!("no reveal");
        };
        let code = new.code(&sent, &reveal).unwrap();
        Joined {
            new,
            session,
            sent,
            code,
        }
    }

    /// The names of the phones that are paired.
    fn phones(&self) -> Vec<String> {
        let devices = self.store.devices().unwrap().into_iter();
        let phones = devices.filter(|(_, device)| matches!(device, Device::Phone { .. }));
        phones.map(|(_, phone)| phone.name().to_owned()).collect()
    }
}

impl Joined<'_> {
    async fn trial(&mut self) -> PairTrial {
        match self.session.next().await {
            Some(Body::PairTrial(trial)) => trial,
            other => panic!("{other:?}"),
        }
    }

    /// The fingerprint. Then the phone is paired, and the connection goes on as that of a paired one.
    async fn confirms(&mut self, world: &World) {
        let trial = self.trial().await;
        self.session
            .say(self.new.confirm(&world.way.host, &trial))
            .await;
        assert!(matches!(
            self.session.next().await,
            Some(Body::PairComplete(_))
        ));
        assert!(self.session.list().await.is_empty());
    }
}

/// `PHONE`, on which the user types a code. As the app, it says no if that is not the right one.
async fn approve_on(world: &World, code: &str) -> Outcome {
    let mut session = world.way.connect(&PHONE).await.unwrap();
    let shows = session.fetch().await;
    let Some(Action::PairDevice(asked)) = &shows.request.action else {
        panic!("{:?}", shows.request.action);
    };
    let answer = if asked.code == code {
        shows.approve(&PHONE)
    } else {
        shows.deny(false)
    };
    session.answer(answer).await
}

fn new_phone(name: &str) -> TestPhone {
    let mut phone = OTHER_PHONE.with_another_transport_key();
    phone.phone.name = name.to_owned();
    phone.phone.model = "Example 12".to_owned();
    phone
}

fn wrong(code: &str) -> String {
    let number: u32 = code.parse().unwrap();
    format!("{:06}", (number + 1) % 1_000_000)
}

/// What a user sees, for the pull request: `cargo test … -- --nocapture`.
fn print_screen(title: &str, screen: &str) {
    let screen = screen.replace('\r', "");
    let lines = screen.lines().filter(|line| !line.contains("\x1b[38;5;16"));
    let lines: Vec<_> = lines.collect();
    println!("==== {title}\n{}\n====", lines.join("\n"));
}

fn fails(end: Result<String, ToolError>, text: &str) {
    let error = end.expect_err("it succeeded").to_string();
    assert!(error.contains(text), "{error}");
    assert!(error.contains("Nothing was paired"), "{error}");
}

/// Paired phones can be used at once.
async fn can_approve(world: &World, phone: &TestPhone) {
    let ticket = world.ask(sudo()).await;
    // The token that the host gave it, and not one that the test made up.
    let Device::Phone { phone: stored, .. } = world.store.device(&phone.id()).unwrap() else {
        panic!("not a phone");
    };
    let mut session = world
        .way
        .connect_with(phone, &stored.relay_token)
        .await
        .unwrap();
    let answer = session.fetch().await.approve(phone);
    assert_eq!(session.answer(answer).await, Outcome::Approved);
    assert!(matches!(ticket.ended().await, Ended::Approved(_)));
}

async fn setting_up_pairs_the_first_phone(kind: Kind) {
    let store = create(&Default::default()).unwrap();
    let world = World::with(kind, store, settings(), None).await;
    let (_, end) = world.runs(&["pair"]).ends().await;
    fails(end, "alohomora setup");
    assert!(world.store.devices().unwrap().is_empty());

    let phone = new_phone("Pixel");
    let mut user = world.runs(&["setup", "--name", "laptop"]);
    let words = user.makes_passphrase().await;
    let link = user.scans().await;
    // There is a passphrase before there is a phone.
    assert_eq!(
        (world.store.devices().unwrap().len(), world.phones().len()),
        (1, 0)
    );
    let mut joined = world.joins(&phone, &link).await;
    user.sees("Type the code that your phone shows:").await;
    user.types(&joined.code).await;
    joined.confirms(&world).await;
    let (screen, end) = user.ends().await;
    end.unwrap();
    print_screen("setup", &screen);
    assert_eq!(world.phones(), ["Pixel"]);
    // The words were only on the other screen, and not where they were typed.
    let (before, rest) = screen.split_once("\x1b[?1049h").unwrap();
    let (_, after) = rest.split_once("\x1b[?1049l").unwrap();
    assert!(!before.contains(&words) && !after.contains(&words));

    can_approve(&world, &phone).await;
    let (_, end) = world.runs(&["setup"]).ends().await;
    assert!(end.unwrap_err().to_string().contains("set up already"));
    let (_, end) = world.runs(&["devices"]).ends().await;
    let list = end.unwrap();
    print_screen("devices", &list);
    assert!(list.contains("Pixel (Example 12)") && list.contains("StrongBox"));
}

async fn a_phone_approves_another_one(kind: Kind) {
    let world = World::new(kind).await;
    let phone = new_phone("Tablet");
    let mut user = world.runs(&["pair"]);
    let link = user.scans().await;
    let mut joined = world.joins(&phone, &link).await;
    user.sees("Now approve it on a phone that is paired already (Phone)")
        .await;
    // The phone is asked with a push message, as for any request.
    assert_eq!(world.relay.pushed(1).await[0].push_id, PHONE.phone.push_id);
    assert_eq!(approve_on(&world, &joined.code).await, Outcome::Approved);
    joined.confirms(&world).await;
    let (screen, end) = user.ends().await;
    end.unwrap();
    print_screen("second phone", &screen);
    for line in [
        "Connected: Tablet (Example 12)",
        "  Keys in a security chip (StrongBox), checked. Security update of 2026-11.",
        "Approved by: Phone",
    ] {
        assert!(screen.contains(&format!("{line}\r\n")), "no {line:?}");
    }
    // It is not typed in the terminal as well.
    assert!(!screen.contains("Type the code"));
    assert_eq!(world.phones().len(), 2);
    can_approve(&world, &phone).await;
}

async fn the_passphrase_approves_when_no_phone_is_at_hand(kind: Kind) {
    let world = World::new(kind).await;
    let phone = new_phone("Tablet");
    let mut user = world.runs(&["pair"]);
    let link = user.scans().await;
    let mut joined = world.joins(&phone, &link).await;
    user.sees("Press Enter to use your emergency passphrase.")
        .await;
    user.types("").await;
    user.sees("Type the code that the new phone shows:").await;
    // This is no code at all, and does no harm.
    user.types("12 34").await;
    user.sees("6 digits").await;
    user.types(&joined.code).await;
    user.sees("(it stays hidden):").await;
    user.types("not my passphrase").await;
    user.sees("That is not your emergency passphrase.").await;
    user.sees("(it stays hidden):").await;
    user.types(PASSPHRASE).await;
    joined.confirms(&world).await;
    let (screen, end) = user.ends().await;
    end.unwrap();
    print_screen("passphrase", &screen);
    assert!(!screen.contains(PASSPHRASE));
    assert_eq!(world.phones().len(), 2);
    // The other phone finds nothing left to approve.
    let mut session = world.way.connect(&PHONE).await.unwrap();
    assert!(session.list().await.is_empty());
}

async fn a_wrong_code_ends_it_wherever_it_is_typed(kind: Kind) {
    let world = World::new(kind).await;
    let phone = new_phone("Tablet");

    let mut user = world.runs(&["pair"]);
    let link = user.scans().await;
    let mut joined = world.joins(&phone, &link).await;
    user.sees("Now approve it").await;
    let outcome = approve_on(&world, &wrong(&joined.code)).await;
    assert_eq!(outcome, Outcome::Denied);
    fails(user.ends().await.1, "a wrong code was typed there");
    assert!(joined.session.next().await.is_none());

    // With the right passphrase.
    let mut user = world.runs(&["pair"]);
    let link = user.scans().await;
    let mut joined = world.joins(&phone, &link).await;
    user.sees("Press Enter").await;
    user.types("").await;
    user.sees("shows:").await;
    user.types(&wrong(&joined.code)).await;
    user.sees("(it stays hidden):").await;
    user.types(PASSPHRASE).await;
    fails(user.ends().await.1, "not the code");
    assert!(joined.session.next().await.is_none());
    assert_eq!(world.phones(), ["Phone"]);
}

async fn a_second_device_in_the_window_is_refused(kind: Kind) {
    let world = World::new(kind).await;
    let (phone, thief) = (new_phone("Tablet"), new_phone("Thief"));
    let mut user = world.runs(&["pair"]);
    let link = user.scans().await;
    let mut joined = world.joins(&phone, &link).await;
    // It has seen the QR code as well, but came later.
    let other = NewPhone::new(&thief, &world.maker, &link);
    let mut session = world.connects(&other).await;
    assert!(session.next().await.is_none());
    // Nor can there be another window.
    let (_, end) = world.runs(&["pair"]).ends().await;
    fails(end, "Another pairing is in progress");

    user.sees("Now approve it").await;
    assert_eq!(approve_on(&world, &joined.code).await, Outcome::Approved);
    joined.confirms(&world).await;
    user.ends().await.1.unwrap();
    assert_eq!(world.phones().len(), 2);
    // It is closed afterwards.
    let token = other.pair_token();
    let late = timeout(
        Duration::from_secs(15),
        world.way.connect_to_pair(&thief, &token),
    );
    if let Ok(Ok(mut session)) = late.await {
        assert!(session.next().await.is_none());
    }
    assert_eq!(world.phones().len(), 2);
}

async fn a_connection_that_drops_ends_it_at_every_step(kind: Kind) {
    let world = World::new(kind).await;
    let phone = new_phone("Tablet");
    for step in 0..3 {
        let mut user = world.runs(&["pair"]);
        let link = user.scans().await;
        if step == 0 {
            // Before the phone has shown its proof nothing is lost, and it can connect again.
            let new = NewPhone::new(&phone, &world.maker, &link);
            let mut session = world.connects(&new).await;
            assert!(matches!(session.next().await, Some(Body::PairCommit(_))));
            session.leave().await;
        }
        let mut joined = world.joins(&phone, &link).await;
        user.sees("Now approve it").await;
        if step == 2 {
            assert_eq!(approve_on(&world, &joined.code).await, Outcome::Approved);
            joined.trial().await;
        }
        joined.session.leave().await;
        fails(user.ends().await.1, "connection to the phone was lost");
        // Its proof is worth nothing any more, although it is the right one.
        let token = joined.new.pair_token();
        let again = world.way.connect_to_pair(&phone, &token);
        if let Ok(Ok(mut session)) = timeout(Duration::from_secs(2), again).await {
            session.say(joined.sent.request).await;
            assert!(session.next().await.is_none());
        }
        assert_eq!(world.phones(), ["Phone"]);
    }
}

async fn a_command_that_ends_closes_the_window(kind: Kind) {
    let world = World::new(kind).await;
    let phone = new_phone("Tablet");
    for is_approved in [false, true] {
        let mut user = world.runs(&["pair"]);
        let link = user.scans().await;
        let mut joined = world.joins(&phone, &link).await;
        user.sees("Now approve it").await;
        if is_approved {
            assert_eq!(approve_on(&world, &joined.code).await, Outcome::Approved);
            joined.trial().await;
        }
        user.dies();
        assert!(joined.session.next().await.is_none());
        assert_eq!(world.phones(), ["Phone"]);
    }
    let mut session = world.way.connect(&PHONE).await.unwrap();
    assert!(session.list().await.is_empty());
}

async fn an_interrupted_command_says_what_was_paired(kind: Kind) {
    let store = create(&Default::default()).unwrap();
    let world = World::with(kind, store, settings(), None).await;
    let mut user = world.runs(&["setup"]);
    user.sees("Press Enter to see it.").await;
    assert!(user.interrupts().await.contains("Nothing was set up"));
    let mut user = world.runs(&["setup"]);
    user.makes_passphrase().await;
    user.scans().await;
    // From here on it is another command.
    let text = user.interrupts().await;
    assert!(text.contains("Nothing was paired"), "{text}");
    assert!(text.contains("alohomora pair"), "{text}");

    let world = World::new(kind).await;
    let phone = new_phone("Tablet");
    let mut user = world.runs(&["pair"]);
    let link = user.scans().await;
    let mut joined = world.joins(&phone, &link).await;
    user.sees("Now approve it").await;
    let text = user.interrupts().await;
    assert!(text.contains("Nothing was paired"), "{text}");
    assert!(joined.session.next().await.is_none());
    assert_eq!(world.phones(), ["Phone"]);

    // In the very moment in which the phone confirms, it is one or the other, and what it says holds.
    let mut user = world.runs(&["pair"]);
    let link = user.scans().await;
    let mut joined = world.joins(&phone, &link).await;
    user.sees("Now approve it").await;
    assert_eq!(approve_on(&world, &joined.code).await, Outcome::Approved);
    let trial = joined.trial().await;
    let answer = joined.new.confirm(&world.way.host, &trial);
    joined.session.say(answer).await;
    let says_paired = match user.is_interrupted().await {
        Ok(_) => true,
        Err(ToolError::Interrupted(text)) => text.contains("paired already"),
        Err(error) => panic!("{error}"),
    };
    assert_eq!(world.phones().len(), if says_paired { 2 } else { 1 });
}

/// The phone fetches the request while the user is typing.
async fn what_a_phone_does_leaves_the_passphrase_alone(kind: Kind) {
    let world = World::new(kind).await;
    let phone = new_phone("Tablet");
    let mut user = world.runs(&["pair"]);
    let link = user.scans().await;
    let mut joined = world.joins(&phone, &link).await;
    user.sees("Press Enter to use your emergency passphrase.")
        .await;
    user.types("").await;
    user.sees("shows:").await;
    user.types(&joined.code).await;
    user.sees("(it stays hidden):").await;
    let (first, rest) = PASSPHRASE.split_at(5);
    user.presses(first);
    let mut session = world.way.connect(&PHONE).await.unwrap();
    session.fetch().await;
    sleep(Duration::from_millis(500)).await;
    user.types(rest).await;
    joined.confirms(&world).await;
    let (screen, end) = user.ends().await;
    end.unwrap();
    assert!(!screen.contains("Try again"), "{screen}");
    assert!(!screen.contains(PASSPHRASE), "{screen}");
}

/// Whether its record is damaged, or intact and the disk does not give it.
async fn a_passphrase_that_cannot_be_read_is_never_lost(kind: Kind) {
    for is_damaged in [true, false] {
        let Sample {
            store,
            disk,
            emergency,
            ..
        } = Sample::new();
        let path = device_path(&emergency);
        let world = World::with(kind, store, settings(), None).await;
        if is_damaged {
            disk.put(&path, "damaged");
        } else {
            disk.fail_reads(Some(&path), 0, usize::MAX);
        }
        let contents = disk.contents(&path);
        let id = emergency.to_string();
        for command in [
            &["devices"][..],
            &["pair"],
            &["setup"],
            &["passphrase"],
            &["revoke", &id],
            &["revoke", "Phone"],
        ] {
            let (_, end) = world.runs(command).ends().await;
            let text = end.unwrap_or_else(|error| error.to_string());
            assert!(text.contains("cannot be read"), "{command:?}: {text}");
            // The way out, and not one that is refused.
            assert!(text.contains("from a backup"), "{command:?}: {text}");
            assert!(!text.contains("alohomora setup"), "{command:?}: {text}");
            assert_eq!(disk.contents(&path), contents, "{command:?}");
        }
        assert_eq!(world.phones(), ["Phone"]);
        // Trying again helps if it was only the disk.
        if !is_damaged {
            disk.fail_reads(None, 0, 0);
            let (_, end) = world.runs(&["devices"]).ends().await;
            assert!(end.unwrap().contains("Emergency passphrase: set"));
        }
    }
}

async fn a_core_that_restarts_ends_it(kind: Kind) {
    let mut world = World::new(kind).await;
    let phone = new_phone("Tablet");
    let mut user = world.runs(&["pair"]);
    let link = user.scans().await;
    let mut joined = world.joins(&phone, &link).await;
    user.sees("Now approve it").await;
    world.host.abort_all();
    let error = user.ends().await.1.unwrap_err().to_string();
    assert!(error.contains("stopped or restarted"), "{error}");
    assert!(joined.session.next().await.is_none());
    assert_eq!(world.phones(), ["Phone"]);
}

async fn a_phone_that_does_not_hear_the_end_finds_out(kind: Kind) {
    let world = World::new(kind).await;
    let phone = new_phone("Tablet");
    let mut user = world.runs(&["pair"]);
    let link = user.scans().await;
    let mut joined = world.joins(&phone, &link).await;
    user.sees("Now approve it").await;
    assert_eq!(approve_on(&world, &joined.code).await, Outcome::Approved);
    let trial = joined.trial().await;
    let answer = joined.new.confirm(&world.way.host, &trial);
    joined.session.say(answer).await;
    // It vanishes without having read what follows.
    joined.session.leave().await;
    user.ends().await.1.unwrap();
    // The host may still be telling the relay about it, so a phone does not give up at once.
    let mut session = loop {
        match world.way.connect_with(&phone, &trial.relay_token).await {
            Ok(session) => break session,
            Err(NoWay::Relay(_)) => sleep(Duration::from_millis(200)).await,
            Err(other) => panic!("{other:?}"),
        }
    };
    assert!(session.list().await.is_empty());
}

async fn a_phone_replaces_another_one(kind: Kind) {
    let world = World::new(kind).await;
    let phone = new_phone("Phone");
    // The host can be reached for a while after a request, so the old phone is still connected.
    drop(world.ask(sudo()).await);
    let mut old = world.way.connect(&PHONE).await.unwrap();
    old.list().await;
    let mut user = world.runs(&["pair", "--replaces", "Phone"]);
    let link = user.scans().await;
    let mut joined = world.joins(&phone, &link).await;
    // The only other phone is the one that goes, so it cannot approve.
    user.sees("Type the code that your phone shows:").await;
    user.types(&joined.code).await;
    user.sees("(it stays hidden):").await;
    user.types(PASSPHRASE).await;
    joined.confirms(&world).await;
    user.ends().await.1.unwrap();
    assert!(old.next().await.is_none());
    assert_eq!(world.phones(), ["Phone"]);
    assert!(world.store.device(&PHONE.id()).is_err());
    can_approve(&world, &phone).await;
}

/// No part of the way gives up on a phone that takes its time.
async fn a_key_may_take_half_a_minute(kind: Kind) {
    let world = World::new(kind).await;
    let phone = new_phone("Tablet");
    let mut user = world.runs(&["pair"]);
    let link = user.scans().await;
    sleep(Duration::from_secs(31)).await;
    let new = NewPhone::new(&phone, &world.maker, &link);
    let mut session = world.connects(&new).await;
    let Some(Body::PairCommit(commit)) = session.next().await else {
        panic!("no commitment");
    };
    // An app could also connect first and make the key then. `next` answers the host's pings.
    assert!(timeout(Duration::from_secs(31), session.next())
        .await
        .is_err());
    session.say(new.request(&commit).request).await;
    assert!(matches!(session.next().await, Some(Body::PairReveal(_))));
    user.sees("Now approve it").await;
    user.dies();
}

async fn it_ends_after_its_time(kind: Kind) {
    let window = Duration::from_secs(4);
    let store = Sample::new().store;
    let world = World::with_window(kind, store, settings(), None, window).await;
    let phone = new_phone("Tablet");
    // Nobody comes.
    let mut user = world.runs(&["pair"]);
    user.scans().await;
    fails(user.ends().await.1, "longer than 5 minutes");
    // The phone comes, and nobody approves.
    let mut user = world.runs(&["pair"]);
    let link = user.scans().await;
    let mut joined = world.joins(&phone, &link).await;
    fails(user.ends().await.1, "longer than 5 minutes");
    assert!(joined.session.next().await.is_none());
    assert_eq!(world.phones(), ["Phone"]);
    assert_eq!(WINDOW, Duration::from_secs(300));
}

async fn the_passphrase_approves_a_request(kind: Kind) {
    let world = World::new(kind).await;
    // It may be there before the request.
    let mut user = world.runs(&["approve"]);
    user.sees("Nothing is waiting.").await;
    let secret = world.ask(read_one()).await;
    user.sees("1. Read secrets").await;
    user.sees("Type its number:").await;
    user.types("2").await;
    user.sees("no such number").await;
    user.types("1").await;
    user.sees("\"one\" in \"Default\"").await;
    user.sees("(Ctrl+C stops):").await;
    user.types("wrong").await;
    user.sees("Try again.").await;
    user.types(PASSPHRASE).await;
    let (screen, end) = user.ends().await;
    end.unwrap();
    print_screen("approve", &screen);
    let ended = secret.ended().await;
    assert!(matches!(ended, Ended::Approved(Approval::Release(_))));

    let command = world.ask(sudo()).await;
    let mut session = world.way.connect(&PHONE).await.unwrap();
    session.fetch().await;
    let mut user = world.runs(&["approve"]);
    user.sees("1. sudo true").await;
    user.types("1").await;
    user.sees("(Ctrl+C stops):").await;
    user.types(PASSPHRASE).await;
    user.ends().await.1.unwrap();
    assert!(matches!(
        command.ended().await,
        Ended::Approved(Approval::Decision)
    ));
    // The phone hears who it was.
    let settled = session.settled().await;
    assert_eq!(
        (settled.outcome(), &settled.answered_by[..]),
        (Outcome::Approved, "Emergency")
    );

    // A pairing takes a code as well, so it is not in the list.
    let phone = new_phone("Tablet");
    let mut pairing = world.runs(&["pair"]);
    let link = pairing.scans().await;
    let _joined = world.joins(&phone, &link).await;
    pairing.sees("Now approve it").await;
    let mut user = world.runs(&["approve"]);
    user.sees("Nothing is waiting.").await;
    user.dies();
    pairing.dies();
}

async fn the_passphrase_can_be_replaced(kind: Kind) {
    let world = World::new(kind).await;
    let mut user = world.runs(&["passphrase"]);
    user.sees("(it stays hidden):").await;
    user.types("wrong").await;
    user.makes_passphrase().await;
    let error = user.ends().await.1.unwrap_err().to_string();
    assert!(error.contains("still the valid one"), "{error}");

    let mut user = world.runs(&["passphrase"]);
    user.sees("(it stays hidden):").await;
    user.types(PASSPHRASE).await;
    let new = user.makes_passphrase().await;
    let (screen, end) = user.ends().await;
    end.unwrap();
    print_screen("new passphrase", &screen);

    let devices = world.store.devices().unwrap();
    let is_emergency = |device: &Device| matches!(device, Device::Emergency { .. });
    let own: Vec<_> = devices
        .iter()
        .filter(|(_, one)| is_emergency(one))
        .collect();
    let [(id, _)] = own[..] else {
        panic!("there is not exactly one");
    };
    assert!(world.store.open_emergency(id, &passphrase(&new)).is_ok());
    assert!(world
        .store
        .open_emergency(id, &passphrase(PASSPHRASE))
        .is_err());
    // It cannot be removed.
    let (_, end) = world.runs(&["revoke", &id.to_string()]).ends().await;
    assert!(end.unwrap_err().to_string().contains("only replaced"));
    // One that is not typed back right is not set.
    let mut user = world.runs(&["passphrase"]);
    user.sees("(it stays hidden):").await;
    user.types(&new).await;
    user.sees("Press Enter to see it.").await;
    user.types("").await;
    user.sees("Press Enter when").await;
    user.types("").await;
    for _ in 0..3 {
        user.sees("Type it to check it (it stays hidden):").await;
        user.types("something else").await;
    }
    let error = user.ends().await.1.unwrap_err().to_string();
    assert!(error.contains("Nothing was changed"), "{error}");
    assert!(world.store.open_emergency(id, &passphrase(&new)).is_ok());
}

async fn a_phone_can_be_removed(kind: Kind) {
    let world = World::new(kind).await;
    let ticket = world.ask(sudo()).await;
    let mut session = world.way.connect(&PHONE).await.unwrap();
    let shows = session.fetch().await;
    let (_, end) = world.runs(&["revoke", "Nobody"]).ends().await;
    assert!(end.unwrap_err().to_string().contains("No paired phone"));
    let (_, end) = world.runs(&["revoke", "Phone"]).ends().await;
    let text = end.unwrap();
    print_screen("revoke", &text);
    assert!(text.contains("Removed: Phone (Model)."));
    assert!(text.contains("No phone is paired now."));
    // It is thrown out at once, and its approval comes too late.
    session.say(shows.approve(&PHONE)).await;
    assert!(session.next().await.is_none());
    let late = timeout(Duration::from_millis(500), ticket.ended()).await;
    assert!(late.is_err());
    assert!(world.phones().is_empty());
}
