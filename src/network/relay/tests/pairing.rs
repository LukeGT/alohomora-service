//! Pairing from the user's command to the phone: the command, the core, the network process, the relay and
//! a simulated phone. No command has a terminal here, as when an agent runs it.

use std::{future::Future, time::Duration};

use alohomora_protocol::{
    approval_request::Action, host_message::Body, Outcome, PairCancel, PairTrial,
};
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
            Approval, Ended, Settings,
        },
        store::Device,
        tests::support::*,
    },
    tool::{
        tests::{runs, runs_with},
        Exit,
    },
};

async fn within_time(scenario: impl Future<Output = ()>) {
    timeout(Duration::from_secs(180), scenario)
        .await
        .expect("it took too long");
}

with_each_relay!(
    setting_up_pairs_the_first_phone,
    a_setup_that_ends_halfway_leaves_nothing,
    a_phone_approves_another_one,
    the_backup_password_pairs_a_phone_when_all_are_lost,
    a_wrong_code_ends_it_wherever_it_is_typed,
    a_phone_cancels_and_the_command_says_so,
    a_second_device_in_the_window_is_refused,
    a_phone_can_come_back_at_every_step,
    a_new_command_takes_the_place_of_the_last,
    a_core_that_restarts_ends_it,
    a_phone_that_does_not_hear_the_end_finds_out,
    a_phone_replaces_another_one,
    a_key_may_take_half_a_minute,
    it_ends_after_its_time,
    the_backup_password_approves_a_request,
    a_phone_replaces_the_backup_password,
    a_backup_password_that_cannot_be_read_is_never_lost,
    a_phone_can_be_removed,
);

/// A phone that has scanned the code, connected and proved it.
pub(super) struct Joined<'a> {
    new: NewPhone<'a>,
    pub(super) session: Session<'a>,
    sent: Sent,
    pub(super) code: String,
}

impl World {
    /// What the command prints, and it has to succeed.
    pub(super) async fn says(&self, words: &[&str]) -> String {
        let said = runs(words, &self.commands).await;
        said.unwrap_or_else(|error| panic!("{words:?}: {error}"))
            .text
    }

    pub(super) async fn fails(&self, words: &[&str], text: &str) {
        let error = runs(words, &self.commands).await;
        let error = error.expect_err("it succeeded").to_string();
        assert!(error.contains(text), "{words:?}: {error}");
    }

    /// `status` says this. It may take a moment.
    pub(super) async fn stands(&self, exit: Exit, text: &str) -> String {
        let mut last = String::new();
        for _ in 0..100 {
            let said = runs(&["status"], &self.commands).await.unwrap();
            if said.text.contains(text) {
                assert_eq!(said.exit, exit, "{}", said.text);
                return said.text;
            }
            last = said.text;
            sleep(Duration::from_millis(100)).await;
        }
        panic!("no {text:?}, but: {last}");
    }

    /// The link that the command prints. The network process may still be on its way to the core.
    pub(super) async fn link(&self, words: &[&str]) -> String {
        for _ in 0..100 {
            match runs(words, &self.commands).await {
                Err(error) if error.to_string().contains("is not running. Try again") => {
                    sleep(Duration::from_millis(100)).await;
                }
                said => return link_in(&said.unwrap_or_else(|error| panic!("{error}")).text),
            }
        }
        panic!("the network process does not come");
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

    pub(super) async fn joins<'a>(&self, phone: &'a TestPhone, link: &str) -> Joined<'a> {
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

    pub(super) fn opens(&self, password: &str) -> bool {
        let device = self.store.emergency_device().unwrap();
        let opened = self.store.open_emergency(&device, &passphrase(password));
        opened.is_ok()
    }
}

fn link_in(text: &str) -> String {
    let mut lines = text.lines().filter(|line| line.starts_with("https://"));
    lines.next().unwrap().to_owned()
}

impl<'a> Joined<'a> {
    async fn trial(&mut self) -> PairTrial {
        match self.session.next().await {
            Some(Body::PairTrial(trial)) => trial,
            other => panic!("{other:?}"),
        }
    }

    /// The fingerprint. Then the phone is paired, and the connection goes on as that of a paired one.
    pub(super) async fn confirms(&mut self, world: &World) {
        let trial = self.trial().await;
        let answer = self.new.confirm(&world.way.host, &trial);
        self.session.say(answer).await;
        self.is_paired().await;
    }

    /// As the app does, it leaves at once.
    async fn cancels(self) {
        let mut session = self.session;
        session.say(PairCancel {}).await;
        session.leave().await;
    }

    async fn is_paired(&mut self) {
        let next = self.session.next().await;
        assert!(matches!(next, Some(Body::PairComplete(_))), "{next:?}");
        assert!(self.session.list().await.is_empty());
    }

    /// It connects again, and says the same. Returns what the host says after its promise.
    async fn comes_back(&mut self, world: &World) {
        self.session = world.connects(&self.new).await;
        let Some(Body::PairCommit(commit)) = self.session.next().await else {
            panic!("no commitment");
        };
        assert_eq!(self.new.request(&commit).request, self.sent.request);
        self.session.say(self.sent.request.clone()).await;
        let Some(Body::PairReveal(reveal)) = self.session.next().await else {
            panic!("no reveal");
        };
        let code = self.new.code(&self.sent, &reveal).unwrap();
        assert_eq!(code, self.code);
    }
}

/// `PHONE`, on which the user types a code. As the app, it says no if that is not the right one.
pub(super) async fn approve_on(world: &World, code: &str) -> Outcome {
    let mut session = world.way.connect(&PHONE).await.unwrap();
    let shows = session.fetch().await;
    let Some(Action::PairDevice(asked)) = &shows.request.action else {
        panic!("{:?}", shows.request.action);
    };
    let answer = if asked.code == code {
        shows.approve(&PHONE)
    } else {
        shows.deny()
    };
    session.answer(answer).await
}

pub(super) fn new_phone(name: &str) -> TestPhone {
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
fn print(command: &str, text: &str) {
    let lines = text.lines().filter(|line| !line.contains(['█', '▀', '▄']));
    let lines: Vec<_> = lines.collect();
    println!("==== {command}\n{}\n====", lines.join("\n"));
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

async fn not_set_up(kind: Kind) -> World {
    let store = create(&Default::default()).unwrap();
    World::with(kind, store, settings(), None).await
}

async fn setting_up_pairs_the_first_phone(kind: Kind) {
    let world = not_set_up(kind).await;
    for command in ["pair", "backup-password"] {
        world.fails(&[command], "alohomora setup").await;
    }
    world.stands(Exit::Nothing, "alohomora setup").await;
    world.fails(&["code", "123456"], "Nothing waits").await;

    let phone = new_phone("Pixel");
    let text = world.says(&["setup", "--name", "laptop"]).await;
    print("sudo alohomora setup", &text);
    // For a chat: no colours, and the link by itself on a line.
    assert!(!text.contains('\x1b') && text.contains('█'));
    let link = link_in(&text);
    let text = world.stands(Exit::Waiting, "open the link").await;
    print("sudo alohomora status", &text);
    assert!(text.ends_with("(15 minutes left)"), "{text}");
    world
        .fails(&["code", "123456"], "No phone has opened")
        .await;

    let mut joined = world.joins(&phone, &link).await;
    let text = world.stands(Exit::Waiting, "shows a code").await;
    print("sudo alohomora status", &text);
    world.fails(&["code", "12345"], "6 digits").await;
    // However it was copied.
    let (start, end) = joined.code.split_at(3);
    let text = world.says(&["code", start, end]).await;
    print("sudo alohomora code 123456", &text);
    assert!(text.contains("Pixel (Example 12)") && text.contains("StrongBox"));
    let text = world
        .stands(Exit::Waiting, "choose the backup password")
        .await;
    print("sudo alohomora status", &text);
    // An agent may ask twice.
    world.says(&["code", &joined.code]).await;
    world
        .fails(&["code", &wrong(&joined.code)], "Nothing waits")
        .await;
    assert!(world.store.devices().unwrap().is_empty());

    let trial = joined.trial().await;
    let shows = joined.new.trial(&world.way.host, &trial);
    assert!(matches!(
        shows.request.action,
        Some(Action::SetBackupPassword(_))
    ));
    let answer = shows.approve_with(&phone, NEW_PASSWORD);
    joined.session.say(answer).await;
    joined.is_paired().await;
    let text = world.stands(Exit::Done, "Done").await;
    print("sudo alohomora status", &text);
    assert_eq!(world.phones(), ["Pixel"]);
    // However it is typed.
    assert!(world.opens(NEW_PASSWORD) && world.opens("  LAMP river cloud basket window pencil"));
    can_approve(&world, &phone).await;

    assert!(text.ends_with("\nNext, let sudo ask your phone: sudo alohomora sudo on"));

    world.fails(&["setup"], "set up already").await;
    let list = world.says(&["devices"]).await;
    print("sudo alohomora devices", &list);
    assert!(list.contains("Pixel (Example 12)") && list.contains("StrongBox"));
    assert!(list.contains("Backup password: set"));

    // What was done once does not hide how it is now.
    world.says(&["revoke", "Pixel"]).await;
    let text = world.stands(Exit::Nothing, "Nothing is in progress").await;
    print("sudo alohomora status", &text);
    assert!(!text.contains("Done") && !text.contains("Pixel"), "{text}");
    assert!(text.contains("The backup password is set. No phone is paired."));
    assert!(text.contains("run: sudo alohomora pair --backup-password"));
}

/// Whatever the phone does not do or does wrong. The next setup starts from the beginning.
async fn a_setup_that_ends_halfway_leaves_nothing(kind: Kind) {
    let world = not_set_up(kind).await;
    let phone = new_phone("Pixel");
    for fault in 0..4 {
        let link = world.link(&["setup"]).await;
        let mut joined = world.joins(&phone, &link).await;
        world.says(&["code", &joined.code]).await;
        let trial = joined.trial().await;
        let shows = joined.new.trial(&world.way.host, &trial);
        let (answer, why) = match fault {
            0 => (shows.approve_with(&phone, "lamp river"), "too weak"),
            // A fingerprint, but no password.
            1 => (shows.approve(&phone), "did not confirm"),
            2 => (shows.deny(), "did not confirm"),
            _ => (
                shows.approve_with(&phone, "lamp river cloud basket window lamp 1984"),
                "too weak",
            ),
        };
        joined.session.say(answer).await;
        let text = world.stands(Exit::Failed, why).await;
        assert!(text.contains("Nothing was set up"), "{text}");
        assert!(joined.session.next().await.is_none());
        assert!(world.store.devices().unwrap().is_empty());
    }
    let link = world.link(&["setup"]).await;
    let mut joined = world.joins(&phone, &link).await;
    world.says(&["code", &joined.code]).await;
    let trial = joined.trial().await;
    let shows = joined.new.trial(&world.way.host, &trial);
    let answer = shows.approve_with(&phone, NEW_PASSWORD);
    joined.session.say(answer).await;
    joined.is_paired().await;
    assert!(world.opens(NEW_PASSWORD));
}

async fn a_phone_approves_another_one(kind: Kind) {
    let world = World::new(kind).await;
    let phone = new_phone("Tablet");
    let text = world.says(&["pair"]).await;
    print("sudo alohomora pair", &text);
    let mut joined = world.joins(&phone, &link_in(&text)).await;
    let text = world.stands(Exit::Waiting, "paired already (Phone)").await;
    for line in [
        "Tablet (Example 12) shows",
        "\n  Keys in a security chip (StrongBox), checked. Security update of 2026-11.",
    ] {
        assert!(text.contains(line), "no {line:?} in {text}");
    }
    // The code belongs on the phone, and does no harm here.
    world
        .fails(&["code", &joined.code], "already (Phone)")
        .await;
    // The phone is asked with a push message, as for any request.
    assert_eq!(world.relay.pushed(1).await[0].push_id, PHONE.phone.push_id);
    assert_eq!(approve_on(&world, &joined.code).await, Outcome::Approved);
    let text = world.stands(Exit::Waiting, "with your fingerprint").await;
    print("sudo alohomora status", &text);
    joined.confirms(&world).await;
    let text = world.stands(Exit::Done, "Approved by: Phone.").await;
    print("sudo alohomora status", &text);
    assert_eq!(world.phones().len(), 2);
    can_approve(&world, &phone).await;
    world.says(&["revoke", "Tablet"]).await;
    world.stands(Exit::Nothing, "Paired phones: Phone.").await;
}

async fn the_backup_password_pairs_a_phone_when_all_are_lost(kind: Kind) {
    let world = World::new(kind).await;
    let phone = new_phone("Tablet");
    world.says(&["revoke", "Phone"]).await;
    world.fails(&["pair"], "pair --backup-password").await;
    world
        .fails(&["backup-password"], "pair --backup-password")
        .await;
    let text = world.says(&["pair", "--backup-password"]).await;
    print("sudo alohomora pair --backup-password", &text);
    let mut joined = world.joins(&phone, &link_in(&text)).await;
    let words = ["code", &joined.code];
    world.fails(&words, "No backup password was given").await;
    let end = runs_with("something else\n", &words, &world.commands).await;
    let error = end.unwrap_err().to_string();
    assert!(error.contains("The pairing goes on"), "{error}");
    let said = runs_with(&format!("{PASSPHRASE}\n"), &words, &world.commands).await;
    let text = said.unwrap().text;
    assert!(!text.contains(PASSPHRASE));
    print("sudo alohomora code 123456", &text);
    joined.confirms(&world).await;
    let text = world.stands(Exit::Done, "Approved by: Emergency.").await;
    print("sudo alohomora status", &text);
    assert_eq!(world.phones(), ["Tablet"]);
    can_approve(&world, &phone).await;
}

async fn a_wrong_code_ends_it_wherever_it_is_typed(kind: Kind) {
    let world = World::new(kind).await;
    let phone = new_phone("Tablet");
    let link = world.link(&["pair"]).await;
    let mut joined = world.joins(&phone, &link).await;
    world.stands(Exit::Waiting, "paired already").await;
    let outcome = approve_on(&world, &wrong(&joined.code)).await;
    assert_eq!(outcome, Outcome::Denied);
    let why = "denied, or a wrong code was typed";
    world.stands(Exit::Failed, why).await;
    assert!(joined.session.next().await.is_none());

    let link = world.link(&["pair", "--backup-password"]).await;
    let mut joined = world.joins(&phone, &link).await;
    let words = ["code", &wrong(&joined.code)];
    let end = runs_with(PASSPHRASE, &words, &world.commands).await;
    let error = end.unwrap_err().to_string();
    assert!(error.contains("nothing was paired"), "{error}");
    world.stands(Exit::Failed, "not the code").await;
    // The right one comes too late.
    world.fails(&["code", &joined.code], "Nothing waits").await;
    assert!(joined.session.next().await.is_none());
    assert_eq!(world.phones(), ["Phone"]);
}

async fn a_phone_cancels_and_the_command_says_so(kind: Kind) {
    let phone = new_phone("Tablet");
    let world = not_set_up(kind).await;
    let link = world.link(&["setup"]).await;
    let joined = world.joins(&phone, &link).await;
    world.stands(Exit::Waiting, "Tablet").await;
    let code = joined.code.clone();
    joined.cancels().await;
    let text = "Failed: cancelled on the phone. Nothing was set up. To start again, run: sudo \
                alohomora setup";
    world.stands(Exit::Failed, text).await;
    world.fails(&["code", &code], "Nothing waits").await;

    let world = World::new(kind).await;
    let link = world.link(&["pair"]).await;
    let joined = world.joins(&phone, &link).await;
    world.stands(Exit::Waiting, "paired already").await;
    let mut asked = world.way.connect(&PHONE).await.unwrap();
    let shows = asked.fetch().await;
    joined.cancels().await;
    let settled = asked.settled().await;
    assert_eq!(settled.outcome(), Outcome::Cancelled);
    assert_eq!(settled.request_hash, shows.hash.as_bytes());
    let text = "Failed: cancelled on the phone. Nothing was paired. To start again, run: sudo \
                alohomora pair";
    world.stands(Exit::Failed, text).await;

    let link = world.link(&["pair", "--backup-password"]).await;
    let joined = world.joins(&phone, &link).await;
    world.stands(Exit::Waiting, "Tablet").await;
    joined.cancels().await;
    world
        .stands(Exit::Failed, &format!("{text} --backup-password"))
        .await;

    assert_eq!(world.phones(), ["Phone"]);

    // Without this option, the next phone would not replace the old one.
    let words = ["pair", "--replaces", "Phone", "--backup-password"];
    let link = world.link(&words).await;
    let joined = world.joins(&phone, &link).await;
    world.stands(Exit::Waiting, "Tablet").await;
    joined.cancels().await;
    let text = world.stands(Exit::Failed, "--replaces").await;
    let (_, again) = text.split_once("run: sudo ").unwrap();
    let again = again.lines().next().unwrap();
    let id = PHONE.id().to_string();
    assert_eq!(
        again,
        format!("alohomora pair --replaces {} --backup-password", &id[..8])
    );
    let again: Vec<_> = again.split(' ').skip(1).collect();
    let mut joined = world.joins(&phone, &world.link(&again).await).await;
    let words = ["code", &joined.code];
    runs_with(PASSPHRASE, &words, &world.commands)
        .await
        .unwrap();
    joined.confirms(&world).await;
    assert_eq!(world.phones(), ["Tablet"]);
    assert!(world.opens(PASSPHRASE));
}

/// Somebody else in the chat opens the link first, or later.
async fn a_second_device_in_the_window_is_refused(kind: Kind) {
    let world = World::new(kind).await;
    let (phone, thief) = (new_phone("Tablet"), new_phone("Thief"));
    let link = world.link(&["pair"]).await;
    let mut joined = world.joins(&phone, &link).await;
    // It has seen the link as well, but came later.
    let other = NewPhone::new(&thief, &world.maker, &link);
    let mut session = world.connects(&other).await;
    assert!(session.next().await.is_none());
    assert_eq!(approve_on(&world, &joined.code).await, Outcome::Approved);
    joined.confirms(&world).await;
    world.stands(Exit::Done, "Done").await;
    assert_eq!(world.phones().len(), 2);
    // It is closed afterwards.
    let token = other.pair_token();
    let late = world.way.connect_to_pair(&thief, &token);
    if let Ok(Ok(mut session)) = timeout(Duration::from_secs(15), late).await {
        assert!(session.next().await.is_none());
    }

    // First: the user's own phone shows no code, so there is nothing to pass on.
    let link = world.link(&["pair"]).await;
    let _thief = world.joins(&thief, &link).await;
    let phone = new_phone("Another");
    let own = NewPhone::new(&phone, &world.maker, &link);
    assert!(world.connects(&own).await.next().await.is_none());
    assert_eq!(world.phones().len(), 2);
}

/// The user leaves the app to pass on the code, and Android stops it.
async fn a_phone_can_come_back_at_every_step(kind: Kind) {
    let world = not_set_up(kind).await;
    let phone = new_phone("Pixel");
    let link = world.link(&["setup"]).await;
    // Before the proof there is nothing to come back to.
    let new = NewPhone::new(&phone, &world.maker, &link);
    world.connects(&new).await.leave().await;
    let mut joined = world.joins(&phone, &link).await;
    // Without having closed the connection before.
    joined.comes_back(&world).await;

    // The code comes while the phone is away.
    joined.session.leave().await;
    world.says(&["code", &joined.code]).await;
    joined.session = world.connects(&joined.new).await;
    joined.comes_back(&world).await;
    let first = joined.trial().await;
    joined.comes_back(&world).await;
    let trial = joined.trial().await;
    let request = |trial: &PairTrial| trial.pending.clone().unwrap().compressed_request;
    assert_eq!(request(&first), request(&trial));

    // With another key, it is another phone. With the same one, it has to say the same.
    let thief = new_phone("Thief");
    let other = NewPhone::new(&thief, &world.maker, &link);
    assert!(world.connects(&other).await.next().await.is_none());
    let again = NewPhone::new(&phone, &world.maker, &link);
    let mut session = world.connects(&again).await;
    let Some(Body::PairCommit(commit)) = session.next().await else {
        panic!("no commitment");
    };
    // A second nonce would be a second guess at the code.
    session.say(again.request(&commit).request).await;
    assert!(session.next().await.is_none());

    joined.comes_back(&world).await;
    let trial = joined.trial().await;
    let shows = joined.new.trial(&world.way.host, &trial);
    let answer = shows.approve_with(&phone, NEW_PASSWORD);
    joined.session.say(answer).await;
    joined.is_paired().await;
    assert_eq!(world.phones(), ["Pixel"]);
}

async fn a_new_command_takes_the_place_of_the_last(kind: Kind) {
    let world = World::new(kind).await;
    let phone = new_phone("Tablet");
    for is_approved in [false, true] {
        let link = world.link(&["pair"]).await;
        let mut joined = world.joins(&phone, &link).await;
        world.stands(Exit::Waiting, "paired already").await;
        if is_approved {
            assert_eq!(approve_on(&world, &joined.code).await, Outcome::Approved);
            joined.trial().await;
        }
        world.link(&["pair"]).await;
        assert!(joined.session.next().await.is_none());
        world.stands(Exit::Waiting, "open the link").await;
        assert_eq!(world.phones(), ["Phone"]);
    }
    // The phone that was asked finds nothing left.
    let mut session = world.way.connect(&PHONE).await.unwrap();
    assert!(session.list().await.is_empty());
    // One that cannot start leaves the last as it is.
    world.fails(&["setup"], "set up already").await;
    world.stands(Exit::Waiting, "open the link").await;
}

async fn a_core_that_restarts_ends_it(kind: Kind) {
    let mut world = World::new(kind).await;
    let phone = new_phone("Tablet");
    let link = world.link(&["pair"]).await;
    let mut joined = world.joins(&phone, &link).await;
    world.stands(Exit::Waiting, "paired already").await;
    world.kill_core().await;
    assert!(joined.session.next().await.is_none());
    assert_eq!(world.phones(), ["Phone"]);
}

async fn a_phone_that_does_not_hear_the_end_finds_out(kind: Kind) {
    let world = World::new(kind).await;
    let phone = new_phone("Tablet");
    let link = world.link(&["pair"]).await;
    let mut joined = world.joins(&phone, &link).await;
    world.stands(Exit::Waiting, "paired already").await;
    assert_eq!(approve_on(&world, &joined.code).await, Outcome::Approved);
    let trial = joined.trial().await;
    let answer = joined.new.confirm(&world.way.host, &trial);
    joined.session.say(answer).await;
    // It vanishes without having read what follows.
    joined.session.leave().await;
    world.stands(Exit::Done, "Done").await;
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
    // The only other phone is the one that goes, so it cannot approve.
    let words = ["pair", "--replaces", "Phone", "--backup-password"];
    world.fails(&words[..3], "--backup-password").await;
    let mut joined = world.joins(&phone, &world.link(&words).await).await;
    let words = ["code", &joined.code];
    runs_with(PASSPHRASE, &words, &world.commands)
        .await
        .unwrap();
    joined.confirms(&world).await;
    world.stands(Exit::Done, "Done").await;
    assert!(old.next().await.is_none());
    assert_eq!(world.phones(), ["Phone"]);
    assert!(world.store.device(&PHONE.id()).is_err());
    can_approve(&world, &phone).await;
}

/// No part of the way gives up on a phone that takes its time.
async fn a_key_may_take_half_a_minute(kind: Kind) {
    let world = World::new(kind).await;
    let phone = new_phone("Tablet");
    let link = world.link(&["pair"]).await;
    sleep(Duration::from_secs(31)).await;
    let new = NewPhone::new(&phone, &world.maker, &link);
    let mut session = world.connects(&new).await;
    let Some(Body::PairCommit(commit)) = session.next().await else {
        panic!("no commitment");
    };
    // An app could also connect first and make the key then. `next` answers the host's pings.
    let quiet = timeout(Duration::from_secs(31), session.next()).await;
    assert!(quiet.is_err());
    session.say(new.request(&commit).request).await;
    assert!(matches!(session.next().await, Some(Body::PairReveal(_))));
    world.stands(Exit::Waiting, "paired already").await;
}

async fn it_ends_after_its_time(kind: Kind) {
    let window = Duration::from_secs(4);
    let store = Sample::new().store;
    let world = World::with_window(kind, store, settings(), None, window).await;
    let phone = new_phone("Tablet");
    // Nobody comes.
    world.link(&["pair"]).await;
    world.stands(Exit::Failed, "took too long").await;
    // The phone comes, and nobody approves.
    let link = world.link(&["pair"]).await;
    let mut joined = world.joins(&phone, &link).await;
    world.stands(Exit::Failed, "took too long").await;
    assert!(joined.session.next().await.is_none());
    // Once it is approved, the time begins again.
    let link = world.link(&["pair"]).await;
    let mut joined = world.joins(&phone, &link).await;
    sleep(Duration::from_millis(2500)).await;
    assert_eq!(approve_on(&world, &joined.code).await, Outcome::Approved);
    joined.trial().await;
    sleep(Duration::from_millis(2500)).await;
    world.stands(Exit::Waiting, "fingerprint").await;
    world.stands(Exit::Failed, "took too long").await;
    assert_eq!(world.phones(), ["Phone"]);
    assert_eq!(WINDOW, Duration::from_secs(15 * 60));
}

async fn the_backup_password_approves_a_request(kind: Kind) {
    let world = World::new(kind).await;
    let said = runs(&["approve"], &world.commands).await.unwrap();
    assert_eq!(said.exit, Exit::Nothing);
    let secret = world.ask(read_one()).await;
    let list = world.says(&["approve"]).await;
    print("sudo alohomora approve", &list);
    let id = |list: &str| {
        let line = list.lines().nth(1).unwrap();
        line.split_whitespace().next().unwrap().to_owned()
    };
    let words = ["approve", &id(&list)];
    assert!(list.contains("Read secrets"));
    world.fails(&["approve", "zz"], "has this id").await;
    let end = runs_with("wrong", &words, &world.commands).await;
    assert!(end.unwrap_err().to_string().contains("not the backup"));
    let said = runs_with(PASSPHRASE, &words, &world.commands).await;
    assert_eq!(said.unwrap().text, "Approved.");
    let ended = secret.ended().await;
    assert!(matches!(ended, Ended::Approved(Approval::Release(_))));

    let command = world.ask(sudo()).await;
    let mut session = world.way.connect(&PHONE).await.unwrap();
    session.fetch().await;
    let list = world.says(&["approve"]).await;
    let words = ["approve", &id(&list)];
    runs_with(PASSPHRASE, &words, &world.commands)
        .await
        .unwrap();
    assert!(matches!(
        command.ended().await,
        Ended::Approved(Approval::DecisionByPassword)
    ));
    // The phone hears who it was.
    let settled = session.settled().await;
    assert_eq!(
        (
            settled.outcome(),
            &settled.answered_by[..],
            settled.by_another_device
        ),
        (Outcome::Approved, "Emergency", true)
    );

    // A pairing takes a code as well, and a new password comes from a phone.
    let phone = new_phone("Tablet");
    let link = world.link(&["pair"]).await;
    let _joined = world.joins(&phone, &link).await;
    world.stands(Exit::Waiting, "paired already").await;
    let said = runs(&["approve"], &world.commands).await.unwrap();
    assert_eq!(said.exit, Exit::Nothing);
    world.says(&["backup-password"]).await;
    let said = runs(&["approve"], &world.commands).await.unwrap();
    assert_eq!(said.exit, Exit::Nothing);
}

/// The old one is lost, and then even its file is damaged.
async fn a_phone_replaces_the_backup_password(kind: Kind) {
    let Sample {
        store,
        disk,
        emergency,
        ..
    } = Sample::new();
    let settings = Settings {
        requests_per_minute: 20,
        ..settings()
    };
    let world = World::with(kind, store, settings, None).await;
    for is_damaged in [false, true] {
        if is_damaged {
            let id = world.store.emergency_device().unwrap();
            assert_ne!(id, emergency);
            disk.put(&device_path(&id), "damaged");
        }
        for fault in 0..2 {
            let text = world.says(&["backup-password"]).await;
            print("sudo alohomora backup-password", &text);
            let text = world.stands(Exit::Waiting, "new backup password").await;
            print("sudo alohomora status", &text);
            let mut session = world.way.connect(&PHONE).await.unwrap();
            let shows = session.fetch().await;
            assert!(matches!(
                shows.request.action,
                Some(Action::SetBackupPassword(_))
            ));
            let (answer, outcome, why) = match fault {
                0 => {
                    let answer = shows.approve_with(&PHONE, "lamp river");
                    (answer, Outcome::Refused, "too weak")
                }
                _ => (shows.deny(), Outcome::Denied, "Failed: denied."),
            };
            assert_eq!(session.answer(answer).await, outcome);
            let text = world.stands(Exit::Failed, why).await;
            assert!(text.contains("The old backup password stays."));
            assert!(is_damaged || world.opens(PASSPHRASE));
        }
        world.says(&["backup-password"]).await;
        let mut session = world.way.connect(&PHONE).await.unwrap();
        let shows = session.fetch().await;
        let password = format!("{NEW_PASSWORD} {is_damaged}");
        let answer = shows.approve_with(&PHONE, &password);
        assert_eq!(session.answer(answer).await, Outcome::Approved);
        let text = world.stands(Exit::Done, "Done").await;
        print("sudo alohomora status", &text);
        assert_eq!(text.contains("could not be read"), is_damaged);
        assert!(world.opens(&password) && !world.opens(PASSPHRASE));
        assert_eq!(world.store.devices().unwrap().len(), 2);
        assert_eq!(world.store.problems().unwrap(), []);
    }
    let id = world.store.emergency_device().unwrap().to_string();
    world.fails(&["revoke", &id], "only replaced").await;
}

/// Whether its record is damaged, or intact and the disk does not give it.
async fn a_backup_password_that_cannot_be_read_is_never_lost(kind: Kind) {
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
            &["revoke", &id],
            &["revoke", "Phone"],
        ] {
            let end = runs(command, &world.commands).await;
            let text = end.map_or_else(|error| error.to_string(), |said| said.text);
            assert!(text.contains("cannot be read"), "{command:?}: {text}");
            // The way out, and not one that is refused.
            assert!(
                text.contains("alohomora backup-password"),
                "{command:?}: {text}"
            );
            assert!(!text.contains("alohomora setup"), "{command:?}: {text}");
            assert_eq!(disk.contents(&path), contents, "{command:?}");
        }
        assert_eq!(world.phones(), ["Phone"]);
        // It may have been only the disk.
        if !is_damaged {
            disk.fail_reads(None, 0, 0);
            let list = world.says(&["devices"]).await;
            assert!(list.contains("Backup password: set"));
        }
    }
}

async fn a_phone_can_be_removed(kind: Kind) {
    let world = World::new(kind).await;
    let ticket = world.ask(sudo()).await;
    let mut session = world.way.connect(&PHONE).await.unwrap();
    let shows = session.fetch().await;
    world.fails(&["revoke", "Nobody"], "No paired phone").await;
    let text = world.says(&["revoke", "Phone"]).await;
    print("sudo alohomora revoke Phone", &text);
    assert!(text.contains("Removed: Phone (Model)."));
    assert!(text.contains("No phone is paired now."));
    // It is thrown out at once, and its approval comes too late.
    session.say(shows.approve(&PHONE)).await;
    assert!(session.next().await.is_none());
    let late = timeout(Duration::from_millis(500), ticket.ended()).await;
    assert!(late.is_err());
    assert!(world.phones().is_empty());
}
