//! sudo that waits while the core is restarted (6.6), from its helper to the phone. In the place of
//! sudo is a shell of that name, and the helper is this very test program ([`act_as_the_helper`]).

use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use alohomora_protocol::{
    approval_request::Action, host_message::Body, Answer, Input, Operation, Outcome,
};
use rustix::process::{kill_process, Pid, Signal};
use tokio::time::sleep;

use super::{
    phone::{NoWay, Session},
    scenarios::within_time,
    with_each_relay, Kind, World,
};
use crate::{
    root_core::{
        requests::{
            claim::Claim,
            clock::BootTime,
            tests::{
                phone::Shows,
                questions::{lasting_sudo, own_process, process},
            },
            Ended, NotAsked, Question, Settings,
        },
        tests::support::{Sample, PASSPHRASE, PHONE},
    },
    sudo_helper::{check_password, run, Life, Patience},
    sudo_socket::{End, ToHelper},
    test_support::TempDir,
};

with_each_relay!(
    a_planned_restart_changes_nothing_for_anybody,
    a_killed_core_makes_no_difference,
    it_survives_two_restarts,
    one_that_was_never_fetched_still_gets_its_only_push,
    a_core_that_ends_between_approval_and_result,
    a_helper_that_is_stopped_cannot_say_that_nothing_changed,
    a_claim_expires_while_there_is_no_core,
    a_core_that_does_not_come_back,
    sudo_and_the_core_end_together,
    sudo_is_interrupted_while_there_is_no_core,
    sudo_is_killed_while_there_is_no_core,
    enter_and_interruption_cancel_at_once,
    a_file_that_changes_ends_it,
    nobody_can_present_the_id_of_another,
    an_old_answer_counts_for_nothing,
    a_denial_and_the_hour_end_sudo,
    the_backup_password_approves_one_sudo,
    without_a_phone_there_is_no_wait,
);

const SOCKET: &str = "ALOHOMORA_TEST_SOCKET";
const BACK: &str = "ALOHOMORA_TEST_BACK_MS";

#[test]
#[ignore = "the tests here start it"]
fn act_as_the_helper() {
    let back = std::env::var(BACK).unwrap().parse().unwrap();
    let patience = Patience {
        back: Duration::from_millis(back),
        ..Patience::default()
    };
    let terminal = std::env::var_os("PAM_TTY").map(PathBuf::from);
    let socket = std::env::var_os(SOCKET).unwrap();
    std::process::exit(i32::from(!run(
        socket.into(),
        terminal,
        patience,
        &Life::default(),
    )));
}

#[test]
#[ignore = "the tests here start it"]
fn act_as_the_password_check() {
    let terminal = std::env::var_os("PAM_TTY").map(PathBuf::from);
    let socket = std::env::var_os(SOCKET).unwrap();
    let is_approved = check_password(socket.as_ref(), terminal, &Life::default());
    std::process::exit(i32::from(!is_approved));
}

/// A stand-in for a sudo that runs a script of its user's.
pub(super) struct Sudo {
    child: Child,
    terminal: fs::File,
    shown: String,
    script: PathBuf,
}

impl Sudo {
    pub(super) fn start(world: &World) -> Self {
        Self::waiting_for_the_core(world, Duration::from_secs(30))
    }

    fn waiting_for_the_core(world: &World, back: Duration) -> Self {
        Self::with_helper(world, back, "act_as_the_helper", Stdio::null())
    }

    /// After the phones: what somebody typed.
    pub(super) async fn password(world: &World, typed: &[u8]) -> bool {
        let back = Duration::ZERO;
        let test = "act_as_the_password_check";
        let mut sudo = Self::with_helper(world, back, test, Stdio::piped());
        // Dropping it ends the input.
        sudo.child.stdin.take().unwrap().write_all(typed).unwrap();
        sudo.ends().await
    }

    fn with_helper(world: &World, back: Duration, test: &str, input: Stdio) -> Self {
        Self::with(&world.directory.0, back, test, input)
    }

    fn in_directory(directory: &std::path::Path) -> Self {
        let back = Duration::from_secs(1);
        Self::with(directory, back, "act_as_the_helper", Stdio::null())
    }

    /// `directory` has the socket.
    fn with(directory: &std::path::Path, back: Duration, test: &str, input: Stdio) -> Self {
        let (controller, path) = terminal();
        let script = directory.join(uuid::Uuid::new_v4().to_string());
        let helper = std::env::current_exe().unwrap();
        // No `exec`: the shell has to stay the parent.
        let text = format!(
            "{} --ignored --exact network::relay::tests::restarts::{test} >/dev/null 2>&1\nexit $?\n",
            helper.display()
        );
        fs::write(&script, text).unwrap();
        let mut command = Command::new("bash");
        command
            .arg0("sudo")
            .arg(&script)
            .env(SOCKET, directory.join("sudo"))
            .env(BACK, back.as_millis().to_string())
            .env("PAM_TTY", path)
            .stdin(input)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: only this one call, which is allowed there. sudo does the same while PAM runs.
        unsafe {
            command.pre_exec(|| {
                let mut signals = std::mem::zeroed();
                libc::sigemptyset(&mut signals);
                libc::sigaddset(&mut signals, libc::SIGINT);
                libc::sigaddset(&mut signals, libc::SIGQUIT);
                libc::sigprocmask(libc::SIG_BLOCK, &signals, std::ptr::null_mut());
                Ok(())
            });
        }
        Self {
            child: command.spawn().unwrap(),
            terminal: controller,
            shown: String::new(),
            script,
        }
    }

    /// The child of the shell.
    fn helper(&self) -> Pid {
        let id = self.child.id();
        let children = fs::read_to_string(format!("/proc/{id}/task/{id}/children")).unwrap();
        Pid::from_raw(children.trim().parse().unwrap()).unwrap()
    }

    fn signal(&self, signal: Signal) {
        kill_process(Pid::from_child(&self.child), signal).unwrap();
    }

    /// What the terminal has shown so far.
    fn shown(&mut self) -> &str {
        let mut bytes = [0; 4096];
        while let Ok(count @ 1..) = self.terminal.read(&mut bytes) {
            self.shown += std::str::from_utf8(&bytes[..count]).unwrap();
        }
        &self.shown
    }

    pub(super) async fn shows(&mut self, text: &str) {
        let end = Instant::now() + Duration::from_secs(20);
        while !self.shown().contains(text) {
            assert!(Instant::now() < end, "no {text:?} in {:?}", self.shown);
            sleep(Duration::from_millis(10)).await;
        }
        // The next one has to come after it.
        let at = self.shown.find(text).unwrap() + text.len();
        self.shown.drain(..at);
    }

    /// Whether it was approved.
    pub(super) async fn ends(&mut self) -> bool {
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.success();
            }
            assert!(Instant::now() < end, "it goes on: {:?}", self.shown());
            sleep(Duration::from_millis(10)).await;
        }
    }

    /// No program that belongs to it runs any more.
    async fn leaves_nothing(&self, world: &World) {
        let socket = world.directory.0.join("sudo");
        let variable = format!("{SOCKET}={}", socket.display());
        let runs = || {
            let processes = fs::read_dir("/proc").unwrap().flatten();
            let mut all = processes.filter_map(|entry| fs::read(entry.path().join("environ")).ok());
            all.any(|environment| {
                let mut entries = environment.split(|&byte| byte == 0);
                entries.any(|entry| entry == variable.as_bytes())
            })
        };
        let end = Instant::now() + Duration::from_secs(5);
        while runs() {
            assert!(Instant::now() < end, "something is left");
            sleep(Duration::from_millis(20)).await;
        }
    }
}

impl Drop for Sudo {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A pseudo-terminal: its other end, and its path.
fn terminal() -> (fs::File, PathBuf) {
    use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY;
    let controller = openpt(flags).unwrap();
    rustix::fs::fcntl_setfl(&controller, rustix::fs::OFlags::NONBLOCK).unwrap();
    grantpt(&controller).unwrap();
    unlockpt(&controller).unwrap();
    let path = ptsname(&controller, Vec::new()).unwrap();
    (controller.into(), path.into_string().unwrap().into())
}

pub(super) fn slow_to_gather() -> Settings {
    let mut settings = super::settings();
    settings.times.gather = Duration::from_secs(2);
    settings
}

async fn world(kind: Kind) -> World {
    World::with(kind, Sample::new().store, slow_to_gather(), None).await
}

pub(super) async fn connect(world: &World) -> Session<'static> {
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        match world.way.connect(&PHONE).await {
            Ok(session) => return session,
            Err(NoWay::Relay(_)) if Instant::now() < end => {
                sleep(Duration::from_millis(100)).await;
            }
            Err(other) => panic!("{other:?}"),
        }
    }
}

/// The phone gets the push, fetches the request and leaves.
pub(super) async fn first_version(world: &World, sudo: &mut Sudo) -> Shows {
    world.relay.pushed(1).await;
    let mut session = connect(world).await;
    let shows = session.fetch().await;
    session.leave().await;
    sudo.shows("Alohomora: reached your phone. Press Enter for password: ")
        .await;
    shows
}

/// Another version of the same request: only what has to differ does.
pub(super) fn is_next_version(before: &Shows, after: &Shows) {
    assert_eq!(after.request.request_id, before.request.request_id);
    assert_eq!(after.request.action, before.request.action);
    assert_eq!(after.request.requester, before.request.requester);
    assert_eq!(after.request.lifetime_ms, before.request.lifetime_ms);
    let first_asked = [before, after].map(|shows| shows.request.created_at_unix_ms);
    assert!(first_asked[0].abs_diff(first_asked[1]) < 1000);
    // The time goes on.
    assert!(after.remaining_ms < before.remaining_ms);
    assert_ne!(after.request.answer_key, before.request.answer_key);
    assert_ne!(after.hash, before.hash);
}

pub(super) async fn approve(session: &mut Session<'_>, shows: &Shows) {
    let answer = shows.approve(&PHONE);
    assert_eq!(session.answer(answer).await, Outcome::Approved);
}

fn pushes(world: &World) -> Vec<bool> {
    let pushes = world.relay.pushes.lock().unwrap();
    pushes.iter().map(|push| push.is_urgent).collect()
}

async fn a_planned_restart_changes_nothing_for_anybody(kind: Kind) {
    let mut world = world(kind).await;
    let mut sudo = Sudo::start(&world);
    let before = first_version(&world, &mut sudo).await;
    let Some(Action::Sudo(shown)) = &before.request.action else {
        panic!("not sudo");
    };
    assert_eq!(shown.standard_input(), Input::Empty);
    assert_eq!(shown.argv[0].start, b"sudo");
    if rustix::process::geteuid().is_root() {
        assert_eq!(shown.operation(), Operation::Run);
    } else {
        // Only root can read how sudo is set up, and without that it is not certain what runs.
        assert_eq!(shown.operation(), Operation::Unknown);
    }

    // A phone that looks at it hears nothing that sounds like an end. The connection just breaks.
    let mut session = connect(&world).await;
    session.fetch().await;
    world.stop_core().await;
    assert!(session.next().await.is_none());
    sudo.shows("Alohomora: restarting. Press Enter for password: ")
        .await;
    sleep(Duration::from_millis(300)).await;
    world.start_core();
    sudo.shows("Alohomora: reached your phone. ").await;

    let mut session = connect(&world).await;
    let after = session.fetch().await;
    is_next_version(&before, &after);
    approve(&mut session, &after).await;
    assert!(sudo.ends().await);
    assert_eq!(pushes(&world), [true]);
}

async fn a_killed_core_makes_no_difference(kind: Kind) {
    let mut world = world(kind).await;
    let mut sudo = Sudo::start(&world);
    let before = first_version(&world, &mut sudo).await;
    world.kill_core().await;
    sudo.shows("restarting").await;
    world.start_core();
    sudo.shows("reached your phone").await;
    let mut session = connect(&world).await;
    let after = session.fetch().await;
    is_next_version(&before, &after);
    approve(&mut session, &after).await;
    assert!(sudo.ends().await);
    assert_eq!(pushes(&world), [true]);
}

async fn it_survives_two_restarts(kind: Kind) {
    let mut world = world(kind).await;
    let mut sudo = Sudo::start(&world);
    let mut before = first_version(&world, &mut sudo).await;
    for _ in 0..2 {
        world.kill_core().await;
        sudo.shows("restarting").await;
        world.start_core();
        sudo.shows("reached your phone").await;
        let mut session = connect(&world).await;
        let after = session.fetch().await;
        is_next_version(&before, &after);
        session.leave().await;
        before = after;
    }
    let mut session = connect(&world).await;
    let last = session.fetch().await;
    approve(&mut session, &last).await;
    assert!(sudo.ends().await);
    assert_eq!(pushes(&world), [true]);
}

async fn one_that_was_never_fetched_still_gets_its_only_push(kind: Kind) {
    // The core ends before the push is due.
    let mut settings = slow_to_gather();
    settings.times.push = Duration::from_secs(1);
    let mut world = World::with(kind, Sample::new().store, settings, None).await;
    let mut sudo = Sudo::start(&world);
    sudo.shows("asking your phone").await;
    // Until it has what it needs to come back.
    sleep(Duration::from_millis(500)).await;
    world.kill_core().await;
    sudo.shows("restarting").await;
    assert!(pushes(&world).is_empty());
    world.start_core();
    sudo.shows("sent to your phone").await;

    // Now it was sent, and nobody has come. That is no reason for another.
    world.kill_core().await;
    world.start_core();
    sudo.shows("sent to your phone").await;
    sleep(Duration::from_secs(2)).await;
    assert_eq!(pushes(&world), [true]);
    let mut session = connect(&world).await;
    let shows = session.fetch().await;
    approve(&mut session, &shows).await;
    assert!(sudo.ends().await);
}

/// The phone gives its approval, and the core ends before it has told anybody.
async fn a_core_that_ends_between_approval_and_result(kind: Kind) {
    let mut world = world(kind).await;
    let ticket = world.ask(lasting_sudo()).await;
    let claim = ticket.claim().unwrap();
    let mut session = connect(&world).await;
    let before = session.fetch().await;
    let answer = before.approve(&PHONE);
    assert_eq!(session.answer(answer.clone()).await, Outcome::Approved);
    let claim = claim.borrow().clone();
    world.kill_core().await;
    world.start_core();
    let ticket = world.requests.ask_again(lasting_sudo(), claim).await;
    let mut session = connect(&world).await;
    let after = session.fetch().await;
    is_next_version(&before, &after);
    session.say(answer).await;
    approve(&mut session, &after).await;
    assert!(matches!(ticket.unwrap().ended().await, Ended::Approved(_)));
    session.leave().await;
}

/// Whoever stopped it can also change files. The approval then does not count.
async fn a_helper_that_is_stopped_cannot_say_that_nothing_changed(kind: Kind) {
    let world = world(kind).await;
    let mut sudo = Sudo::start(&world);
    let shows = first_version(&world, &mut sudo).await;
    kill_process(sudo.helper(), Signal::STOP).unwrap();
    let mut session = connect(&world).await;
    session.fetch().await;
    let answer = shows.approve(&PHONE);
    assert_eq!(session.answer(answer).await, Outcome::Refused);
    kill_process(sudo.helper(), Signal::CONT).unwrap();
    assert!(!sudo.ends().await);
}

async fn a_claim_expires_while_there_is_no_core(kind: Kind) {
    let mut settings = slow_to_gather();
    settings.lifetime = Duration::from_secs(1);
    let mut world = World::with(kind, Sample::new().store, settings, None).await;
    let ticket = world.ask(lasting_sudo()).await;
    let claim = ticket.claim().unwrap().borrow().clone();
    world.kill_core().await;
    sleep(Duration::from_millis(1100)).await;
    world.start_core();
    let again = world.requests.ask_again(lasting_sudo(), claim).await;
    assert!(matches!(again, Err(NotAsked::Expired)));
}

/// In the place of the core: does this with every helper that connects.
fn stand_in_core(directory: &std::path::Path, answer: impl Fn(&mut UnixStream) + Send + 'static) {
    let listener = UnixListener::bind(directory.join("sudo")).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let _question = crate::local_socket::receive(&stream).unwrap();
            answer(&mut stream);
        }
    });
}

fn say_approved(stream: &mut UnixStream) {
    let approved = serde_json::to_string(&ToHelper::Ended(End::Approved)).unwrap() + "\n";
    stream.write_all(approved.as_bytes()).unwrap();
}

/// What the core has said counts, even if it ends right after that.
#[tokio::test]
async fn an_approval_outlives_the_core_that_gave_it() {
    let directory = TempDir::new();
    stand_in_core(directory.path(), say_approved);
    let mut sudo = Sudo::in_directory(directory.path());
    assert!(sudo.ends().await);
}

/// Most of the time the helper hears of the approval first.
#[tokio::test]
async fn an_approval_that_comes_together_with_an_interruption_does_not_count() {
    for signal in [Signal::INT, Signal::QUIT] {
        for _ in 0..15 {
            let directory = TempDir::new();
            let (tell, sudo) = std::sync::mpsc::channel::<Pid>();
            let sudo = std::sync::Mutex::new(sudo);
            stand_in_core(directory.path(), move |stream| {
                let pid = sudo.lock().unwrap().recv().unwrap();
                // Until it waits.
                std::thread::sleep(Duration::from_millis(30));
                kill_process(pid, signal).unwrap();
                say_approved(stream);
            });
            let mut sudo = Sudo::in_directory(directory.path());
            tell.send(Pid::from_child(&sudo.child)).unwrap();
            assert!(!sudo.ends().await, "{signal:?}");
        }
    }
}

/// Only the core knows whether a phone is asked. Until it has said so, nothing else does.
#[tokio::test]
async fn nobody_is_asked_before_the_core_says_so() {
    let directory = TempDir::new();
    stand_in_core(directory.path(), |stream| {
        std::thread::sleep(Duration::from_secs(2));
        say_approved(stream);
    });
    let mut sudo = Sudo::in_directory(directory.path());
    sudo.ends().await;
    let text = "Alohomora: not answering yet. Press Enter for password:";
    assert_eq!(sudo.shown().trim(), text);
}

/// The phone is told that it is over, and by nothing that alerts.
async fn it_leaves_the_phone(world: &World) {
    let pushes = world.relay.pushed(2).await;
    assert_eq!(pushes.len(), 2);
    assert!(!pushes[1].is_urgent);
    let mut session = connect(world).await;
    assert!(session.list().await.is_empty());
}

async fn a_core_that_does_not_come_back(kind: Kind) {
    let mut world = world(kind).await;
    let mut sudo = Sudo::waiting_for_the_core(&world, Duration::from_secs(1));
    first_version(&world, &mut sudo).await;
    world.kill_core().await;
    sudo.shows("Alohomora: stopped while you waited. Use your Linux password.")
        .await;
    assert!(!sudo.ends().await);
    sudo.leaves_nothing(&world).await;
    // It is back at last.
    world.start_core();
    it_leaves_the_phone(&world).await;
}

async fn sudo_ends_while_there_is_no_core(kind: Kind, signal: Signal) {
    let mut world = world(kind).await;
    let mut sudo = Sudo::start(&world);
    first_version(&world, &mut sudo).await;
    world.kill_core().await;
    sudo.shows("restarting").await;
    let start = Instant::now();
    sudo.signal(signal);
    sudo.leaves_nothing(&world).await;
    assert!(!sudo.ends().await);
    assert!(start.elapsed() < Duration::from_secs(1));
    world.start_core();
    it_leaves_the_phone(&world).await;
}

/// At the same moment, so that the helper has nothing left to read when it asks again.
async fn sudo_and_the_core_end_together(kind: Kind) {
    let mut world = world(kind).await;
    let mut sudo = Sudo::start(&world);
    first_version(&world, &mut sudo).await;
    let helper = sudo.helper();
    kill_process(helper, Signal::STOP).unwrap();
    world.kill_core().await;
    sudo.child.kill().unwrap();
    sudo.child.wait().unwrap();
    kill_process(helper, Signal::CONT).unwrap();
    sudo.leaves_nothing(&world).await;
    world.start_core();
    it_leaves_the_phone(&world).await;
}

async fn sudo_is_interrupted_while_there_is_no_core(kind: Kind) {
    sudo_ends_while_there_is_no_core(kind, Signal::INT).await;
}

async fn sudo_is_killed_while_there_is_no_core(kind: Kind) {
    sudo_ends_while_there_is_no_core(kind, Signal::KILL).await;
}

async fn enter_and_interruption_cancel_at_once(kind: Kind) {
    let world = world(kind).await;
    let mut session = None;
    for typed in [Some("secret\n"), None] {
        let mut sudo = Sudo::start(&world);
        sudo.shows("asking your phone").await;
        let session = match &mut session {
            None => {
                let session = session.insert(connect(&world).await);
                session.fetch().await;
                session
            }
            Some(session) => {
                assert!(matches!(session.next().await, Some(Body::Pending(_))));
                session
            }
        };
        let expected = match typed {
            Some(typed) => {
                sudo.terminal.write_all(typed.as_bytes()).unwrap();
                Outcome::PasswordChosen
            }
            None => {
                sudo.signal(Signal::INT);
                Outcome::Cancelled
            }
        };
        let settled = session.settled().await;
        assert_eq!(
            (
                settled.outcome(),
                &settled.answered_by[..],
                settled.by_another_device
            ),
            (expected, "", false)
        );
        assert!(!sudo.ends().await);
        sudo.leaves_nothing(&world).await;
    }
}

async fn a_file_that_changes_ends_it(kind: Kind) {
    let mut world = world(kind).await;
    let mut sudo = Sudo::start(&world);
    first_version(&world, &mut sudo).await;
    let change = |sudo: &Sudo| {
        let file = fs::OpenOptions::new().append(true).open(&sudo.script);
        file.unwrap().write_all(b"# something else\n").unwrap();
    };
    let refused = "Alohomora: refused, something changed after you were asked. Use your password or backup password.";
    world.kill_core().await;
    change(&sudo);
    world.start_core();
    sudo.shows(refused).await;
    assert!(!sudo.ends().await);
    it_leaves_the_phone(&world).await;

    // The same without a restart.
    let mut sudo = Sudo::start(&world);
    sudo.shows("asking your phone").await;
    let mut session = connect(&world).await;
    let shows = session.fetch().await;
    change(&sudo);
    let answer = shows.approve(&PHONE);
    assert_eq!(session.answer(answer).await, Outcome::Refused);
    sudo.shows(refused).await;
    assert!(!sudo.ends().await);
}

async fn nobody_can_present_the_id_of_another(kind: Kind) {
    let mut world = world(kind).await;
    let ticket = world.ask(lasting_sudo()).await;
    let claim = ticket.claim().unwrap().borrow().clone();
    let mut session = connect(&world).await;
    let before = session.fetch().await;
    world.kill_core().await;
    world.start_core();

    let mut other = Command::new("sleep").arg("60").spawn().unwrap();
    let later = Claim {
        asked_at: BootTime::now(),
        ..claim.clone()
    };
    let wrong = [
        // Another process, another command, a longer time, and what never could come back.
        (process(other.id()), Some([7; 32]), claim.clone()),
        (own_process(), Some([8; 32]), claim.clone()),
        (own_process(), Some([7; 32]), later),
        (own_process(), None, claim.clone()),
    ];
    let refused = |answer| matches!(answer, Err(NotAsked::NotTheSame));
    for (process, seen, claim) in wrong {
        let question = Question {
            process,
            seen,
            ..lasting_sudo()
        };
        assert!(refused(world.requests.ask_again(question, claim).await));
    }
    other.kill().unwrap();
    other.wait().unwrap();

    // None of that has harmed the one whose id it is. It cannot be there twice either.
    let again = || world.requests.ask_again(lasting_sudo(), claim.clone());
    let ticket = again().await.unwrap();
    assert!(refused(again().await));
    let mut session = connect(&world).await;
    let after = session.fetch().await;
    is_next_version(&before, &after);
    approve(&mut session, &after).await;
    assert!(matches!(ticket.ended().await, Ended::Approved(_)));
}

async fn an_old_answer_counts_for_nothing(kind: Kind) {
    let mut world = world(kind).await;
    let mut sudo = Sudo::start(&world);
    let before = first_version(&world, &mut sudo).await;
    world.kill_core().await;
    world.start_core();
    sudo.shows("reached your phone").await;
    let mut session = connect(&world).await;
    let after = session.fetch().await;
    let moved = Answer {
        request_hash: after.hash.as_bytes().to_vec(),
        ..before.approve(&PHONE)
    };
    // The last has the one-time number of before, sealed to the key of now.
    let old = [
        before.approve(&PHONE),
        before.deny(),
        moved,
        after.seal(&before.open(&PHONE)),
    ];
    for answer in old {
        session.say(answer).await;
    }
    approve(&mut session, &after).await;
    assert!(sudo.ends().await);
}

async fn a_denial_and_the_hour_end_sudo(kind: Kind) {
    let mut settings = slow_to_gather();
    settings.lifetime = Duration::from_secs(4);
    let mut world = World::with(kind, Sample::new().store, settings, None).await;
    let start = Instant::now();
    let mut sudo = Sudo::start(&world);
    first_version(&world, &mut sudo).await;
    // The time does not begin anew.
    world.kill_core().await;
    sleep(Duration::from_secs(1)).await;
    world.start_core();
    sudo.shows("Alohomora: expired. Use your password or backup password.")
        .await;
    assert!(start.elapsed() < Duration::from_secs(6));
    assert!(!sudo.ends().await);

    let mut sudo = Sudo::start(&world);
    sudo.shows("asking your phone").await;
    let mut session = connect(&world).await;
    let shows = session.fetch().await;
    assert_eq!(session.answer(shows.deny()).await, Outcome::Denied);
    sudo.shows("Alohomora: denied. Use your password or backup password.")
        .await;
    assert!(!sudo.ends().await);
}

/// With the relay gone, too.
async fn the_backup_password_approves_one_sudo(kind: Kind) {
    let mut world = world(kind).await;
    world.relay.stop();
    let right = PASSPHRASE.as_bytes();
    assert!(Sudo::password(&world, right).await);
    let with_zero = [right, b"\0"].concat();
    assert!(Sudo::password(&world, &with_zero).await);
    for wrong in [&b"wrong"[..], b"", &[b'x'; 5000]] {
        assert!(!Sudo::password(&world, wrong).await);
    }
    // The next sudo asks again.
    let mut sudo = Sudo::start(&world);
    sudo.shows("asking your phone").await;
    sudo.terminal.write_all(b"\n").unwrap();
    assert!(!sudo.ends().await);

    // Without the core, nobody knows it.
    world.kill_core().await;
    fs::remove_file(world.directory.0.join("sudo")).unwrap();
    assert!(!Sudo::password(&world, right).await);
}

async fn without_a_phone_there_is_no_wait(kind: Kind) {
    let sample = Sample::new();
    sample.store.revoke_device(&PHONE.id()).unwrap();
    let world = World::with(kind, sample.store, slow_to_gather(), None).await;
    let mut sudo = Sudo::start(&world);
    assert!(!sudo.ends().await);
    // And no word of asking one before.
    let text = "Alohomora: no phone is paired. Use your password or backup password.";
    assert_eq!(sudo.shown().trim_end(), text);
    assert!(Sudo::password(&world, PASSPHRASE.as_bytes()).await);
}
