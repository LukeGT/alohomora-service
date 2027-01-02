//! Real programs on a session bus of their own, the go-between as a process of its own, the core and a
//! phone behind a relay (6.16). The go-between is this very test program ([`act_as_the_go_between`]).
//!
//! It needs `dbus-daemon`, `secret-tool`, and Python with `secretstorage` (`ALOHOMORA_TEST_PYTHON` names
//! another one). CI has them. Without them, these tests say that they are skipped.

use std::{
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use alohomora_protocol::{
    approval_request::Action, host_message::Body, Answer, Outcome, Settled, Shown, Target,
};
use futures_util::StreamExt;
use rustix::process::{kill_process, Pid, Signal};
use tokio::{
    sync::mpsc,
    time::{sleep, timeout},
};
use zbus::{
    zvariant::{OwnedObjectPath, OwnedValue, Value},
    Connection, MatchRule, MessageStream,
};

use super::{
    phone::Session,
    restarts::{connect, is_next_version, slow_to_gather},
    scenarios::within_time,
    with_each_relay, Kind, World,
};
use crate::{
    go_between::{run, Patience, NAME},
    root_core::{
        requests::{
            tests::{phone::Shows, questions::sudo},
            Settings,
        },
        store::{Item, Store},
        tests::{
            sim_disk::{Fault, SimDisk},
            support::{collection_path, create, item_path, open, Sample, PHONE},
        },
    },
    test_support::{tied, PrivateBus},
};

with_each_relay!(
    secret_tool_stores_and_finds,
    a_restart_changes_nothing_for_a_program,
    a_store_and_a_deletion_survive_a_restart_too,
    a_program_that_goes_ends_its_request,
    a_program_that_goes_while_there_is_no_core,
    two_programs_that_want_the_same,
    a_denial_and_the_hour_end_it,
    what_was_not_approved_in_time_is_not_stored,
    what_the_disk_does_not_take_has_failed_for_everybody,
    reads_that_nobody_waits_for_make_room,
    an_unlock_waits_longer_than_a_call,
    a_store_waits_longer_than_a_call,
    a_longer_store_is_approved_for_itself_alone,
    a_store_that_nobody_wants_unlocked_is_withdrawn,
    several_longer_stores_have_answers_of_their_own,
    libsecret_stores_several_at_once,
    prompts_that_are_mixed_up_store_nothing_wrong,
    a_longer_store_survives_a_restart_of_the_core,
    a_longer_store_ends_with_its_program_or_the_go_between,
    a_longer_store_ends_with_the_hour,
    keyring_stores_as_before,
    a_late_approval_changes_nothing_but_what_a_prompt_waits_for,
    the_core_may_come_later,
    a_new_go_between_starts_anew,
    a_go_between_that_is_stopped_tells_who_waits,
    what_is_not_certain_is_never_nothing,
    before_the_setup_nothing_is_said_to_be_missing,
    python_does_everything,
    an_approval_is_for_one_call,
    labels_change_only_with_an_approval,
    prompts_belong_to_their_program,
    a_prompt_that_nobody_starts_is_taken_away,
    an_alias_is_only_what_it_was,
    what_a_program_can_look_at,
);

/// Set it to see that a program never needs an approval without a prompt: that fails at once then.
const NO_CALL: &str = "ALOHOMORA_TEST_NO_CALL";
/// Part of this program, because a virtual machine gets nothing else.
const STORAGE: &str = include_str!("../../../../tests/programs/storage.py");
const LIBSECRET: &str = include_str!("../../../../tests/programs/libsecret.py");
const KEYRINGS: &str = include_str!("../../../../tests/programs/keyrings.py");
/// In milliseconds. Otherwise it is as it is for real.
const CALL: &str = "ALOHOMORA_TEST_CALL";
const SOCKET: &str = "ALOHOMORA_TEST_SOCKET";
const ADDRESS: &str = "DBUS_SESSION_BUS_ADDRESS";
/// Long enough for a slow program to start its prompt.
const PROMPT_IDLE: Duration = Duration::from_secs(4);
const LIMIT: Duration = Duration::from_secs(30);

#[test]
#[ignore = "the tests here start it"]
fn act_as_the_go_between() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let end = runtime.block_on(async {
        let bus = std::env::var(ADDRESS).unwrap();
        let bus = zbus::connection::Builder::address(bus.as_str()).unwrap();
        let socket = std::env::var_os(SOCKET).unwrap();
        let patience = Patience {
            look: Duration::from_secs(5),
            back: Duration::from_secs(15),
            prompt: PROMPT_IDLE,
            call: match (std::env::var_os(NO_CALL), std::env::var(CALL)) {
                (Some(_), _) => Duration::ZERO,
                (None, Ok(call)) => Duration::from_millis(call.parse().unwrap()),
                (None, Err(_)) => Patience::default().call,
            },
            again: Patience::default().again,
        };
        let ready = std::future::pending();
        run(bus.build().await.unwrap(), socket.into(), patience, ready).await
    });
    end.unwrap();
}

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// What a program came to.
#[derive(Debug, PartialEq, Eq)]
struct End {
    code: Option<i32>,
    is_success: bool,
    output: String,
    errors: String,
}

impl Process {
    fn program(&mut self) -> &mut Child {
        &mut self.0
    }

    async fn ends(mut self) -> End {
        let end = Instant::now() + LIMIT;
        let status = loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < end, "it goes on");
            sleep(Duration::from_millis(10)).await;
        };
        let mut texts = [String::new(), String::new()];
        let child = self.program();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut texts[0])
            .unwrap();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut texts[1])
            .unwrap();
        let [output, errors] = texts;
        End {
            code: status.code(),
            is_success: status.success(),
            output,
            errors,
        }
    }
}

struct Programs {
    world: World,
    go_between: Process,
    address: String,
    _bus: PrivateBus,
}

fn python() -> String {
    std::env::var("ALOHOMORA_TEST_PYTHON").unwrap_or_else(|_| "python3".to_owned())
}

/// In CI, a test that does nothing is a failure.
fn has_tools() -> bool {
    let works = |name: &str, arguments: &[&str]| {
        let mut command = Command::new(name);
        command
            .args(arguments)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command.status().is_ok()
    };
    let has_library = Command::new(python())
        .args(["-I", "-c", "import secretstorage"])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    // `secret-tool` without arguments only says how it is used.
    let has_all = works("dbus-daemon", &["--version"]) && works("secret-tool", &[]) && has_library;
    if !has_all {
        assert!(
            std::env::var_os("CI").is_none(),
            "CI has to install the programs"
        );
        eprintln!("SKIPPED: dbus-daemon, secret-tool or secretstorage is missing");
    }
    has_all
}

fn settings() -> Settings {
    Settings {
        requests_per_minute: 1000,
        ..slow_to_gather()
    }
}

impl Programs {
    async fn new(kind: Kind) -> Option<Self> {
        Self::with(kind, Sample::new().store, settings()).await
    }

    async fn with(kind: Kind, store: Store<SimDisk>, settings: Settings) -> Option<Self> {
        Self::with_call(kind, store, settings, None).await
    }

    /// Programs are told after this time that a call takes too long.
    async fn with_call(
        kind: Kind,
        store: Store<SimDisk>,
        settings: Settings,
        call: Option<Duration>,
    ) -> Option<Self> {
        if !has_tools() {
            return None;
        }
        let world = World::with(kind, store, settings, None).await;
        let bus = PrivateBus::start(&world.directory.0);
        let address = bus.address.clone();
        let go_between = Self::start_with(&world, &address, call);
        let programs = Self {
            world,
            go_between,
            address,
            _bus: bus,
        };
        programs.is_ready().await;
        Some(programs)
    }

    fn start(world: &World, address: &str) -> Process {
        Self::start_with(world, address, None)
    }

    fn start_with(world: &World, address: &str, call: Option<Duration>) -> Process {
        let test = "network::relay::tests::programs::act_as_the_go_between";
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--ignored", "--exact", test])
            .env(SOCKET, world.directory.0.join("programs"))
            .env(ADDRESS, address)
            .envs(call.map(|call| (CALL, call.as_millis().to_string())))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        Process(tied(&mut command).spawn().unwrap())
    }

    async fn is_ready(&self) {
        let bus = self.connect().await;
        let bus = zbus::fdo::DBusProxy::new(&bus).await.unwrap();
        let end = Instant::now() + LIMIT;
        while !bus.name_has_owner(NAME.try_into().unwrap()).await.unwrap() {
            assert!(Instant::now() < end, "there is no go-between");
            sleep(Duration::from_millis(10)).await;
        }
    }

    async fn connect(&self) -> Connection {
        let bus = zbus::connection::Builder::address(self.address.as_str()).unwrap();
        bus.build().await.unwrap()
    }

    /// **Never without the address of this test's own bus**, or it would reach the user's.
    fn program(&self, name: &str) -> Command {
        let mut command = Command::new(name);
        command
            .env(ADDRESS, &self.address)
            .env("XDG_RUNTIME_DIR", &self.world.directory.0)
            .env("HOME", &self.world.directory.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn secret_tool(&self, arguments: &[&str]) -> Process {
        self.secret_tool_with(arguments, "")
    }

    fn secret_tool_with(&self, arguments: &[&str], input: &str) -> Process {
        let mut command = self.program("secret-tool");
        let mut child = tied(command.args(arguments)).spawn().unwrap();
        // Dropping it ends the input.
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
        Process(child)
    }

    fn look_up_one(&self) -> Process {
        self.secret_tool(&["lookup", "service", "one"])
    }

    /// It unlocks one item, waits for a line, and then prints its secret.
    fn python_reads(&self, service: &str) -> Process {
        self.python(STORAGE, &["read", service])
    }

    fn python(&self, script: &str, arguments: &[&str]) -> Process {
        let mut command = self.program(&python());
        command.args(["-I", "-c", script]).args(arguments);
        Process(tied(&mut command).spawn().unwrap())
    }

    /// As systemd does it.
    async fn stop_go_between(&mut self) {
        let go_between = self.go_between.program();
        kill_process(Pid::from_child(go_between), Signal::TERM).unwrap();
        let end = Instant::now() + LIMIT;
        while go_between.try_wait().unwrap().is_none() {
            assert!(Instant::now() < end, "it goes on");
            sleep(Duration::from_millis(10)).await;
        }
        assert!(go_between.wait().unwrap().success());
    }

    fn value_of(&self, label: &str) -> Option<Vec<u8>> {
        let master = PHONE.unlock(&self.world.store).unwrap();
        let attributes = [("service".to_owned(), label.to_owned())].into();
        let items = self.world.store.search(&attributes).unwrap();
        let item = items.first()?;
        Some(
            self.world
                .store
                .read_secret(&master, &item.id)
                .unwrap()
                .to_vec(),
        )
    }

    async fn approves(&self, session: &mut Session<'_>) -> Action {
        let shows = asked(session).await;
        assert_eq!(
            answer(session, shows.approve(&PHONE)).await,
            Outcome::Approved
        );
        shows.request.action.unwrap()
    }
}

async fn settled(session: &mut Session<'_>) -> Settled {
    loop {
        match session.next().await.expect("the connection ended") {
            Body::Settled(settled) => return settled,
            Body::AllPendingSent(_) => {}
            other => panic!("{other:?}"),
        }
    }
}

async fn answer(session: &mut Session<'_>, answer: Answer) -> Outcome {
    let hash = answer.request_hash.clone();
    session.say(answer).await;
    let settled = settled(session).await;
    assert_eq!(settled.request_hash, hash);
    settled.outcome()
}

/// The next request that comes, of which the phone posts a notification.
async fn asked(session: &mut Session<'_>) -> Shows {
    loop {
        match session.next().await.expect("the connection ended") {
            Body::Pending(pending) => {
                let shows = session.check(pending);
                session.say(shows.received(Shown::Notified)).await;
                return shows;
            }
            Body::AllPendingSent(_) => {}
            other => panic!("{other:?}"),
        }
    }
}

fn shown_label(target: &Target) -> &str {
    target.label.as_deref().unwrap_or("(none)")
}

fn read_labels(action: &Action) -> Vec<&str> {
    let Action::Read(read) = action else {
        panic!("{action:?}");
    };
    read.targets.iter().map(shown_label).collect()
}

fn found(value: &str) -> End {
    End {
        code: Some(0),
        is_success: true,
        output: value.to_owned(),
        errors: String::new(),
    }
}

/// How `secret-tool` ends if there is nothing, or if it was denied.
fn nothing() -> End {
    End {
        code: Some(1),
        is_success: false,
        ..found("")
    }
}

async fn secret_tool_stores_and_finds(kind: Kind) {
    let Some(programs) = Programs::new(kind).await else {
        return;
    };
    // Nobody is asked for what is not there.
    let look_up = || programs.secret_tool(&["lookup", "service", "new"]);
    assert_eq!(look_up().ends().await, nothing());

    let store = |label: &str, value: &str| {
        let label = format!("--label={label}");
        programs.secret_tool_with(&["store", &label, "service", "new"], value)
    };
    let tool = store("New", "first value");
    let mut session = connect(&programs.world).await;
    let Action::Write(write) = programs.approves(&mut session).await else {
        panic!("it does not write");
    };
    let target = write.target.unwrap();
    assert_eq!(
        (target.collection.as_str(), shown_label(&target)),
        ("Default", "New")
    );
    assert!(target
        .attributes
        .iter()
        .any(|one| one.key == "service" && one.value == "new"));
    assert!(!write.replaces);
    assert_eq!(tool.ends().await, found(""));

    let tool = look_up();
    assert_eq!(read_labels(&programs.approves(&mut session).await), ["New"]);
    assert_eq!(tool.ends().await, found("first value"));

    // The same attributes: the same item.
    let tool = store("Newer", "second value");
    let Action::Write(write) = programs.approves(&mut session).await else {
        panic!("it does not write");
    };
    assert!(write.replaces);
    assert_eq!(tool.ends().await, found(""));
    let search = programs.secret_tool(&["search", "service", "new"]);
    assert_eq!(
        read_labels(&programs.approves(&mut session).await),
        ["Newer"]
    );
    let shown = search.ends().await;
    assert!(
        shown.is_success && shown.output.contains("secret = second value"),
        "{shown:?}"
    );
    assert!(shown.output.contains("label = Newer"), "{shown:?}");

    // It only looks for items that are unlocked, and nothing is before it is approved (libsecret 0.21).
    let tool = programs.secret_tool(&["clear", "service", "new"]);
    assert_eq!(tool.ends().await, nothing());
    assert_eq!(programs.value_of("new").unwrap(), b"second value");
}

async fn a_restart_changes_nothing_for_a_program(kind: Kind) {
    let Some(mut programs) = Programs::new(kind).await else {
        return;
    };
    let tool = programs.look_up_one();
    let mut session = connect(&programs.world).await;
    let first = asked(&mut session).await;
    let requester = first.request.requester.as_ref().unwrap();
    assert_eq!(requester.uid, rustix::process::getuid().as_raw());
    assert_eq!(requester.chain[0].comm, "secret-tool");
    assert_eq!(requester.chain[0].pid, tool.0.id());
    let line = requester.chain[0].command_line.as_ref().unwrap();
    assert_eq!(line.start, b"secret-tool lookup service one");

    programs.world.stop_core().await;
    assert!(session.next().await.is_none());
    sleep(Duration::from_millis(500)).await;
    programs.world.start_core();
    let mut session = connect(&programs.world).await;
    let second = asked(&mut session).await;
    is_next_version(&first, &second);
    // What was meant for the version before is nothing now.
    session.say(first.approve(&PHONE)).await;

    programs.world.kill_core().await;
    programs.world.start_core();
    let mut session = connect(&programs.world).await;
    let third = asked(&mut session).await;
    is_next_version(&second, &third);
    assert_eq!(
        answer(&mut session, third.approve(&PHONE)).await,
        Outcome::Approved
    );
    assert_eq!(tool.ends().await, found("secret value one"));
    // One request, and one push message at most.
    let pushes = programs.world.relay.pushes.lock().unwrap().len();
    assert!(pushes <= 1, "{pushes} push messages");
}

async fn a_store_and_a_deletion_survive_a_restart_too(kind: Kind) {
    let Some(mut programs) = Programs::new(kind).await else {
        return;
    };
    let arguments = ["store", "--label=New", "service", "new"];
    let tool = programs.secret_tool_with(&arguments, "the value");
    let mut session = connect(&programs.world).await;
    let first = asked(&mut session).await;
    programs.world.kill_core().await;
    programs.world.start_core();
    let mut session = connect(&programs.world).await;
    let second = asked(&mut session).await;
    is_next_version(&first, &second);
    assert_eq!(
        answer(&mut session, second.approve(&PHONE)).await,
        Outcome::Approved
    );
    assert_eq!(tool.ends().await, found(""));
    assert_eq!(programs.value_of("new").unwrap(), b"the value");

    let bus = programs.connect().await;
    let (item, _) = find(&bus, "new").await;
    let deleted = tokio::spawn(async move { call(&bus, &item, ITEM, "Delete", &()).await });
    let first = asked(&mut session).await;
    assert!(matches!(first.request.action, Some(Action::Delete(_))));
    programs.world.stop_core().await;
    programs.world.start_core();
    let mut session = connect(&programs.world).await;
    let second = asked(&mut session).await;
    is_next_version(&first, &second);
    assert_eq!(
        answer(&mut session, second.approve(&PHONE)).await,
        Outcome::Approved
    );
    // Without a prompt.
    let (prompt,): (OwnedObjectPath,) = deleted
        .await
        .unwrap()
        .unwrap()
        .body()
        .deserialize()
        .unwrap();
    assert_eq!(prompt.as_str(), "/");
    assert_eq!(programs.value_of("new"), None);
}

async fn a_program_that_goes_ends_its_request(kind: Kind) {
    let Some(programs) = Programs::new(kind).await else {
        return;
    };
    let mut session = None;
    for arguments in [
        &["lookup", "service", "one"][..],
        &["store", "--label=New", "service", "new"],
    ] {
        let tool = programs.secret_tool_with(arguments, "value");
        if session.is_none() {
            session = Some(connect(&programs.world).await);
        }
        let session = session.as_mut().unwrap();
        let shows = asked(session).await;
        drop(tool);
        let settled = settled(session).await;
        assert_eq!(settled.outcome(), Outcome::Cancelled);
        assert_eq!(settled.request_hash, shows.hash.as_bytes());
    }
    assert_eq!(programs.value_of("new"), None);
}

async fn a_program_that_goes_while_there_is_no_core(kind: Kind) {
    let Some(mut programs) = Programs::new(kind).await else {
        return;
    };
    let tool = programs.look_up_one();
    programs.world.relay.pushed(1).await;
    let mut session = connect(&programs.world).await;
    asked(&mut session).await;
    session.leave().await;
    // The go-between has been told that the phone shows it.
    sleep(Duration::from_millis(500)).await;
    programs.world.kill_core().await;
    // The go-between has noticed.
    sleep(Duration::from_millis(500)).await;
    drop(tool);
    sleep(Duration::from_millis(500)).await;
    programs.world.start_core();
    // The quiet one, with which the notification goes.
    let pushes = programs.world.relay.pushed(2).await;
    assert!(!pushes[1].is_urgent);
    let mut session = connect(&programs.world).await;
    assert!(session.list().await.is_empty());
}

async fn two_programs_that_want_the_same(kind: Kind) {
    let Some(programs) = Programs::new(kind).await else {
        return;
    };
    let tools = [programs.look_up_one(), programs.look_up_one()];
    let mut session = connect(&programs.world).await;
    let mut requests = HashMap::new();
    for _ in 0..2 {
        let shows = asked(&mut session).await;
        let pid = shows.request.requester.as_ref().unwrap().chain[0].pid;
        requests.insert(pid, shows);
    }
    let [first, second] = tools;
    let [allowed, denied] = [&first, &second].map(|tool| requests.remove(&tool.0.id()).unwrap());
    // Each has an answer of its own.
    assert_eq!(
        answer(&mut session, allowed.approve(&PHONE)).await,
        Outcome::Approved
    );
    assert_eq!(first.ends().await, found("secret value one"));
    assert_eq!(answer(&mut session, denied.deny()).await, Outcome::Denied);
    assert_eq!(second.ends().await, nothing());
}

async fn a_denial_and_the_hour_end_it(kind: Kind) {
    let settings = Settings {
        lifetime: Duration::from_secs(4),
        ..settings()
    };
    let Some(programs) = Programs::with(kind, Sample::new().store, settings).await else {
        return;
    };
    let arguments = ["store", "--label=New", "service", "new"];
    let tools = [
        programs.look_up_one(),
        programs.secret_tool_with(&arguments, "value"),
    ];
    let mut session = connect(&programs.world).await;
    let shown = [asked(&mut session).await, asked(&mut session).await];
    for shows in shown {
        assert_eq!(answer(&mut session, shows.deny()).await, Outcome::Denied);
    }
    for tool in tools {
        let end = tool.ends().await;
        assert!(!end.is_success && end.output.is_empty(), "{end:?}");
    }
    let tool = programs.look_up_one();
    asked(&mut session).await;
    assert_eq!(settled(&mut session).await.outcome(), Outcome::Expired);
    assert_eq!(tool.ends().await, nothing());
    assert_eq!(programs.value_of("new"), None);
}

/// What each program does that stores a secret, and what it says if that fails.
const STORES: [(&str, &str); 3] = [
    ("secret-tool", "secret-tool: Alohomora: "),
    ("store-locked", "Alohomora: "),
    // The library unlocks first, which waits for an hour, and says itself that it is still locked.
    ("store", "LockedException"),
];

impl Programs {
    fn stores(&self, how: &str) -> Process {
        if how == "secret-tool" {
            let arguments = ["store", "--label=New", "service", "new"];
            return self.secret_tool_with(&arguments, "the value");
        }
        self.python(STORAGE, &[how])
    }

    fn was_not_stored(&self, how: &str, end: &End, said: &str, why: &str) {
        eprintln!("{how}, {why}: {end:?}");
        assert_eq!(
            (end.code, end.output.as_str()),
            (Some(1), ""),
            "{how}: {end:?}"
        );
        assert!(end.errors.contains(said), "{how}: {end:?}");
        assert!(
            said == "LockedException" || end.errors.contains(why),
            "{how}: {end:?}"
        );
        assert_eq!(self.value_of("new"), None, "{how}");
    }
}

async fn what_was_not_approved_in_time_is_not_stored(kind: Kind) {
    let hour = Duration::from_secs(5);
    let settings = Settings {
        lifetime: hour,
        ..settings()
    };
    let Some(programs) = Programs::with(kind, Sample::new().store, settings).await else {
        return;
    };
    let mut session = None;
    for (how, said) in STORES {
        for is_denied in [true, false] {
            let program = programs.stores(how);
            if session.is_none() {
                session = Some(connect(&programs.world).await);
            }
            let session = session.as_mut().unwrap();
            let shows = asked(session).await;
            let why = match is_denied {
                true => {
                    assert_eq!(answer(session, shows.deny()).await, Outcome::Denied);
                    "denied"
                }
                false => {
                    assert_eq!(settled(session).await.outcome(), Outcome::Expired);
                    "expired"
                }
            };
            programs.was_not_stored(how, &program.ends().await, said, why);
        }
    }
    drop(programs);

    // Too late for the program, and not for the phone.
    let Some(programs) = Programs::new(kind).await else {
        return;
    };
    let bus = programs.connect().await;
    let transfer = session_of(&bus).await;
    let (how, said) = STORES[1];
    let program = programs.stores(how);
    // This one stays on the bus.
    let label = Value::from("New");
    let attributes = Value::from(HashMap::from([("service", "new")]));
    let properties = HashMap::from([
        ("org.freedesktop.Secret.Item.Label", label),
        ("org.freedesktop.Secret.Item.Attributes", attributes),
    ]);
    let secret = (
        &transfer,
        vec![0_u8; 0],
        b"the value".to_vec(),
        "text/plain",
    );
    let body = (properties, secret, false);
    let default = format!("{BASE}/aliases/default");
    let stays = call(&bus, &default, COLLECTION, "CreateItem", &body);
    let phone = async {
        let mut session = connect(&programs.world).await;
        let mut shown = Vec::new();
        for _ in 0..2 {
            shown.push(asked(&mut session).await);
        }
        for _ in 0..2 {
            assert_eq!(settled(&mut session).await.outcome(), Outcome::Cancelled);
        }
        for shows in shown {
            session.say(shows.approve(&PHONE)).await;
        }
        sleep(Duration::from_secs(2)).await;
    };
    let start = Instant::now();
    let (error, ()) = tokio::join!(stays, phone);
    assert_eq!(error.unwrap_err(), IS_LOCKED);
    assert!(start.elapsed() > Duration::from_secs(20));
    programs.was_not_stored(how, &program.ends().await, said, "not approved in time");
}

async fn what_the_disk_does_not_take_has_failed_for_everybody(kind: Kind) {
    let sample = Sample::new();
    let disk = sample.disk.clone();
    let Some(programs) = Programs::with(kind, sample.store, settings()).await else {
        return;
    };
    let mut session = None;
    // The last one only has the collection unlocked, and the phone hears that it is.
    for (how, said) in &STORES[..2] {
        let program = programs.stores(how);
        if session.is_none() {
            session = Some(connect(&programs.world).await);
        }
        let session = session.as_mut().unwrap();
        let shows = asked(session).await;
        disk.fail_after(0, Fault::ReadOnly);
        assert_eq!(
            answer(session, shows.approve(&PHONE)).await,
            Outcome::Failed,
            "{how}"
        );
        programs.was_not_stored(how, &program.ends().await, said, "read-only filesystem");
        disk.repair();
    }
}

/// For a program that stays on the bus. It is told that each of these failed.
async fn a_late_approval_changes_nothing_but_what_a_prompt_waits_for(kind: Kind) {
    let sample = Sample::new();
    let (disk, other) = (sample.disk.clone(), sample.collections[1]);
    let Some(programs) = Programs::with(kind, sample.store, settings()).await else {
        return;
    };
    let bus = programs.connect().await;
    let transfer = session_of(&bus).await;
    let (item, _) = find(&bus, "one").await;
    let other = crate::go_between::path_of(&other);
    let default = format!("{BASE}/aliases/default");
    // This one has a prompt, and waits as long as that.
    let label = Value::from("Prompted");
    let properties = HashMap::from([("org.freedesktop.Secret.Collection.Label", label)]);
    let made = call(&bus, BASE, SERVICE, "CreateCollection", &(properties, "")).await;
    let (_, prompt): (OwnedObjectPath, OwnedObjectPath) =
        made.unwrap().body().deserialize().unwrap();
    let prompted = start(&bus, &prompt).await;

    let set = |path: OwnedObjectPath, interface: &'static str, name: &'static str, value| {
        let bus = bus.clone();
        async move {
            let body: (_, _, Value<'static>) = (interface, name, value);
            call(&bus, &path, "org.freedesktop.DBus.Properties", "Set", &body).await
        }
    };
    let secret = || (&transfer, vec![0_u8; 0], b"new".to_vec(), "text/plain");
    let create = (HashMap::<&str, Value>::new(), secret(), false);
    let attributes = Value::from(HashMap::from([("service", "other")]));
    let set_secret = (secret(),);
    let changes = async {
        tokio::join!(
            call(&bus, &default, COLLECTION, "CreateItem", &create),
            call(&bus, &item, ITEM, "SetSecret", &set_secret),
            call(&bus, &item, ITEM, "Delete", &()),
            call(&bus, &other, COLLECTION, "Delete", &()),
            set(item.clone(), ITEM, "Label", Value::from("New")),
            set(item.clone(), ITEM, "Attributes", attributes),
            set(other.clone(), COLLECTION, "Label", Value::from("New")),
        )
    };
    let before = disk.all_contents();
    let phone = async {
        let mut session = connect(&programs.world).await;
        let mut shown = Vec::new();
        for _ in 0..8 {
            shown.push(asked(&mut session).await);
        }
        for _ in 0..7 {
            assert_eq!(settled(&mut session).await.outcome(), Outcome::Cancelled);
        }
        let is_prompted =
            |shows: &Shows| matches!(shows.request.action, Some(Action::CreateCollection(_)));
        let (prompted, late): (Vec<_>, Vec<_>) = shown.into_iter().partition(is_prompted);
        assert_eq!(late.len(), 7);
        for shows in late {
            session.say(shows.approve(&PHONE)).await;
        }
        sleep(Duration::from_secs(1)).await;
        (session, prompted)
    };
    let begin = Instant::now();
    let (ends, (session, shown)) = tokio::join!(changes, phone);
    assert!(begin.elapsed() > Duration::from_secs(20));
    let (a, b, c, d, e, f, g) = ends;
    assert_eq!(a.unwrap_err(), IS_LOCKED);
    for end in [b, c, d, e, f, g] {
        assert_eq!(end.unwrap_err(), DENIED);
    }
    assert_eq!(disk.all_contents(), before);
    // Those answers were for nothing that waits, so the phone was thrown out.
    drop(session);
    let mut session = connect(&programs.world).await;
    let [_] = &shown[..] else {
        panic!("{} prompts", shown.len());
    };
    programs.approves(&mut session).await;
    assert!(!prompted.await);
    assert_eq!(programs.world.store.collections().unwrap().len(), 3);
}

async fn reads_that_nobody_waits_for_make_room(kind: Kind) {
    let Some(programs) = Programs::new(kind).await else {
        return;
    };
    let bus = programs.connect().await;
    let transfer = session_of(&bus).await;
    let (item, _) = find(&bus, "one").await;
    let begin = Instant::now();
    // It stays on the bus, but does not listen any more.
    for _ in 0..10 {
        let called = get(&bus, &item, &transfer);
        assert!(timeout(Duration::from_millis(100), called).await.is_err());
    }
    let ask_for_sudo = || {
        let mut question = sudo();
        question.requester.uid = rustix::process::getuid().as_raw();
        programs.world.requests.ask(question)
    };
    let mut phone = connect(&programs.world).await;
    for _ in 0..10 {
        asked(&mut phone).await;
    }
    assert!(ask_for_sudo().await.is_err());
    assert_eq!(programs.look_up_one().ends().await, nothing());
    for _ in 0..10 {
        assert_eq!(settled(&mut phone).await.outcome(), Outcome::Cancelled);
    }
    assert!(begin.elapsed() < Duration::from_secs(28));

    let _sudo = ask_for_sudo().await.unwrap();
    asked(&mut phone).await;
    let tool = programs.look_up_one();
    programs.approves(&mut phone).await;
    assert_eq!(tool.ends().await, found("secret value one"));
}

/// `secret-tool lookup` is also what the AWS helper runs.
async fn an_unlock_waits_longer_than_a_call(kind: Kind) {
    let Some(programs) = Programs::new(kind).await else {
        return;
    };
    let tool = programs.look_up_one();
    let mut phone = connect(&programs.world).await;
    let shows = asked(&mut phone).await;
    phone.stays_for(Duration::from_secs(27)).await;
    assert_eq!(
        answer(&mut phone, shows.approve(&PHONE)).await,
        Outcome::Approved
    );
    assert_eq!(tool.ends().await, found("secret value one"));
}

/// Shorter than it is, so that the tests need not wait for it.
const SHORT_CALL: Duration = Duration::from_secs(2);

impl Programs {
    async fn with_short_calls(kind: Kind) -> Option<Self> {
        let call = Some(SHORT_CALL);
        Self::with_call(kind, Sample::new().store, settings(), call).await
    }

    /// A phone that is connected, which needs a request.
    async fn phone(&self) -> Session<'static> {
        let tool = self.look_up_one();
        let mut phone = connect(&self.world).await;
        let shows = asked(&mut phone).await;
        assert!(matches!(shows.request.action, Some(Action::Read(_))));
        assert_eq!(answer(&mut phone, shows.deny()).await, Outcome::Denied);
        tool.ends().await;
        phone
    }

    /// No request waits, so the user's places are free, and the phone was asked nothing since.
    async fn is_quiet(&self, phone: &mut Session<'_>) {
        assert!(self.world.requests.list().await.unwrap().is_empty());
        let heard = timeout(Duration::from_millis(500), phone.next()).await;
        assert!(heard.is_err(), "{heard:?}");
    }
}

/// With the real times. The phone is asked once for each, whatever the program does behind that.
async fn a_store_waits_longer_than_a_call(kind: Kind) {
    let Some(programs) = Programs::new(kind).await else {
        return;
    };
    let begin = Instant::now();
    let store = |service: &str| {
        let arguments = ["store", "--label=New", "service", service];
        programs.secret_tool_with(&arguments, "the value")
    };
    let approved = store("new");
    let mut phone = connect(&programs.world).await;
    let first = asked(&mut phone).await;
    let denied = store("denied");
    let second = asked(&mut phone).await;
    // These take it for the end, and behave as they did.
    let python = programs.stores("store-locked");
    let third = asked(&mut phone).await;
    let item = programs.python(LIBSECRET, &["item"]);
    let fourth = asked(&mut phone).await;
    let ((), ()) = tokio::join!(
        async {
            for mut ends in [python.ends(), item.ends()].map(Box::pin) {
                let end = ends.as_mut().await;
                assert!(!end.is_success && end.output.is_empty(), "{end:?}");
                assert!(end.errors.contains("not approved in time"), "{end:?}");
            }
            let waited = begin.elapsed();
            assert!(waited > Duration::from_secs(23) && waited < Duration::from_secs(28));
        },
        async {
            let mut withdrawn = vec![third.hash, fourth.hash];
            for _ in 0..2 {
                let settled = settled(&mut phone).await;
                assert_eq!(settled.outcome(), Outcome::Cancelled);
                withdrawn.retain(|hash| hash.as_bytes()[..] != settled.request_hash);
            }
            assert!(withdrawn.is_empty());
        },
    );

    phone
        .stays_for(Duration::from_secs(32).saturating_sub(begin.elapsed()))
        .await;
    let outcome = answer(&mut phone, first.approve(&PHONE)).await;
    assert_eq!(outcome, Outcome::Approved);
    // It was stored by then.
    assert_eq!(programs.value_of("new").unwrap(), b"the value");
    assert_eq!(approved.ends().await, found(""));
    assert_eq!(answer(&mut phone, second.deny()).await, Outcome::Denied);
    let end = denied.ends().await;
    assert_eq!((end.code, end.output.as_str()), (Some(1), ""));
    assert!(end.errors.contains("Alohomora: denied"), "{end:?}");
    assert_eq!(programs.value_of("denied"), None);
    programs.is_quiet(&mut phone).await;
}

/// A program that does by itself what libsecret does.
struct Storing {
    bus: Connection,
    session: OwnedObjectPath,
}

const DEFAULT: &str = "/org/freedesktop/secrets/aliases/default";
const IS_LOCKED: &str = "org.freedesktop.Secret.Error.IsLocked";
const DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";

impl Storing {
    async fn new(programs: &Programs) -> Self {
        let bus = programs.connect().await;
        let session = session_of(&bus).await;
        Self { bus, session }
    }

    async fn create(&self, label: &str, service: &str, value: &str) -> Result<(), String> {
        let attributes = HashMap::from([("service", service)]);
        let properties = HashMap::from([
            (format!("{ITEM}.Label"), Value::from(label)),
            (format!("{ITEM}.Attributes"), Value::from(attributes)),
        ]);
        let secret = (
            &self.session,
            Vec::<u8>::new(),
            value.as_bytes(),
            "text/plain",
        );
        let body = (properties, secret, true);
        let called = call(&self.bus, DEFAULT, COLLECTION, "CreateItem", &body);
        called.await.map(|_| ())
    }

    /// The first call, which takes too long. Returns what the phone was asked.
    async fn begins(&self, service: &str, phone: &mut Session<'_>) -> Shows {
        let (ended, shows) = tokio::join!(self.create("New", service, service), asked(phone));
        assert_eq!(ended.unwrap_err(), IS_LOCKED);
        shows
    }

    async fn unlocks(&self, path: &str) -> OwnedObjectPath {
        unlock(&self.bus, &[&path.try_into().unwrap()]).await
    }

    /// The prompt is started. What is returned ends with whether it was dismissed.
    async fn waits(&self) -> impl std::future::Future<Output = bool> {
        start(&self.bus, &self.unlocks(DEFAULT).await).await
    }
}

async fn a_longer_store_is_approved_for_itself_alone(kind: Kind) {
    let Some(programs) = Programs::with_short_calls(kind).await else {
        return;
    };
    let (own, other) = (Storing::new(&programs).await, Storing::new(&programs).await);
    let mut phone = programs.phone().await;
    let (one, _) = find(&own.bus, "one").await;
    let shows = own.begins("new", &mut phone).await;
    // Another program cannot take it over.
    let others = other.unlocks(DEFAULT).await;
    let ended = own.waits().await;
    phone.say(shows.approve(&PHONE)).await;
    assert!(!ended.await);
    call(&other.bus, &others, PROMPT, "Dismiss", &())
        .await
        .unwrap();

    // Nothing is unlocked by it, for nobody.
    for bus in [&own.bus, &other.bus] {
        assert!(!find(bus, "one").await.1);
    }
    // Everything else is a request of its own, and is not stored.
    let different = [
        other.create("New", "new", "new"),
        own.create("Other", "new", "new"),
        own.create("New", "other", "new"),
        own.create("New", "new", "other"),
    ];
    let reads = get(&own.bus, &one, &own.session);
    let phones = async {
        let mut shown = Vec::new();
        for _ in 0..5 {
            shown.push(asked(&mut phone).await);
        }
        for shows in shown {
            phone.say(shows.deny()).await;
            assert_eq!(settled(&mut phone).await.outcome(), Outcome::Denied);
        }
    };
    let (ends, read, ()) = tokio::join!(futures_util::future::join_all(different), reads, phones);
    for end in ends {
        assert_eq!(end.unwrap_err(), DENIED);
    }
    assert_eq!(read.unwrap_err(), DENIED);
    assert_eq!(programs.value_of("new"), None);

    // The phone hears of it only now.
    own.create("New", "new", "new").await.unwrap();
    assert_eq!(settled(&mut phone).await.outcome(), Outcome::Approved);
    assert_eq!(programs.value_of("new").unwrap(), b"new");
    // Once.
    let (again, ()) = tokio::join!(own.create("New", "new", "new"), async {
        let shows = asked(&mut phone).await;
        assert_eq!(answer(&mut phone, shows.deny()).await, Outcome::Denied);
    });
    assert_eq!(again.unwrap_err(), DENIED);
    programs.is_quiet(&mut phone).await;
}

async fn a_store_that_nobody_wants_unlocked_is_withdrawn(kind: Kind) {
    let Some(programs) = Programs::with_short_calls(kind).await else {
        return;
    };
    let own = Storing::new(&programs).await;
    let mut phone = programs.phone().await;
    for how in ["nothing", "another", "prompt", "dismissed", "unused"] {
        let shows = own.begins("new", &mut phone).await;
        let begin = Instant::now();
        let limit = match how {
            "nothing" => 4,
            "another" => {
                // Another collection, and an item in this one. Their prompts are not for the store.
                let (item, _) = find(&own.bus, "one").await;
                own.unlocks(&item).await;
                let other = programs.world.store.collections().unwrap();
                let is_default = |one: &crate::root_core::store::Collection| {
                    one.info.aliases.contains("default")
                };
                let other = other.iter().find(|one| !is_default(one)).unwrap();
                own.unlocks(&crate::go_between::path_of(&other.id)).await;
                4
            }
            "prompt" => {
                own.unlocks(DEFAULT).await;
                PROMPT_IDLE.as_secs() + 2
            }
            "dismissed" => {
                let prompt = own.unlocks(DEFAULT).await;
                let ended = start(&own.bus, &prompt).await;
                call(&own.bus, &prompt, PROMPT, "Dismiss", &())
                    .await
                    .unwrap();
                assert!(ended.await);
                1
            }
            _ => {
                let ended = own.waits().await;
                phone.say(shows.approve(&PHONE)).await;
                assert!(!ended.await);
                crate::program_socket::GRANT.as_secs() + 1
            }
        };
        assert_eq!(
            settled(&mut phone).await.outcome(),
            Outcome::Cancelled,
            "{how}"
        );
        assert!(begin.elapsed() < Duration::from_secs(limit), "{how}");
        if how == "nothing" {
            assert!(begin.elapsed() > Duration::from_secs(1));
        }
        programs.is_quiet(&mut phone).await;
    }
    assert_eq!(programs.value_of("new"), None);
}

async fn several_longer_stores_have_answers_of_their_own(kind: Kind) {
    let Some(programs) = Programs::with_short_calls(kind).await else {
        return;
    };
    let own = Storing::new(&programs).await;
    let mut phone = programs.phone().await;
    let services = ["a", "b", "c"];
    let own = &own;
    // One after the other, so that the prompts can be told apart.
    let calls = [0, 1, 2].map(|at| async move {
        sleep(Duration::from_millis(100 * at)).await;
        let service = services[at as usize];
        own.create("New", service, service).await
    });
    let (ends, shown) = tokio::join!(futures_util::future::join_all(calls), async {
        let mut shown = HashMap::new();
        for _ in services {
            let shows = asked(&mut phone).await;
            let Some(Action::Write(write)) = &shows.request.action else {
                panic!("it does not write");
            };
            let service = write.target.as_ref().unwrap().attributes[0].value.clone();
            shown.insert(service, shows);
        }
        shown
    });
    for end in ends {
        assert_eq!(end.unwrap_err(), IS_LOCKED);
    }
    let mut prompts = Vec::new();
    for _ in services {
        prompts.push(own.waits().await);
    }
    // Each is answered by itself, and not in their order. The prompts are in the order of the errors, which
    // is that of the calls.
    let [a, b, c] = <[_; 3]>::try_from(prompts).ok().unwrap();
    phone.say(shown["c"].approve(&PHONE)).await;
    assert!(!c.await);
    own.create("New", "c", "c").await.unwrap();
    assert_eq!(settled(&mut phone).await.outcome(), Outcome::Approved);
    assert_eq!(answer(&mut phone, shown["a"].deny()).await, Outcome::Denied);
    assert!(a.await);
    assert_eq!(own.create("New", "a", "a").await.unwrap_err(), DENIED);
    phone.say(shown["b"].approve(&PHONE)).await;
    assert!(!b.await);
    own.create("New", "b", "b").await.unwrap();
    assert_eq!(settled(&mut phone).await.outcome(), Outcome::Approved);
    assert_eq!(
        services.map(|service| programs.value_of(service)),
        [None, Some(b"b".to_vec()), Some(b"c".to_vec())]
    );
    programs.is_quiet(&mut phone).await;
}

/// In threads, each of which waits for its own.
async fn libsecret_stores_several_at_once(kind: Kind) {
    let Some(programs) = Programs::with_short_calls(kind).await else {
        return;
    };
    let mut phone = programs.phone().await;
    let program = programs.python(LIBSECRET, &["stores", "a", "b", "c"]);
    let mut shown = Vec::new();
    for _ in 0..3 {
        shown.push(asked(&mut phone).await);
    }
    phone.stays_for(SHORT_CALL + Duration::from_secs(2)).await;
    for shows in shown.iter().rev() {
        let Some(Action::Write(write)) = &shows.request.action else {
            panic!("it does not write");
        };
        let is_b = write
            .target
            .as_ref()
            .unwrap()
            .attributes
            .iter()
            .any(|one| one.value == "b");
        let (said, outcome) = match is_b {
            true => (shows.deny(), Outcome::Denied),
            false => (shows.approve(&PHONE), Outcome::Approved),
        };
        assert_eq!(answer(&mut phone, said).await, outcome);
    }
    let end = program.ends().await;
    assert_eq!(
        end.output, "a stored\nb Alohomora: denied\nc stored\n",
        "{end:?}"
    );
    assert_eq!(
        ["a", "b", "c"].map(|service| programs.value_of(service).is_some()),
        [true, false, true]
    );
    programs.is_quiet(&mut phone).await;
}

/// Each thread has the other's prompt. One of the two stores then ends, with an error.
async fn prompts_that_are_mixed_up_store_nothing_wrong(kind: Kind) {
    let Some(programs) = Programs::with_short_calls(kind).await else {
        return;
    };
    let own = Storing::new(&programs).await;
    let mut phone = programs.phone().await;
    let first = own.begins("a", &mut phone).await;
    let firsts = own.waits().await;
    let _second = own.begins("b", &mut phone).await;
    let seconds = own.waits().await;
    phone.say(first.approve(&PHONE)).await;
    assert!(!firsts.await);
    let error = own.create("New", "b", "b").await.unwrap_err();
    assert_eq!(error, "org.freedesktop.DBus.Error.Failed");
    assert!(seconds.await);
    assert_eq!(settled(&mut phone).await.outcome(), Outcome::Cancelled);
    own.create("New", "a", "a").await.unwrap();
    assert_eq!(settled(&mut phone).await.outcome(), Outcome::Approved);
    assert_eq!(programs.value_of("a").unwrap(), b"a");
    assert_eq!(programs.value_of("b"), None);
    programs.is_quiet(&mut phone).await;
}

async fn a_longer_store_survives_a_restart_of_the_core(kind: Kind) {
    let Some(mut programs) = Programs::with_short_calls(kind).await else {
        return;
    };
    let arguments = ["store", "--label=New", "service", "new"];
    let tool = programs.secret_tool_with(&arguments, "the value");
    let own = Storing::new(&programs).await;
    let mut phone = connect(&programs.world).await;
    let shows = asked(&mut phone).await;
    phone.stays_for(SHORT_CALL + Duration::from_secs(1)).await;
    programs.world.kill_core().await;
    programs.world.start_core();
    let mut phone = connect(&programs.world).await;
    let again = asked(&mut phone).await;
    is_next_version(&shows, &again);
    assert_eq!(
        answer(&mut phone, again.approve(&PHONE)).await,
        Outcome::Approved
    );
    assert_eq!(tool.ends().await, found(""));
    assert_eq!(programs.value_of("new").unwrap(), b"the value");

    // Once it is approved, and before the second call: an error, and no other request.
    let shows = own.begins("lost", &mut phone).await;
    let ended = own.waits().await;
    phone.say(shows.approve(&PHONE)).await;
    assert!(!ended.await);
    programs.world.kill_core().await;
    programs.world.start_core();
    assert_eq!(own.create("New", "lost", "lost").await.unwrap_err(), DENIED);
    assert_eq!(programs.value_of("lost"), None);
    let mut phone = programs.phone().await;
    programs.is_quiet(&mut phone).await;
}

async fn a_longer_store_ends_with_its_program_or_the_go_between(kind: Kind) {
    let Some(mut programs) = Programs::with_short_calls(kind).await else {
        return;
    };
    let arguments = ["store", "--label=New", "service", "new"];
    let mut phone = programs.phone().await;
    let tool = programs.secret_tool_with(&arguments, "the value");
    asked(&mut phone).await;
    phone.stays_for(SHORT_CALL + Duration::from_secs(1)).await;
    drop(tool);
    assert_eq!(settled(&mut phone).await.outcome(), Outcome::Cancelled);
    // Before it has wanted it unlocked.
    let own = Storing::new(&programs).await;
    own.begins("new", &mut phone).await;
    let begin = Instant::now();
    drop(own);
    assert_eq!(settled(&mut phone).await.outcome(), Outcome::Cancelled);
    assert!(begin.elapsed() < Duration::from_secs(1));
    programs.is_quiet(&mut phone).await;

    let tool = programs.secret_tool_with(&arguments, "the value");
    asked(&mut phone).await;
    phone.stays_for(SHORT_CALL + Duration::from_secs(1)).await;
    programs.stop_go_between().await;
    // At once, as systemd does it. The phone is not asked again.
    programs.go_between =
        Programs::start_with(&programs.world, &programs.address, Some(SHORT_CALL));
    assert_eq!(settled(&mut phone).await.outcome(), Outcome::Cancelled);
    let end = timeout(LIMIT, tool.ends()).await.unwrap();
    assert!(!end.is_success && !end.errors.is_empty(), "{end:?}");
    programs.is_ready().await;
    assert_eq!(programs.value_of("new"), None);
    programs.is_quiet(&mut phone).await;
}

async fn a_longer_store_ends_with_the_hour(kind: Kind) {
    let settings = Settings {
        lifetime: SHORT_CALL + Duration::from_secs(3),
        ..settings()
    };
    let call = Some(SHORT_CALL);
    let store = Sample::new().store;
    let Some(programs) = Programs::with_call(kind, store, settings, call).await else {
        return;
    };
    let arguments = ["store", "--label=New", "service", "new"];
    let mut phone = programs.phone().await;
    let tool = programs.secret_tool_with(&arguments, "the value");
    asked(&mut phone).await;
    assert_eq!(settled(&mut phone).await.outcome(), Outcome::Expired);
    let end = tool.ends().await;
    assert!(
        !end.is_success && end.errors.contains("Alohomora: expired"),
        "{end:?}"
    );
    assert_eq!(programs.value_of("new"), None);
    programs.is_quiet(&mut phone).await;
}

/// python-keyring unlocks first, which has always waited as long as it takes.
async fn keyring_stores_as_before(kind: Kind) {
    let Some(programs) = Programs::with_short_calls(kind).await else {
        return;
    };
    let is_there = Command::new(python())
        .args(["-I", "-c", "import keyring"])
        .stderr(Stdio::null())
        .status();
    if !is_there.is_ok_and(|status| status.success()) {
        assert!(std::env::var_os("CI").is_none(), "CI has to install it");
        return eprintln!("SKIPPED: python-keyring is missing");
    }
    let mut phone = programs.phone().await;
    for is_approved in [true, false] {
        let program = programs.python(KEYRINGS, &[]);
        let shows = asked(&mut phone).await;
        assert!(matches!(shows.request.action, Some(Action::Read(_))));
        phone.stays_for(SHORT_CALL + Duration::from_secs(1)).await;
        let said = match is_approved {
            true => shows.approve(&PHONE),
            false => shows.deny(),
        };
        answer(&mut phone, said).await;
        let end = program.ends().await;
        assert_eq!(end.is_success, is_approved, "{end:?}");
        assert!(
            is_approved || end.errors.contains("KeyringLocked"),
            "{end:?}"
        );
        programs.is_quiet(&mut phone).await;
    }
    assert_eq!(programs.value_of("new").unwrap(), b"the value");
}

async fn the_core_may_come_later(kind: Kind) {
    let Some(mut programs) = Programs::new(kind).await else {
        return;
    };
    programs.world.kill_core().await;
    programs.go_between = Programs::start(&programs.world, &programs.address);
    programs.is_ready().await;
    // It waits in the socket.
    let mut tool = programs.look_up_one();
    sleep(Duration::from_secs(1)).await;
    assert!(tool.program().try_wait().unwrap().is_none());
    programs.world.start_core();
    let mut session = connect(&programs.world).await;
    programs.approves(&mut session).await;
    assert_eq!(tool.ends().await, found("secret value one"));

    // It never comes: that is an error, and not an answer.
    programs.world.kill_core().await;
    let end = programs.look_up_one().ends().await;
    assert!(!end.is_success);
    assert!(end.errors.contains("Alohomora does not answer"), "{end:?}");
    // Nobody listens at all: Alohomora is stopped, or was never there.
    fs::remove_file(programs.world.directory.0.join("programs")).unwrap();
    for arguments in [
        &["lookup", "service", "nothing"][..],
        &["store", "--label=New", "service", "new"],
    ] {
        let end = programs.secret_tool_with(arguments, "value").ends().await;
        assert!(!end.is_success);
        assert!(end.errors.contains("Alohomora is not running"), "{end:?}");
    }
}

async fn a_new_go_between_starts_anew(kind: Kind) {
    let Some(mut programs) = Programs::new(kind).await else {
        return;
    };
    let tool = programs.look_up_one();
    let mut session = connect(&programs.world).await;
    asked(&mut session).await;
    let old = std::mem::replace(
        &mut programs.go_between,
        Programs::start(&programs.world, &programs.address),
    );
    drop(old);
    // Known and accepted: whoever waits has to ask again. If it was killed, libsecret does not even notice.
    assert_eq!(settled(&mut session).await.outcome(), Outcome::Cancelled);
    drop(tool);
    // The other one was still there when this one began.
    programs.go_between = Programs::start(&programs.world, &programs.address);
    programs.is_ready().await;
    let tool = programs.look_up_one();
    programs.approves(&mut session).await;
    assert_eq!(tool.ends().await, found("secret value one"));
}

/// As in every upgrade of the package.
async fn a_go_between_that_is_stopped_tells_who_waits(kind: Kind) {
    let Some(mut programs) = Programs::new(kind).await else {
        return;
    };
    let lookup = programs.look_up_one();
    let mut phone = connect(&programs.world).await;
    asked(&mut phone).await;
    let search = programs.secret_tool(&["search", "--unlock", "service", "two"]);
    asked(&mut phone).await;
    let mut python = programs.python_reads("one");
    asked(&mut phone).await;
    let bus = programs.connect().await;
    let session = session_of(&bus).await;
    let (item, _) = find(&bus, "two").await;
    let unlocked = completed(&bus, &unlock(&bus, &[&item]).await).await;
    let body = (
        HashMap::<String, Value>::from([(format!("{COLLECTION}.Label"), "New".into())]),
        "",
    );
    let made = call(&bus, BASE, SERVICE, "CreateCollection", &body).await;
    let (_, made): (OwnedObjectPath, OwnedObjectPath) = made.unwrap().body().deserialize().unwrap();
    let made = completed(&bus, &made).await;

    programs.stop_go_between().await;
    // An error, and never the answer that there is nothing.
    let end = timeout(LIMIT, lookup.ends()).await.unwrap();
    assert!(!end.is_success && end.output.is_empty(), "{end:?}");
    assert!(!end.errors.is_empty(), "it looks as if there was nothing");
    let end = timeout(LIMIT, search.ends()).await.unwrap();
    assert!(!end.output.contains("secret value"), "{end:?}");
    assert!(!timeout(LIMIT, unlocked).await.unwrap());
    assert!(
        timeout(LIMIT, made).await.unwrap(),
        "no collection was made"
    );
    for _ in 0..3 {
        assert_eq!(settled(&mut phone).await.outcome(), Outcome::Cancelled);
    }

    // Nothing was approved by that. The next go-between knows nothing of it.
    programs.go_between = Programs::start(&programs.world, &programs.address);
    programs.is_ready().await;
    assert!(!find(&bus, "two").await.1, "it is unlocked");
    let secrets = get(&bus, &item, &session).await;
    assert_eq!(
        secrets.unwrap_err(),
        "org.freedesktop.Secret.Error.NoSession"
    );
    python
        .program()
        .stdin
        .take()
        .unwrap()
        .write_all(b"\n")
        .unwrap();
    let end = timeout(LIMIT, python.ends()).await.unwrap();
    assert_eq!((end.is_success, end.output.as_str()), (false, "unlocked\n"));
    assert!(end.errors.contains("Item is locked"), "{end:?}");
    assert!(programs.world.requests.list().await.unwrap().is_empty());
}

/// What a browser does first: if it was told that there is no key, it would make a new one.
async fn what_is_not_certain_is_never_nothing(kind: Kind) {
    let Sample {
        disk,
        store,
        collections,
        items,
        ..
    } = Sample::new();
    drop(store);
    let damage = [
        vec![item_path(&items[0])],
        vec![collection_path(&collections[0])],
        vec![item_path(&items[0]), collection_path(&collections[0])],
    ];
    let both = collections.map(|id| collection_path(&id));
    let missing = [(vec![both[0].clone()], true), (both.to_vec(), true)];
    let damage = damage.into_iter().map(|paths| (paths, false));
    for (paths, is_missing) in damage.chain(missing) {
        let disk = disk.copy();
        for path in &paths {
            match is_missing {
                true => disk.take(path),
                false => disk.put(path, "damaged"),
            }
        }
        let has_item = !paths.contains(&item_path(&items[0]));
        let Some(programs) = Programs::with(kind, open(&disk).unwrap(), settings()).await else {
            return;
        };
        if has_item {
            // Without its collection, a secret can still be found and read.
            let tool = programs.look_up_one();
            let mut session = connect(&programs.world).await;
            programs.approves(&mut session).await;
            assert_eq!(tool.ends().await, found("secret value one"));
        } else {
            for name in ["one", "nothing"] {
                let end = programs
                    .secret_tool(&["lookup", "service", name])
                    .ends()
                    .await;
                assert!(!end.is_success);
                assert!(
                    end.errors.contains("not every secret can be read"),
                    "{end:?}"
                );
            }
        }
        let bus = programs.connect().await;
        let alias = call(&bus, BASE, SERVICE, "ReadAlias", &("default",)).await;
        let is_readable = !paths.contains(&collection_path(&collections[0]));
        match alias {
            Ok(_) => assert!(is_readable),
            // Not "NoSuchObject", on which libraries make a new one.
            Err(name) => {
                assert!(!is_readable);
                assert_eq!(name, "org.freedesktop.DBus.Error.Failed");
            }
        }
        // Nor did the core make one.
        let (readable, unreadable) = programs.world.store.all_collections().unwrap();
        assert_eq!(readable.len() + unreadable.len(), 2);
    }
}

async fn before_the_setup_nothing_is_said_to_be_missing(kind: Kind) {
    let store = create(&SimDisk::default()).unwrap();
    let Some(programs) = Programs::with(kind, store, settings()).await else {
        return;
    };
    for arguments in [
        &["lookup", "service", "one"][..],
        &["search", "service", "one"],
        &["store", "--label=New", "service", "new"],
    ] {
        let end = programs.secret_tool_with(arguments, "value").ends().await;
        assert!(!end.is_success);
        assert!(end.errors.contains("not set up yet"), "{end:?}");
    }
    assert!(programs.world.store.collections().unwrap().is_empty());
}

async fn python_does_everything(kind: Kind) {
    let Some(programs) = Programs::new(kind).await else {
        return;
    };
    let mut session = None;
    for transfer in ["dh", "plain"] {
        let tool = programs.python(STORAGE, &[transfer]);
        if session.is_none() {
            session = Some(connect(&programs.world).await);
        }
        let session = session.as_mut().unwrap();
        let mut kinds = Vec::new();
        while kinds.last() != Some(&"delete collection") {
            kinds.push(match programs.approves(session).await {
                Action::Read(_) => "read",
                Action::Write(_) => "write",
                Action::ChangeMetadata(_) => "change",
                Action::CreateCollection(_) => "create collection",
                Action::RenameCollection(_) => "rename collection",
                Action::Delete(delete) => match delete.targets[0].label {
                    Some(_) => "delete",
                    None => "delete collection",
                },
                other => panic!("{other:?}"),
            });
        }
        let end = tool.ends().await;
        assert!(end.is_success, "{end:?}");
        assert_eq!(end.output, "done\n");
        assert_eq!(
            kinds,
            [
                "create collection",
                // One to unlock for each use. To change or delete something takes an approval of its
                // own, and leaves the one for its use as it is.
                "read",
                "read",
                "read",
                "read",
                "read",
                "read",
                "change",
                "change",
                "delete",
                "read",
                "rename collection",
                "delete collection",
            ]
        );
    }
}

// ---- Without a library ----

const BASE: &str = "/org/freedesktop/secrets";
const SERVICE: &str = "org.freedesktop.Secret.Service";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const ITEM: &str = "org.freedesktop.Secret.Item";
const PROMPT: &str = "org.freedesktop.Secret.Prompt";

/// The answer, or the name of the error.
async fn call<B>(
    bus: &Connection,
    path: &str,
    interface: &str,
    method: &str,
    body: &B,
) -> Result<zbus::Message, String>
where
    B: serde::Serialize + zbus::zvariant::DynamicType,
{
    let name = Some("org.freedesktop.secrets");
    let called = bus.call_method(name, path, Some(interface), method, body);
    match called.await {
        Ok(answer) => Ok(answer),
        Err(zbus::Error::MethodError(name, _, _)) => Err(name.to_string()),
        Err(other) => panic!("{other}"),
    }
}

async fn session_of(bus: &Connection) -> OwnedObjectPath {
    let body = ("plain", Value::from(""));
    let answer = call(bus, BASE, SERVICE, "OpenSession", &body)
        .await
        .unwrap();
    let (_, session): (OwnedValue, OwnedObjectPath) = answer.body().deserialize().unwrap();
    session
}

/// The path of the item with that service, whether or not it is unlocked for this program.
async fn find(bus: &Connection, service: &str) -> (OwnedObjectPath, bool) {
    let attributes = HashMap::from([("service", service)]);
    let answer = call(bus, BASE, SERVICE, "SearchItems", &(attributes,))
        .await
        .unwrap();
    let (unlocked, locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) =
        answer.body().deserialize().unwrap();
    match (&unlocked[..], &locked[..]) {
        ([item], []) => (item.clone(), true),
        ([], [item]) => (item.clone(), false),
        other => panic!("{other:?}"),
    }
}

async fn unlock(bus: &Connection, paths: &[&OwnedObjectPath]) -> OwnedObjectPath {
    let answer = call(bus, BASE, SERVICE, "Unlock", &(paths,)).await.unwrap();
    let (_, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) = answer.body().deserialize().unwrap();
    prompt
}

/// What is returned ends with whether it was dismissed.
async fn completed(
    bus: &Connection,
    prompt: &OwnedObjectPath,
) -> impl std::future::Future<Output = bool> {
    let rule = MatchRule::builder()
        .interface(PROMPT)
        .unwrap()
        .member("Completed")
        .unwrap()
        .path(prompt.clone())
        .unwrap()
        .build();
    let mut signals = MessageStream::for_match_rule(rule, bus, None)
        .await
        .unwrap();
    async move {
        let signal = signals.next().await.unwrap().unwrap();
        let (is_dismissed, _): (bool, OwnedValue) = signal.body().deserialize().unwrap();
        is_dismissed
    }
}

/// The same, once it was started.
async fn start(
    bus: &Connection,
    prompt: &OwnedObjectPath,
) -> impl std::future::Future<Output = bool> {
    let ended = completed(bus, prompt).await;
    call(bus, prompt, PROMPT, "Prompt", &("",)).await.unwrap();
    ended
}

type Secret = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

async fn get(
    bus: &Connection,
    item: &OwnedObjectPath,
    session: &OwnedObjectPath,
) -> Result<Vec<u8>, String> {
    let answer = call(bus, item, ITEM, "GetSecret", &(session,)).await?;
    let (secret,): (Secret,) = answer.body().deserialize().unwrap();
    Ok(secret.2)
}

async fn an_approval_is_for_one_call(kind: Kind) {
    let Some(programs) = Programs::new(kind).await else {
        return;
    };
    let (own, other) = (programs.connect().await, programs.connect().await);
    let session = session_of(&own).await;
    let others_session = session_of(&other).await;
    let (one, _) = find(&own, "one").await;
    let (two, _) = find(&own, "two").await;
    let ended = start(&own, &unlock(&own, &[&one]).await).await;
    let mut phone = connect(&programs.world).await;
    programs.approves(&mut phone).await;
    assert!(!ended.await);
    assert!(find(&own, "one").await.1);
    // Not for another program, not with its session, and not for another item.
    assert!(!find(&other, "one").await.1);
    assert!(!find(&own, "two").await.1);
    let error = get(&own, &one, &others_session).await.unwrap_err();
    assert_eq!(error, "org.freedesktop.Secret.Error.NoSession");
    assert!(find(&own, "one").await.1);

    assert_eq!(
        get(&own, &one, &session).await.unwrap(),
        b"secret value one"
    );
    assert!(!find(&own, "one").await.1);
    // Once more, or for another: the phone is asked, while the call waits.
    for (item, name) in [(&one, "one"), (&two, "two")] {
        let (secret, action) =
            tokio::join!(get(&own, item, &session), programs.approves(&mut phone));
        assert_eq!(read_labels(&action), [name]);
        assert_eq!(secret.unwrap(), format!("secret value {name}").as_bytes());
    }

    // `Lock` ends it.
    let ended = start(&own, &unlock(&own, &[&one]).await).await;
    programs.approves(&mut phone).await;
    assert!(!ended.await);
    call(&own, BASE, SERVICE, "Lock", &(vec![&one],))
        .await
        .unwrap();
    assert!(!find(&own, "one").await.1);

    // And so does time.
    let ended = start(&own, &unlock(&own, &[&one]).await).await;
    programs.approves(&mut phone).await;
    assert!(!ended.await);
    sleep(crate::program_socket::GRANT + Duration::from_millis(500)).await;
    assert!(!find(&own, "one").await.1);

    // An approval that the core has forgotten is asked for again.
    let mut programs = programs;
    let ended = start(&own, &unlock(&own, &[&one]).await).await;
    // The host was not reachable any more.
    let mut phone = connect(&programs.world).await;
    programs.approves(&mut phone).await;
    assert!(!ended.await);
    programs.world.kill_core().await;
    programs.world.start_core();
    let read = async {
        let mut phone = connect(&programs.world).await;
        programs.approves(&mut phone).await
    };
    let (secret, _) = tokio::join!(get(&own, &one, &session), read);
    assert_eq!(secret.unwrap(), b"secret value one");
}

async fn labels_change_only_with_an_approval(kind: Kind) {
    let Some(programs) = Programs::new(kind).await else {
        return;
    };
    let bus = programs.connect().await;
    let (item, _) = find(&bus, "one").await;
    let label = |item: OwnedObjectPath, interface: &'static str, label: &'static str| {
        let bus = bus.clone();
        async move {
            let body = (interface, "Label", Value::from(label));
            call(&bus, &item, "org.freedesktop.DBus.Properties", "Set", &body).await
        }
    };
    let denies = async {
        let mut phone = connect(&programs.world).await;
        let shows = asked(&mut phone).await;
        let Some(Action::ChangeMetadata(change)) = &shows.request.action else {
            panic!("not a change");
        };
        assert_eq!(shown_label(change.before.as_ref().unwrap()), "one");
        assert_eq!(shown_label(change.after.as_ref().unwrap()), "npm token");
        assert_eq!(answer(&mut phone, shows.deny()).await, Outcome::Denied);
        phone
    };
    let (changed, mut phone) = tokio::join!(label(item.clone(), ITEM, "npm token"), denies);
    assert_eq!(
        changed.unwrap_err(),
        "org.freedesktop.DBus.Error.AccessDenied"
    );
    let labels = || {
        let items = programs.world.store.items().unwrap().into_iter();
        let mut labels: Vec<_> = items
            .map(|item| item.metadata.label.unwrap().as_str().to_owned())
            .collect();
        labels.sort();
        labels
    };
    assert_eq!(labels(), ["one", "three", "two"]);
    // Nothing to ask.
    label(item.clone(), ITEM, "one").await.unwrap();
    let (changed, _) = tokio::join!(label(item, ITEM, "first"), programs.approves(&mut phone));
    changed.unwrap();
    assert_eq!(labels(), ["first", "three", "two"]);

    // An alias cannot be moved behind the user's back either.
    let collections = programs.world.store.collections().unwrap();
    let other = collections
        .iter()
        .find(|one| one.info.aliases.is_empty())
        .unwrap();
    let path = crate::go_between::path_of(&other.id);
    for path in [path, OwnedObjectPath::try_from("/").unwrap()] {
        let moved = call(&bus, BASE, SERVICE, "SetAlias", &("default", path)).await;
        assert_eq!(
            moved.unwrap_err(),
            "org.freedesktop.DBus.Error.NotSupported"
        );
    }
}

async fn prompts_belong_to_their_program(kind: Kind) {
    let Some(programs) = Programs::new(kind).await else {
        return;
    };
    let (own, other) = (programs.connect().await, programs.connect().await);
    let (item, _) = find(&own, "one").await;
    let prompt = unlock(&own, &[&item]).await;
    for method in ["Prompt", "Dismiss"] {
        let error = match method {
            "Prompt" => call(&other, &prompt, PROMPT, method, &("",)).await,
            _ => call(&other, &prompt, PROMPT, method, &()).await,
        };
        assert_eq!(
            error.unwrap_err(),
            "org.freedesktop.DBus.Error.UnknownObject"
        );
    }
    let ended = start(&own, &prompt).await;
    let mut phone = connect(&programs.world).await;
    asked(&mut phone).await;
    let twice = call(&own, &prompt, PROMPT, "Prompt", &("",)).await;
    assert_eq!(twice.unwrap_err(), "org.freedesktop.DBus.Error.Failed");
    call(&own, &prompt, PROMPT, "Dismiss", &()).await.unwrap();
    assert!(ended.await);
    assert_eq!(settled(&mut phone).await.outcome(), Outcome::Cancelled);

    // There is a limit, and it is each program's own.
    for _ in 0..8 {
        unlock(&own, &[&item]).await;
    }
    let ninth = call(&own, BASE, SERVICE, "Unlock", &(vec![&item],)).await;
    assert_eq!(ninth.unwrap_err(), "org.freedesktop.DBus.Error.Failed");
    unlock(&other, &[&item]).await;
}

async fn a_prompt_that_nobody_starts_is_taken_away(kind: Kind) {
    let Some(programs) = Programs::new(kind).await else {
        return;
    };
    let bus = programs.connect().await;
    let (item, _) = find(&bus, "one").await;
    let (idle, started) = (unlock(&bus, &[&item]).await, unlock(&bus, &[&item]).await);
    let idle_ends = completed(&bus, &idle).await;
    let ended = start(&bus, &started).await;
    assert!(timeout(LIMIT, idle_ends).await.expect("it stays"));
    let gone = call(&bus, &idle, PROMPT, "Prompt", &("",)).await;
    assert_eq!(
        gone.unwrap_err(),
        "org.freedesktop.DBus.Error.UnknownObject"
    );
    // The other one is as old, and waits for the phone.
    sleep(Duration::from_millis(500)).await;
    let mut phone = connect(&programs.world).await;
    programs.approves(&mut phone).await;
    assert!(!ended.await);
}

async fn an_alias_is_only_what_it_was(kind: Kind) {
    let Some(programs) = Programs::new(kind).await else {
        return;
    };
    let bus = programs.connect().await;
    let create = |alias: &'static str| {
        let bus = bus.clone();
        async move {
            let label = Value::from("New");
            let properties = HashMap::from([("org.freedesktop.Secret.Collection.Label", label)]);
            let body = (properties, alias);
            let answer = call(&bus, BASE, SERVICE, "CreateCollection", &body).await?;
            let paths: (OwnedObjectPath, OwnedObjectPath) = answer.body().deserialize().unwrap();
            Ok::<_, String>(paths)
        }
    };
    let collections = programs.world.store.collections().unwrap();
    let default = collections.iter().find(|one| !one.info.aliases.is_empty());
    let default = default.unwrap().id;
    // The one that is there.
    let (there, prompt) = create("default").await.unwrap();
    assert_eq!(there, crate::go_between::path_of(&default));
    assert_eq!(prompt.as_str(), "/");
    // The phone could not show it.
    let refused = "org.freedesktop.DBus.Error.NotSupported";
    assert_eq!(create("login").await.unwrap_err(), refused);

    // Nobody is asked whether it may be deleted.
    let path = crate::go_between::path_of(&default);
    let deleted = call(&bus, &path, COLLECTION, "Delete", &()).await;
    assert_eq!(deleted.unwrap_err(), "org.freedesktop.DBus.Error.Failed");
    assert!(programs.world.relay.pushes.lock().unwrap().is_empty());

    // Without it, no other takes its place, and no program is told that it can make one.
    programs.world.store.delete_collection(&default).unwrap();
    let failed = "org.freedesktop.DBus.Error.Failed";
    assert_eq!(create("default").await.unwrap_err(), failed);
    let alias = call(&bus, BASE, SERVICE, "ReadAlias", &("default",)).await;
    assert_eq!(alias.unwrap_err(), failed);
    let arguments = ["store", "--label=New", "service", "new"];
    let end = programs.secret_tool_with(&arguments, "value").ends().await;
    assert!(
        !end.is_success && end.errors.contains("no default collection"),
        "{end:?}"
    );
    assert_eq!(programs.world.store.collections().unwrap().len(), 1);
}

async fn what_a_program_can_look_at(kind: Kind) {
    let Some(programs) = Programs::new(kind).await else {
        return;
    };
    let bus = programs.connect().await;
    let properties = "org.freedesktop.DBus.Properties";
    let all = |path: String, interface: &'static str| {
        let bus = bus.clone();
        async move {
            let answer = call(&bus, &path, properties, "GetAll", &(interface,)).await?;
            let all: HashMap<String, OwnedValue> = answer.body().deserialize().unwrap();
            Ok::<_, String>(all)
        }
    };
    let default = format!("{BASE}/aliases/default");
    let collection = all(default.clone(), COLLECTION).await.unwrap();
    assert_eq!(
        collection["Label"],
        Value::from("Default").try_into().unwrap()
    );
    assert_eq!(collection["Locked"], Value::from(true).try_into().unwrap());
    let items: Vec<OwnedObjectPath> = collection["Items"].try_clone().unwrap().try_into().unwrap();
    assert_eq!(items.len(), 2);
    let item = all(items[0].to_string(), ITEM).await.unwrap();
    assert!(item.contains_key("Attributes"));
    // Through the alias too, but not through another collection.
    let id = items[0].rsplit('/').next().unwrap();
    all(format!("{default}/{id}"), ITEM).await.unwrap();
    let collections = programs.world.store.collections().unwrap();
    let other = collections
        .iter()
        .find(|one| one.info.aliases.is_empty())
        .unwrap();
    let other = format!("{BASE}/collection/{}", other.id);
    let unknown = "org.freedesktop.DBus.Error.UnknownObject";
    for (path, interface) in [
        (format!("{other}/{id}"), ITEM),
        (format!("{BASE}/collection/Default"), COLLECTION),
        (format!("{BASE}/aliases/nothing"), COLLECTION),
        (format!("{BASE}/collection/{}", "0".repeat(32)), COLLECTION),
    ] {
        assert_eq!(all(path, interface).await.unwrap_err(), unknown);
    }
    // What is too large fails at once, and is no reason to wait for a core.
    let attributes = HashMap::from([("service", "x".repeat(300 * 1024))]);
    let start = Instant::now();
    let found = call(&bus, BASE, SERVICE, "SearchItems", &(attributes,)).await;
    assert_eq!(found.unwrap_err(), "org.freedesktop.DBus.Error.Failed");
    assert!(start.elapsed() < Duration::from_secs(2));
    // Everything can be walked through from the root.
    let mut paths = vec!["/".to_owned()];
    let mut count = 0;
    while let Some(path) = paths.pop() {
        count += 1;
        let introspectable = "org.freedesktop.DBus.Introspectable";
        let answer = call(&bus, &path, introspectable, "Introspect", &())
            .await
            .unwrap();
        let xml: String = answer.body().deserialize().unwrap();
        for line in xml.lines().filter(|line| line.starts_with("  <node name=")) {
            let name = line.split('"').nth(1).unwrap();
            paths.push(format!("{}/{name}", path.trim_end_matches('/')));
        }
    }
    // Above: 3. The service, two folders, two collections, three items, and an alias with two items.
    assert_eq!(count, 14);
}

// ---- A real browser ----

/// Chrome or Chromium, with a profile, a home and a bus of its own. It opens a page that sets a cookie.
struct Browser {
    program: String,
    address: SocketAddr,
    /// The cookies of each request for the page.
    cookies: tokio::sync::Mutex<mpsc::UnboundedReceiver<String>>,
}

impl Browser {
    fn new() -> Self {
        let page = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = page.local_addr().unwrap();
        let (tell, cookies) = mpsc::unbounded_channel();
        // The browser opens some connections before it needs them, so each is served by itself.
        std::thread::spawn(move || {
            for stream in page.incoming().map_while(Result::ok) {
                let tell = tell.clone();
                std::thread::spawn(move || show_page(stream, &tell));
            }
        });
        Self {
            program: std::env::var("ALOHOMORA_TEST_BROWSER").unwrap(),
            address,
            cookies: cookies.into(),
        }
    }

    fn start(&self, programs: &Programs) -> Process {
        let mut command = programs.program(&self.program);
        let home = &programs.world.directory.0;
        for (name, place) in [
            ("XDG_CONFIG_HOME", "config"),
            ("XDG_CACHE_HOME", "cache"),
            ("XDG_DATA_HOME", "data"),
        ] {
            command.env(name, home.join(place));
        }
        command
            .env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .arg(format!(
                "--user-data-dir={}",
                home.join("profile").display()
            ))
            .args(["--headless=new", "--password-store=gnome-libsecret"])
            .args(["--no-first-run", "--disable-background-networking"])
            .arg(format!("http://{}/", self.address))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        Process(tied(&mut command).spawn().unwrap())
    }

    /// As when its window is closed, so that it saves everything.
    async fn stop(&self, mut browser: Process) {
        let pid = Pid::from_child(&browser.0);
        kill_process(pid, Signal::TERM).unwrap();
        let end = Instant::now() + LIMIT;
        while browser.0.try_wait().unwrap().is_none() {
            assert!(Instant::now() < end, "it goes on");
            sleep(Duration::from_millis(50)).await;
        }
    }
}

fn show_page(mut stream: TcpStream, tell: &mpsc::UnboundedSender<String>) {
    let mut request = String::new();
    let mut lines = BufReader::new(stream.try_clone().unwrap());
    // Up to the empty line.
    while lines.read_line(&mut request).is_ok_and(|count| count > 2) {}
    let answer =
        "HTTP/1.1 200 OK\r\nSet-Cookie: kept=yes; Max-Age=100000\r\nCache-Control: no-store\r\n\
                  Content-Length: 2\r\nConnection: close\r\n\r\nhi";
    let _ = stream.write_all(answer.as_bytes());
    if request.starts_with("GET / ") {
        let cookies = request
            .lines()
            .find_map(|line| line.strip_prefix("Cookie: "));
        let _ = tell.send(cookies.unwrap_or_default().to_owned());
    }
}

impl Programs {
    /// The value and the times of the key that the browser made.
    fn browser_key(&self) -> Option<(Vec<u8>, u64)> {
        let master = PHONE.unlock(&self.world.store).unwrap();
        let items = self.world.store.items().unwrap().into_iter();
        let is_key = |item: &Item| {
            let label = item.metadata.label.as_ref().unwrap();
            label.as_str().ends_with("Safe Storage")
        };
        let keys: Vec<_> = items.filter(is_key).collect();
        assert!(keys.len() <= 1, "{keys:?}");
        let key = keys.first()?;
        let value = self.world.store.read_secret(&master, &key.id).unwrap();
        Some((value.to_vec(), key.metadata.modified))
    }

    /// Opens the page, and closes the browser again. Whatever it asks for is approved, or denied. Returns
    /// its cookies, and what it asked for.
    async fn browse(&self, browser: &Browser, is_approved: bool) -> (String, Vec<Action>) {
        let open_for = Duration::from_secs(match self.browser_key() {
            None => 35,
            Some(_) => 2,
        });
        let process = browser.start(self);
        let mut asked = Vec::new();
        let answers = async {
            loop {
                let Ok(mut session) = self.world.way.connect(&PHONE).await else {
                    sleep(Duration::from_millis(100)).await;
                    continue;
                };
                while let Some(message) = session.next().await {
                    if let Body::Pending(pending) = message {
                        let shows = session.check(pending);
                        session
                            .say(match is_approved {
                                true => shows.approve(&PHONE),
                                false => shows.deny(),
                            })
                            .await;
                        asked.push(shows.request.action.unwrap());
                    }
                }
            }
        };
        let cookies = async {
            let mut requests = browser.cookies.lock().await;
            let cookies = timeout(LIMIT, requests.recv()).await;
            let cookies = cookies.expect("it did not open the page").unwrap();
            // It writes cookies to the disk every 30 s.
            sleep(open_for).await;
            browser.stop(process).await;
            cookies
        };
        let cookies = tokio::select! {
            cookies = cookies => cookies,
            () = answers => unreachable!(),
        };
        (cookies, asked)
    }
}

/// ```sh
/// ALOHOMORA_TEST_BROWSER=chromium cargo test --lib a_real_browser -- --ignored
/// ```
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Chrome or Chromium"]
async fn a_real_browser_never_loses_its_key() {
    let sample = Sample::new();
    let (disk, collection) = (sample.disk.clone(), sample.collections[0]);
    let programs = Programs::with(Kind::StandIn, sample.store, settings()).await;
    let mut programs = programs.expect("the programs are missing");
    let browser = Browser::new();

    let (cookies, asked) = programs.browse(&browser, true).await;
    assert_eq!((cookies.as_str(), asked.len()), ("", 1));
    let key = programs.browser_key();
    assert!(key.is_some());

    // The key is found again: what was encrypted with it can be read.
    programs.world.kill_core().await;
    programs.world.start_core();
    let (cookies, asked) = programs.browse(&browser, true).await;
    assert_eq!((cookies.as_str(), asked.len()), ("kept=yes", 1));
    assert_eq!(programs.browser_key(), key);

    // Without the core, without an approval, and with a damaged collection, it makes no new one.
    programs.world.kill_core().await;
    let (_, asked) = programs.browse(&browser, true).await;
    assert!(asked.is_empty());
    assert_eq!(programs.browser_key(), key);
    programs.world.start_core();

    let (_, asked) = programs.browse(&browser, false).await;
    assert!(
        asked.iter().all(|action| matches!(action, Action::Read(_))),
        "{asked:?}"
    );
    assert_eq!(programs.browser_key(), key);

    // An upgrade replaces the go-between while the browser waits for the phone. It runs for long enough to write
    // its cookies again.
    let process = browser.start(&programs);
    let mut phone = connect(&programs.world).await;
    self::asked(&mut phone).await;
    programs.stop_go_between().await;
    programs.go_between = Programs::start(&programs.world, &programs.address);
    programs.is_ready().await;
    let opened = timeout(LIMIT, async { browser.cookies.lock().await.recv().await });
    opened.await.expect("it did not open the page").unwrap();
    sleep(Duration::from_secs(35)).await;
    browser.stop(process).await;
    phone.leave().await;
    assert_eq!(programs.browser_key(), key);
    let (cookies, asked) = programs.browse(&browser, true).await;
    assert_eq!((cookies.as_str(), asked.len()), ("kept=yes", 1));
    assert_eq!(programs.browser_key(), key);

    // Its file is damaged, or missing. Then the collection is repaired with a new label, and not from a
    // backup.
    for is_missing in [false, true] {
        let path = collection_path(&collection);
        match is_missing {
            true => disk.take(&path),
            false => disk.put(&path, "damaged"),
        }
        let (_, asked) = programs.browse(&browser, true).await;
        assert!(asked.is_empty(), "{asked:?}");
        assert_eq!(programs.browser_key(), key);

        let bus = programs.connect().await;
        let relabelled = async {
            let path = crate::go_between::path_of(&collection);
            let body = (COLLECTION, "Label", Value::from("Repaired"));
            let set = call(&bus, &path, "org.freedesktop.DBus.Properties", "Set", &body);
            set.await.unwrap();
        };
        let approved = async {
            let mut phone = connect(&programs.world).await;
            programs.approves(&mut phone).await;
            phone.leave().await;
        };
        tokio::join!(relabelled, approved);
        let (cookies, asked) = programs.browse(&browser, true).await;
        assert_eq!((cookies.as_str(), asked.len()), ("kept=yes", 1));
        assert_eq!(programs.browser_key(), key);
    }
}
