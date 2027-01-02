//! Running the whole command, for tests: as an agent does, and as somebody at a terminal does.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Seek, Write},
    os::fd::OwnedFd,
    path::Path,
    time::Duration,
};

use argh::FromArgs;
use rustix::{
    fs::{fcntl_setfl, memfd_create, MemfdFlags, Mode, OFlags},
    pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags},
    termios::{tcgetattr, LocalModes},
};
use tokio::{io::unix::AsyncFd, time::timeout};

use super::*;
use crate::root_core::store::Attestation;

pub fn args(words: &[&str]) -> Args {
    Args::from_args(&["alohomora"], words).unwrap_or_else(|exit| panic!("{}", exit.output))
}

/// With no terminal anywhere, and this on standard input.
pub async fn runs_with(input: &str, words: &[&str], socket: &Path) -> Result<Said, ToolError> {
    let (reader, writer) = rustix::pipe::pipe().unwrap();
    std::fs::File::from(writer)
        .write_all(input.as_bytes())
        .unwrap();
    let nowhere = std::fs::File::options()
        .write(true)
        .open("/dev/null")
        .unwrap();
    let console = Console::new(&reader, &nowhere, &nowhere, None, "".into()).unwrap();
    let end = timeout(Duration::from_secs(60), run(args(words), socket, &console)).await;
    end.expect("it waits")
}

pub async fn runs(words: &[&str], socket: &Path) -> Result<Said, ToolError> {
    runs_with("", words, socket).await
}

/// What a command says while it asks, and not what it prints at the end.
pub struct Heard(std::fs::File);

impl Heard {
    pub fn text(mut self) -> String {
        let mut text = String::new();
        self.0.rewind().unwrap();
        self.0.read_to_string(&mut text).unwrap();
        text
    }
}

/// As in [`runs_with`], and what it says can be read.
pub fn answering(input: &str) -> (Console, Heard) {
    let (reader, writer) = rustix::pipe::pipe().unwrap();
    std::fs::File::from(writer)
        .write_all(input.as_bytes())
        .unwrap();
    let output = memfd_create("heard", MemfdFlags::CLOEXEC).unwrap();
    let console = Console::new(&reader, &output, &output, None, "".into()).unwrap();
    (console, Heard(output.into()))
}

/// Where somebody types.
pub struct Keyboard {
    keyboard: AsyncFd<OwnedFd>,
    pub screen: OwnedFd,
    pub shown: String,
}

impl Keyboard {
    pub fn new() -> Self {
        let keyboard = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&keyboard).unwrap();
        unlockpt(&keyboard).unwrap();
        let name = ptsname(&keyboard, Vec::new()).unwrap();
        let flags = OFlags::RDWR | OFlags::NOCTTY;
        let screen = rustix::fs::open(name, flags, Mode::empty()).unwrap();
        fcntl_setfl(&keyboard, OFlags::RDWR | OFlags::NONBLOCK).unwrap();
        Self {
            keyboard: AsyncFd::new(keyboard).unwrap(),
            screen,
            shown: String::new(),
        }
    }

    pub async fn sees(&mut self, text: &str) {
        while !self.shown.contains(text) {
            let mut bytes = [0; 4096];
            let mut ready = self.keyboard.readable().await.unwrap();
            let read =
                ready.try_io(|keyboard| Ok(rustix::io::read(keyboard.get_ref(), &mut bytes)?));
            if let Ok(length) = read {
                let part = String::from_utf8_lossy(&bytes[..length.unwrap()]).into_owned();
                self.shown.push_str(&part);
            }
        }
    }

    pub fn types(&self, text: &str) {
        rustix::io::write(self.keyboard.get_ref(), text.as_bytes()).unwrap();
    }

    pub fn is_shown(&self) -> bool {
        let modes = tcgetattr(&self.screen).unwrap().local_modes;
        modes.contains(LocalModes::ECHO)
    }
}

#[tokio::test]
async fn the_backup_password_is_typed_without_being_shown() {
    let mut user = Keyboard::new();
    let console = Console::new(&user.screen, &user.screen, &user.screen, None, "".into()).unwrap();
    // Typed ahead, for something else.
    user.types("before\n");
    user.sees("before").await;
    let (typed, ()) = tokio::join!(console.password("Which one?"), async {
        user.sees("Which one?").await;
        assert!(!user.is_shown());
        user.types("lamp ri");
        tokio::time::sleep(Duration::from_millis(100)).await;
        user.types("ver\n");
    });
    assert_eq!(typed.unwrap().as_str(), "lamp river");
    user.types("shown again\n");
    user.sees("shown again").await;
    assert!(!user.shown.contains("lamp") && !user.shown.contains("river"));

    // The terminal is as before if it is given up.
    let waiting = timeout(Duration::from_millis(100), console.password("Which one?"));
    assert!(waiting.await.is_err());
    assert!(user.is_shown());
}

#[tokio::test]
async fn it_says_what_to_do_without_a_core_or_a_password() {
    let nowhere = Path::new("/nonexistent/socket");
    for command in ["setup", "devices"] {
        let text = runs(&[command], nowhere).await.unwrap_err().to_string();
        for part in ["is not running", "systemctl start", "is a copy of another"] {
            assert!(text.contains(part), "{text}");
        }
    }
    let (reader, writer) = rustix::pipe::pipe().unwrap();
    drop(writer);
    let file = std::fs::File::open("/dev/null").unwrap();
    let console = Console::new(&reader, &file, &file, None, "".into()).unwrap();
    let end = console.password("?").await.unwrap_err();
    assert!(end.to_string().contains("No backup password was given"));
}

#[test]
fn a_phone_is_found_by_name_or_id_if_there_is_just_one() {
    let phone = |id: u8, name: &str| PhoneInfo {
        id: DeviceId::from_bytes([id; 32]),
        name: name.to_owned(),
        model: "Model".to_owned(),
        attestation: Attestation::Failed { warnings: vec![] },
    };
    let phones = [phone(0x11, "One"), phone(0x12, "Two"), phone(0x13, "Two")];
    let id = |wanted: &str| find(&phones, wanted).ok().map(|id| id.as_bytes()[0]);
    assert_eq!(
        (id("One"), id("1212"), id("13")),
        (Some(0x11), Some(0x12), Some(0x13))
    );
    assert_eq!(
        (id("Two"), id("1"), id(""), id("Three")),
        (None, None, None, None)
    );
    // One whose file is damaged is not in the list.
    assert_eq!(id(&"77".repeat(32)), Some(0x77));
}

fn pair(by_password: bool, replaces: Option<DeviceId>) -> Task {
    Task::Phone {
        by_password,
        replaces,
    }
}

#[test]
fn a_status_is_one_line_unless_something_needs_to_be_known() {
    let phone = |attestation| NewPhone {
        name: "Pixel\x1b[2J".into(),
        model: "Example 12".into(),
        attestation,
    };
    let warnings = vec!["Unlocked.".to_owned()];
    let (lines, exit) = step_lines(
        pair(false, None),
        Step::NewPhone(phone(Attestation::Failed { warnings })),
    );
    assert_eq!(exit, Exit::Waiting);
    assert_eq!(
        lines,
        [
            "Waiting: confirm with your fingerprint on the phone Pixel\\u{1b}[2J (Example 12).",
            "  Warning: Unlocked."
        ]
    );
    let old = Some(DeviceId::from_bytes([1; 32]));
    for (task, next) in [
        (Task::FirstPhone, "alohomora setup"),
        (pair(false, None), "alohomora pair"),
        (pair(true, None), "alohomora pair --backup-password"),
        (pair(false, old), "alohomora pair --replaces 01010101"),
        (
            pair(true, old),
            "alohomora pair --replaces 01010101 --backup-password",
        ),
        (Task::BackupPassword, "alohomora backup-password"),
    ] {
        let (lines, exit) = step_lines(task, Step::Failed("It ended.".into()));
        assert_eq!((lines.len(), exit), (1, Exit::Failed));
        assert!(lines[0].starts_with("Failed: It ended. ") && lines[0].ends_with(next));
    }
}

#[test]
fn what_the_disk_did_not_confirm_is_not_called_failed_or_done() {
    let phone = NewPhone {
        name: "Pixel".into(),
        model: "Example 12".into(),
        attestation: Attestation::Failed { warnings: vec![] },
    };
    let id = DeviceId::from_bytes([1; 32]);
    let paired = Step::Paired {
        phone,
        id,
        approved_by: None,
        note: None,
    };
    let password = Step::PasswordSet { note: None };
    let says = |task, replaces: Option<&str>, if_stored: &Step| {
        let step = Step::Unconfirmed {
            id,
            why: "store/devices: I/O error".into(),
            replaces: replaces.map(str::to_owned),
            if_stored: Box::new(if_stored.clone()),
        };
        let (lines, exit) = step_lines(task, step);
        assert_eq!((lines.len(), exit), (1, Exit::Failed));
        println!("{}", lines[0]);
        lines[0].clone()
    };
    let text = says(Task::BackupPassword, None, &password);
    assert!(
        text.starts_with("Unconfirmed: ") && text.contains("Keep both, the old one and the new")
    );
    let text = says(pair(false, None), Some("Old\u{1b}"), &paired);
    assert!(
        text.contains("The phone Old\\u{1b} may not work any more. Keep both phones."),
        "{text}"
    );
    let text = says(pair(true, None), None, &paired);
    assert!(text.contains("Pixel (Example 12) may be paired, or not. Keep your backup password."));
    let text = says(Task::FirstPhone, None, &paired);
    assert!(text.contains("Restart") && !text.contains("Nothing was"));
}

/// Every command, such as `sudo on`, with its help.
fn commands() -> BTreeMap<String, String> {
    let help = |words: &[&str]| {
        let words = [words, &["--help"]].concat();
        let exit = Args::from_args(&["alohomora"], &words)
            .err()
            .expect("this is help");
        exit.output
    };
    let below = |help: &str| -> Vec<String> {
        let list = help
            .split_once("\nCommands:\n")
            .map_or("", |(_, list)| list);
        // What a description continues with is further in.
        let names = list.lines().filter_map(|line| line.strip_prefix("  "));
        let names = names.filter(|line| !line.starts_with(' '));
        names
            .filter_map(|line| Some(line.split_whitespace().next()?.to_owned()))
            .collect()
    };
    let mut commands = BTreeMap::new();
    for first in below(&help(&[])) {
        let text = help(&[&first]);
        let more = below(&text);
        if more.is_empty() {
            commands.insert(first, text);
        } else {
            for second in more {
                let text = help(&[&first, &second]);
                commands.insert(format!("{first} {second}"), text);
            }
        }
    }
    commands
}

/// The files that tell a user or an agent what to run, each as one long line.
fn texts() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut waiting = [
        "README.md",
        "src",
        "packaging",
        "systemd/protocol-v2",
        "pam/protocol-v2",
    ]
    .map(|path| root.join(path))
    .to_vec();
    let mut texts = Vec::new();
    while let Some(path) = waiting.pop() {
        if path.is_dir() {
            let entries = std::fs::read_dir(&path).unwrap();
            waiting.extend(entries.map(|entry| entry.unwrap().path()));
        } else if !path.ends_with("src/tool/tests.rs") {
            let text = std::fs::read(&path).unwrap();
            let text = String::from_utf8_lossy(&text).replace("\\\n", " ");
            let words = text.lines().map(|line| {
                let line = line.trim_start();
                line.trim_start_matches(['/', '!', '#']).trim()
            });
            let text = words.collect::<Vec<_>>().join(" ");
            let words: Vec<_> = text.split_whitespace().collect();
            texts.push((path.display().to_string(), words.join(" ")));
        }
    }
    texts
}

/// Each command that a text tells somebody to run, with what follows it.
fn named_in(text: &str) -> impl Iterator<Item = &str> {
    [
        "sudo alohomora ",
        "`alohomora ",
        ": alohomora ",
        "ExecStart=/usr/bin/alohomora ",
    ]
    .into_iter()
    .flat_map(|start| text.split(start).skip(1))
}

/// `sudo` stands for all of its commands. The last two name what a key signs.
const NO_COMMANDS: [&str; 4] = ["--help", "sudo", "relay host", "request signature"];

/// Something may tell the user to run what does not exist, and what exists may be told to nobody.
#[test]
fn the_commands_are_those_that_the_texts_name() {
    let commands = commands();
    assert!(commands.contains_key("doctor") && commands.contains_key("sudo on"));
    let mut unnamed: BTreeSet<_> = commands.keys().collect();
    let mut wrong = Vec::new();
    for (path, text) in texts() {
        for named in named_in(&text) {
            let end = named
                .find(['`', '"', '{', '[', '.', ',', ')', '|', ';', '\\'])
                .unwrap_or(named.len());
            let words = named[..end].trim_end();
            if NO_COMMANDS.contains(&words) || words.starts_with(char::is_uppercase) {
                continue;
            }
            let is_it = |name: &str| {
                let rest = words.strip_prefix(name);
                rest.is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
            };
            let Some((name, help)) = commands.iter().find(|(name, _)| is_it(name)) else {
                wrong.push(format!("{path}: {words}"));
                continue;
            };
            unnamed.remove(name);
            let options = words[name.len()..]
                .split(' ')
                .filter(|word| word.starts_with("--"));
            for option in options {
                if !help.contains(option) {
                    wrong.push(format!("{path}: {name} {option}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "these do not exist: {wrong:#?}");
    // `sudo on` and the package run these. Nobody else has to.
    let by_itself = ["sudo confirm", "sudo repair"];
    assert!(
        unnamed.iter().eq(by_itself.iter()),
        "no text names these: {unnamed:?}"
    );
}
