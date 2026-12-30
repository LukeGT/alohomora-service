//! Running the whole command, for tests: as an agent does, and as somebody at a terminal does.

use std::{
    io::Write,
    os::{fd::OwnedFd, unix::fs::PermissionsExt},
    path::Path,
    time::Duration,
};

use argh::FromArgs;
use rustix::{
    fs::{fcntl_setfl, Mode, OFlags},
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
    runs_as(None, input, words, socket).await
}

pub async fn runs(words: &[&str], socket: &Path) -> Result<Said, ToolError> {
    runs_with("", words, socket).await
}

/// `sudo -l` says this of the user who ran sudo.
pub async fn runs_as(
    rules: Option<&str>,
    input: &str,
    words: &[&str],
    socket: &Path,
) -> Result<Said, ToolError> {
    let (reader, writer) = rustix::pipe::pipe().unwrap();
    std::fs::File::from(writer)
        .write_all(input.as_bytes())
        .unwrap();
    let nowhere = std::fs::File::options()
        .write(true)
        .open("/dev/null")
        .unwrap();
    let script = std::env::temp_dir().join(format!("alohomora-sudo-{}", uuid::Uuid::new_v4()));
    if let Some(rules) = rules {
        let text =
            format!("#!/bin/sh\n[ \"$*\" = '-n -l -U alice' ] && cat <<'END'\n{rules}\nEND\n");
        std::fs::write(&script, text).unwrap();
        std::fs::set_permissions(&script, PermissionsExt::from_mode(0o700)).unwrap();
    }
    let caller = rules.map(|_| "alice".to_owned());
    let console = Console::new(&reader, &nowhere, &nowhere, caller, script.clone()).unwrap();
    let end = timeout(Duration::from_secs(60), run(args(words), socket, &console)).await;
    let _ = std::fs::remove_file(script);
    end.expect("it waits")
}

/// Where somebody types.
struct Keyboard {
    keyboard: AsyncFd<OwnedFd>,
    screen: OwnedFd,
    shown: String,
}

impl Keyboard {
    fn new() -> Self {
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

    async fn sees(&mut self, text: &str) {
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

    fn types(&self, text: &str) {
        rustix::io::write(self.keyboard.get_ref(), text.as_bytes()).unwrap();
    }

    fn is_shown(&self) -> bool {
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
        for part in ["is not running", "systemctl start", "Install it first"] {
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

#[test]
fn a_status_is_one_line_unless_something_needs_to_be_known() {
    let phone = |attestation| NewPhone {
        name: "Pixel\x1b[2J".into(),
        model: "Example 12".into(),
        attestation,
    };
    let warnings = vec!["Unlocked.".to_owned()];
    let (lines, exit) = standing_lines(
        Task::Phone,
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
    for (task, next) in [
        (Task::FirstPhone, "alohomora setup"),
        (Task::Phone, "alohomora pair"),
        (Task::BackupPassword, "alohomora backup-password"),
    ] {
        let (lines, exit) = standing_lines(task, Step::Failed("It ended.".into()));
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
        let (lines, exit) = standing_lines(task, step);
        assert_eq!((lines.len(), exit), (1, Exit::Failed));
        println!("{}", lines[0]);
        lines[0].clone()
    };
    let text = says(Task::BackupPassword, None, &password);
    assert!(
        text.starts_with("Unconfirmed: ") && text.contains("Keep both, the old one and the new")
    );
    let text = says(Task::Phone, Some("Old\u{1b}"), &paired);
    assert!(
        text.contains("The phone Old\\u{1b} may not work any more. Keep both phones."),
        "{text}"
    );
    let text = says(Task::Phone, None, &paired);
    assert!(text.contains("Pixel (Example 12) may be paired, or not. Keep your backup password."));
    let text = says(Task::FirstPhone, None, &paired);
    assert!(text.contains("Restart") && !text.contains("Nothing was"));
}
