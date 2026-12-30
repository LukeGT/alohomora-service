//! The request with which `alohomora sudo on` finds out whether sudo really asks the phone.
//!
//! **It goes the way of any other sudo**: this runs `sudo -n alohomora sudo confirm` as the user, so that sudo,
//! PAM, the helper, the core, the relay and the phone all have to work. With `-n`, no password can stand in for
//! the phone. `confirm` changes nothing. It asks the core in which approved sudo it runs, and says that. Only if
//! that is the very process that was started here did a phone approve this trial, and not something else.

use std::{
    fmt, io,
    path::Path,
    process::{ExitStatus, Stdio},
    time::Duration,
};

use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    process::{Child, Command},
    signal::unix::{signal, Signal, SignalKind},
    time::{interval, sleep},
};

use super::{output_of, show::escape, Console, Core, ToolError};
use crate::{
    control::{Ask, Reply},
    root_core::requests::Status,
    wording,
};

/// What the phone shows.
const OWN: &str = "/usr/bin/alohomora";
/// How often it looks whether something else has ended the trial.
const LOOK: Duration = Duration::from_millis(500);
/// How the helper begins each line.
const HELPER: &str = "Alohomora: ";

/// Why it was not approved. As a text, it is a part of a sentence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotApproved {
    Denied,
    /// The phone had the request, or may have.
    InTime,
    NotReached,
    Interrupted,
    /// The terminal was closed, or somebody ended this command.
    Stopped,
    /// The trial was over before this command was.
    Elsewhere,
    /// With the backup password.
    NotByPhone,
    /// What the helper said.
    Helper(String),
    /// What sudo said, or what kept it from running.
    Sudo(String),
}

impl NotApproved {
    /// Whether there may be nobody left to read it.
    pub fn is_unheard(&self) -> bool {
        *self == Self::Stopped
    }
}

impl fmt::Display for NotApproved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Denied => "it was denied on your phone",
            Self::InTime => "it was not approved in time",
            Self::NotReached => "it was not approved in time. Your phone may be offline",
            Self::Interrupted => "you pressed Ctrl+C",
            Self::Stopped => "this command was stopped",
            Self::Elsewhere => "the trial was ended before your phone approved it",
            Self::NotByPhone => "it was not approved on your phone",
            Self::Helper(said) => return write!(f, "Alohomora: {said}"),
            Self::Sudo(said) => return write!(f, "sudo did not work: {said}"),
        })
    }
}

/// The signals that end the command. They no longer do by themselves once this is there.
pub struct Stops {
    interrupt: Signal,
    others: [Signal; 3],
}

impl Stops {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            others: [
                signal(SignalKind::hangup())?,
                signal(SignalKind::terminate())?,
                signal(SignalKind::quit())?,
            ],
        })
    }

    async fn next(&mut self) -> NotApproved {
        let [hangup, terminate, quit] = &mut self.others;
        tokio::select! {
            _ = self.interrupt.recv() => NotApproved::Interrupted,
            _ = hangup.recv() => NotApproved::Stopped,
            _ = terminate.recv() => NotApproved::Stopped,
            _ = quit.recv() => NotApproved::Stopped,
        }
    }
}

/// Waits until a phone has approved. However it ends, nobody is asked any more afterwards.
pub async fn ask(
    user: &str,
    console: &Console,
    stops: &mut Stops,
    patience: Duration,
    is_on: impl Fn() -> io::Result<bool>,
) -> Result<(), NotApproved> {
    let mut sudo = start(user, &console.sudo).map_err(|error| broken(&error))?;
    let number = sudo.id();
    let mut heard = Heard::default();
    let end = tokio::select! {
        ended = heard.until_the_end(&mut sudo, console) => match ended {
            Ok((status, printed)) => heard.meaning(status.success(), &printed, number),
            Err(error) => Err(broken(&error)),
        },
        why = stops.next() => {
            // The terminal shows ^C at the start of a line.
            let _ = console.say("");
            Err(why)
        }
        () = sleep(patience) => Err(NotApproved::InTime),
        () = until_it_is_over(is_on) => Err(NotApproved::Elsewhere),
    };
    // The helper notices, and the core takes the request from the phone.
    let _ = sudo.kill().await;
    match end {
        Err(NotApproved::InTime) if heard.is_not_reached => Err(NotApproved::NotReached),
        end => end,
    }
}

fn broken(error: &dyn fmt::Display) -> NotApproved {
    NotApproved::Sudo(error.to_string())
}

/// As if the user had typed it, but without a terminal, which could end it or answer for the phone.
fn start(user: &str, sudo: &Path) -> Result<Child, ToolError> {
    let group = output_of("id", &["-g", "--", user])?;
    let group = String::from_utf8_lossy(group.trim_ascii()).into_owned();
    let mut command = Command::new("setpriv");
    command
        .args([format!("--reuid={user}"), format!("--regid={group}")])
        .args(["--init-groups", "--inh-caps=-all", "--"])
        .arg(sudo)
        .args(["-n", "--", OWN, "sudo", "confirm"])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // SAFETY: setsid may be called between fork and exec.
    unsafe {
        command.pre_exec(|| rustix::process::setsid().map(drop).map_err(Into::into));
    }
    Ok(command.spawn()?)
}

async fn until_it_is_over(is_on: impl Fn() -> io::Result<bool>) {
    let mut looks = interval(LOOK);
    loop {
        looks.tick().await;
        // If it cannot be read, that says nothing.
        if !is_on().unwrap_or(true) {
            return;
        }
    }
}

/// What came from the helper and from sudo.
#[derive(Default)]
struct Heard {
    helper: Option<String>,
    sudo: Option<String>,
    is_not_reached: bool,
}

impl Heard {
    /// Returns what `confirm` printed.
    async fn until_the_end(
        &mut self,
        sudo: &mut Child,
        console: &Console,
    ) -> io::Result<(ExitStatus, String)> {
        let (errors, printed) = (sudo.stderr.take(), sudo.stdout.take());
        let (Some(errors), Some(mut printed)) = (errors, printed) else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        let mut errors = BufReader::new(errors).split(b'\n');
        while let Some(line) = errors.next_segment().await? {
            if let Some(status) = self.hears(&escape(line.trim_ascii())) {
                let _ = console.say(&status);
            }
        }
        let mut text = String::new();
        printed.read_to_string(&mut text).await?;
        Ok((sudo.wait().await?, text))
    }

    /// Returns what the user should know while it waits.
    fn hears(&mut self, line: &str) -> Option<String> {
        let Some(said) = line.strip_prefix(HELPER) else {
            if !line.is_empty() {
                self.sudo = Some(line.to_owned());
            }
            return None;
        };
        let to_know = [
            Status::NotReached,
            Status::NotificationsOff,
            Status::PushLimit,
            Status::OutdatedKey,
        ];
        if to_know.map(wording::status).contains(&said) {
            self.is_not_reached |= said == wording::status(Status::NotReached);
            return Some(line.to_owned());
        }
        if said != wording::WAITING {
            self.helper = Some(said.to_owned());
        }
        None
    }

    /// `number` is that of the sudo that was started here.
    fn meaning(
        &self,
        succeeded: bool,
        printed: &str,
        number: Option<u32>,
    ) -> Result<(), NotApproved> {
        if succeeded {
            let approved = printed.trim().parse().ok();
            return match approved.is_some() && approved == number {
                true => Ok(()),
                false => Err(NotApproved::NotByPhone),
            };
        }
        Err(match (self.helper.as_deref(), &self.sudo) {
            (Some(wording::DENIED), _) => NotApproved::Denied,
            (Some(wording::EXPIRED), _) => NotApproved::InTime,
            (Some(said), _) => NotApproved::Helper(said.to_owned()),
            (None, Some(said)) => NotApproved::Sudo(said.clone()),
            (None, None) => NotApproved::Sudo("it ended without a word".to_owned()),
        })
    }
}

/// Prints the number of the sudo that a phone approved and this runs in, or nothing.
pub async fn confirm(socket: &Path) -> Result<String, ToolError> {
    let mut core = Core::connect(socket).await?;
    match core.ask(&Ask::Approved).await? {
        Reply::Approved(sudo) => Ok(sudo.map(|sudo| sudo.to_string()).unwrap_or_default()),
        _ => Err(ToolError::OutOfPlace),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn end(lines: &[&str], succeeded: bool, printed: &str) -> Result<(), NotApproved> {
        let mut heard = Heard::default();
        for line in lines {
            heard.hears(line);
        }
        heard.meaning(succeeded, printed, Some(7))
    }

    #[test]
    fn only_the_very_sudo_that_a_phone_approved_counts() {
        assert_eq!(end(&[], true, "7\n"), Ok(()));
        // Another one above it, or a password.
        for printed in ["8\n", "\n", "yes"] {
            assert_eq!(end(&[], true, printed), Err(NotApproved::NotByPhone));
        }
        assert!(Heard::default().meaning(true, "", None).is_err());
        assert!(end(&[], false, "7\n").is_err());
    }

    #[test]
    fn it_says_why() {
        let waiting = &format!("{HELPER}{}", wording::WAITING);
        let why = |last: &str| end(&[waiting, last, "sudo: 1 incorrect"], false, "").unwrap_err();
        assert_eq!(why("Alohomora: denied"), NotApproved::Denied);
        assert_eq!(why("Alohomora: expired"), NotApproved::InTime);
        assert_eq!(
            why("Alohomora: not running").to_string(),
            "Alohomora: not running"
        );
        assert_eq!(why("").to_string(), "sudo did not work: sudo: 1 incorrect");
    }

    #[test]
    fn what_needs_somebody_is_passed_on_while_it_waits() {
        let mut heard = Heard::default();
        let line = "Alohomora: phone not reached yet, open the app";
        assert_eq!(heard.hears(line).as_deref(), Some(line));
        assert!(heard.is_not_reached && heard.helper.is_none());
        assert_eq!(heard.hears("Alohomora: denied"), None);
    }
}
