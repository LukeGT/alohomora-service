//! `alohomora doctor`: what works and what does not, one line for each thing. Everything is looked up
//! where it is decided: systemd knows the service and what the network process says of the relay, the core
//! the phones, and sudo its rules.

use std::{path::Path, process::Command};

use super::{
    cannot_approve, named_phones, programs, show::escape, sudo_rules, sudo_switch, Console, Core,
    Exit, Said, ToolError, NOT_SET_UP,
};
use crate::control::{Ask, PasswordState, Reply};

const NETWORK_USER: &str = "alohomora-network";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mark {
    Good,
    /// Nothing is wrong, but it does not do its work yet.
    Open,
    /// For the user, in something that was started.
    Waiting,
    OnTrial,
    Wrong,
    /// To know, and maybe on purpose.
    Note,
}

/// What sudo needs to ask a phone. Nothing of it is known if the service does not run.
#[derive(Clone, Copy, Default)]
struct Ready {
    has_phone: bool,
    has_password: bool,
}

impl Ready {
    /// Whether `sudo on` would do anything but refuse.
    fn can_turn_on(self) -> bool {
        self.has_phone && self.has_password
    }
}

struct Report(Vec<(Mark, String)>);

impl Report {
    fn says(&mut self, mark: Mark, what: &str, text: &str) {
        self.0.push((mark, format!("{what}: {text}")));
    }

    fn said(self) -> Said {
        let has = |mark| self.0.iter().any(|(own, _)| *own == mark);
        let exit = if has(Mark::Wrong) {
            Exit::Failed
        } else if has(Mark::Waiting) || has(Mark::OnTrial) {
            Exit::Waiting
        } else if has(Mark::Open) {
            Exit::Nothing
        } else {
            Exit::Done
        };
        let lines = self.0.into_iter().map(|(mark, line)| match mark {
            Mark::Good => format!("ok       {line}"),
            Mark::Open => format!("not yet  {line}"),
            Mark::Waiting => format!("waiting  {line}"),
            Mark::OnTrial => format!("trial    {line}"),
            Mark::Wrong => format!("WRONG    {line}"),
            Mark::Note => format!("note     {line}"),
        });
        let text = lines.collect::<Vec<_>>().join("\n");
        Said { text, exit }
    }
}

pub async fn run(socket: &Path, console: &Console) -> Result<Said, ToolError> {
    let mut report = Report(Vec::new());
    let ready = service(&mut report, socket).await?;
    sudo(&mut report, console, ready)?;
    whose_programs(&mut report)?;
    Ok(report.said())
}

async fn service(report: &mut Report, socket: &Path) -> Result<Ready, ToolError> {
    let mut core = match Core::connect(socket).await {
        Ok(core) => core,
        // systemd does not start the service before there is a store.
        Err(ToolError::NoCore) if !super::store::exists() => {
            report.says(Mark::Open, "Setup", NOT_SET_UP);
            return Ok(Ready::default());
        }
        Err(ToolError::NoCore) => {
            let why = "not running. See: sudo journalctl -u alohomora-core -n 20";
            report.says(Mark::Wrong, "Service", why);
            return Ok(Ready::default());
        }
        Err(error) => return Err(error),
    };
    let devices = core.devices().await?;
    report.says(Mark::Good, "Service", "running");
    let is_set_up = devices.password != PasswordState::NotSetUp;
    match cannot_approve(&devices) {
        None => {
            report.says(Mark::Good, "Phones", &named_phones(&devices));
        }
        Some(why) => {
            let (mark, what) = match is_set_up {
                true => (Mark::Wrong, "Phones"),
                false => (Mark::Open, "Setup"),
            };
            // To start it again would end what waits.
            match waiting_for(&mut core).await? {
                Some(next) => report.says(Mark::Waiting, what, &next),
                // What to do about that comes below.
                None if devices.password == PasswordState::Unreadable => {
                    report.says(mark, what, "No phone is paired.");
                }
                None => report.says(mark, what, &why),
            }
        }
    }
    if devices.password == PasswordState::Unreadable {
        report.says(Mark::Wrong, "Backup password", crate::control::REPAIR);
    }
    for problem in &devices.problems {
        report.says(Mark::Wrong, "Store", &escape(problem.as_bytes()));
    }
    relay(report, &mut core).await?;
    Ok(Ready {
        has_phone: !devices.phones.is_empty(),
        has_password: devices.password == PasswordState::Set,
    })
}

/// What the user has to do next in a pairing, as `status` says it.
async fn waiting_for(core: &mut Core) -> Result<Option<String>, ToolError> {
    let Reply::Status(standing) = core.ask(&Ask::Status).await? else {
        return Err(ToolError::OutOfPlace);
    };
    let Some((lines, Exit::Waiting)) = standing.map(super::standing_lines) else {
        return Ok(None);
    };
    let first = lines.into_iter().next().unwrap_or_default();
    Ok(Some(first.trim_start_matches(super::WAITING).to_owned()))
}

/// The network process connects only while there is something to say, so this tries it. It reads what
/// comes from outside, and so it runs as that process's user.
async fn relay(report: &mut Report, core: &mut Core) -> Result<(), ToolError> {
    let Reply::Relay(relay) = core.ask(&Ask::Relay).await? else {
        return Err(ToolError::OutOfPlace);
    };
    let output = Command::new("setpriv")
        .args([
            "--reuid",
            NETWORK_USER,
            "--regid",
            NETWORK_USER,
            "--clear-groups",
        ])
        .args([
            "/usr/lib/alohomora/alohomora-network",
            "--check-relay",
            &relay,
        ])
        .output()?;
    if output.status.success() {
        report.says(Mark::Good, "Relay", &format!("{relay} answers"));
    } else {
        let why = escape(output.stdout.trim_ascii());
        report.says(
            Mark::Wrong,
            "Relay",
            &format!("{relay} does not answer: {why}"),
        );
    }
    Ok(())
}

/// Nothing is wrong without it, so it is no more than a note.
fn whose_programs(report: &mut Report) -> Result<(), ToolError> {
    if !programs::is_there() {
        return Ok(());
    }
    if let Some(text) = programs::warning()? {
        report.says(Mark::Wrong, "Programs", &text);
        return Ok(());
    }
    match programs::chosen()? {
        Some(uid) if programs::is_running(uid) == Some(false) => {
            let text = format!(
                "none gets its secrets now. See: sudo journalctl -u alohomora-programs@{uid} -n 20"
            );
            report.says(Mark::Wrong, "Programs", &text);
        }
        Some(uid) => {
            let text = format!("those of user {uid} can ask for their secrets");
            report.says(Mark::Good, "Programs", &text);
        }
        None => {
            let text = "none can ask for its secrets. To let yours: sudo alohomora programs on";
            report.says(Mark::Note, "Programs", text);
        }
    }
    Ok(())
}

fn sudo(report: &mut Report, console: &Console, ready: Ready) -> Result<(), ToolError> {
    use sudo_switch::State;
    // Nobody said `off`, so somebody should know.
    if let Some(why) = sudo_switch::why_off()? {
        report.says(Mark::Wrong, "sudo", why.trim_end());
        return Ok(());
    }
    match sudo_switch::state()? {
        State::Off => {
            let text = match ready.can_turn_on() {
                true => "does not ask your phone. To let it, run: sudo alohomora sudo on",
                false => "does not ask your phone",
            };
            report.says(Mark::Open, "sudo", text);
            return Ok(());
        }
        State::Partly => {
            let text = match ready.can_turn_on() {
                true => "its files are not complete. Run: sudo alohomora sudo on",
                false => {
                    "its files are not complete. To take them out, run: sudo alohomora sudo off"
                }
            };
            report.says(Mark::Wrong, "sudo", text);
        }
        State::Trial => {
            // It may have ended just now.
            let text =
                sudo_switch::unfinished()?.unwrap_or_else(|| "the trial has ended".to_owned());
            report.says(
                Mark::OnTrial,
                "sudo",
                text.strip_prefix("sudo ").unwrap_or(&text),
            );
        }
        State::On if ready.has_phone => report.says(Mark::Good, "sudo", "asks your phone"),
        State::On => {
            let text = "cannot ask a phone, so only a password works";
            report.says(Mark::Open, "sudo", text);
        }
    }
    for grace in sudo_rules::grace_periods(None) {
        report.says(Mark::Wrong, "sudo", &grace);
    }
    let Some(user) = &console.caller else {
        return Ok(());
    };
    let free = sudo_rules::free(&console.sudo, user)?;
    let name = escape(user.as_bytes());
    if !free.asking_instead.is_empty() || free.never_asks {
        let mut text = format!("but not for {name}, who needs no password");
        if ready.can_turn_on() {
            text += ". Run: sudo alohomora sudo on";
        }
        report.says(Mark::Wrong, "sudo", &text);
    }
    for rule in &free.some_commands {
        let text = format!(
            "but not for this rule of {name}: {}",
            escape(rule.as_bytes())
        );
        report.says(Mark::Note, "sudo", &text);
    }
    for group in sudo_rules::groups_as_good_as_root(user)? {
        let text = format!("{name} is in the group {group}, and can become root without it");
        report.says(Mark::Note, "sudo", &text);
    }
    Ok(())
}
