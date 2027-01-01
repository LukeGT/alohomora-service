//! `alohomora sudo on` and `off`: whether sudo asks the phones (6.14).
//!
//! **Nothing of this can lock anybody out.** `on` starts a trial, and writes [`TRIAL`] before anything else.
//! Then it runs `confirm` through the real sudo, as the user it is for ([`super::sudo_trial`]). Only if a
//! phone approves that does the trial become permanent. Otherwise `on` puts everything back. If it is cut
//! short, `alohomora-undo.service` does that: when the timer ends, or when the machine starts, and again
//! until it succeeds. Only what the trial added is taken back: [`TRIAL`] holds what was confirmed before.
//! `off` writes an empty [`TRIAL`], so that one which was cut short is finished the same way.
//!
//! **The rules in [`SUDOERS`] need the lines in the PAM files.** Without them, whoever has no Linux
//! password could not use sudo at all. **Who replaced those files decides what becomes of that**:
//!
//! - A package: dpkg's trigger runs `repair`, which puts the lines back.
//! - Somebody by hand, maybe because Alohomora kept them from becoming root: `check` takes that as `off`,
//!   and never puts anything back. `alohomora-check.path` runs it, and it runs when the machine starts.
//!
//! Neither goes on with a file that it does not understand. [`WHY_OFF`] then says what happened.
//!
//! | File | What `on` does to it |
//! | --- | --- |
//! | `/etc/pam.d/sudo`, `/etc/pam.d/sudo-i` | Puts [`BLOCK`] before the line that asks for the password. All else stays, and `off` leaves the file as it was, byte for byte |
//! | [`SUDOERS`] | Makes it. **No other rule is changed**: a rule without a password loses because the last one that fits counts |
//!
//! sudo has a setting for another PAM file, which would leave these alone, but sudo-rs has none.

use std::{
    fs::{self, DirBuilder, File},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};

use argh::FromArgs;
use jiff::{tz::TimeZone, Timestamp, Zoned};
use rustix::fs::{flock, FlockOperation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    failed, output_of,
    show::escape,
    store::STATE,
    sudo_rules::{self, Free, LinuxPassword},
    sudo_trial::{self, NotApproved, Stops},
    systemctl, Console, Core, ToolError,
};
use crate::control::PasswordState;

const BLOCK: &str = include_str!("../../pam/protocol-v2/auth");
const SETTINGS: &str = include_str!("../../pam/protocol-v2/sudoers");
const PAM: [&str; 2] = ["/etc/pam.d/sudo", "/etc/pam.d/sudo-i"];
/// The last in the directory, so that its rules are too.
const SUDOERS: &str = "/etc/sudoers.d/zz-alohomora";
/// It is there while the files are on trial, or half taken out. It holds a [`Mark`].
const TRIAL: &str = "/var/lib/alohomora/sudo-trial";
/// Why sudo stopped asking without anybody saying `off`, as a text for the user.
const WHY_OFF: &str = "/var/lib/alohomora/sudo-why-off";
/// Not in the state directory, which is not there before a setup. **Nobody but root may open the lock**, or
/// anybody could hold it and keep a trial from ending.
const LOCK_DIRECTORY: &str = "/run/alohomora-tool";
const LOCK: &str = "/run/alohomora-tool/sudo.lock";
/// Held for as long as `on` waits for the phone. A trial without it was cut short.
const WAITING: &str = "/run/alohomora-tool/waiting.lock";
/// No command holds [`LOCK`] for long: none waits for a phone meanwhile, or can be suspended from a terminal.
const LOCK_TIMEOUT: Duration = Duration::from_secs(20);
const TIMER: &str = "alohomora-undo.timer";
const UNDO: &str = "alohomora-undo.service";
/// How long `on` waits for the phone. That timer comes a minute later.
const TRIAL_MINUTES: u32 = 10;

/// Let sudo ask your phone, or stop that.
#[derive(FromArgs)]
#[argh(subcommand, name = "sudo")]
pub struct SudoCommand {
    #[argh(subcommand)]
    switch: Switch,
}

#[derive(FromArgs)]
#[argh(subcommand)]
enum Switch {
    On(On),
    Confirm(Confirm),
    Off(Off),
    Undo(Undo),
    Repair(Repair),
    Check(Check),
}

/// Let sudo ask your phone. It asks for this too: if you approve, it stays, and otherwise sudo goes back to
/// how it was.
#[derive(FromArgs)]
#[argh(subcommand, name = "on")]
struct On {
    /// who uses sudo here (default: who ran this with sudo)
    #[argh(option)]
    user: Option<String>,
    /// go on although this user has no Linux password, and could lose root access if Alohomora breaks
    #[argh(switch)]
    without_linux_password: bool,
}

/// What your phone approves for `sudo on`, which runs this through sudo. By itself it changes nothing.
#[derive(FromArgs)]
#[argh(subcommand, name = "confirm")]
struct Confirm {}

/// Put sudo back as it was before.
#[derive(FromArgs)]
#[argh(subcommand, name = "off")]
struct Off {}

/// End a trial now. What was confirmed before it stays. systemd runs this when the time is up.
#[derive(FromArgs)]
#[argh(subcommand, name = "undo")]
struct Undo {}

/// Put Alohomora's lines back after a package replaced them. dpkg runs this by itself.
#[derive(FromArgs)]
#[argh(subcommand, name = "repair")]
struct Repair {
    /// only bring those that are there to this version
    #[argh(switch)]
    upgrade: bool,
}

/// Put sudo back as it was before if somebody took Alohomora's lines out by hand. systemd runs this by
/// itself.
#[derive(FromArgs)]
#[argh(subcommand, name = "check")]
struct Check {}

/// What [`TRIAL`] holds. If it is empty, `off` wrote it, and there is nothing to go back to.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Mark {
    /// Of one `on`, so that none confirms the trial of another.
    trial: Uuid,
    before: Option<Confirmed>,
}

impl Mark {
    fn read() -> io::Result<Option<Self>> {
        Ok(serde_json::from_str(&read_if_there(TRIAL)?).ok())
    }
}

/// What a phone confirmed.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Confirmed {
    sudoers: String,
    /// The lines in each of [`PAM`]. They may be of another version.
    blocks: [String; 2],
}

impl Confirmed {
    /// What the files say now, if it is complete.
    fn now() -> io::Result<Option<Self>> {
        let sudoers = read_if_there(SUDOERS)?;
        let [first, second] = PAM;
        let blocks = [read_if_there(first)?, read_if_there(second)?].map(|text| block_of(&text));
        let [Some(first), Some(second)] = blocks else {
            return Ok(None);
        };
        let blocks = [first, second];
        Ok((!sudoers.is_empty()).then_some(Self { sudoers, blocks }))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Off,
    /// Or half taken out, which ends the same way.
    Trial,
    On,
    /// Somebody changed the files, or an older version wrote them.
    Partly,
}

pub async fn run(
    command: SudoCommand,
    socket: &Path,
    console: &Console,
) -> Result<String, ToolError> {
    match command.switch {
        Switch::On(on) => switch_on(on, socket, console).await,
        Switch::Confirm(Confirm {}) => sudo_trial::confirm(socket).await,
        Switch::Off(Off {}) => off(),
        Switch::Undo(Undo {}) => undo(),
        Switch::Repair(Repair { upgrade }) => repair(upgrade),
        Switch::Check(Check {}) => check(),
    }
}

pub fn state() -> io::Result<State> {
    if fs::exists(TRIAL)? {
        return Ok(State::Trial);
    }
    let mut complete = vec![fs::exists(SUDOERS)?];
    let mut any = complete[0];
    for file in PAM {
        let text = read_if_there(file)?;
        complete.push(text.contains(BLOCK));
        any |= text.lines().any(|line| line == first_line());
    }
    Ok(match any {
        false => State::Off,
        true if complete.iter().all(|is_so| *is_so) => State::On,
        true => State::Partly,
    })
}

/// What is under way, until when, and how to end it now.
pub fn unfinished() -> io::Result<Option<String>> {
    let began = match fs::metadata(TRIAL) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        file => file?.modified()?,
    };
    // The timer started right after it was written.
    let end = began + Duration::from_secs(60 * u64::from(TRIAL_MINUTES + 1));
    let end = Timestamp::try_from(end).map_err(io::Error::other)?;
    let is_over = end < Timestamp::now();
    let end = end.to_zoned(TimeZone::system());
    Ok(Some(about_unfinished(
        Mark::read()?.is_some(),
        &end,
        is_over,
    )))
}

fn about_unfinished(is_trial: bool, end: &Zoned, is_over: bool) -> String {
    let time = end.strftime("%H:%M %Z");
    match (is_trial, is_over) {
        (true, false) => format!(
            "sudo is on trial until {time} at the latest, because no phone has approved it yet. Then it goes \
             back to how it was. To end the trial now: sudo alohomora sudo undo"
        ),
        (true, true) => "sudo still asks your phone although the trial is over. Alohomora goes on trying to \
                         put it back. To try now: sudo alohomora sudo undo"
            .to_owned(),
        (false, false) => format!(
            "`sudo off` was interrupted, so sudo may still ask your phone until {time}. To finish it now: \
             sudo alohomora sudo off"
        ),
        (false, true) => "`sudo off` was interrupted, so sudo may still ask your phone. Alohomora goes on \
                          trying to finish it. To try now: sudo alohomora sudo off"
            .to_owned(),
    }
}

/// Why sudo does not ask any more, and what to do, if nobody said `off`.
pub fn why_off() -> io::Result<Option<String>> {
    let why = read_if_there(WHY_OFF)?;
    if why.is_empty() {
        return Ok(None);
    }
    Ok(matches!(state()?, State::Off | State::Partly).then_some(why))
}

async fn switch_on(on: On, socket: &Path, console: &Console) -> Result<String, ToolError> {
    // The core is asked before the lock is taken, because it may take its time.
    let mut core = Core::connect(socket).await?;
    let devices = core.devices().await?;
    let lock = lock()?;
    let Some(_waiting) = try_lock(WAITING)? else {
        return Err(failed(
            "Another `alohomora sudo on` waits for a phone already. To stop it: sudo alohomora sudo off",
        ));
    };
    if fs::exists(TRIAL)? {
        // Nothing waits for it, so it was cut short.
        put_back(Mark::read()?.and_then(|mark| mark.before).as_ref())?;
    }
    let state = state()?;
    if devices.phones.is_empty() || devices.password != PasswordState::Set {
        return Err(failed(
            "This needs a paired phone and a backup password first. To see what is missing, run: sudo \
             alohomora doctor",
        ));
    }
    let user = on.user.as_ref().or(console.caller.as_ref());
    let user =
        user.ok_or_else(|| failed("Say who uses sudo here: alohomora sudo on --user <name>"))?;
    if !is_plain_name(user) {
        return Err(failed(
            "This user name cannot be written into a sudoers file.",
        ));
    }
    let free = sudo_rules::free(&console.sudo, user)?;
    let today = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    let today = today.map_or(0, |since| (since.as_secs() / (24 * 60 * 60)) as i64);
    let password = sudo_rules::linux_password(&fs::read_to_string("/etc/shadow")?, user, today);
    let sudoers = sudoers(&read_if_there(SUDOERS)?, user, &free);
    let mut hindrances = hindrances(user, console, &on, &free, password);
    let graces = sudo_rules::grace_periods(Some((SUDOERS.as_ref(), &sudoers)));
    hindrances.extend(
        graces
            .iter()
            .map(|grace| format!("{grace} Then run this again.")),
    );
    if !hindrances.is_empty() {
        let text = hindrances.join("\n\n");
        return Err(failed(format!("{text}\n\nNothing was changed.")));
    }
    if state == State::On && free.asking_instead.is_empty() {
        return Ok("sudo asks your phone already.".to_owned());
    }

    // Everything that can be wrong with them is found before the first is written.
    let mut files = Vec::new();
    for file in PAM {
        let text = with_block(&fs::read_to_string(file)?);
        let text = text.map_err(|why| {
            failed(format!(
                "{file} is not as this version of Alohomora knows it: {why}. Nothing was changed."
            ))
        })?;
        files.push((file, text));
    }
    let mark = Mark {
        trial: Uuid::new_v4(),
        before: Confirmed::now()?,
    };
    // From here on Ctrl+C and a closed terminal are heard, and no reason to leave this half done.
    let mut stops = Stops::new()?;
    let begun = begin(&mark, &files, &sudoers).and_then(|()| {
        let left = sudo_rules::free(&console.sudo, user)?.asking_instead;
        if left.is_empty() {
            return Ok(());
        }
        Err(failed(format!(
            "a rule comes after Alohomora's and still lets {user} use sudo without a password: {}. The last \
             rule counts. Put it before the line \"@includedir /etc/sudoers.d\" in /etc/sudoers, or into \
             a file whose name comes before zz-alohomora",
            sudo_rules::free_rules_after(SUDOERS.as_ref(), user)
        )))
    });
    if let Err(error) = begun {
        let undone = match put_back(mark.before.as_ref()) {
            Ok(()) => "Everything was put back.".to_owned(),
            Err(error) => format!("Could not put everything back: {error}"),
        };
        return Err(failed(format!("sudo was not changed: {error}. {undone}")));
    }
    drop(lock);
    let mut notes = notes(user, &free)?;
    if !free.asking_instead.is_empty() {
        notes += FROM_NOW_ON;
    }
    // Whoever reads it may have gone, which the trial finds out by itself.
    let _ = console.say(&format!(
        "{notes}Asking your phone. Approve it there within {TRIAL_MINUTES} minutes, and sudo asks your phone \
         from now on. Otherwise sudo goes back to how it was."
    ));
    let is_on = || Ok(Mark::read()?.is_some_and(|now| now.trial == mark.trial));
    let patience = Duration::from_secs(60 * u64::from(TRIAL_MINUTES));
    let end = sudo_trial::ask(user, console, &mut stops, patience, is_on).await;
    settle(&mark, end)
}

/// Keeps the trial, or puts everything back.
fn settle(mark: &Mark, end: Result<(), NotApproved>) -> Result<String, ToolError> {
    let settled = lock().and_then(|lock| {
        // The time was up, or somebody said `off`. That has put everything back.
        if Mark::read()?.is_none_or(|now| now.trial != mark.trial) {
            return Ok(false);
        }
        match &end {
            Ok(()) => {
                remove(TRIAL)?;
                remove(WHY_OFF)?;
                let _ = systemctl(&["stop", TIMER]);
            }
            Err(why) => {
                if why.is_unheard() {
                    note_cut_short();
                }
                put_back(mark.before.as_ref())?;
            }
        }
        drop(lock);
        Ok(end.is_ok())
    });
    let why =
        match (settled, end) {
            (Ok(true), _) => return Ok(
                "Approved: sudo asks your phone from now on. To stop that: sudo alohomora sudo off"
                    .to_owned(),
            ),
            (Ok(false), Err(why)) => why,
            (Ok(false), Ok(())) => NotApproved::Elsewhere,
            (Err(error), _) => {
                // It tries again until it succeeds.
                let _ = systemctl(&["start", "--no-block", UNDO]);
                return Err(failed(format!(
                "sudo may still ask your phone: {error}. Alohomora goes on trying to put it back."
            )));
            }
        };
    Err(failed(format!("sudo is as it was before: {why}.")))
}

/// For `status`, since whoever ran `on` may not have seen its end.
fn note_cut_short() {
    let text = format!(
        "sudo does not ask your phone: `sudo on` was cut short before your phone approved it. {ON_AGAIN}\n"
    );
    let _ = replace(WHY_OFF, &text, 0o600);
}

/// For a user with NOPASSWD, to whom running the command is the consent.
const FROM_NOW_ON: &str =
    "sudo doesn't ask for a password now. From now on it will ask your phone.\n";

/// What the user has to settle or to accept first, each with the way out.
fn hindrances(
    user: &str,
    console: &Console,
    on: &On,
    free: &Free,
    password: LinuxPassword,
) -> Vec<String> {
    let mut found = Vec::new();
    if !free.may_use_sudo {
        found.push(format!("{user} may not use sudo here."));
        return found;
    }
    if free.never_asks {
        found.push(
            "A sudoers file says \"Defaults !authenticate\", so sudo never asks. Take that out with: \
             sudo visudo"
                .to_owned(),
        );
    }
    let is_own = console.caller.as_deref() == Some(user);
    let account = match is_own {
        true => "Your account".to_owned(),
        false => format!("The account {user}"),
    };
    let problem = match password {
        LinuxPassword::Usable => return found,
        // With it, sudo lets in whoever a phone has just denied.
        LinuxPassword::Empty => {
            found.push(format!(
                "{account} has an empty Linux password, so sudo needs neither a password nor your phone. To \
                 set one: sudo passwd {user}"
            ));
            return found;
        }
        LinuxPassword::None => format!("{account} has no Linux password."),
        LinuxPassword::Locked => format!("{account} has a Linux password that is locked."),
        LinuxPassword::Expired => format!("{account} has a Linux password that has expired."),
    };
    if !on.without_linux_password {
        let whose = match is_own {
            true => String::new(),
            false => format!(" --user {user}"),
        };
        found.push(format!(
            "{problem} If Alohomora breaks, you could lose root access.\n\
             To set one: sudo passwd {user}\n\
             To go on without one: sudo alohomora sudo on{whose} --without-linux-password"
        ));
    }
    found
}

fn notes(user: &str, free: &Free) -> io::Result<String> {
    let mut notes = String::new();
    for rule in &free.some_commands {
        let rule = escape(rule.as_bytes());
        notes +=
            &format!("Note: this rule still allows {user} something without your phone: {rule}\n");
    }
    for group in sudo_rules::groups_as_good_as_root(user)? {
        notes +=
            &format!("Note: {user} is in the group {group}, and can become root without sudo.\n");
    }
    Ok(notes)
}

fn begin(mark: &Mark, files: &[(&str, String)], sudoers: &str) -> Result<(), ToolError> {
    replace(
        TRIAL,
        &serde_json::to_string(mark).map_err(io::Error::from)?,
        0o600,
    )?;
    systemctl(&["restart", TIMER])?;
    // PAM first: a user who loses NOPASSWD needs it.
    for (file, text) in files {
        replace(file, text, mode_of(file)?)?;
    }
    // sudo ignores a name with a dot, so it can be checked in its place.
    let new = temporary(SUDOERS);
    write(&new, sudoers, 0o440)?;
    visudo(&["-c", "-f", &new.to_string_lossy()])?;
    fs::rename(&new, SUDOERS)?;
    sync_directory(SUDOERS)?;
    visudo(&["-c"])
}

const OFF: &str = "sudo is as it was before, and does not ask your phone.";

fn off() -> Result<String, ToolError> {
    let _lock = lock()?;
    remove(WHY_OFF)?;
    if state()? == State::Off {
        return Ok("sudo did not ask your phone. Nothing was changed.".to_owned());
    }
    // If there is no room for it, a power cut now leaves the lines without the rules, which harms nobody.
    if Path::new(STATE).exists() {
        // Whatever ends this command, it is finished then.
        let _ = systemctl(&["restart", TIMER]);
        let _ = rewrite(TRIAL, "", 0o600);
    }
    take_out()?;
    Ok(OFF.to_owned())
}

fn undo() -> Result<String, ToolError> {
    let _lock = lock()?;
    if !fs::exists(TRIAL)? {
        return Ok("There is no trial. Nothing was changed.".to_owned());
    }
    let Some(mark) = Mark::read()? else {
        // It is what somebody wanted, and no news.
        remove(WHY_OFF)?;
        take_out()?;
        return Ok(OFF.to_owned());
    };
    note_cut_short();
    put_back(mark.before.as_ref())?;
    Ok(match state()? {
        State::Off => OFF,
        _ => "The trial has ended. sudo asks your phone as before it.",
    }
    .to_owned())
}

/// It can be repeated after a crash at any point.
fn put_back(before: Option<&Confirmed>) -> Result<(), ToolError> {
    let Some(before) = before else {
        return take_out();
    };
    let mut files = Vec::new();
    for (file, block) in PAM.into_iter().zip(&before.blocks) {
        let text = read_if_there(file)?;
        let Ok(new) = with(&text, block) else {
            return take_out();
        };
        files.push((file, text, new));
    }
    for (file, _, new) in files.iter().filter(|(_, text, new)| text != new) {
        rewrite(file, new, mode_of(file)?)?;
    }
    if read_if_there(SUDOERS)? != before.sudoers {
        rewrite(SUDOERS, &before.sudoers, 0o440)?;
    }
    clean_up()
}

/// It can be repeated after a crash at any point.
fn take_out() -> Result<(), ToolError> {
    // This first: whoever could use sudo without a password can again.
    remove(SUDOERS)?;
    let mut problem = None;
    for file in PAM {
        let text = read_if_there(file)?;
        match without_block(&text) {
            Ok(before) if before == text => {}
            Ok(before) => rewrite(file, &before, mode_of(file)?)?,
            Err(why) => problem = Some(format!("{file}: {why}. Take the lines out by hand.")),
        }
    }
    if let Some(problem) = problem {
        return Err(failed(problem));
    }
    clean_up()
}

fn clean_up() -> Result<(), ToolError> {
    for file in PAM.into_iter().chain([SUDOERS]) {
        remove(&temporary(file).to_string_lossy())?;
    }
    remove(TRIAL)?;
    // It may be what runs this, or there may be none.
    let _ = systemctl(&["stop", TIMER]);
    Ok(())
}

/// How long the PAM files have to stay as they are before something is wrong with them: somebody may be
/// writing them.
const QUIET: Duration = Duration::from_secs(1);
/// Something that changes them without end gets no more attention than this.
const LOOKS: usize = 20;
const NOTHING_MISSING: &str = "Nothing was missing.";

/// For a package that has replaced the files, and with `upgrade` for one of ours.
fn repair(upgrade: bool) -> Result<String, ToolError> {
    let mut before = None;
    for look in 1.. {
        let lock = lock()?;
        let texts = pam_texts()?;
        // Without our rules, nobody needs the lines. And if somebody changed them, that is for `check`.
        if !fs::exists(SUDOERS)? || (upgrade && !texts.iter().all(is_intact)) {
            break;
        }
        let Some(problem) = problem_in(&texts, "a package replaced") else {
            return put_lines_into(&texts);
        };
        if before.as_ref() == Some(&texts) || look > LOOKS {
            return give_up(&problem);
        }
        before = Some(texts);
        drop(lock);
        std::thread::sleep(QUIET);
    }
    Ok(NOTHING_MISSING.to_owned())
}

fn put_lines_into(texts: &[PamText; 2]) -> Result<String, ToolError> {
    let mut names = Vec::new();
    for (file, text) in texts {
        let text = text.as_deref().unwrap_or_default();
        let new = with_block(text).map_err(failed)?;
        if new != text {
            rewrite(file, &new, mode_of(file)?)?;
            names.push(*file);
        }
    }
    if names.is_empty() {
        return Ok(NOTHING_MISSING.to_owned());
    }
    Ok(format!(
        "Put Alohomora's lines back into {}. To take them out: sudo alohomora sudo off",
        names.join(" and ")
    ))
}

/// For whoever changed the files by hand. **It never puts anything back**: the lines may be out because
/// they kept somebody from becoming root.
fn check() -> Result<String, ToolError> {
    let mut before = None;
    for look in 1.. {
        // A package gets its lines back from `repair`, before dpkg ends.
        while is_dpkg_running()? {
            before = None;
            std::thread::sleep(QUIET);
        }
        let lock = lock()?;
        let texts = pam_texts()?;
        if !fs::exists(SUDOERS)? || texts.iter().all(is_intact) {
            break;
        }
        if (before.as_ref() == Some(&texts) || look > LOOKS) && !is_dpkg_running()? {
            return give_up(&what_was_done(&texts));
        }
        before = Some(texts);
        drop(lock);
        std::thread::sleep(QUIET);
    }
    Ok(NOTHING_MISSING.to_owned())
}

/// Puts sudo back as it was before, and leaves word of it.
fn give_up(problem: &str) -> Result<String, ToolError> {
    let text = format!("sudo does not ask your phone any more: {problem}");
    // What it says matters less than that somebody can use sudo again.
    let _ = replace(WHY_OFF, &format!("{text}\n"), 0o600);
    take_out()?;
    Ok(text)
}

/// One of [`PAM`], and what it holds if it is there.
type PamText = (&'static str, Option<String>);

fn pam_texts() -> io::Result<[PamText; 2]> {
    let read = |file| match fs::read(file) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok((file, None)),
        // Half of a letter is no reason to stop here.
        read => read.map(|text| (file, Some(String::from_utf8_lossy(&text).into_owned()))),
    };
    let [first, second] = PAM;
    Ok([read(first)?, read(second)?])
}

/// Whether the lines are there and in their place. They may be of another version.
fn is_intact((_, text): &PamText) -> bool {
    let text = text.as_deref().unwrap_or_default();
    let asks = |block: &str, how: &str| {
        let mut lines = block.lines();
        lines.any(|line| line.starts_with("auth ") && line.ends_with(how))
    };
    block_of(text).is_some_and(|block| {
        asks(&block, "/alohomora-sudo")
            && asks(&block, "/alohomora-sudo --password")
            && with(text, &block).as_deref() == Ok(text)
    })
}

const ON_AGAIN: &str = "To turn it on again: sudo alohomora sudo on";
const ON_AFTERWARDS: &str = "Put that right first. To turn it on again: sudo alohomora sudo on";

/// Why the lines cannot be put into one of the files. `event` is what happened to it.
fn problem_in(texts: &[PamText], event: &str) -> Option<String> {
    texts.iter().find_map(|(file, text)| {
        let Some(text) = text else {
            return Some(format!("{file} is missing. {ON_AFTERWARDS}"));
        };
        let why = with_block(text).err()?;
        Some(format!("{event} {file}, and {why}. {ON_AFTERWARDS}"))
    })
}

fn what_was_done(texts: &[PamText]) -> String {
    let named = |texts: Vec<&PamText>| {
        let names: Vec<_> = texts.iter().map(|(file, _)| *file).collect();
        names.join(" and ")
    };
    let broken = || texts.iter().filter(|text| !is_intact(text));
    let ours = |(_, text): &&PamText| {
        let mut lines = text.as_deref().unwrap_or_default().lines();
        lines.any(|line| line.to_lowercase().contains("alohomora"))
    };
    if let Some((file, _)) = texts.iter().find(|(_, text)| text.is_none()) {
        return format!("{file} is missing. {ON_AFTERWARDS}");
    }
    let changed: Vec<_> = broken().filter(ours).collect();
    if !changed.is_empty() {
        let files = named(changed);
        return format!("Alohomora's lines were changed by hand in {files}. {ON_AGAIN}");
    }
    problem_in(texts, "somebody changed").unwrap_or_else(|| {
        let files = named(broken().collect());
        format!("Alohomora's lines were removed by hand from {files}. {ON_AGAIN}")
    })
}

/// Also apt, which holds the first of them from the start to the end.
fn is_dpkg_running() -> io::Result<bool> {
    for file in ["/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock"] {
        let file = match File::open(file) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            file => file?,
        };
        // SAFETY: it is a plain structure, for which zeros are valid.
        let mut lock: libc::flock = unsafe { std::mem::zeroed() };
        lock.l_type = libc::F_WRLCK as _;
        lock.l_whence = libc::SEEK_SET as _;
        // SAFETY: the file is open, and the structure lives until the call returns.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut lock) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if lock.l_type != libc::F_UNLCK as libc::c_short {
            return Ok(true);
        }
    }
    Ok(false)
}

// ---- The texts ----

fn first_line() -> &'static str {
    BLOCK.lines().next().unwrap_or_default()
}

/// Without the lines of any version. **The first and the last must stay the same for good.** If somebody
/// deleted the last, the lines of this version are still known.
fn without_block(text: &str) -> Result<String, &'static str> {
    let last = BLOCK.lines().next_back().unwrap_or_default();
    let has_line = |text: &str, wanted: &str| text.lines().any(|line| line == wanted);
    let mut rest = String::new();
    let mut left = text;
    while let Some(line) = left.split_inclusive('\n').next() {
        left = &left[line.len()..];
        if line.trim_end_matches('\n') != first_line() {
            rest += line;
            continue;
        }
        let is_whole = has_line(left, last);
        while let Some(line) = left.split_inclusive('\n').next() {
            let own = line.trim_end_matches('\n');
            if !is_whole && !has_line(BLOCK, own) {
                break;
            }
            left = &left[line.len()..];
            if own == last {
                break;
            }
        }
        if !is_whole && left.to_lowercase().contains("alohomora") {
            return Err("the end of Alohomora's lines is missing");
        }
    }
    Ok(rest)
}

/// Ours, or those of another version.
fn block_of(text: &str) -> Option<String> {
    let last = BLOCK.lines().next_back()?;
    let start = text.find(first_line())?;
    let end = start + text[start..].find(last)? + last.len();
    Some(format!("{}\n", &text[start..end]))
}

fn with_block(text: &str) -> Result<String, String> {
    with(text, BLOCK)
}

/// Before `@include common-auth`, which has to be all that the file says about who may in: a phone's
/// approval skips whatever follows, and what comes before would be asked first.
fn with(text: &str, block: &str) -> Result<String, String> {
    let text = without_block(text)?;
    let mut asks = Vec::new();
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        let words: Vec<_> = line.split_whitespace().collect();
        match words[..] {
            ["auth" | "-auth" | "@include", ..] if line.trim_end().ends_with('\\') => {
                return Err("a line goes on in the next".to_owned())
            }
            ["@include", "common-auth"] => asks.push(at),
            ["@include", "common-account" | "common-session" | "common-session-noninteractive"] => {
            }
            ["auth" | "-auth" | "@include", ..] => {
                return Err(format!(
                    "it has the line \"{}\"",
                    escape(line.trim().as_bytes())
                ))
            }
            _ => {}
        }
        at += line.len();
    }
    match asks[..] {
        [at] => Ok(format!("{}{block}{}", &text[..at], &text[at..])),
        _ => Err("it does not have the line \"@include common-auth\" once".to_owned()),
    }
}

/// `old` is this file as it was, whose rules still count.
fn sudoers(old: &str, user: &str, free: &Free) -> String {
    let is_rule =
        |line: &&str| !line.is_empty() && !line.starts_with('#') && !line.starts_with("Defaults");
    let old = old.lines().filter(is_rule).map(ToOwned::to_owned);
    let new = free.asking_instead.iter();
    let new = new.map(|rule| format!("{user} ALL={rule}"));
    let rules: Vec<_> = old.chain(new).collect();
    if rules.is_empty() {
        return SETTINGS.to_owned();
    }
    let why = "# The last rule that fits counts. These take the place of rules with NOPASSWD.";
    format!("{SETTINGS}\n{why}\n{}\n", rules.join("\n"))
}

/// No letter of it means something else in a sudoers file.
fn is_plain_name(user: &str) -> bool {
    let is_plain = |byte: u8| byte.is_ascii_alphanumeric() || b"_-.".contains(&byte);
    user.starts_with(|first: char| first.is_ascii_lowercase() || first == '_')
        && user.bytes().all(is_plain)
}

// ---- Files ----

/// For as long as the file is open.
fn lock() -> Result<File, ToolError> {
    // Ctrl+Z would leave it locked. Ctrl+C ends this, and the lock with it.
    for signal in [libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU] {
        // SAFETY: ignoring a signal runs no code of ours.
        unsafe { libc::signal(signal, libc::SIG_IGN) };
    }
    let deadline = Instant::now() + LOCK_TIMEOUT;
    loop {
        if let Some(file) = try_lock(LOCK)? {
            return Ok(file);
        }
        if Instant::now() >= deadline {
            return Err(failed(
                "Another `alohomora sudo` command is still running. Nothing was changed. Try again.",
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// `None` if another command has it.
fn try_lock(path: &str) -> io::Result<Option<File>> {
    match DirBuilder::new().mode(0o700).create(LOCK_DIRECTORY) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        made => made?,
    }
    let mut options = File::options();
    let file = options.create(true).append(true).mode(0o600).open(path)?;
    match flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(file)),
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn mode_of(file: &str) -> io::Result<u32> {
    Ok(fs::metadata(file)?.permissions().mode() & 0o7777)
}

pub fn read_if_there(file: &str) -> io::Result<String> {
    match fs::read_to_string(file) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        read => read,
    }
}

fn temporary(file: &str) -> PathBuf {
    format!("{file}.alohomora-new").into()
}

fn write(file: &Path, text: &str, mode: u32) -> io::Result<()> {
    let mut new = File::create(file)?;
    new.set_permissions(PermissionsExt::from_mode(mode))?;
    new.write_all(text.as_bytes())?;
    new.sync_all()
}

/// It is as before or complete, whatever happens.
pub fn replace(file: &str, text: &str, mode: u32) -> io::Result<()> {
    let new = temporary(file);
    write(&new, text, mode)?;
    fs::rename(&new, file)?;
    sync_directory(file)
}

/// As [`replace`], but also if the disk has no room for another file. What is there is then written over at
/// once, and what is too much becomes empty lines before it is cut off.
fn rewrite(file: &str, text: &str, mode: u32) -> io::Result<()> {
    let Err(error) = replace(file, text, mode) else {
        return Ok(());
    };
    // It may be there in part.
    let _ = fs::remove_file(temporary(file));
    let old = File::options().write(true).open(file).map_err(|_| error)?;
    let length = usize::try_from(old.metadata()?.len()).unwrap_or(usize::MAX);
    let missing = length.saturating_sub(text.len());
    old.write_all_at(format!("{text}{}", "\n".repeat(missing)).as_bytes(), 0)?;
    old.sync_all()?;
    old.set_len(text.len() as u64)?;
    old.sync_all()
}

pub fn remove(file: &str) -> io::Result<()> {
    match fs::remove_file(file) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(()) => sync_directory(file),
    }
}

fn sync_directory(file: &str) -> io::Result<()> {
    let directory = Path::new(file)
        .parent()
        .ok_or(io::ErrorKind::InvalidInput)?;
    File::open(directory)?.sync_all()
}

fn visudo(arguments: &[&str]) -> Result<(), ToolError> {
    output_of("visudo", arguments).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As Debian 13 and Ubuntu 24.04 and 26.04 have it.
    const DISTRIBUTION: &str =
        "#%PAM-1.0\n\n# Set up user limits from /etc/security/limits.conf.\n\
        session    required   pam_limits.so\n\n@include common-auth\n@include common-account\n\
        @include common-session-noninteractive\n";

    #[test]
    fn the_lines_go_in_and_out_without_a_trace() {
        let ours = with_block(DISTRIBUTION).unwrap();
        let (before, after) = ours.split_once(BLOCK).unwrap();
        assert!(
            before.ends_with("pam_limits.so\n\n") && after.starts_with("@include common-auth\n")
        );
        assert_eq!(without_block(&ours).unwrap(), DISTRIBUTION);
        // Again, and over those of another version.
        assert_eq!(with_block(&ours).unwrap(), ours);
        let old = ours.replace("pam_unix.so nullok", "pam_other.so");
        assert_ne!(old, ours);
        assert_eq!(with_block(&old).unwrap(), ours);
        // What the administrator changes meanwhile stays.
        let changed = format!("{ours}session optional pam_own.so\n");
        let expected = format!("{DISTRIBUTION}session optional pam_own.so\n");
        assert_eq!(without_block(&changed).unwrap(), expected);
        // Somebody deleted some of them.
        let open = |text: &str| text.replace("# END Alohomora\n", "");
        assert_eq!(without_block(&open(&ours)).unwrap(), DISTRIBUTION);
        // Rather nothing than half of it.
        assert!(without_block(&open(&old)).is_err());
    }

    /// What a trial takes back is the version that was confirmed.
    #[test]
    fn the_lines_of_another_version_can_be_put_back() {
        let old = BLOCK.replace("pam_unix.so nullok", "pam_other.so");
        let confirmed = with(DISTRIBUTION, &old).unwrap();
        assert_eq!(block_of(&confirmed), Some(old.clone()));
        assert_eq!(block_of(DISTRIBUTION), None);
        let on_trial = with_block(&confirmed).unwrap();
        assert_ne!(on_trial, confirmed);
        assert_eq!(with(&on_trial, &old).unwrap(), confirmed);
        // Nor does an empty mark confirm anything.
        assert!(serde_json::from_str::<Mark>("").is_err());
        let mark = Mark {
            trial: Uuid::new_v4(),
            before: Some(Confirmed {
                sudoers: SETTINGS.to_owned(),
                blocks: [old.clone(), old],
            }),
        };
        let text = serde_json::to_string(&mark).unwrap();
        assert_eq!(serde_json::from_str::<Mark>(&text).unwrap(), mark);
    }

    #[test]
    fn a_file_that_is_not_understood_is_left_alone() {
        for other in [
            "auth required pam_google_authenticator.so\n@include common-auth\n",
            "@include common-auth\n-auth optional pam_own.so\n",
            "auth include system-auth\naccount include system-auth\n",
            "@include common-auth\n@include common-auth\n",
            "@include own\n@include common-auth\n",
            "auth required \\\n pam_own.so\n",
            "",
        ] {
            assert!(with_block(other).is_err(), "{other}");
        }
    }

    /// What `check` makes of a file, and what it says.
    #[test]
    fn what_somebody_did_by_hand_is_known() {
        let ours = with_block(DISTRIBUTION).unwrap();
        let of = |text: &str| {
            [
                (PAM[0], Some(text.to_owned())),
                (PAM[1], Some(ours.clone())),
            ]
        };
        let older = ours.replace("# One prompt, for either", "# For either");
        assert_ne!(older, ours);
        let own = format!("{ours}session optional pam_own.so\n");
        for fine in [&ours, &older, &own] {
            assert!(is_intact(&of(fine)[0]), "{fine}");
        }
        let half = &ours[..ours.len() / 2];
        let one_out = ours.replace("auth       [success=done", "#auth       [success=done");
        let elsewhere = format!("{BLOCK}{DISTRIBUTION}");
        let other = format!("auth required pam_own.so\n{DISTRIBUTION}");
        for (text, says) in [
            (
                DISTRIBUTION,
                "were removed by hand from /etc/pam.d/sudo. To",
            ),
            (half, "were changed by hand in /etc/pam.d/sudo. To"),
            (&one_out, "were changed by hand in /etc/pam.d/sudo. To"),
            (&elsewhere, "were changed by hand in /etc/pam.d/sudo. To"),
            (
                &other,
                "somebody changed /etc/pam.d/sudo, and it has the line",
            ),
            ("", "somebody changed /etc/pam.d/sudo, and it does not have"),
        ] {
            assert!(!is_intact(&of(text)[0]), "{text}");
            let said = what_was_done(&of(text));
            assert!(said.contains(says), "{said}");
        }
        let gone = [(PAM[0], None), (PAM[1], Some(ours))];
        assert!(what_was_done(&gone).starts_with("/etc/pam.d/sudo is missing."));
    }

    #[test]
    fn a_rule_without_a_password_is_answered_by_a_later_one() {
        let cloud = Free {
            may_use_sudo: true,
            asking_instead: vec!["(ALL) PASSWD: ALL".to_owned()],
            ..Free::default()
        };
        let one = sudoers("", "ubuntu", &cloud);
        assert!(one.starts_with(SETTINGS) && one.ends_with("\nubuntu ALL=(ALL) PASSWD: ALL\n"));
        // Nothing is free any more, because of this very file.
        let settled = Free::default();
        assert_eq!(sudoers(&one, "ubuntu", &settled), one);
        assert!(sudoers(&one, "bob", &cloud)
            .ends_with("\nubuntu ALL=(ALL) PASSWD: ALL\nbob ALL=(ALL) PASSWD: ALL\n"));
        assert_eq!(sudoers("", "ubuntu", &settled), SETTINGS);
    }

    #[test]
    fn everything_that_is_in_the_way_is_said() {
        let console = |caller: &str| {
            let null = File::open("/dev/null").unwrap();
            Console::new(&null, &null, &null, Some(caller.to_owned()), "sudo".into()).unwrap()
        };
        let said = |caller: &str, without_linux_password, password| {
            let on = On {
                user: None,
                without_linux_password,
            };
            let cloud = Free {
                may_use_sudo: true,
                asking_instead: vec!["(ALL) PASSWD: ALL".to_owned()],
                ..Free::default()
            };
            hindrances("ubuntu", &console(caller), &on, &cloud, password).join("\n")
        };
        assert_eq!(said("ubuntu", false, LinuxPassword::Usable), "");
        assert_eq!(
            said("ubuntu", false, LinuxPassword::None),
            "Your account has no Linux password. If Alohomora breaks, you could lose root access.\n\
             To set one: sudo passwd ubuntu\n\
             To go on without one: sudo alohomora sudo on --without-linux-password"
        );
        let other = said("bob", false, LinuxPassword::Locked);
        assert!(other.starts_with("The account ubuntu has a Linux password that is locked."));
        assert!(other.ends_with("sudo on --user ubuntu --without-linux-password"));
        for password in [
            LinuxPassword::None,
            LinuxPassword::Locked,
            LinuxPassword::Expired,
        ] {
            assert_eq!(said("ubuntu", true, password), "");
        }
        assert!(said("ubuntu", true, LinuxPassword::Empty).contains("an empty Linux password"));
        let on = On {
            user: None,
            without_linux_password: true,
        };
        let nobody = hindrances(
            "bob",
            &console("bob"),
            &on,
            &Free::default(),
            LinuxPassword::Usable,
        );
        assert_eq!(nobody.len(), 1);
    }

    #[test]
    fn it_says_until_when_and_how_to_end_it() {
        let end = jiff::civil::date(2026, 12, 30).at(14, 5, 0, 0);
        let end = end.to_zoned(TimeZone::UTC).unwrap();
        assert_eq!(
            about_unfinished(true, &end, false),
            "sudo is on trial until 14:05 UTC at the latest, because no phone has approved it yet. Then it goes \
             back to how it was. To end the trial now: sudo alohomora sudo undo"
        );
        for is_over in [false, true] {
            let off = about_unfinished(false, &end, is_over);
            assert!(off.starts_with("`sudo off` was interrupted") && !off.contains("sudo on"));
        }
    }

    #[test]
    fn only_plain_names_reach_the_sudoers_file() {
        assert!(is_plain_name("ubuntu") && is_plain_name("_a.b-C1"));
        for name in ["", "%admin", "#0", "a b", "a,b", "a\nb", "ALL", "a=b", "!a"] {
            assert!(!is_plain_name(name), "{name}");
        }
    }

    /// The timer is what keeps the promise.
    #[test]
    fn the_timer_comes_after_the_time_that_is_said() {
        let timer = include_str!("../../systemd/protocol-v2/alohomora-undo.timer");
        assert!(timer.contains(&format!("\nOnActiveSec={}min\n", TRIAL_MINUTES + 1)));
        let service = include_str!("../../systemd/protocol-v2/alohomora-undo.service");
        assert!(service.contains(&format!("\nConditionPathExists={TRIAL}\n")));
    }
}
