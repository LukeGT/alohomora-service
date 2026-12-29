//! `alohomora sudo on` and `off`: whether sudo asks the phones (6.14).
//!
//! **Nothing of this can lock anybody out.** The first `on` only starts a trial, and writes [`TRIAL`]
//! before anything else. The second one ends it, and has to run in a sudo that a phone approved. Without
//! that, `alohomora-undo.service` runs `undo`: after [`TRIAL_MINUTES`], or when the machine starts, and
//! again until it succeeds. That takes back only what the trial added: [`TRIAL`] holds what was confirmed
//! before. `off` writes [`TRIAL`] too, so that one which was cut short is finished the same way.
//!
//! **The rules in [`SUDOERS`] need the lines in the PAM files.** Without them, whoever has no Linux
//! password could not use sudo at all. A package or an administrator can replace those files, so
//! `alohomora-repair.path` and a trigger of dpkg then run `repair`. It puts the lines back, or takes
//! everything out if it does not understand the file.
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
    os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use argh::FromArgs;
use rustix::fs::{flock, FlockOperation};
use serde::{Deserialize, Serialize};

use super::{
    failed, output_of,
    show::escape,
    store::STATE,
    sudo_rules::{self, Free},
    systemctl, Console, Core, ToolError,
};
use crate::control::{Ask, PasswordState, Reply};

const BLOCK: &str = include_str!("../../pam/protocol-v2/auth");
const SETTINGS: &str = include_str!("../../pam/protocol-v2/sudoers");
const PAM: [&str; 2] = ["/etc/pam.d/sudo", "/etc/pam.d/sudo-i"];
/// The last in the directory, so that its rules are too.
const SUDOERS: &str = "/etc/sudoers.d/zz-alohomora";
/// It is there while the files are on trial, or half taken out.
const TRIAL: &str = "/var/lib/alohomora/sudo-trial";
/// Not in the state directory, which is not there before a setup. **Nobody but root may open the lock**, or
/// anybody could hold it and keep a trial from ending.
const LOCK_DIRECTORY: &str = "/run/alohomora-tool";
const LOCK: &str = "/run/alohomora-tool/sudo.lock";
/// No command holds it for long: none waits for a phone meanwhile, or can be suspended from a terminal.
const LOCK_TIMEOUT: Duration = Duration::from_secs(20);
const TIMER: &str = "alohomora-undo.timer";
/// As in that timer.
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
    Off(Off),
    Undo(Undo),
    Repair(Repair),
}

/// Let sudo ask your phone. Run it twice: the first starts a trial that ends by itself, and the second,
/// which you approve on your phone, keeps it.
#[derive(FromArgs)]
#[argh(subcommand, name = "on")]
struct On {
    /// who uses sudo here (default: who ran this with sudo)
    #[argh(option)]
    user: Option<String>,
    /// also ask this user for what sudo now allows without a password
    #[argh(switch)]
    end_nopasswd: bool,
    /// go on although this user has no Linux password, and so no way into sudo if Alohomora breaks
    #[argh(switch)]
    without_linux_password: bool,
}

/// Put sudo back as it was before.
#[derive(FromArgs)]
#[argh(subcommand, name = "off")]
struct Off {}

/// End a trial now. What was confirmed before it stays. systemd runs this when the time is up.
#[derive(FromArgs)]
#[argh(subcommand, name = "undo")]
struct Undo {}

/// Put Alohomora's lines back if a package or somebody replaced them. systemd runs this by itself.
#[derive(FromArgs)]
#[argh(subcommand, name = "repair")]
struct Repair {}

/// What a phone confirmed. [`TRIAL`] holds it, or is empty if there was nothing.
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

    /// Whatever cannot be read confirms nothing.
    fn of_the_trial() -> io::Result<Option<Self>> {
        Ok(serde_json::from_str(&read_if_there(TRIAL)?).ok())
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
        Switch::Off(Off {}) => off(),
        Switch::Undo(Undo {}) => undo(),
        Switch::Repair(Repair {}) => repair(),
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

async fn switch_on(on: On, socket: &Path, console: &Console) -> Result<String, ToolError> {
    // The core is asked before the lock is taken, because it may take its time.
    let mut core = Core::connect(socket).await?;
    let devices = core.devices().await?;
    let is_approved = match core.ask(&Ask::IsApproved).await? {
        Reply::IsApproved(is_approved) => is_approved,
        _ => return Err(ToolError::OutOfPlace),
    };
    let lock = lock()?;
    let state = state()?;
    if state == State::Trial {
        return keep(is_approved);
    }
    if devices.phones.is_empty() || devices.password != PasswordState::Set {
        return Err(failed(
            "This needs a paired phone and a backup password first. Run: sudo alohomora setup",
        ));
    }
    let user = on.user.as_ref().or(console.caller.as_ref());
    let user = user.ok_or_else(|| {
        failed("Say who uses sudo here: alohomora sudo on --user <name>. That user then ends the trial.")
    })?;
    if !is_plain_name(user) {
        return Err(failed(
            "This user name cannot be written into a sudoers file.",
        ));
    }
    let free = sudo_rules::free(&console.sudo, user)?;
    let has_password = sudo_rules::has_linux_password(&fs::read_to_string("/etc/shadow")?, user);
    let hindrances = hindrances(user, &on, &free, has_password);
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
    let sudoers = sudoers(&read_if_there(SUDOERS)?, user, &free);
    let before = Confirmed::now()?;
    let begun = begin(before.as_ref(), &files, &sudoers).and_then(|()| {
        let left = sudo_rules::free(&console.sudo, user)?.asking_instead;
        if left.is_empty() {
            return Ok(());
        }
        Err(failed(format!(
            "a rule comes after Alohomora's and still lets {user} use sudo without a password. The last \
             rule counts. Put it before the line \"@includedir /etc/sudoers.d\" in /etc/sudoers, or into \
             a file whose name comes before zz-alohomora"
        )))
    });
    if let Err(error) = begun {
        let undone = match put_back(before.as_ref()) {
            Ok(()) => "Everything was put back.".to_owned(),
            Err(error) => format!("Could not put everything back: {error}"),
        };
        return Err(failed(format!("sudo was not changed: {error}. {undone}")));
    }
    drop(lock);
    let notes = notes(user, &free)?;
    Ok(format!(
        "{notes}sudo now asks your phone, on trial for {TRIAL_MINUTES} minutes. To keep it, run this as \
         {user}, and approve it on your phone:\n  sudo alohomora sudo on\n\
         Otherwise sudo goes back to how it was, by itself. To do that now: sudo alohomora sudo off"
    ))
}

/// What the user has to settle or to accept first, each with the way out.
fn hindrances(user: &str, on: &On, free: &Free, has_password: bool) -> Vec<String> {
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
    if !free.asking_instead.is_empty() && !on.end_nopasswd {
        found.push(format!(
            "{user} can use sudo without a password (NOPASSWD), so sudo would never ask your phone. To \
             let it ask, add: --end-nopasswd"
        ));
    }
    if !has_password && !on.without_linux_password {
        found.push(format!(
            "{user} has no Linux password. If Alohomora ever breaks, that password is the way back into \
             sudo. Set one: sudo passwd {user}\nIf you can become root in another way, such as a \
             console, add instead: --without-linux-password"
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

/// The second `on`.
fn keep(is_approved: bool) -> Result<String, ToolError> {
    if !is_approved {
        return Err(failed(
            "The trial goes on, because your phone did not approve this command. Run it again as the \
             user who uses sudo, and approve it on your phone: sudo alohomora sudo on\n\
             If your phone is not asked, sudo goes back to how it was by itself.",
        ));
    }
    remove(TRIAL)?;
    // If it still comes, it finds no trial.
    let _ = systemctl(&["stop", TIMER]);
    Ok("Done: sudo asks your phone. To stop that: sudo alohomora sudo off".to_owned())
}

fn begin(
    before: Option<&Confirmed>,
    files: &[(&str, String)],
    sudoers: &str,
) -> Result<(), ToolError> {
    replace(TRIAL, &mark(before)?, 0o600)?;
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

fn mark(before: Option<&Confirmed>) -> io::Result<String> {
    before.map_or(Ok(String::new()), |before| {
        Ok(serde_json::to_string(before)?)
    })
}

const OFF: &str = "sudo is as it was before, and does not ask your phone.";

fn off() -> Result<String, ToolError> {
    let _lock = lock()?;
    if state()? == State::Off {
        return Ok("sudo did not ask your phone. Nothing was changed.".to_owned());
    }
    // If there is no room for it, a power cut now leaves the lines without the rules, which harms nobody.
    if Path::new(STATE).exists() {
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
    let before = Confirmed::of_the_trial()?;
    put_back(before.as_ref())?;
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

/// How long the PAM files have to stay as they are. A package replaces one after the other.
const QUIET: Duration = Duration::from_secs(1);
/// Something that changes them without end gets no more attention than this at a time.
const REPAIRS: usize = 20;

fn repair() -> Result<String, ToolError> {
    let mut done = Vec::new();
    for _ in 0..REPAIRS {
        let Some(what) = repair_once()? else { break };
        done.push(what);
        std::thread::sleep(QUIET);
    }
    done.dedup();
    Ok(match done.is_empty() {
        true => "Nothing was missing.".to_owned(),
        false => done.join("\n"),
    })
}

/// `None` if nothing is wrong.
fn repair_once() -> Result<Option<String>, ToolError> {
    let _lock = lock()?;
    // Without our rules, nobody needs the lines.
    if !fs::exists(SUDOERS)? {
        return Ok(None);
    }
    let mut files = Vec::new();
    for file in PAM {
        let text = read_if_there(file)?;
        match with_block(&text) {
            Ok(new) if new == text => {}
            Ok(new) => files.push((file, new)),
            Err(why) => {
                take_out()?;
                return Ok(Some(format!(
                    "sudo does not ask your phone any more, because {file} was changed: {why}"
                )));
            }
        }
    }
    for (file, new) in &files {
        rewrite(file, new, mode_of(file)?)?;
    }
    let names: Vec<_> = files.iter().map(|(file, _)| *file).collect();
    Ok((!names.is_empty()).then(|| {
        format!(
            "Put Alohomora's lines back into {}. To take them out: sudo alohomora sudo off",
            names.join(" and ")
        )
    }))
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
    match DirBuilder::new().mode(0o700).create(LOCK_DIRECTORY) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        made => made?,
    }
    let mut options = File::options();
    let file = options.create(true).append(true).mode(0o600).open(LOCK)?;
    let deadline = Instant::now() + LOCK_TIMEOUT;
    loop {
        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(file),
            Err(rustix::io::Errno::WOULDBLOCK) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(rustix::io::Errno::WOULDBLOCK) => {
                return Err(failed(
                    "Another `alohomora sudo` command is still running. Nothing was changed. Try again.",
                ))
            }
            Err(error) => return Err(io::Error::from(error).into()),
        }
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
        assert!(serde_json::from_str::<Confirmed>("").is_err());
        let before = Confirmed {
            sudoers: SETTINGS.to_owned(),
            blocks: [old.clone(), old],
        };
        assert_eq!(
            serde_json::from_str::<Confirmed>(&mark(Some(&before)).unwrap()).unwrap(),
            before
        );
        assert_eq!(mark(None).unwrap(), "");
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
    fn everything_that_is_in_the_way_is_said_at_once() {
        let on = |end_nopasswd, without_linux_password| On {
            user: None,
            end_nopasswd,
            without_linux_password,
        };
        let cloud = Free {
            may_use_sudo: true,
            asking_instead: vec!["(ALL) PASSWD: ALL".to_owned()],
            ..Free::default()
        };
        let count = |on, has_password| hindrances("ubuntu", &on, &cloud, has_password).len();
        assert_eq!(count(on(false, false), false), 2);
        assert_eq!(count(on(true, false), false), 1);
        assert_eq!(count(on(true, false), true), 0);
        assert_eq!(count(on(true, true), false), 0);
        assert_eq!(
            hindrances("bob", &on(true, true), &Free::default(), true).len(),
            1
        );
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
    fn the_timer_has_the_time_that_is_said() {
        let timer = include_str!("../../systemd/protocol-v2/alohomora-undo.timer");
        assert!(timer.contains(&format!("\nOnActiveSec={TRIAL_MINUTES}min\n")));
        let service = include_str!("../../systemd/protocol-v2/alohomora-undo.service");
        assert!(service.contains(&format!("\nConditionPathExists={TRIAL}\n")));
    }
}
