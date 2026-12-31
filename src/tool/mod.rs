//! The `alohomora` command: setting up, pairing, and what else root does by hand (7).
//!
//! It holds no keys and decides nothing. **No command waits, and none needs a terminal**, so that they
//! work over SSH, and for an agent that passes a link and a code on in a chat. Only the backup password
//! is typed at a prompt ([`Console::password`]).
//!
//! | Module | What it does |
//! | --- | --- |
//! | [`terminal`] | Reads the backup password, and keeps it off the screen |
//! | [`show`] | Text for the terminal, and the QR code |
//! | [`store`] | Makes the store at the first `setup` |
//! | [`sudo_switch`] | Lets sudo ask the phones, or stops that |
//! | [`sudo_trial`] | Has a phone approve that, through the real sudo |
//! | [`sudo_rules`] | Finds rules with which sudo goes around the phone |
//! | [`programs`] | Chooses whose programs may ask for secrets |
//! | [`doctor`] | Says what works |

mod doctor;
mod programs;
mod show;
mod store;
mod sudo_rules;
mod sudo_switch;
mod sudo_trial;
mod terminal;
#[cfg(test)]
pub(crate) mod tests;

use std::{io, path::Path, process::Command as Program, time::Duration};

use argh::FromArgs;
use tokio::net::UnixStream;

use self::programs::Account;
pub use self::terminal::Console;
use crate::{
    control::{
        self, Ask, Blocked, Devices, PasswordState, PhoneInfo, Reply, Settled, Standing, Typed,
        Waiting,
    },
    root_core::{
        ids::DeviceId,
        tasks::{CodeAnswer, NewPhone, Step, Task},
    },
    wording,
};

/// Approve with your phone what this machine asks for.
#[derive(FromArgs)]
pub struct Args {
    #[argh(subcommand)]
    command: Command,
}

#[derive(FromArgs)]
#[argh(subcommand)]
enum Command {
    SetUp(SetUp),
    Pair(Pair),
    Code(Code),
    Status(AskStatus),
    BackupPassword(NewPassword),
    Devices(ListDevices),
    Revoke(Revoke),
    Approve(Approve),
    Unblock(Unblock),
    Sudo(sudo_switch::SudoCommand),
    Programs(programs::ProgramsCommand),
    Doctor(Doctor),
}

/// Pair your first phone. It also chooses the backup password. Prints a link for the phone.
#[derive(FromArgs)]
#[argh(subcommand, name = "setup")]
struct SetUp {
    /// what the phone calls this machine (default: its host name)
    #[argh(option)]
    name: Option<String>,
}

/// Pair another phone. Prints a link for it. A phone that is paired already approves it.
#[derive(FromArgs)]
#[argh(subcommand, name = "pair")]
struct Pair {
    /// what the phone calls this machine (default: its host name)
    #[argh(option)]
    name: Option<String>,
    /// the phone that the new one replaces: its name, or the start of its id
    #[argh(option)]
    replaces: Option<String>,
    /// approve with the backup password and not with a phone. `alohomora code` then asks for it
    #[argh(switch)]
    backup_password: bool,
}

/// Pass on the code that the new phone shows. If the backup password is needed as well, it is asked for,
/// or read from standard input.
#[derive(FromArgs)]
#[argh(subcommand, name = "code")]
struct Code {
    /// the 6 digits
    #[argh(positional)]
    digits: Vec<String>,
}

/// Say where the pairing or the new backup password stands. Exit code 0: done, 1: failed, 2: waiting,
/// 3: nothing was started.
#[derive(FromArgs)]
#[argh(subcommand, name = "status")]
struct AskStatus {}

/// Ask your phones to choose a new backup password. The old one is not needed.
#[derive(FromArgs)]
#[argh(subcommand, name = "backup-password")]
struct NewPassword {}

/// List the paired phones.
#[derive(FromArgs)]
#[argh(subcommand, name = "devices")]
struct ListDevices {}

/// Remove a phone. From then on it can approve nothing.
#[derive(FromArgs)]
#[argh(subcommand, name = "revoke")]
struct Revoke {
    /// the phone: its name, or the start of its id
    #[argh(positional)]
    phone: String,
}

/// Say what works and what does not. Exit code 0: all of it, 1: something is wrong, 2: sudo is on trial,
/// 3: not set up yet, or sudo does not ask.
#[derive(FromArgs)]
#[argh(subcommand, name = "doctor")]
struct Doctor {}

/// List the requests that wait, or approve one with the backup password. That is asked for, or read
/// from standard input.
#[derive(FromArgs)]
#[argh(subcommand, name = "approve")]
struct Approve {
    /// the start of the request's id, as the list shows it
    #[argh(positional)]
    request: Option<String>,
}

/// End a "Deny and block" now, so that sudo and programs can ask your phone again. It also cancels all
/// requests of that user that wait.
#[derive(FromArgs)]
#[argh(subcommand, name = "unblock")]
struct Unblock {
    /// whose requests (default: who ran this with sudo)
    #[argh(option)]
    user: Option<String>,
}

/// Why the command failed. The text is for the user.
#[derive(Debug, thiserror::Error)]
pub enum ToolError {
    #[error("Run this command with sudo.")]
    NotRoot,
    #[error(
        "The Alohomora service is not running, so nothing was done.\n\
         Start it: sudo systemctl start alohomora-core\n\
         If it does not start, this says why: sudo journalctl -u alohomora-core -n 20\n\
         If this machine is a copy of another, it cannot open that one's store: move \
         /var/lib/alohomora away, and run: sudo alohomora setup"
    )]
    NoCore,
    /// There is no store, so nothing runs.
    #[error("{NOT_SET_UP}")]
    NotSetUp,
    #[error("The Alohomora service stopped. Try again. See: systemctl status alohomora-core")]
    CoreGone,
    #[error("The Alohomora service said something unexpected. Restart it after an update.")]
    OutOfPlace,
    /// The service could not run either.
    #[error(
        "Alohomora cannot lock its memory here, and without that your secrets could reach the disk. \
         Nothing was done.\n\
         A container needs the capability CAP_IPC_LOCK for it."
    )]
    NoLockedMemory,
    /// Ctrl+C, while the backup password was asked for.
    #[error("Stopped. Nothing was done.")]
    Interrupted,
    #[error("{0}")]
    Failed(String),
    #[error("{0}")]
    Io(#[from] io::Error),
}

impl ToolError {
    /// Without a store there is nothing wrong with the service: it waits for a setup.
    pub fn or_not_set_up(self) -> Self {
        match self {
            Self::NoCore if !store::exists() => Self::NotSetUp,
            other => other,
        }
    }
}

fn failed(text: impl Into<String>) -> ToolError {
    ToolError::Failed(text.into())
}

/// How the command ends, for whoever started it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Exit {
    Done = 0,
    Failed = 1,
    Waiting = 2,
    /// Nothing was started since the core started.
    Nothing = 3,
}

/// What the command prints at the end.
#[derive(Debug)]
pub struct Said {
    pub text: String,
    pub exit: Exit,
}

impl From<String> for Said {
    fn from(text: String) -> Self {
        let exit = Exit::Done;
        Self { text, exit }
    }
}

/// A connection to the core, for as long as the command runs.
struct Core(UnixStream);

impl Core {
    async fn connect(socket: &Path) -> Result<Self, ToolError> {
        let stream = UnixStream::connect(socket).await;
        stream.map(Self).map_err(|error| match error.kind() {
            io::ErrorKind::PermissionDenied => ToolError::NotRoot,
            _ => ToolError::NoCore,
        })
    }

    async fn ask(&mut self, ask: &Ask) -> Result<Reply, ToolError> {
        let gone = |_| ToolError::CoreGone;
        control::write(&mut self.0, ask).await.map_err(gone)?;
        let reply = control::read(&mut self.0).await.map_err(gone)?;
        match reply.ok_or(ToolError::CoreGone)? {
            Reply::Failed(text) => Err(ToolError::Failed(text)),
            Reply::WrongPassword => {
                Err(failed("That is not the backup password. Nothing was done."))
            }
            reply => Ok(reply),
        }
    }

    async fn devices(&mut self) -> Result<Devices, ToolError> {
        match self.ask(&Ask::Devices).await? {
            Reply::Devices(devices) => Ok(devices),
            _ => Err(ToolError::OutOfPlace),
        }
    }
}

/// The output of a program that has to succeed.
fn output_of(program: &str, arguments: &[&str]) -> Result<Vec<u8>, ToolError> {
    let output = Program::new(program).args(arguments).output()?;
    if output.status.success() {
        return Ok(output.stdout);
    }
    let said = [output.stdout, output.stderr].concat();
    let said = show::escape(said.trim_ascii());
    Err(failed(format!("{program} {}: {said}", arguments.join(" "))))
}

fn systemctl(arguments: &[&str]) -> Result<(), ToolError> {
    output_of("systemctl", arguments).map(drop)
}

impl Args {
    /// What `setup` needs before there can be a core. Returns what the user should know.
    pub fn prepare(&self, caller: Option<&str>) -> Result<String, ToolError> {
        match self.command {
            Command::SetUp(_) => store::prepare(caller),
            _ => Ok(String::new()),
        }
    }
}

/// Runs one command.
pub async fn run(args: Args, socket: &Path, console: &Console) -> Result<Said, ToolError> {
    let command = match args.command {
        // These also work without a core.
        Command::Sudo(command) => {
            let text = sudo_switch::run(command, socket, console).await?;
            return Ok(text.into());
        }
        Command::Programs(command) => return programs::run(command, console).map(Into::into),
        Command::Doctor(Doctor {}) => return doctor::run(socket, console).await,
        command => command,
    };
    let mut core = match Core::connect(socket).await {
        Err(error @ ToolError::NoCore) if matches!(command, Command::Status(_)) => {
            let more = about_sudo();
            return Err(match more.is_empty() {
                true => error,
                false => failed(format!("{}{more}", error.or_not_set_up())),
            });
        }
        core => core?,
    };
    match command {
        Command::Sudo(_) | Command::Programs(_) | Command::Doctor(_) => {
            unreachable!("they are done")
        }
        Command::SetUp(SetUp { name }) => {
            let host_name = name.unwrap_or_else(own_name);
            let ask = Ask::SetUp { host_name };
            let link = link(&mut core, &ask).await?;
            Ok(show::invitation(&link, console.width, CODE_HERE).into())
        }
        Command::Pair(pair) => start_pairing(&mut core, console, pair)
            .await
            .map(Into::into),
        Command::Code(Code { digits }) => code(&mut core, console, &digits).await.map(Into::into),
        Command::Status(AskStatus {}) => status(&mut core, console).await,
        Command::BackupPassword(NewPassword {}) => {
            core.ask(&Ask::NewPassword).await?;
            Ok(format!(
                "Your phone has a request to choose a new backup password. The old one stays until \
                 then.\n{HOW_FAR}"
            )
            .into())
        }
        Command::Devices(ListDevices {}) => Ok(list(&core.devices().await?).into()),
        Command::Revoke(Revoke { phone }) => revoke(&mut core, &phone).await.map(Into::into),
        Command::Approve(Approve { request: None }) => requests(&mut core).await,
        Command::Approve(Approve { request: Some(id) }) => {
            approve(&mut core, console, &id).await.map(Into::into)
        }
        Command::Unblock(Unblock { user }) => {
            let user = user.as_ref().or(console.caller.as_ref());
            unblock(&mut core, user).await.map(Into::into)
        }
    }
}

// ---- Pairing ----

const LET_SUDO_ASK: &str = "Next, let sudo ask your phone: sudo alohomora sudo on";
const HOW_FAR: &str = "To see how far it is, run: sudo alohomora status";
/// What to do with the code of the new phone.
const CODE_HERE: &str = "The phone then shows a code of 6 digits. Within 15 minutes, run:\n  \
                         sudo alohomora code <the 6 digits>";
const CODE_AND_PASSWORD: &str =
    "The phone then shows a code of 6 digits. Within 15 minutes, run this, which then asks for your \
     backup password:\n  sudo alohomora code <the 6 digits>";
const CODE_ON_PHONE: &str = "The phone then shows a code of 6 digits. Within 15 minutes, open the \
                             request on a phone that is paired already, and type the code there.\n\
                             To see how far it is, run: sudo alohomora status";

async fn link(core: &mut Core, ask: &Ask) -> Result<String, ToolError> {
    match core.ask(ask).await? {
        Reply::Link(link) => Ok(link),
        _ => Err(ToolError::OutOfPlace),
    }
}

async fn start_pairing(
    core: &mut Core,
    console: &Console,
    Pair {
        name,
        replaces,
        backup_password,
    }: Pair,
) -> Result<String, ToolError> {
    let phones = core.devices().await?.phones;
    let replaces = replaces.map(|phone| find(&phones, &phone)).transpose()?;
    let next = if backup_password {
        CODE_AND_PASSWORD
    } else {
        CODE_ON_PHONE
    };
    let ask = Ask::Pair {
        host_name: name.unwrap_or_else(own_name),
        replaces,
        by_password: backup_password,
    };
    let link = link(core, &ask).await?;
    Ok(show::invitation(&link, console.width, next))
}

async fn code(core: &mut Core, console: &Console, digits: &[String]) -> Result<String, ToolError> {
    let digits: String = digits.concat().split_whitespace().collect();
    if digits.len() != 6 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        // Not even a wrong code, which would end the pairing.
        return Err(failed("The code has 6 digits. Nothing was done."));
    }
    let mut password = None;
    let answer = loop {
        let digits = digits.clone();
        let Reply::Code(answer) = core.ask(&Ask::Code { digits, password }).await? else {
            return Err(ToolError::OutOfPlace);
        };
        let question = match answer {
            CodeAnswer::NeedsPassword => "The code is right. Your backup password:",
            CodeAnswer::WrongPassword { tries_left: 1.. } if console.can_ask_again() => {
                "That is not the backup password. Try again:"
            }
            answer => break answer,
        };
        password = Some(Typed(console.password(question).await?));
    };
    match answer {
        CodeAnswer::Right {
            phone,
            chooses_password,
        } => {
            let mut lines = vec![format!(
                "The code is right. The phone is {}.",
                named(&phone)
            )];
            lines.extend(details(&phone));
            let next = if chooses_password {
                "Now choose the backup password on the phone. You have 15 minutes."
            } else {
                "Now confirm with your fingerprint on the phone. You have 15 minutes."
            };
            lines.push(next.to_owned());
            lines.push(HOW_FAR.to_owned());
            Ok(lines.join("\n"))
        }
        CodeAnswer::Wrong => Err(failed(
            "The code is wrong, so nothing was paired. If you typed what your own phone shows, \
             somebody else may have opened the link. Start again with a new one.",
        )),
        CodeAnswer::WrongPassword { tries_left: 0 } => Err(failed(
            "That is not the backup password, for the last time. Nothing was paired. To start again, \
             run: sudo alohomora pair --backup-password",
        )),
        CodeAnswer::NeedsPassword | CodeAnswer::WrongPassword { .. } => Err(failed(
            "That is not the backup password. The pairing goes on, so run the same command again.",
        )),
        CodeAnswer::NotChecked(why) => Err(failed(format!(
            "The code is right, but {}: {}. The pairing goes on, so try again.",
            wording::PASSWORD_NOT_CHECKED,
            show::escape(why.as_bytes())
        ))),
        CodeAnswer::TooEarly => Err(failed(
            "No phone has opened the link yet, so there is no code. The pairing goes on.",
        )),
        CodeAnswer::OnPhone(asked) => Err(failed(format!(
            "Type this code on a phone that is paired already ({}): open the request there. The \
             pairing goes on.",
            names(&asked)
        ))),
        CodeAnswer::NotNow => Err(failed(format!("Nothing waits for a code. {HOW_FAR}"))),
    }
}

/// The first line says it all. What follows is only there if something needs to be known.
async fn status(core: &mut Core, console: &Console) -> Result<Said, ToolError> {
    let asks = matches!(
        sudo_switch::state(),
        Ok(sudo_switch::State::On | sudo_switch::State::Trial)
    );
    let mut said = how_far(core, asks).await?;
    said.text += &blocks(core, console).await?;
    said.text += &about_sudo();
    // Not a reason to say nothing of the rest.
    match programs::warning() {
        Ok(None) => {}
        Ok(Some(text)) => said.text += &format!("\nWarning: {text}"),
        Err(why) => {
            said.text += &format!("\nWarning: cannot see which keyring programs use: {why}")
        }
    }
    Ok(said)
}

/// Something to add if sudo stopped asking by itself, or does not always ask.
fn about_sudo() -> String {
    match sudo_switch::why_off() {
        Ok(None) => match sudo_switch::state() {
            Ok(sudo_switch::State::On | sudo_switch::State::Trial) => {
                let unfinished = match sudo_switch::unfinished() {
                    Ok(text) => text,
                    Err(why) => Some(format!("cannot see how far the trial of sudo is: {why}")),
                };
                let warnings = unfinished
                    .into_iter()
                    .chain(sudo_rules::grace_periods(None));
                warnings.map(|text| format!("\nWarning: {text}")).collect()
            }
            // Whoever may not read that asked for something else.
            Ok(_) | Err(_) => String::new(),
        },
        Ok(Some(why)) => format!("\nWarning: {}", why.trim_end()),
        Err(why) => format!("\nWarning: cannot see whether sudo asks your phone: {why}"),
    }
}

/// `sudo_asks`: the phone already.
async fn how_far(core: &mut Core, sudo_asks: bool) -> Result<Said, ToolError> {
    let Reply::Status(standing) = core.ask(&Ask::Status).await? else {
        return Err(ToolError::OutOfPlace);
    };
    let Some(Standing {
        task,
        step,
        minutes_left,
    }) = standing
    else {
        let devices = core.devices().await?;
        let text = match devices.password {
            PasswordState::NotSetUp => NOT_SET_UP.to_owned(),
            _ if devices.phones.is_empty() => format!("Nothing is in progress. {NO_PHONE}"),
            _ => format!(
                "Nothing is in progress. Paired phones: {}.",
                named_phones(&devices)
            ),
        };
        let exit = Exit::Nothing;
        return Ok(Said { text, exit });
    };
    let (mut lines, exit) = standing_lines(task, step);
    if let (Exit::Waiting, Some(minutes), Some(first)) = (exit, minutes_left, lines.first_mut()) {
        *first = format!("{first} ({minutes} minutes left)");
    }
    if (task, exit) == (Task::FirstPhone, Exit::Done) && !sudo_asks {
        lines.push(LET_SUDO_ASK.to_owned());
    }
    let text = lines.join("\n");
    Ok(Said { text, exit })
}

fn standing_lines(task: Task, step: Step) -> (Vec<String>, Exit) {
    let waiting = |text: String| format!("Waiting: {text}");
    match step {
        Step::Phone => {
            let text = "open the link on the new phone.".to_owned();
            (vec![waiting(text)], Exit::Waiting)
        }
        Step::Code(phone) => {
            let text = format!(
                "the phone {} shows a code. Run: sudo alohomora code <the 6 digits>",
                named(&phone)
            );
            (with_details(waiting(text), &phone), Exit::Waiting)
        }
        Step::Approval {
            phone,
            asked,
            status,
        } => {
            let text = format!(
                "open the request on a phone that is paired already ({}), and type the code that {} \
                 shows. Request: {}.",
                names(&asked),
                named(&phone),
                wording::status(status)
            );
            (with_details(waiting(text), &phone), Exit::Waiting)
        }
        Step::NewPhone(phone) => {
            let what = match task {
                Task::FirstPhone => "choose the backup password on",
                Task::Phone | Task::BackupPassword => "confirm with your fingerprint on",
            };
            let text = format!("{what} the phone {}.", named(&phone));
            (with_details(waiting(text), &phone), Exit::Waiting)
        }
        Step::Paired {
            phone,
            id,
            approved_by,
            note,
        } => {
            let by = approved_by.map_or_else(String::new, |by| {
                format!(" Approved by: {}.", show::escape(by.as_bytes()))
            });
            let password = match task {
                Task::FirstPhone => " The backup password is set.",
                Task::Phone | Task::BackupPassword => "",
            };
            let text = format!(
                "Done: the phone {} is paired, with the id {}.{by}{password}",
                named(&phone),
                short(&id)
            );
            let mut lines = with_details(text, &phone);
            lines.extend(note.map(as_note));
            (lines, Exit::Done)
        }
        Step::Password { asked, status } => {
            let text = format!(
                "choose a new backup password on your phone ({}). Request: {}.",
                names(&asked),
                wording::status(status)
            );
            (vec![waiting(text)], Exit::Waiting)
        }
        Step::PasswordSet { note } => {
            let text = "Done: the new backup password is set. The old one no longer works, except \
                        for old backups, so replace those.";
            let lines = [text.to_owned()].into_iter().chain(note.map(as_note));
            (lines.collect(), Exit::Done)
        }
        Step::Unconfirmed {
            why,
            replaces,
            if_stored,
            ..
        } => {
            let what = match *if_stored {
                Step::Paired { phone, .. } => {
                    let old = replaces.map_or_else(String::new, |old| {
                        let old = show::escape(old.as_bytes());
                        format!(" The phone {old} may not work any more. Keep both phones.")
                    });
                    format!(
                        "the phone {} may be paired, or not.{old} Keep your backup password.",
                        named(&phone)
                    )
                }
                _ => {
                    "either backup password may be the one that works. Keep both, the old one and \
                      the new one."
                        .to_owned()
                }
            };
            let next = match task {
                // The store is closed until then.
                Task::FirstPhone => "Restart the computer, and then",
                Task::Phone | Task::BackupPassword => {
                    "Once the disk works again, `sudo alohomora status` says which it is. Then"
                }
            };
            let why = show::escape(why.as_bytes());
            let text = format!(
                "Unconfirmed: {what} The disk failed: {why}. {next} check the devices with: sudo \
                 alohomora devices"
            );
            (vec![text], Exit::Failed)
        }
        Step::Failed(why) => {
            let next = match task {
                Task::FirstPhone => "Nothing was set up. To start again, run: sudo alohomora setup",
                Task::Phone => "Nothing was paired. To start again, run: sudo alohomora pair",
                Task::BackupPassword => {
                    "The old backup password stays. To start again, run: sudo alohomora backup-password"
                }
            };
            let why = show::escape(why.trim_end_matches('.').as_bytes());
            (vec![format!("Failed: {why}. {next}")], Exit::Failed)
        }
    }
}

fn as_note(note: String) -> String {
    let lines: Vec<_> = note
        .lines()
        .map(|line| show::escape(line.as_bytes()))
        .collect();
    format!("Note: {}", lines.join("\n"))
}

fn named(phone: &NewPhone) -> String {
    show::phone_name(&phone.name, &phone.model)
}

fn details(phone: &NewPhone) -> Vec<String> {
    let lines = show::hardware(&phone.attestation).into_iter();
    lines.map(|line| format!("  {line}")).collect()
}

fn with_details(first: String, phone: &NewPhone) -> Vec<String> {
    [vec![first], details(phone)].concat()
}

fn names(phones: &[String]) -> String {
    let names: Vec<_> = phones
        .iter()
        .map(|name| show::escape(name.as_bytes()))
        .collect();
    names.join(", ")
}

fn named_phones(devices: &Devices) -> String {
    let phones = devices.phones.iter();
    let phones: Vec<_> = phones.map(|phone| phone.name.clone()).collect();
    names(&phones)
}

/// How a phone's id is shown. [`find`] takes it.
fn short(id: &DeviceId) -> String {
    id.to_string()[..8].to_owned()
}

fn own_name() -> String {
    let name = rustix::system::uname().nodename().to_owned();
    name.to_string_lossy().into_owned()
}

// ---- Blocks ----

/// Whose requests are refused after a "Deny and block".
async fn blocks(core: &mut Core, console: &Console) -> Result<String, ToolError> {
    let Reply::Blocked(blocked) = core.ask(&Ask::Blocked).await? else {
        return Err(ToolError::OutOfPlace);
    };
    let lines = blocked.iter().map(|Blocked { uid, until }| {
        // Without an account, its number does.
        let user = Account::of(&uid.to_string()).map_or_else(|_| uid.to_string(), |user| user.name);
        let command = match console.caller.as_ref() == Some(&user) {
            true => "sudo alohomora unblock".to_owned(),
            false => format!(
                "sudo alohomora unblock --user {}",
                show::escape(user.as_bytes())
            ),
        };
        format!(
            "\nWarning: requests of {} are {}.",
            show::escape(user.as_bytes()),
            wording::blocked(Duration::from_secs(*until), &command)
        )
    });
    Ok(lines.collect())
}

async fn unblock(core: &mut Core, user: Option<&String>) -> Result<String, ToolError> {
    let user = user.ok_or_else(|| {
        failed("Say whose requests are blocked: sudo alohomora unblock --user <name>")
    })?;
    let name = show::escape(user.as_bytes());
    let uid = match user.parse() {
        // The account may be gone.
        Ok(uid) => uid,
        Err(_) => {
            let account = Account::of(user);
            let none = |_| {
                failed(format!(
                    "There is no user called \"{name}\". Nothing was done."
                ))
            };
            account.map_err(none)?.uid
        }
    };
    let Reply::Unblocked {
        was_blocked,
        cancelled,
    } = core.ask(&Ask::Unblock { uid }).await?
    else {
        return Err(ToolError::OutOfPlace);
    };
    Ok(about_unblocked(&name, was_blocked, cancelled))
}

fn about_unblocked(name: &str, was_blocked: bool, cancelled: usize) -> String {
    let block = match was_blocked {
        true => format!("Requests of {name} can reach your phone again."),
        false => format!("Requests of {name} were not blocked."),
    };
    let requests = match cancelled {
        0 => "No request was waiting.".to_owned(),
        1 => "1 waiting request was cancelled.".to_owned(),
        _ => format!("{cancelled} waiting requests were cancelled."),
    };
    format!("{block} {requests}")
}

// ---- Phones ----

const NOT_SET_UP: &str = "Alohomora is not set up yet. Run: sudo alohomora setup";
const NO_PHONE: &str = "No phone is paired. To pair one with your backup password, run: sudo \
                        alohomora pair --backup-password";

/// By its name or the start of its id, if that means just one. A whole id also means one whose file is
/// damaged.
fn find(phones: &[PhoneInfo], wanted: &str) -> Result<DeviceId, ToolError> {
    if let Ok(id) = DeviceId::try_from(wanted.to_owned()) {
        return Ok(id);
    }
    let named = phones.iter().filter(|phone| phone.name == wanted);
    let named: Vec<_> = named.collect();
    let found = if named.is_empty() {
        let by_id =
            |phone: &&PhoneInfo| !wanted.is_empty() && phone.id.to_string().starts_with(wanted);
        phones.iter().filter(by_id).collect()
    } else {
        named
    };
    match found[..] {
        [phone] => Ok(phone.id),
        [] => Err(failed(format!(
            "No paired phone is called \"{}\". To list them, run: sudo alohomora devices",
            show::escape(wanted.as_bytes())
        ))),
        _ => Err(failed(
            "More than one phone is called that. Use the id that this shows: sudo alohomora devices",
        )),
    }
}

fn list(devices: &Devices) -> String {
    let mut lines = Vec::new();
    if !devices.phones.is_empty() {
        lines.push("Paired phones:".to_owned());
        lines.extend(devices.phones.iter().map(show::phone));
    } else if devices.password != PasswordState::NotSetUp {
        lines.push(NO_PHONE.to_owned());
    }
    lines.push(match devices.password {
        PasswordState::Set => "Backup password: set".to_owned(),
        PasswordState::NotSetUp => NOT_SET_UP.to_owned(),
        PasswordState::Unreadable => {
            format!(
                "Backup password: set, but it cannot be read. {}",
                control::REPAIR
            )
        }
    });
    if !devices.problems.is_empty() {
        lines.push("Problems with the store:".to_owned());
    }
    let problems = devices.problems.iter();
    lines.extend(problems.map(|problem| format!("  {}", show::escape(problem.as_bytes()))));
    lines.join("\n")
}

async fn revoke(core: &mut Core, phone: &str) -> Result<String, ToolError> {
    let phones = core.devices().await?.phones;
    let device = find(&phones, phone)?;
    core.ask(&Ask::Revoke { device }).await?;
    let name = match phones.iter().find(|phone| phone.id == device) {
        Some(phone) => show::phone_name(&phone.name, &phone.model),
        None => format!("the device {}, which could not be read", short(&device)),
    };
    let mut lines = vec![
        format!("Removed: {name}. It can approve nothing any more."),
        "Old backups still contain it, so replace them.".to_owned(),
        "If somebody else may know the backup password, replace it: sudo alohomora backup-password"
            .to_owned(),
        "If the phone was lost or stolen, the master key should be changed too. This version of \
         Alohomora cannot do that."
            .to_owned(),
    ];
    if core.devices().await?.phones.is_empty() {
        let text = "No phone is paired now. Only your backup password can approve.";
        lines.push(text.to_owned());
    }
    Ok(lines.join("\n"))
}

// ---- Approving ----

/// The requests that wait, by the start of their ids.
async fn waiting(core: &mut Core) -> Result<Vec<(Waiting, show::Shown)>, ToolError> {
    let Reply::Requests(waiting) = core.ask(&Ask::Requests).await? else {
        return Err(ToolError::OutOfPlace);
    };
    let shown = waiting.into_iter().filter_map(|waiting| {
        let shown = show::request(&waiting.request)?;
        Some((waiting, shown))
    });
    Ok(shown.collect())
}

async fn requests(core: &mut Core) -> Result<Said, ToolError> {
    let waiting = waiting(core).await?;
    if waiting.is_empty() {
        let text = "Nothing waits for an approval.".to_owned();
        let exit = Exit::Nothing;
        return Ok(Said { text, exit });
    }
    let mut lines = vec!["Waiting for an approval:".to_owned()];
    let requests = waiting.iter();
    lines.extend(requests.map(|(_, shown)| format!("  {}  {}", &shown.id[..8], shown.title)));
    lines
        .push("To see one in full and approve it, run: sudo alohomora approve <its id>".to_owned());
    Ok(lines.join("\n").into())
}

async fn approve(core: &mut Core, console: &Console, id: &str) -> Result<String, ToolError> {
    let mut found = waiting(core).await?;
    found.retain(|(_, shown)| !id.is_empty() && shown.id.starts_with(id));
    let [(request, shown)] = &found[..] else {
        return Err(failed(
            "No single request that waits has this id. To list them, run: sudo alohomora approve",
        ));
    };
    console.say(&shown.title)?;
    for line in &shown.details {
        console.say(&format!("  {line}"))?;
    }
    let question = "To approve this, type your backup password (Ctrl+C stops):";
    let ask = Ask::Approve {
        request: request.number,
        password: Typed(console.password(question).await?),
    };
    let Reply::Settled(settled) = core.ask(&ask).await? else {
        return Err(ToolError::OutOfPlace);
    };
    let why = match settled {
        Settled::Approved => return Ok("Approved.".to_owned()),
        Settled::Cancelled => format!("{}, the program that asked is gone", wording::CANCELLED),
        Settled::Refused => wording::CHANGED.to_owned(),
        Settled::Failed => "it was approved, but could not be done".to_owned(),
        Settled::NotWaiting => "the request ended before that".to_owned(),
    };
    Err(failed(format!("Nothing was approved: {why}.")))
}
