//! The `alohomora` command: setting up, pairing, and what else root does by hand (7).
//!
//! It holds no keys and decides nothing. It says what the core says, and passes on what the user types.
//!
//! | Module | What it does |
//! | --- | --- |
//! | [`terminal`] | Reads lines, and keeps the passphrase off the screen |
//! | [`show`] | Text for the terminal, and the QR code |
//! | [`words`] | Makes a passphrase |

mod show;
mod terminal;
#[cfg(test)]
pub(crate) mod tests;
mod words;

use std::{io, path::Path, time::Duration};

use argh::FromArgs;
use tokio::net::{
    unix::{OwnedReadHalf, OwnedWriteHalf},
    UnixStream,
};
use zeroize::Zeroizing;

pub use self::terminal::Terminal;
use crate::{
    control::{self, Ask, Devices, PhoneInfo, Reply, Settled, Typed, Waiting},
    root_core::{ids::DeviceId, requests::Status, store::Attestation},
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
    Devices(ListDevices),
    Revoke(Revoke),
    Passphrase(ReplacePassphrase),
    Approve(Approve),
}

/// Create the emergency passphrase and pair your first phone.
#[derive(FromArgs)]
#[argh(subcommand, name = "setup")]
struct SetUp {
    /// what the phone calls this machine (default: its host name)
    #[argh(option)]
    name: Option<String>,
}

/// Pair a phone.
#[derive(FromArgs)]
#[argh(subcommand, name = "pair")]
struct Pair {
    /// what the phone calls this machine (default: its host name)
    #[argh(option)]
    name: Option<String>,
    /// the phone that the new one replaces: its name, or the start of its id
    #[argh(option)]
    replaces: Option<String>,
}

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

/// Replace the emergency passphrase.
#[derive(FromArgs)]
#[argh(subcommand, name = "passphrase")]
struct ReplacePassphrase {}

/// Approve a request with the emergency passphrase.
#[derive(FromArgs)]
#[argh(subcommand, name = "approve")]
struct Approve {}

/// Why the command failed. The text is for the user.
#[derive(Debug, thiserror::Error)]
pub enum ToolError {
    #[error("Run this command with sudo.")]
    NotRoot,
    #[error("The Alohomora service does not answer. See: systemctl status alohomora-core")]
    NoCore,
    #[error("The Alohomora service stopped. Try again. See: systemctl status alohomora-core")]
    CoreGone,
    #[error("The Alohomora service said something unexpected. Restart it after an update.")]
    OutOfPlace,
    #[error("{0}")]
    Failed(String),
    #[error("{0}")]
    Io(#[from] io::Error),
}

fn failed(text: impl Into<String>) -> ToolError {
    ToolError::Failed(text.into())
}

/// A connection to the core, for as long as the command runs.
struct Core {
    reader: OwnedReadHalf,
    writer: OwnedWriteHalf,
}

impl Core {
    async fn connect(socket: &Path) -> Result<Self, ToolError> {
        let stream = UnixStream::connect(socket).await;
        let stream = stream.map_err(|error| match error.kind() {
            io::ErrorKind::PermissionDenied => ToolError::NotRoot,
            _ => ToolError::NoCore,
        })?;
        let (reader, writer) = stream.into_split();
        Ok(Self { reader, writer })
    }

    async fn say(&mut self, ask: &Ask) -> Result<(), ToolError> {
        let said = control::write(&mut self.writer, ask).await;
        said.map_err(|_| ToolError::CoreGone)
    }

    async fn hear(&mut self) -> Result<Reply, ToolError> {
        let reply = control::read(&mut self.reader).await;
        reply.ok().flatten().ok_or(ToolError::CoreGone)
    }

    async fn ask(&mut self, ask: &Ask) -> Result<Reply, ToolError> {
        self.say(ask).await?;
        match self.hear().await? {
            Reply::Failed(text) => Err(ToolError::Failed(text)),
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

/// Runs one command, and returns what is left to print. `terminal` opens the user's terminal, for the commands that need one.
pub async fn run(
    args: Args,
    socket: &Path,
    terminal: impl Fn() -> io::Result<Terminal>,
) -> Result<String, ToolError> {
    let mut core = Core::connect(socket).await?;
    let done = match args.command {
        Command::SetUp(SetUp { name }) => set_up(&mut core, &terminal()?, name).await,
        Command::Pair(Pair { name, replaces }) => {
            let terminal = terminal()?;
            let devices = core.devices().await?;
            let replaces = replaces.map(|phone| find(&devices.phones, &phone));
            let replaces = replaces.transpose()?;
            pair(&mut core, &terminal, name, replaces, None).await
        }
        Command::Devices(ListDevices {}) => return Ok(list(&core.devices().await?)),
        Command::Revoke(Revoke { phone }) => return revoke(&mut core, &phone).await,
        Command::Passphrase(ReplacePassphrase {}) => {
            replace_passphrase(&mut core, &terminal()?).await
        }
        Command::Approve(Approve {}) => approve(&mut core, &terminal()?).await,
    };
    done.map(|()| String::new())
}

// ---- Setting up ----

async fn set_up(
    core: &mut Core,
    terminal: &Terminal,
    name: Option<String>,
) -> Result<(), ToolError> {
    if core.devices().await?.is_set_up {
        return Err(failed(
            "Alohomora is set up already. To pair a phone, run: sudo alohomora pair",
        ));
    }
    terminal.say("Step 1 of 2: your emergency passphrase")?;
    terminal.say("It approves requests when no phone is at hand. You cannot do without one.")?;
    let passphrase = new_passphrase(terminal).await?;
    let ask = Ask::SetUp {
        passphrase: Typed(passphrase.clone()),
    };
    core.ask(&ask).await?;
    terminal.say("Your emergency passphrase is set.")?;
    terminal.say("")?;
    terminal.say("Step 2 of 2: your phone")?;
    pair(core, terminal, name, None, Some(passphrase)).await
}

/// Shows a new passphrase once, and has it typed back.
async fn new_passphrase(terminal: &Terminal) -> Result<Zeroizing<String>, ToolError> {
    const TRIES: usize = 3;
    terminal.ask("Have pen and paper ready. It is shown only once. Press Enter to see it.")?;
    terminal.line().await?;
    let passphrase = words::generate();
    let text = Zeroizing::new(format!(
        "Your emergency passphrase:\n\n    {}\n\n\
         Write it down and keep it safe. Whoever has it can approve everything on this machine.\n\n\
         Press Enter when you have written it down. ",
        passphrase.as_str()
    ));
    let shown = terminal.show_apart(&text)?;
    terminal.line().await?;
    drop(shown);
    for left in (0..TRIES).rev() {
        terminal.ask("Type it to check it (it stays hidden):")?;
        if words::tidy(&terminal.hidden_line().await?) == passphrase {
            return Ok(passphrase);
        }
        if left > 0 {
            terminal.say("That is not it. Try again.")?;
        }
    }
    Err(failed(
        "That was not it. Nothing was changed. Run the command again to get a new passphrase.",
    ))
}

async fn replace_passphrase(core: &mut Core, terminal: &Terminal) -> Result<(), ToolError> {
    if !core.devices().await?.is_set_up {
        return Err(failed(
            "There is no passphrase yet. Run: sudo alohomora setup",
        ));
    }
    terminal.ask("Your present emergency passphrase (it stays hidden):")?;
    let present = words::tidy(&terminal.hidden_line().await?);
    let new = new_passphrase(terminal).await?;
    let ask = Ask::ReplacePassphrase {
        present: Typed(present),
        new: Typed(new),
    };
    match core.ask(&ask).await? {
        Reply::Done { note } => {
            terminal.say("The new passphrase is set. The old one no longer works.")?;
            terminal.say("Old backups still open with the old one, so replace them.")?;
            say_note(terminal, note)
        }
        Reply::WrongPassphrase => Err(failed(
            "The present passphrase was wrong. It is still the valid one. Throw the new one away.",
        )),
        _ => Err(ToolError::OutOfPlace),
    }
}

fn say_note(terminal: &Terminal, note: Option<String>) -> Result<(), ToolError> {
    if let Some(note) = note {
        terminal.say(&format!("Note: {}", show::escape(note.as_bytes())))?;
    }
    Ok(())
}

// ---- Pairing ----

/// What the terminal waits for the user to type.
enum Typing {
    Nothing,
    /// Enter, to use the passphrase instead of another phone.
    Enter,
    Code,
    Passphrase {
        code: String,
    },
}

/// `passphrase` is the one that was made just now, if this is the first phone.
async fn pair(
    core: &mut Core,
    terminal: &Terminal,
    host_name: Option<String>,
    replaces: Option<DeviceId>,
    passphrase: Option<Zeroizing<String>>,
) -> Result<(), ToolError> {
    let ask = Ask::Pair {
        host_name: host_name.unwrap_or_else(own_name),
        replaces,
    };
    core.say(&ask).await?;
    let mut typing = Typing::Nothing;
    // A reply is read in parts, so what waits for one must not be dropped when the user types.
    let (tell, mut replies) = tokio::sync::mpsc::channel(8);
    let Core { reader, writer } = core;
    let reading = async {
        loop {
            let reply = control::read(reader).await.ok().flatten();
            let is_end = reply.is_none();
            if tell.send(reply).await.is_err() || is_end {
                std::future::pending::<()>().await;
            }
        }
    };
    let conversation = async {
        loop {
            let typed = async {
                match &typing {
                    Typing::Nothing => std::future::pending().await,
                    Typing::Enter | Typing::Code => terminal.line().await,
                    Typing::Passphrase { .. } => terminal.hidden_line().await,
                }
            };
            tokio::select! {
                reply = replies.recv() => {
                    let reply = reply.flatten().ok_or(ToolError::CoreGone)?;
                    match hear(terminal, reply, &mut typing)? {
                        Heard::More => {}
                        Heard::Paired => return Ok(()),
                    }
                }
                line = typed => {
                    let line = line?;
                    typing = match typing {
                        Typing::Nothing => Typing::Nothing,
                        Typing::Enter => {
                            terminal.ask("Type the code that the new phone shows:")?;
                            Typing::Code
                        }
                        Typing::Code => {
                            let code: String = line.split_whitespace().collect();
                            if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
                                // Not even a wrong code, which would end the pairing.
                                terminal.ask("The code has 6 digits. Type it again:")?;
                                Typing::Code
                            } else if let Some(passphrase) = &passphrase {
                                let passphrase = Typed(passphrase.clone());
                                say(writer, Ask::ApprovePairing { code, passphrase }).await?;
                                Typing::Nothing
                            } else {
                                ask_passphrase(terminal)?;
                                Typing::Passphrase { code }
                            }
                        }
                        Typing::Passphrase { code } => {
                            let passphrase = Typed(words::tidy(&line));
                            terminal.say("Checking...")?;
                            let ask = Ask::ApprovePairing { code: code.clone(), passphrase };
                            say(writer, ask).await?;
                            Typing::Passphrase { code }
                        }
                    };
                }
            }
        }
    };
    let result = tokio::select! {
        result = conversation => result,
        () = reading => Err(ToolError::CoreGone),
    };
    result.map_err(|error| match error {
        ToolError::Failed(text) => ToolError::Failed(format!(
            "{text}\nNothing was paired. To try again with a new code, run: sudo alohomora pair"
        )),
        // It could have happened right after the phone was stored.
        ToolError::CoreGone => failed(
            "\nThe Alohomora service stopped or restarted, which ends the pairing.\n\
             To see whether the phone was paired, run: sudo alohomora devices\n\
             To try again with a new code, run: sudo alohomora pair",
        ),
        error => error,
    })
}

async fn say(writer: &mut OwnedWriteHalf, ask: Ask) -> Result<(), ToolError> {
    let said = control::write(writer, &ask).await;
    said.map_err(|_| ToolError::CoreGone)
}

fn ask_passphrase(terminal: &Terminal) -> io::Result<()> {
    terminal.ask("Your emergency passphrase (it stays hidden):")
}

enum Heard {
    More,
    Paired,
}

/// One thing that the core says during a pairing.
fn hear(terminal: &Terminal, reply: Reply, typing: &mut Typing) -> Result<Heard, ToolError> {
    match reply {
        Reply::Link(link) => {
            terminal
                .say("Scan this code with your phone's camera, and open the link in Alohomora.")?;
            terminal.say("")?;
            match show::qr_code(&link, terminal.width()?) {
                Some(code) => terminal.say(&code)?,
                None => terminal.say(
                    "(This window is too narrow for the code. Make it wider, press Ctrl+C and run \
                     the command again.)",
                )?,
            }
            terminal.say("")?;
            terminal.say(&format!(
                "Or open this link on the phone. Show it to nobody:\n{link}"
            ))?;
            terminal.say("")?;
            terminal.say(
                "Waiting for the phone, for up to 5 minutes. It first makes its keys, which can \
                 take half a minute.",
            )?;
        }
        Reply::Found {
            name,
            model,
            attestation,
            asked,
        } => {
            terminal.say("")?;
            terminal.say(&format!("Connected: {}", show::phone_name(&name, &model)))?;
            say_hardware(terminal, &attestation)?;
            *typing = if asked.is_empty() {
                terminal.say(
                    "If your phone shows no code, press Ctrl+C: then this is somebody else's phone.",
                )?;
                terminal.ask("Type the code that your phone shows:")?;
                Typing::Code
            } else {
                let names: Vec<_> = asked
                    .iter()
                    .map(|name| show::escape(name.as_bytes()))
                    .collect();
                terminal.say(&format!(
                    "Now approve it on a phone that is paired already ({}):",
                    names.join(", ")
                ))?;
                terminal
                    .say("open the request there and type the code that the new phone shows.")?;
                terminal
                    .say("No such phone at hand? Press Enter to use your emergency passphrase.")?;
                Typing::Enter
            };
        }
        Reply::Asked(status) => {
            // While something is typed, it would only be in the way.
            if let (Typing::Enter, Some(text)) = (&*typing, say_status(status)) {
                terminal.say(text)?;
            }
        }
        Reply::WrongPassphrase => {
            terminal.say("That is not your emergency passphrase. Try again.")?;
            ask_passphrase(terminal)?;
        }
        Reply::Approved { by } => {
            if matches!(typing, Typing::Code | Typing::Passphrase { .. }) {
                terminal.say("")?;
            }
            terminal.say(&format!("Approved by: {}", show::escape(by.as_bytes())))?;
            terminal.say("Last step: confirm with your fingerprint on the new phone.")?;
            *typing = Typing::Nothing;
        }
        Reply::Paired { id, note } => {
            terminal.say("")?;
            terminal.say(&format!(
                "Done. The phone is paired, with the id {}.",
                &id.to_string()[..8]
            ))?;
            say_note(terminal, note)?;
            return Ok(Heard::Paired);
        }
        Reply::Failed(text) => {
            terminal.say("")?;
            return Err(ToolError::Failed(text));
        }
        _ => return Err(ToolError::OutOfPlace),
    }
    Ok(Heard::More)
}

fn say_hardware(terminal: &Terminal, attestation: &Attestation) -> io::Result<()> {
    let lines = show::hardware(attestation);
    lines
        .iter()
        .try_for_each(|line| terminal.say(&format!("  {line}")))
}

/// Only what the user can do something about.
fn say_status(status: Status) -> Option<&'static str> {
    match status {
        Status::Asking | Status::Sent => None,
        Status::Reached => Some("Your phone has the request."),
        Status::NotificationsOff => {
            Some("Your phone has the request, but its notifications are off. Open the app.")
        }
        Status::NotReached => Some("Your phone has not been reached yet. Open the app on it."),
        Status::PushLimit => Some("No more push messages can be sent now. Open the app."),
        Status::OutdatedKey => Some("That phone's key is outdated. Use your emergency passphrase."),
    }
}

fn own_name() -> String {
    let name = rustix::system::uname().nodename().to_owned();
    name.to_string_lossy().into_owned()
}

// ---- Phones ----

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
    if devices.is_set_up {
        if devices.phones.is_empty() {
            lines.push("No phone is paired. To pair one, run: sudo alohomora pair".to_owned());
        } else {
            lines.push("Paired phones:".to_owned());
        }
        lines.extend(devices.phones.iter().map(show::phone));
        lines.push("Emergency passphrase: set".to_owned());
    } else {
        lines.push("Alohomora is not set up yet. Run: sudo alohomora setup".to_owned());
    }
    if !devices.problems.is_empty() {
        lines.push("Problems with the store:".to_owned());
    }
    let problems = devices.problems.iter();
    lines.extend(problems.map(|problem| format!("  {}", show::escape(problem.as_bytes()))));
    lines.join("\n")
}

async fn revoke(core: &mut Core, phone: &str) -> Result<String, ToolError> {
    let device = find(&core.devices().await?.phones, phone)?;
    core.ask(&Ask::Revoke { device }).await?;
    let mut lines = vec![
        "Removed. That phone can approve nothing any more.",
        "Old backups still contain it, so replace them.",
    ];
    if core.devices().await?.phones.is_empty() {
        lines.push("No phone is paired now. Only your emergency passphrase can approve.");
    }
    Ok(lines.join("\n"))
}

// ---- Approving ----

async fn approve(core: &mut Core, terminal: &Terminal) -> Result<(), ToolError> {
    const PAUSE: Duration = Duration::from_secs(1);
    let mut has_said = false;
    let waiting = loop {
        let Reply::Requests(waiting) = core.ask(&Ask::Requests).await? else {
            return Err(ToolError::OutOfPlace);
        };
        if !waiting.is_empty() {
            break waiting;
        }
        if !has_said {
            terminal.say("Nothing is waiting. The next request appears here. Ctrl+C stops.")?;
            has_said = true;
        }
        tokio::time::sleep(PAUSE).await;
    };
    let requests: Vec<_> = waiting
        .iter()
        .filter_map(|Waiting { number, request }| Some((*number, show::request(request)?)))
        .collect();
    terminal.say("Waiting for an approval:")?;
    for (at, (_, request)) in requests.iter().enumerate() {
        terminal.say(&format!("  {}. {}", at + 1, request.title))?;
    }
    terminal.ask("Which one? Type its number:")?;
    let (number, request) = loop {
        let choice = terminal.line().await?.trim().parse::<usize>().ok();
        let choice = choice.and_then(|choice| requests.get(choice.checked_sub(1)?));
        if let Some(chosen) = choice {
            break chosen;
        }
        terminal.ask("There is no such number. Type it again:")?;
    };
    terminal.say("")?;
    terminal.say(&request.title)?;
    for line in &request.details {
        terminal.say(&format!("  {line}"))?;
    }
    terminal.say("")?;
    loop {
        terminal.ask("To approve it, type your emergency passphrase (Ctrl+C stops):")?;
        let ask = Ask::Approve {
            request: *number,
            passphrase: Typed(words::tidy(&terminal.hidden_line().await?)),
        };
        match core.ask(&ask).await? {
            Reply::WrongPassphrase => {
                terminal.say("That is not your emergency passphrase. Try again.")?;
            }
            Reply::Settled(Settled::Approved) => {
                terminal.say("Approved.")?;
                return Ok(());
            }
            Reply::Settled(Settled::Cancelled) => {
                return Err(failed(
                    "The program that asked is gone. Nothing was approved.",
                ));
            }
            Reply::Settled(Settled::Refused) => {
                return Err(failed("Something changed meanwhile. Nothing was approved."));
            }
            Reply::Settled(Settled::NotWaiting) => {
                return Err(failed(
                    "The request ended before that. Nothing was approved.",
                ));
            }
            _ => return Err(ToolError::OutOfPlace),
        }
    }
}
