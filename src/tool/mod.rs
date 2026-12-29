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

use std::{future::Future, io, path::Path, time::Duration};

use argh::FromArgs;
use tokio::{
    net::{unix::OwnedWriteHalf, UnixStream},
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};
use zeroize::Zeroizing;

use self::terminal::Hidden;
pub use self::terminal::Terminal;
use crate::{
    control::{self, Ask, Devices, PassphraseState, PhoneInfo, Reply, Settled, Typed, Waiting},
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
    /// By Ctrl+C, with what had come of it by then.
    #[error("{0}")]
    Interrupted(String),
    #[error("{0}")]
    Io(#[from] io::Error),
}

fn failed(text: impl Into<String>) -> ToolError {
    ToolError::Failed(text.into())
}

/// A connection to the core, for as long as the command runs.
struct Core {
    /// From a task of its own: half of a reply would be lost if whoever waits for it were dropped.
    replies: mpsc::Receiver<Reply>,
    writer: OwnedWriteHalf,
    _reading: JoinSet<()>,
}

impl Core {
    async fn connect(socket: &Path) -> Result<Self, ToolError> {
        let stream = UnixStream::connect(socket).await;
        let stream = stream.map_err(|error| match error.kind() {
            io::ErrorKind::PermissionDenied => ToolError::NotRoot,
            _ => ToolError::NoCore,
        })?;
        Ok(Self::with(stream))
    }

    fn with(stream: UnixStream) -> Self {
        let (mut reader, writer) = stream.into_split();
        let (give, replies) = mpsc::channel(8);
        let mut reading = JoinSet::new();
        reading.spawn(async move {
            while let Ok(Some(reply)) = control::read(&mut reader).await {
                if give.send(reply).await.is_err() {
                    return;
                }
            }
        });
        Self {
            replies,
            writer,
            _reading: reading,
        }
    }

    async fn say(&mut self, ask: &Ask) -> Result<(), ToolError> {
        let said = control::write(&mut self.writer, ask).await;
        said.map_err(|_| ToolError::CoreGone)
    }

    /// It can be dropped while it waits.
    async fn hear(&mut self) -> Result<Reply, ToolError> {
        self.replies.recv().await.ok_or(ToolError::CoreGone)
    }

    /// Ends what is in progress, and returns what the core still had to say of it.
    async fn stop(&mut self) -> Result<Vec<Reply>, ToolError> {
        self.say(&Ask::Stop).await?;
        let mut said = Vec::new();
        loop {
            match self.hear().await? {
                Reply::Stopped => return Ok(said),
                reply => said.push(reply),
            }
        }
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

/// Runs one command, and returns what is left to print. `terminal` opens the user's terminal, for the
/// commands that need one. `interrupted` returns when the user presses Ctrl+C.
pub async fn run(
    args: Args,
    socket: &Path,
    terminal: impl Fn() -> io::Result<Terminal>,
    interrupted: impl Future<Output = ()>,
) -> Result<String, ToolError> {
    let mut core = Core::connect(socket).await?;
    let done = tokio::select! {
        done = run_command(&args.command, &mut core, terminal) => Some(done),
        () = interrupted => None,
    };
    match done {
        Some(done) => done,
        // The command was dropped, so the terminal is as it was before.
        None => Err(ToolError::Interrupted(
            interrupt(&args.command, &mut core).await,
        )),
    }
}

async fn run_command(
    command: &Command,
    core: &mut Core,
    terminal: impl Fn() -> io::Result<Terminal>,
) -> Result<String, ToolError> {
    let done = match command {
        Command::SetUp(SetUp { name }) => set_up(core, &terminal()?, name.as_deref()).await,
        Command::Pair(Pair { name, replaces }) => {
            let terminal = terminal()?;
            let devices = core.devices().await?;
            let replaces = replaces.as_deref();
            let replaces = replaces.map(|phone| find(&devices.phones, phone));
            let replaces = replaces.transpose()?;
            pair(core, &terminal, name.as_deref(), replaces, None).await
        }
        Command::Devices(ListDevices {}) => return Ok(list(&core.devices().await?)),
        Command::Revoke(Revoke { phone }) => return revoke(core, phone).await,
        Command::Passphrase(ReplacePassphrase {}) => replace_passphrase(core, &terminal()?).await,
        Command::Approve(Approve {}) => approve(core, &terminal()?).await,
    };
    done.map(|()| String::new())
}

/// Stops what the core is doing for this command, and says what had come of it. The core knows that,
/// and the command does not: the last step may just have happened.
async fn interrupt(command: &Command, core: &mut Core) -> String {
    const PATIENCE: Duration = Duration::from_secs(10);
    let said = match timeout(PATIENCE, core.stop()).await {
        Ok(Ok(said)) => said,
        _ => {
            return "Stopped, but the Alohomora service does not say what had been done by then.\n\
                    To see the paired phones, run: sudo alohomora devices"
                .to_owned();
        }
    };
    let is_done = said.iter().any(|reply| matches!(reply, Reply::Done { .. }));
    match command {
        Command::SetUp(_) | Command::Pair(_) => {
            let paired = said.iter().find_map(|reply| match reply {
                Reply::Paired { id, .. } => Some(id),
                _ => None,
            });
            match paired {
                Some(id) => format!(
                    "Stopped, but the phone was paired already, with the id {}.\n\
                     To remove it, run: sudo alohomora revoke {0}",
                    short(id)
                ),
                None => match core.devices().await {
                    Ok(devices) if devices.passphrase == PassphraseState::NotSetUp => {
                        "Stopped. Nothing was set up.".to_owned()
                    }
                    _ => "Stopped. Nothing was paired. To pair a phone, run: sudo alohomora pair"
                        .to_owned(),
                },
            }
        }
        Command::Passphrase(_) if is_done => {
            "Stopped, but the new passphrase was set already. The old one no longer works.".into()
        }
        Command::Passphrase(_) => {
            "Stopped. Your passphrase is still the one from before.".to_owned()
        }
        Command::Approve(_) => {
            let is_approved = |reply: &Reply| matches!(reply, Reply::Settled(Settled::Approved));
            if said.iter().any(is_approved) {
                "Stopped, but the request was approved already.".to_owned()
            } else {
                "Stopped. Nothing was approved.".to_owned()
            }
        }
        Command::Revoke(_) if is_done => "Stopped, but the phone was removed already.".to_owned(),
        Command::Revoke(_) | Command::Devices(_) => "Stopped. Nothing was changed.".to_owned(),
    }
}

/// How a phone's id is shown. [`find`] takes it.
fn short(id: &DeviceId) -> String {
    id.to_string()[..8].to_owned()
}

// ---- Setting up ----

async fn set_up(core: &mut Core, terminal: &Terminal, name: Option<&str>) -> Result<(), ToolError> {
    match core.devices().await?.passphrase {
        PassphraseState::NotSetUp => {}
        PassphraseState::Set => {
            return Err(failed(
                "Alohomora is set up already. To pair a phone, run: sudo alohomora pair",
            ));
        }
        unreadable @ PassphraseState::Unreadable => return require(unreadable),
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

fn require(passphrase: PassphraseState) -> Result<(), ToolError> {
    passphrase
        .problem()
        .map_or(Ok(()), |text| Err(failed(text)))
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
        let question = "Type it to check it (it stays hidden):";
        if words::tidy(&terminal.ask_hidden(question).await?) == passphrase {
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
    require(core.devices().await?.passphrase)?;
    let question = "Your present emergency passphrase (it stays hidden):";
    let present = words::tidy(&terminal.ask_hidden(question).await?);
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
enum Typing<'a> {
    Nothing,
    /// Enter, to use the passphrase instead of another phone.
    Enter,
    Code,
    Passphrase {
        code: String,
        /// Kept for all of it. Hiding it anew would forget what was typed by then.
        hidden: Hidden<'a>,
    },
}

/// `passphrase` is the one that was made just now, if this is the first phone.
async fn pair(
    core: &mut Core,
    terminal: &Terminal,
    host_name: Option<&str>,
    replaces: Option<DeviceId>,
    passphrase: Option<Zeroizing<String>>,
) -> Result<(), ToolError> {
    let ask = Ask::Pair {
        host_name: host_name.map_or_else(own_name, ToOwned::to_owned),
        replaces,
    };
    core.say(&ask).await?;
    let mut typing = Typing::Nothing;
    let conversation = async {
        loop {
            let typed = async {
                match &typing {
                    Typing::Nothing => std::future::pending().await,
                    Typing::Enter | Typing::Code | Typing::Passphrase { .. } => {
                        terminal.line().await
                    }
                }
            };
            tokio::select! {
                reply = core.hear() => {
                    match hear(terminal, reply?, &mut typing)? {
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
                                core.say(&Ask::ApprovePairing { code, passphrase }).await?;
                                Typing::Nothing
                            } else {
                                let hidden = terminal.hide()?;
                                ask_passphrase(terminal)?;
                                Typing::Passphrase { code, hidden }
                            }
                        }
                        Typing::Passphrase { code, hidden } => {
                            let passphrase = Typed(words::tidy(&line));
                            terminal.say("\nChecking...")?;
                            let ask = Ask::ApprovePairing { code: code.clone(), passphrase };
                            core.say(&ask).await?;
                            Typing::Passphrase { code, hidden }
                        }
                    };
                }
            }
        }
    };
    conversation.await.map_err(|error| match error {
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

fn ask_passphrase(terminal: &Terminal) -> io::Result<()> {
    terminal.ask("Your emergency passphrase (it stays hidden):")
}

enum Heard {
    More,
    Paired,
}

/// One thing that the core says during a pairing.
fn hear(terminal: &Terminal, reply: Reply, typing: &mut Typing<'_>) -> Result<Heard, ToolError> {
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
                short(&id)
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
    if !devices.phones.is_empty() {
        lines.push("Paired phones:".to_owned());
        lines.extend(devices.phones.iter().map(show::phone));
    } else if devices.passphrase == PassphraseState::Set {
        lines.push("No phone is paired. To pair one, run: sudo alohomora pair".to_owned());
    }
    let problem = devices.passphrase.problem();
    lines.push(problem.unwrap_or_else(|| "Emergency passphrase: set".to_owned()));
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
        "If it was lost or stolen, the master key should be changed too. This version of Alohomora \
         cannot do that."
            .to_owned(),
    ];
    if core.devices().await?.phones.is_empty() {
        let text = "No phone is paired now. Only your emergency passphrase can approve.";
        lines.push(text.to_owned());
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
        let question = "To approve it, type your emergency passphrase (Ctrl+C stops):";
        let passphrase = words::tidy(&terminal.ask_hidden(question).await?);
        let ask = Ask::Approve {
            request: *number,
            passphrase: Typed(passphrase),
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
