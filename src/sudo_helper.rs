//! What `pam_exec` starts for each sudo (6.14). It reads the sudo process, asks the core, tells the user
//! how it goes, and ends successfully only if a phone approved.
//!
//! **It ends as soon as sudo is over.** sudo holds Ctrl+C back while PAM runs, and `pam_exec` gives this
//! process a session of its own, so the signal reaches neither. But it shows as pending on sudo, and that
//! is what this looks for. Once this process has ended, sudo gets its signal.
//!
//! **If the core is restarted**, this asks again with what it was given to keep. The request goes on as if
//! nothing had happened.

use std::{
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, IsTerminal, Read, Write},
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::{fs::OpenOptionsExt, net::UnixStream},
    },
    path::{Path, PathBuf},
    sync::mpsc,
    time::{Duration, Instant},
};

use rustix::{
    event::{poll, PollFd, PollFlags, Timespec},
    process::{getppid, pidfd_getfd, pidfd_open, Pid, PidfdFlags, PidfdGetfdFlags},
};

use zeroize::{Zeroize, Zeroizing};

use crate::{
    root_core::{
        requests::Status,
        sudo::{
            options::Options,
            report::{answer_check, Report},
        },
    },
    sudo_socket::{send, End, FromHelper, ToHelper, Token, MAX_PASSWORD_BYTES},
};

/// How often it looks for Ctrl+C, and for a core that is not there.
const TICK: Duration = Duration::from_millis(20);
const PAUSE: Duration = Duration::from_millis(200);
/// How long reading the sudo process may take, for example if a file is on a network that hangs.
const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// How long it waits for the core, not for the phone.
#[derive(Clone, Copy, Debug)]
pub struct Patience {
    /// For its first word.
    pub first: Duration,
    /// For it to be back, once it has ended.
    pub back: Duration,
}

impl Default for Patience {
    fn default() -> Self {
        Self {
            first: Duration::from_secs(10),
            back: Duration::from_secs(60),
        }
    }
}

/// How it ends, if not by a word of the core.
enum Stop {
    /// sudo has ended, or is about to.
    SudoIsOver,
    /// The user pressed Enter.
    Password,
    NotRunning,
    NotAnswering,
    NotBack,
    /// It is of another version.
    NotUnderstood,
    Ended(End),
}

/// Asks for the sudo process that started this one. `terminal` is where its user is, if anywhere.
/// Returns whether it was approved.
pub fn run(socket: PathBuf, terminal: Option<PathBuf>, patience: Patience) -> bool {
    let Some(sudo) = SudoProcess::parent() else {
        return false;
    };
    let mut user = User::of(&sudo, terminal);
    user.begins();
    let stop = Asking {
        socket,
        patience,
        sudo: &sudo,
        token: None,
        checks: None,
    }
    .until_the_end(&mut user);
    // Whatever the core says, there is nobody left to hear it.
    let stop = match sudo.is_over() {
        true => Stop::SudoIsOver,
        false => stop,
    };
    user.ends(&stop);
    matches!(stop, Stop::Ended(End::Approved))
}

/// How long checking a password may take: others may be before it.
const CHECK_TIMEOUT: Duration = Duration::from_secs(60);

/// Whether what PAM passes on standard input is the backup password. The user typed it for sudo, and
/// it was not the Linux password.
pub fn check_password(socket: &Path, terminal: Option<PathBuf>) -> bool {
    let Some(sudo) = SudoProcess::parent() else {
        return false;
    };
    // sudo does not ask for one then, so this would be from somewhere else.
    if sudo.is_non_interactive() {
        return false;
    }
    // Not through `io::stdin()`, whose buffer would keep a copy.
    let Ok(input) = io::stdin().as_fd().try_clone_to_owned() else {
        return false;
    };
    let mut typed = Zeroizing::new([0; MAX_PASSWORD_BYTES + 2]);
    let mut input = File::from(input);
    let mut length = 0;
    while length < typed.len() {
        match input.read(&mut typed[length..]) {
            Ok(0) => break,
            Ok(count) => length += count,
            Err(_) => return false,
        }
    }
    // Some versions of PAM send the zero at the end too.
    let typed = &typed[..length];
    let typed = typed.strip_suffix(b"\0").unwrap_or(typed);
    if typed.is_empty() || typed.len() > MAX_PASSWORD_BYTES {
        return false;
    }
    match ask_about(socket, typed, &sudo) {
        Some(End::Approved) => !sudo.is_over(),
        Some(End::TooMany) => {
            let text = "\nAlohomora: too many wrong passwords. Use your Linux password.\n";
            User::of(&sudo, terminal).says(text);
            false
        }
        // sudo says that it was wrong. That Alohomora is not there was said before.
        _ => false,
    }
}

/// `None` if the core does not answer, or sudo is over before that.
fn ask_about(socket: &Path, typed: &[u8], sudo: &SudoProcess) -> Option<End> {
    let mut stream = UnixStream::connect(socket).ok()?;
    let question = FromHelper::Password {
        sudo: sudo.number(),
        length: typed.len(),
    };
    send(&stream, &question, &[]).ok()?;
    stream.write_all(typed).ok()?;
    let deadline = Instant::now() + CHECK_TIMEOUT;
    while !is_readable(stream.as_fd()) {
        if sudo.is_over() || Instant::now() > deadline {
            return None;
        }
        std::thread::sleep(TICK);
    }
    let mut answer = String::new();
    BufReader::new(stream).read_line(&mut answer).ok()?;
    match serde_json::from_str(&answer).ok()? {
        ToHelper::Ended(end) => Some(end),
        ToHelper::Keep(_) | ToHelper::Is(_) => None,
    }
}

struct SudoProcess {
    pid: Pid,
    pidfd: OwnedFd,
}

impl SudoProcess {
    fn parent() -> Option<Self> {
        let pid = getppid()?;
        let pidfd = pidfd_open(pid, PidfdFlags::empty()).ok()?;
        // Still the parent, so this cannot be another process with the same number.
        (getppid() == Some(pid)).then_some(Self { pid, pidfd })
    }

    fn number(&self) -> u32 {
        self.pid.as_raw_nonzero().get().unsigned_abs()
    }

    fn read(&self, file: &str) -> Vec<u8> {
        std::fs::read(format!("/proc/{}/{file}", self.pid)).unwrap_or_default()
    }

    /// Whether it has ended, or will as soon as PAM is done.
    fn is_over(&self) -> bool {
        const FATAL: u64 = 1 << (libc::SIGINT - 1) | 1 << (libc::SIGQUIT - 1);
        let status = String::from_utf8_lossy(&self.read("status")).into_owned();
        // Without any, it has ended.
        let mut pending = status
            .lines()
            .filter_map(|line| {
                line.strip_prefix("SigPnd:")
                    .or(line.strip_prefix("ShdPnd:"))
            })
            .filter_map(|mask| u64::from_str_radix(mask.trim(), 16).ok())
            .peekable();
        pending.peek().is_none()
            || pending.any(|mask| mask & FATAL != 0)
            || is_readable(self.pidfd.as_fd())
    }

    /// `sudo -n`. What sudo does not understand either makes no difference.
    fn is_non_interactive(&self) -> bool {
        let arguments = self.read("cmdline");
        let arguments = arguments.strip_suffix(b"\0").unwrap_or(&arguments);
        let arguments: Vec<_> = arguments
            .split(|&byte| byte == 0)
            .map(<[u8]>::to_vec)
            .collect();
        Options::read(&arguments).is_ok_and(|options| options.non_interactive)
    }
}

fn is_readable(file: BorrowedFd) -> bool {
    let mut files = [PollFd::from_borrowed_fd(file, PollFlags::IN)];
    poll(&mut files, Some(&Timespec::default())).is_ok_and(|ready| ready > 0)
}

/// Why the core was not asked.
enum NoQuestion {
    NoCore,
    Unreadable,
}

struct Asking<'a> {
    socket: PathBuf,
    patience: Patience,
    sudo: &'a SudoProcess,
    token: Option<Token>,
    /// Where the present core asks for the second check.
    checks: Option<UnixStream>,
}

/// How one connection to the core ended.
enum Conversation {
    Stop(Stop),
    /// The core has ended. It had said something before, or not.
    CoreEnded {
        spoke: bool,
    },
    /// It said nothing in time.
    Late,
}

impl Asking<'_> {
    fn until_the_end(mut self, user: &mut User) -> Stop {
        // Nothing listens: Alohomora is stopped, and not only being restarted.
        let mut stream = match self.connect() {
            Ok(stream) => stream,
            Err(NoQuestion::NoCore) => return Stop::NotRunning,
            Err(NoQuestion::Unreadable) => return Stop::Ended(End::Failed),
        };
        let mut deadline = Instant::now() + self.patience.first;
        let mut late = Stop::NotAnswering;
        loop {
            match self.converse(stream, deadline, user) {
                Conversation::Stop(stop) => return stop,
                Conversation::Late => return late,
                Conversation::CoreEnded { spoke } => {
                    if spoke || matches!(late, Stop::NotAnswering) {
                        deadline = Instant::now() + self.patience.back;
                        late = Stop::NotBack;
                    }
                }
            }
            user.shows(Shown::Restarting);
            stream = loop {
                match self.connect() {
                    Ok(stream) => break stream,
                    Err(NoQuestion::NoCore) => {}
                    Err(NoQuestion::Unreadable) => return Stop::Ended(End::Failed),
                }
                let pause = Instant::now() + PAUSE;
                while Instant::now() < pause {
                    if let Some(stop) = self.interruption(user) {
                        return stop;
                    }
                    std::thread::sleep(TICK);
                }
                if Instant::now() > deadline {
                    return late;
                }
            };
        }
    }

    /// Connected, and the question asked. **If the core is only being restarted, the question waits in
    /// the socket.** So the next one hears it even if this process has ended by then, and can take the
    /// notification from the phone.
    fn connect(&mut self) -> Result<UnixStream, NoQuestion> {
        let question = match &self.token {
            None => FromHelper::Ask,
            Some(token) => FromHelper::AskAgain(token.clone()),
        };
        let stream = UnixStream::connect(&self.socket).map_err(|_| NoQuestion::NoCore)?;
        let Some(report) = self.report() else {
            // sudo may just have ended.
            self.give_up();
            return Err(NoQuestion::Unreadable);
        };
        let (own, cores) = UnixStream::pair().map_err(|_| NoQuestion::Unreadable)?;
        self.checks = Some(own);
        let descriptors = [report.as_fd(), cores.as_fd()];
        send(&stream, &question, &descriptors).map_err(|_| NoQuestion::NoCore)?;
        Ok(stream)
    }

    /// Lets the next core know that nobody waits any more, so that it takes the notification from the
    /// phone. Without a report it does nothing else. A core that still runs notices by itself.
    fn give_up(&self) {
        if let Some(token) = &self.token {
            let stream = UnixStream::connect(&self.socket);
            let question = FromHelper::AskAgain(token.clone());
            // If nothing listens, the phone's own timer has to do.
            let _ = stream.and_then(|stream| send(&stream, &question, &[]));
        }
    }

    /// `None` if the process cannot be read, or not in time.
    fn report(&self) -> Option<OwnedFd> {
        let sudo = self.sudo.number();
        let (tell, told) = mpsc::channel();
        // The process ends with the main thread, whatever this one is waiting for.
        std::thread::spawn(move || tell.send(Report::of(sudo).and_then(|report| report.to_file())));
        told.recv_timeout(READ_TIMEOUT).ok()?.ok()
    }

    /// Why to stop, apart from what the core says.
    fn interruption(&self, user: &mut User) -> Option<Stop> {
        if self.sudo.is_over() {
            Some(Stop::SudoIsOver)
        } else if user.wants_password() {
            Some(Stop::Password)
        } else {
            None
        }
    }

    /// `deadline` is for the first word.
    fn converse(
        &mut self,
        mut stream: UnixStream,
        deadline: Instant,
        user: &mut User,
    ) -> Conversation {
        let mut heard = Vec::new();
        let mut spoke = false;
        loop {
            if let Some(stop) = self.interruption(user) {
                if has_ended(&mut stream) {
                    self.give_up();
                }
                return Conversation::Stop(stop);
            }
            if !spoke && Instant::now() > deadline {
                return Conversation::Late;
            }
            let tick = Timespec::try_from(TICK).expect("it is short");
            let mut files = vec![PollFd::new(&stream, PollFlags::IN)];
            files.extend(
                self.checks
                    .iter()
                    .map(|checks| PollFd::new(checks, PollFlags::IN)),
            );
            if !poll(&mut files, Some(&tick)).is_ok_and(|ready| ready > 0) {
                continue;
            }
            let [is_told, is_checked] =
                [0, 1].map(|at| files.get(at).is_some_and(|file| !file.revents().is_empty()));
            if is_checked {
                let answered = self
                    .checks
                    .as_mut()
                    .is_some_and(|checks| answer_check(checks, self.sudo.number()).is_ok());
                // Also once the core has closed it.
                if !answered {
                    self.checks = None;
                }
            }
            if !is_told {
                continue;
            }
            let mut bytes = [0; 4096];
            let count = match stream.read(&mut bytes) {
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => 0,
            };
            if count == 0 {
                if !spoke {
                    // It may end like this again and again.
                    std::thread::sleep(PAUSE);
                }
                return Conversation::CoreEnded { spoke };
            }
            heard.extend_from_slice(&bytes[..count]);
            while let Some(end) = heard.iter().position(|&byte| byte == b'\n') {
                let line: Vec<_> = heard.drain(..=end).collect();
                spoke = true;
                match serde_json::from_slice(&line) {
                    Ok(ToHelper::Keep(token)) => self.token = Some(token),
                    Ok(ToHelper::Is(status)) => user.shows(Shown::Is(status)),
                    Ok(ToHelper::Ended(end)) => return Conversation::Stop(Stop::Ended(end)),
                    Err(_) => return Conversation::Stop(Stop::NotUnderstood),
                }
            }
        }
    }
}

/// Whether the core has closed the connection. What it said before that does not matter any more.
fn has_ended(stream: &mut UnixStream) -> bool {
    let mut rest = Vec::new();
    stream.set_nonblocking(true).is_ok() && stream.read_to_end(&mut rest).is_ok()
}

// ---- What the user sees ----

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shown {
    Is(Status),
    Restarting,
}

impl Shown {
    fn text(self) -> &'static str {
        match self {
            Self::Is(Status::Asking) => "asking your phone",
            Self::Is(Status::Sent) => "sent to your phone",
            Self::Is(Status::Reached) => "reached your phone",
            Self::Is(Status::NotificationsOff) => "on your phone, but notifications are off",
            Self::Is(Status::NotReached) => "phone not reached yet, open the app",
            Self::Is(Status::PushLimit) => "push limit reached, open the app",
            Self::Is(Status::OutdatedKey) => "this phone has to be paired again",
            Self::Restarting => "restarting",
        }
    }

    /// Whether whoever waits without a terminal should know.
    fn needs_action(self) -> bool {
        match self {
            Self::Is(Status::Asking | Status::Sent | Status::Reached) | Self::Restarting => false,
            Self::Is(
                Status::NotificationsOff
                | Status::NotReached
                | Status::PushLimit
                | Status::OutdatedKey,
            ) => true,
        }
    }
}

impl Stop {
    /// Which passwords work. Only the core knows the backup password.
    fn passwords(&self) -> &'static str {
        match self {
            Self::NotRunning | Self::NotAnswering | Self::NotBack | Self::NotUnderstood => {
                "your Linux password"
            }
            Self::SudoIsOver | Self::Password | Self::Ended(_) => {
                "your password or backup password"
            }
        }
    }

    /// `None` if there is nothing to say.
    fn text(&self) -> Option<&'static str> {
        Some(match self {
            Self::SudoIsOver | Self::Password | Self::Ended(End::Approved) => return None,
            Self::NotRunning => "not running",
            Self::NotAnswering => "not answering",
            Self::NotBack => "stopped while you waited",
            Self::NotUnderstood => "upgraded while you waited",
            Self::Ended(End::Denied) => "denied",
            Self::Ended(End::Expired) => "expired",
            Self::Ended(End::Cancelled) => "cancelled",
            Self::Ended(End::Changed) => "refused, something changed after you were asked",
            Self::Ended(End::TooMany) => "too many requests",
            Self::Ended(End::NoPhone) => "no phone is paired",
            Self::Ended(End::Blocked) => "blocked for a few minutes after a denial",
            Self::Ended(End::Failed) => "could not ask your phone",
        })
    }
}

enum User {
    /// One line that changes, and Enter for the password.
    AtTerminal {
        terminal: File,
        /// How much of the line is in use.
        width: usize,
    },
    /// Whoever reads what sudo says, if anybody.
    Elsewhere {
        errors: Option<File>,
        is_non_interactive: bool,
    },
}

impl User {
    fn of(sudo: &SudoProcess, terminal: Option<PathBuf>) -> Self {
        let is_non_interactive = sudo.is_non_interactive();
        let terminal = terminal.filter(|_| !is_non_interactive).and_then(|path| {
            let mut options = OpenOptions::new();
            // It must not become the terminal that controls this process.
            let flags = libc::O_NOCTTY | libc::O_NONBLOCK;
            let terminal = options
                .read(true)
                .write(true)
                .custom_flags(flags)
                .open(path);
            terminal.ok().filter(File::is_terminal)
        });
        match terminal {
            Some(terminal) => Self::AtTerminal { terminal, width: 0 },
            // The very file that sudo has. Opened by its name, as root, it could be one that the user
            // may not write to.
            None => Self::Elsewhere {
                errors: pidfd_getfd(&sudo.pidfd, 2, PidfdGetfdFlags::empty())
                    .ok()
                    .map(File::from),
                is_non_interactive,
            },
        }
    }

    fn begins(&mut self) {
        match self {
            Self::AtTerminal { .. } => self.shows(Shown::Is(Status::Asking)),
            Self::Elsewhere {
                errors,
                is_non_interactive: true,
            } => {
                let text = "Alohomora: waiting for approval on your phone, for up to an hour\n";
                say(errors.as_mut(), text);
            }
            // As before there was Alohomora.
            Self::Elsewhere { .. } => {}
        }
    }

    fn shows(&mut self, shown: Shown) {
        let text = shown.text();
        match self {
            Self::AtTerminal { terminal, width } => {
                let line = format!("Alohomora: {text}. Press Enter for password: ");
                // Written over the line before, whose end may show beyond this one.
                let rest = width.saturating_sub(line.len());
                let blank = " ".repeat(rest) + &"\u{8}".repeat(rest);
                *width = line.len();
                say(Some(terminal), &format!("\r{line}{blank}"));
            }
            Self::Elsewhere { errors, .. } if shown.needs_action() => {
                say(errors.as_mut(), &format!("Alohomora: {text}\n"));
            }
            Self::Elsewhere { .. } => {}
        }
    }

    fn says(&mut self, text: &str) {
        match self {
            Self::AtTerminal { terminal, .. } => say(Some(terminal), text),
            Self::Elsewhere { errors, .. } => say(errors.as_mut(), text),
        }
    }

    /// Whatever was typed before Enter is dropped.
    fn wants_password(&mut self) -> bool {
        let Self::AtTerminal { terminal, .. } = self else {
            return false;
        };
        let mut typed = [0; 256];
        let count = terminal.read(&mut typed).unwrap_or(0);
        let typed = &mut typed[..count];
        let is_enter = typed.contains(&b'\n');
        // It may be a password.
        typed.zeroize();
        is_enter
    }

    fn ends(&mut self, stop: &Stop) {
        let text = stop.text();
        match self {
            // The user's own Enter has ended the line.
            Self::AtTerminal { .. } if matches!(stop, Stop::Password) => {}
            Self::AtTerminal { terminal, .. } => {
                let text =
                    text.map(|text| format!("Alohomora: {text}. Use {}.\n", stop.passwords()));
                say(Some(terminal), &format!("\n{}", text.unwrap_or_default()));
            }
            Self::Elsewhere { errors, .. } => {
                if let Some(text) = text {
                    say(errors.as_mut(), &format!("Alohomora: {text}\n"));
                }
            }
        }
    }
}

/// Only if there is room: whoever should read it may not, and sudo must not wait for that.
fn say(file: Option<&mut File>, text: &str) {
    let Some(file) = file else {
        return;
    };
    let mut files = [PollFd::new(&*file, PollFlags::OUT)];
    let has_room = poll(&mut files, Some(&Timespec::default())).is_ok_and(|ready| ready > 0);
    if has_room {
        // There is nobody to tell that this failed.
        let _ = file.write_all(text.as_bytes());
    }
}
