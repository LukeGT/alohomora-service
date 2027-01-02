//! What `pam_exec` starts for each sudo (6.14). It reads the sudo process, asks the core, tells the user
//! how it goes, and ends successfully only if a phone approved.
//!
//! **It ends as soon as sudo is over.** sudo holds Ctrl+C back while PAM runs, and `pam_exec` gives this
//! process a session of its own, so the signal reaches neither. But it shows as pending on sudo, and that
//! is what this looks for. Once this process has ended, sudo gets its signal.
//!
//! **It cannot hang for good.** sudo would wait for it, with Ctrl+C held back, and even the Linux password
//! would be out of reach. So a second process, its [guard](guarded), ends it if it shows no sign of life for
//! [`SILENCE`], or if sudo is over and it does not notice. PAM then asks for the password.
//!
//! **If the core is restarted**, this asks again with what it was given to keep. The request goes on as if
//! nothing had happened.

use std::{
    cell::Cell,
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, IsTerminal, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
        unix::{fs::OpenOptionsExt, net::UnixStream},
    },
    path::{Path, PathBuf},
    sync::mpsc,
    time::{Duration, Instant},
};

use rustix::{
    event::{poll, PollFd, PollFlags, Timespec},
    pipe::{pipe_with, PipeFlags},
    process::{
        getpid, getppid, pidfd_getfd, pidfd_open, pidfd_send_signal, setpgid, Pid, PidfdFlags,
        PidfdGetfdFlags, Signal,
    },
    thread::set_name,
};

use zeroize::{Zeroize, Zeroizing};

use crate::{
    root_core::{
        requests::Status,
        sudo::{
            options::Options,
            report::{answer_check, Report},
            typed::typed_or_shown,
        },
    },
    sudo_socket::{send, tell, End, FromHelper, ToHelper, Token, WhileWaiting, MAX_PASSWORD_BYTES},
    wording,
};

/// How often it looks for Ctrl+C, and for a core that is not there.
const TICK: Duration = Duration::from_millis(20);
const PAUSE: Duration = Duration::from_millis(200);
/// How long reading the sudo process may take, for example if a file is on a network that hangs.
const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// How long the helper may show no sign of life. A phone may take its time meanwhile: this is not about that.
const SILENCE: Duration = Duration::from_secs(20);
/// What it has for telling the core, once sudo is over.
const LEAVING: Duration = Duration::from_secs(1);
const BEAT: Duration = Duration::from_millis(500);

/// The helper's end of the pipe to its [guard](guarded).
#[derive(Default)]
pub struct Life {
    guard: Option<OwnedFd>,
    last: Cell<Option<Instant>>,
}

impl Life {
    /// Whatever may take long has to call this again and again.
    fn beats(&self) {
        let is_due = self.last.get().is_none_or(|last| last.elapsed() >= BEAT);
        if let (Some(guard), true) = (&self.guard, is_due) {
            // If the pipe is full, there is enough to read. If the guard is gone, so be it.
            let _ = rustix::io::write(guard, &[0]);
            self.last.set(Some(Instant::now()));
        }
    }
}

/// Starts the guard of this process, which has to be the only thread so far. The guard is a child and not
/// the parent, because the core only listens to sudo's own child.
pub fn guarded(terminal: Option<PathBuf>) -> Life {
    let life = |guard| Life {
        guard,
        last: Cell::default(),
    };
    let (Some(sudo), Ok(this)) = (
        SudoProcess::parent(),
        pidfd_open(getpid(), PidfdFlags::empty()),
    ) else {
        return life(None);
    };
    let Ok((beats, guard)) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK) else {
        return life(None);
    };
    // SAFETY: there is no other thread, whose locks the child could find taken for ever.
    match unsafe { libc::fork() } {
        0 => {
            drop(guard);
            watch(&sudo, terminal, &this, &beats);
            std::process::exit(0);
        }
        // Without one it works as well, as long as it does not hang.
        _ => life(Some(guard)),
    }
}

/// Until the helper has ended, by itself or not.
fn watch(sudo: &SudoProcess, terminal: Option<PathBuf>, helper: &OwnedFd, beats: &OwnedFd) {
    // Whoever stops or ends the helper by its name or group should not get this too.
    let _ = set_name(c"alohomora-guard");
    let _ = setpgid(None, None);
    // What PAM passes on standard input is not for this process.
    if let Ok(nothing) = File::open("/dev/null") {
        // SAFETY: both are open, and nothing here uses standard input.
        unsafe { libc::dup2(nothing.as_raw_fd(), 0) };
    }
    let step = TICK * 5;
    // Counted and not measured: if the whole machine stands still, the helper is not to blame.
    let mut silence = Duration::ZERO;
    let mut over: Option<Instant> = None;
    loop {
        if is_readable(helper.as_fd()) {
            return;
        }
        let mut bytes = [0; 64];
        match rustix::io::read(beats, &mut bytes) {
            // It is about to end.
            Ok(0) => {}
            Ok(_) => silence = Duration::ZERO,
            Err(_) => {}
        }
        if over.is_none() && sudo.is_over() {
            over = Some(Instant::now());
        }
        if silence > SILENCE || over.is_some_and(|since| since.elapsed() > LEAVING) {
            if over.is_none() {
                let mut user = User::of(sudo, terminal);
                user.goes_on();
                user.ends(&Stop::Stuck);
            }
            // sudo's process may be another by now, but this is still the helper.
            let _ = pidfd_send_signal(helper, Signal::KILL);
            return;
        }
        std::thread::sleep(step);
        silence += step;
    }
}

/// How long the terminal may stay empty before the core's first word, which comes at once if all is well.
/// **Only the core knows whether a phone is asked**, so nothing says that before.
const QUIET: Duration = Duration::from_secs(1);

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
    /// This process hangs, as its guard found.
    Stuck,
    /// It is of another version.
    NotUnderstood,
    /// Nobody was asked.
    NotCheckable,
    Ended(End),
}

/// Asks for the sudo process that started this one. `terminal` is where its user is, if anywhere.
/// Returns whether it was approved.
pub fn run(socket: PathBuf, terminal: Option<PathBuf>, patience: Patience, life: &Life) -> bool {
    let Some(sudo) = SudoProcess::parent() else {
        return false;
    };
    let mut user = User::of(&sudo, terminal);
    let stop = Asking {
        socket,
        patience,
        sudo: &sudo,
        life,
        began: Instant::now(),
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
pub fn check_password(socket: &Path, terminal: Option<PathBuf>, life: &Life) -> bool {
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
    match ask_about(socket, typed, &sudo, life) {
        Some(End::Approved) => !sudo.is_over(),
        Some(end @ (End::TooMany | End::Failed)) => {
            let why = match end {
                End::TooMany => "too many wrong passwords",
                _ => wording::PASSWORD_NOT_CHECKED,
            };
            let text = format!("\nAlohomora: {why}. Use your Linux password.\n");
            User::of(&sudo, terminal).says(&text);
            false
        }
        // sudo says that it was wrong. That Alohomora is not there was said before.
        _ => false,
    }
}

/// `None` if the core does not answer, or sudo is over before that.
fn ask_about(socket: &Path, typed: &[u8], sudo: &SudoProcess, life: &Life) -> Option<End> {
    let mut stream = UnixStream::connect(socket).ok()?;
    let question = FromHelper::Password {
        sudo: sudo.number(),
        length: typed.len(),
    };
    send(&stream, &question, &[]).ok()?;
    stream.write_all(typed).ok()?;
    let deadline = Instant::now() + CHECK_TIMEOUT;
    while !is_readable(stream.as_fd()) {
        life.beats();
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
        let arguments = typed_or_shown(self.number(), &self.read("cmdline"));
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
    /// The phone could approve one thing, and another could run.
    NotCheckable,
}

struct Asking<'a> {
    socket: PathBuf,
    patience: Patience,
    sudo: &'a SudoProcess,
    life: &'a Life,
    began: Instant,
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
            Err(NoQuestion::NotCheckable) => return Stop::NotCheckable,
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
                    Err(NoQuestion::NotCheckable) => return Stop::NotCheckable,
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
        let report = self.report().inspect_err(|_| self.give_up())?;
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

    fn report(&self) -> Result<OwnedFd, NoQuestion> {
        let sudo = self.sudo.number();
        let (tell, told) = mpsc::channel();
        // The process ends with the main thread, whatever this one is waiting for.
        std::thread::spawn(move || {
            let report = Report::of(sudo).map_err(|_| NoQuestion::Unreadable);
            tell.send(report.and_then(|report| match report.can_be_checked {
                true => report.to_file().map_err(|_| NoQuestion::Unreadable),
                false => Err(NoQuestion::NotCheckable),
            }))
        });
        // Not in time, or sudo may just have ended.
        told.recv_timeout(READ_TIMEOUT)
            .unwrap_or(Err(NoQuestion::Unreadable))
    }

    /// Why to stop, apart from what the core says.
    fn interruption(&self, user: &mut User) -> Option<Stop> {
        self.life.beats();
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
                } else if matches!(stop, Stop::Password)
                    && tell(&stream, WhileWaiting::PasswordChosen).is_err()
                {
                    self.give_up();
                }
                return Conversation::Stop(stop);
            }
            if !spoke && Instant::now() > deadline {
                return Conversation::Late;
            }
            if !spoke && self.began.elapsed() > QUIET {
                user.shows_if_nothing_else(Shown::NoWord);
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
    /// The core has not answered yet.
    NoWord,
    Is(Status),
    Restarting,
}

impl Shown {
    fn text(self) -> &'static str {
        match self {
            Self::NoWord => "not answering yet",
            Self::Is(status) => wording::status(status),
            Self::Restarting => "restarting",
        }
    }

    /// Whether whoever waits without a terminal should know.
    fn needs_action(self) -> bool {
        match self {
            Self::NoWord
            | Self::Is(Status::Asking | Status::Sent | Status::Reached)
            | Self::Restarting => false,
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
            Self::SudoIsOver
            | Self::Password
            | Self::Stuck
            | Self::NotCheckable
            | Self::Ended(_) => "your password or backup password",
        }
    }

    /// `None` if there is nothing to say.
    fn text(&self) -> Option<&'static str> {
        Some(match self {
            Self::SudoIsOver | Self::Password | Self::Ended(End::Approved) => return None,
            Self::NotRunning => "not running",
            Self::NotAnswering => "not answering",
            Self::NotBack => "stopped while you waited",
            Self::Stuck => "stopped responding",
            Self::NotCheckable => wording::NOT_CHECKABLE,
            Self::NotUnderstood => "upgraded while you waited",
            Self::Ended(End::Denied) => wording::DENIED,
            Self::Ended(End::Expired) => wording::EXPIRED,
            Self::Ended(End::Cancelled) => wording::CANCELLED,
            Self::Ended(End::Changed) => wording::CHANGED,
            Self::Ended(End::TooMany) => wording::TOO_MANY,
            Self::Ended(End::NoPhone) => "no phone is paired",
            Self::Ended(End::Failed) => wording::NOT_ASKED,
        })
    }
}

enum User {
    /// One line that changes, and Enter for the password.
    AtTerminal {
        terminal: File,
        /// How much of the line is in use. Nothing, before anything was shown.
        width: usize,
    },
    /// Whoever reads what sudo says, if anybody.
    Elsewhere {
        errors: Option<File>,
        /// With `sudo -n`, somebody should know that it waits. Without, it is as before there was
        /// Alohomora.
        says_waiting: bool,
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
                says_waiting: is_non_interactive,
            },
        }
    }

    /// Another process has shown something already.
    fn goes_on(&mut self) {
        if let Self::AtTerminal { width, .. } = self {
            *width = 1;
        }
    }

    fn shows_if_nothing_else(&mut self, shown: Shown) {
        if matches!(self, Self::AtTerminal { width: 0, .. }) {
            self.shows(shown);
        }
    }

    fn shows(&mut self, shown: Shown) {
        let text = shown.text();
        // Now a phone is asked.
        if let (
            Self::Elsewhere {
                errors,
                says_waiting: says_waiting @ true,
            },
            Shown::Is(_),
        ) = (&mut *self, shown)
        {
            *says_waiting = false;
            say(
                errors.as_mut(),
                &format!("Alohomora: {}\n", wording::WAITING),
            );
        }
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
            Self::AtTerminal { terminal, width } => {
                let text =
                    text.map(|text| format!("Alohomora: {text}. Use {}.\n", stop.passwords()));
                let line_before = if *width > 0 { "\n" } else { "" };
                let text = format!("{line_before}{}", text.unwrap_or_default());
                say(Some(terminal), &text);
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
