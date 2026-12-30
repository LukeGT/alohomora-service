//! Reading a sudo process through `/proc`, while it waits for PAM. Nothing here consumes its input or
//! changes anything. sudo runs as root, so its user cannot rewrite its arguments or environment.

use std::{
    collections::BTreeSet,
    ffi::OsStr,
    io,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use alohomora_protocol::{Input, Operation, Sudo, Variable};
use rustix::fs::{FileType, Stat};
use sha2::{Digest, Sha256};

use super::{
    arguments::shorten,
    files::{can_be_a_path, facts, resolve, Budget, Found, Program, Root, Running},
    options::{Options, UnknownOptions},
    runs::Runs,
    sudoers::{SecurePath, Sudoers},
};
use crate::{
    process_tree::ProcTree,
    root_core::{
        accounts::{group_named, group_with_gid, Account},
        processes,
        requests::text,
    },
};

/// The number of the device behind `/dev/null`, and behind `/dev/full`.
const NULL: (u32, u32) = (1, 3);
const FULL: (u32, u32) = (1, 7);
/// Consoles, `/dev/tty` and its like, and pseudo-terminals.
const TERMINALS: [std::ops::RangeInclusive<u32>; 2] = [4..=5, 136..=143];
/// How many changeable files a request lists, by the schema.
const MOST_FILES: usize = 32;
/// As much room as they get, so that they never keep a request from being sent.
const MOST_PATH_BYTES: usize = 16 * 1024;
const PSEUDO_TERMINALS: std::ops::RangeInclusive<u32> = 136..=143;

pub struct Reading {
    pub uid: u32,
    arguments: Vec<Vec<u8>>,
    environment: Vec<Vec<u8>>,
    options: Result<Options, UnknownOptions>,
    working: PathBuf,
    working_identity: [i128; 2],
    input: InputReading,
    command: Option<CommandReading>,
    shell: Option<Vec<u8>>,
    /// What decides what the command does. If any of it changes, an approval does not count.
    running: Vec<Running>,
    runs_input: bool,
    /// The directory of `--chdir`, which is looked up only once PAM is done.
    chosen_directory: Option<[i128; 2]>,
    /// Every file that the command names and that is not certain. Those that run come first, also if
    /// they are not there now.
    changeable: Vec<PathBuf>,
    /// Where relative names in the arguments start.
    data_directory: PathBuf,
    terminal: Option<String>,
    grace_seconds: u32,
}

struct CommandReading {
    /// What the phone shows as the command.
    ///
    /// **As it was typed, unless it is proven that this could not have meant another program.** sudo had
    /// found its command before it could be asked for, and that can be another than now.
    shown: PathBuf,
    /// What it is now, if anything.
    path: Option<PathBuf>,
    is_certain: bool,
    file: Option<Found>,
}

struct InputReading {
    kind: Input,
    path: PathBuf,
    /// For a file: its version, and how much of it was read.
    version: Option<([i128; 7], i128)>,
}

impl Reading {
    pub fn of(pid: u32) -> io::Result<Self> {
        Self::with(pid, &Sudoers::read())
    }

    pub fn with(pid: u32, sudoers: &Sudoers) -> io::Result<Self> {
        let directory = ProcTree::system().pid_dir(pid);
        let arguments = list(&std::fs::read(directory.join("cmdline"))?);
        let environment = list(&std::fs::read(directory.join("environ"))?);
        let uid = processes::real_uid(pid)?;
        let working = std::fs::read_link(directory.join("cwd"))?;
        let [device, inode, ..] = facts(&rustix::fs::stat(directory.join("cwd"))?);
        let working_identity = [device, inode];
        let options = Options::read(&arguments);
        let mut reading = Self {
            uid,
            input: InputReading::of(&directory)?,
            command: None,
            shell: None,
            running: Vec::new(),
            runs_input: false,
            chosen_directory: None,
            changeable: Vec::new(),
            data_directory: PathBuf::new(),
            terminal: terminal(pid),
            grace_seconds: sudoers.grace_seconds,
            arguments,
            environment,
            options,
            working,
            working_identity,
        };
        reading.find_files(&Root::of(pid)?, &sudoers.secure_path);
        Ok(reading)
    }

    fn find_files(&mut self, root: &Root, secure_path: &SecurePath) {
        let Ok(options) = &self.options else {
            return;
        };
        let shell = match options.operation() {
            Operation::Login => target(options, self.uid).map(|account| account.shell),
            // Without one that is text, sudo takes the requester's own.
            Operation::Shell => variable(&self.environment, "SHELL")
                .filter(|shell| std::str::from_utf8(shell).is_ok())
                .map(<[u8]>::to_vec)
                .or_else(|| Account::with_uid(self.uid).map(|account| account.shell)),
            _ => None,
        };
        let command = match options.operation() {
            Operation::Run => options.command.first(),
            _ => shell.as_ref(),
        };
        let own_path = variable(&self.environment, "PATH").map(String::from_utf8_lossy);
        let path = match secure_path {
            SecurePath::Set(path) => Some(path.as_str()),
            SecurePath::Unset => own_path.as_deref(),
            SecurePath::Unknown => None,
        };
        let typed = command;
        let command = command.map(|command| self.resolve(root, command, path));
        // sudo changes the directory only after it has found the command.
        let working = match (&options.directory, options.operation()) {
            (Some(directory), _) => self.working.join(directory),
            (None, Operation::Login) => target(options, self.uid).map_or_else(
                || self.working.clone(),
                |target| PathBuf::from(OsStr::from_bytes(&target.home)),
            ),
            (None, _) => self.working.clone(),
        };
        self.chosen_directory = options
            .directory
            .as_ref()
            .and_then(|_| root.identity(&working).ok());
        let arguments = match options.operation() {
            Operation::Run => options.command.get(1..).unwrap_or_default(),
            // The files that it edits, or what the shell is to run.
            _ => &options.command[..],
        };
        let mut runs = Runs {
            root,
            working: working.clone(),
            path,
            budget: Budget::new(),
            files: Vec::new(),
            reads_input: false,
        };
        let program = command.as_ref().and_then(|program| program.path.as_deref());
        match (options.operation(), &shell) {
            (Operation::Run, _) => {
                if let Some(name) = options.command.first() {
                    runs.program(name, program, arguments, 0);
                }
            }
            (_, Some(shell)) if arguments.is_empty() => runs.program(shell, program, &[], 0),
            // The shell gets the command as text.
            (_, Some(shell)) => {
                runs.program(shell, program, &[b"-c".to_vec()], 0);
                runs.command(arguments, 0);
            }
            (_, None) => {}
        }
        for (name, value) in &options.assignments {
            runs.variable(name, value);
        }
        for name in &options.preserved {
            if let Some(value) = variable(&self.environment, name) {
                runs.variable(name, value);
            }
        }
        let running = runs.files.iter().map(|running| running.file.clone());
        self.command = command
            .zip(typed)
            .map(|(Program { path, is_certain }, typed)| {
                let typed = Path::new(OsStr::from_bytes(typed));
                // A name without a slash was looked for, and has no place that is certain.
                let typed = match typed.components().count() {
                    1 if !typed.has_root() => typed.to_owned(),
                    _ => self.working.join(typed).components().collect(),
                };
                CommandReading {
                    shown: path.clone().filter(|_| is_certain).unwrap_or(typed),
                    file: path.as_ref().and_then(|path| root.find(path)),
                    path,
                    is_certain,
                }
            });
        let uncertain = self.command.iter().filter(|command| !command.is_certain);
        let uncertain = uncertain.map(|command| command.shown.clone());
        let changeable = running.filter(|file| !file.is_certain);
        self.changeable = uncertain.chain(changeable.map(|file| file.path)).collect();
        self.data_directory = working;
        self.runs_input = runs.reads_input;
        self.running = runs.files;
        self.shell = shell;
    }

    /// Finds the command as sudo does.
    fn resolve(&self, root: &Root, command: &[u8], path: Option<&str>) -> Program {
        let mut program = resolve(root, command, &self.working, path);
        // The path of the directory may lead elsewhere by now, or is not complete.
        let is_here = root.identity(&self.working).ok() == Some(self.working_identity);
        program.is_certain &= is_here || command.starts_with(b"/");
        program
    }

    /// Adds the files among the arguments that are only data. The second check does not need them, and
    /// there can be very many.
    pub fn find_data(&mut self, pid: u32) -> io::Result<()> {
        let root = Root::of(pid)?;
        let arguments = match &self.options {
            Ok(options) if options.operation() == Operation::Run => {
                options.command.get(1..).unwrap_or_default()
            }
            // The files that it edits, or what the shell is to run.
            Ok(options) => &options.command[..],
            Err(_) => &[],
        };
        let paths = arguments.iter().filter(|argument| can_be_a_path(argument));
        let named = paths.filter_map(|argument| {
            let path = self.data_directory.join(OsStr::from_bytes(argument));
            root.find(&path)
        });
        let named = named.filter(|file| !file.is_certain).map(|file| file.path);
        let mut listed = BTreeSet::new();
        self.changeable = std::mem::take(&mut self.changeable)
            .into_iter()
            .chain(named)
            .filter(|path| listed.insert(path.clone()))
            .collect();
        Ok(())
    }

    /// What must still be so when an approval counts (6.6): everything that decides what will run, as
    /// far as [`super::runs`] finds it. Files that are only data may change.
    ///
    /// A request that waits while Alohomora is upgraded ends as changed if this is worked out in
    /// another way by the new version.
    pub fn seen(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        let mut add = |part: &[u8]| {
            hasher.update((part.len() as u64).to_be_bytes());
            hasher.update(part);
        };
        add(&(self.arguments.len() as u64).to_be_bytes());
        for argument in &self.arguments {
            add(argument);
        }
        // sudo has worked this out already, and runs whatever is there.
        let command = self.command.as_ref();
        let command = command.and_then(|command| command.path.as_deref().map(bytes));
        add(&command.unwrap_or_default());
        add(&(self.running.len() as u64).to_be_bytes());
        for Running { version, .. } in &self.running {
            // One that is not there has nothing, and is another as soon as it is there.
            let Some(version) = version else {
                add(b"");
                continue;
            };
            for fact in version.facts {
                add(&fact.to_be_bytes());
            }
            add(version.hash.as_ref().map_or(&[], |hash| &hash[..]));
        }
        let input = self.input.version.filter(|_| self.runs_input);
        let input = input
            .into_iter()
            .flat_map(|(facts, position)| facts.into_iter().chain([position]));
        for number in self.chosen_directory.into_iter().flatten().chain(input) {
            add(&number.to_be_bytes());
        }
        hasher.finalize().into()
    }

    /// The first files, and how many more there are. The list has to leave room for the arguments.
    fn listed_files(&self) -> (Vec<Vec<u8>>, u32) {
        let mut room = MOST_PATH_BYTES;
        let fits = |path: &&PathBuf| {
            let left = usize::checked_sub(room, path.as_os_str().len());
            room = left.unwrap_or(0);
            left.is_some()
        };
        let files = self.changeable.iter().take(MOST_FILES).take_while(fits);
        let files: Vec<_> = files.map(|path| bytes(path)).collect();
        let more = self.changeable.len() - files.len();
        (files, u32::try_from(more).unwrap_or(u32::MAX))
    }

    /// For the phone (6.1). `writers` is not read here, because it takes longest and cannot change
    /// what was seen.
    pub fn to_request(&self, writers: Vec<alohomora_protocol::Process>) -> Sudo {
        let (argv, omitted_arguments) = shorten(&self.arguments);
        let mut sudo = Sudo {
            argv,
            omitted_arguments,
            working_directory: bytes(&self.working),
            standard_input: self.input.kind.into(),
            input_path: (self.input.kind == Input::File).then(|| bytes(&self.input.path)),
            terminal: self.terminal.clone(),
            grace_seconds: self.grace_seconds,
            operation: Operation::Unknown.into(),
            input_writers: writers,
            ..Sudo::default()
        };
        let Ok(options) = &self.options else {
            return sudo;
        };
        sudo.set_operation(options.operation());
        sudo.non_interactive = options.non_interactive;
        sudo.shell = self.shell.clone();
        let target = target(options, self.uid);
        sudo.target_group = match &options.group {
            Some(group) => group_named(group),
            None => target
                .as_ref()
                .and_then(|target| group_with_gid(target.group)),
        };
        sudo.target_user = target.map(|target| target.name);
        let kept = options.preserved.iter().filter_map(|name| {
            Some(Variable {
                name: name.clone(),
                value: Some(text(variable(&self.environment, name)?)),
            })
        });
        sudo.preserved_environment = kept.collect();
        if let Some(command) = &self.command {
            sudo.resolved_command = Some(bytes(&command.shown));
            // For an uncertain one, only what it leads to now.
            let target = command.file.as_ref().map(|file| &file.path);
            sudo.command_target = target
                .or(command.path.as_ref())
                .filter(|target| **target != command.shown)
                .map(|path| bytes(path));
        }
        (sudo.changeable_files, sudo.omitted_changeable_files) = self.listed_files();
        sudo
    }

    pub fn reads_a_pipe(&self) -> bool {
        self.input.kind == Input::Pipe
    }
}

/// The account that the command will run as.
fn target(options: &Options, requester: u32) -> Option<Account> {
    match (&options.user, &options.group) {
        (Some(user), _) => Account::named(user),
        // With only a group, the user stays the same.
        (None, Some(_)) => Account::with_uid(requester),
        (None, None) => Account::with_uid(0),
    }
}

fn bytes(path: &Path) -> Vec<u8> {
    path.as_os_str().as_bytes().to_vec()
}

/// Every entry ends with a zero, so that an empty one at the end is there too.
pub fn list(entries: &[u8]) -> Vec<Vec<u8>> {
    let entries = entries
        .strip_suffix(b"\0")
        .map(|entries| entries.split(|&byte| byte == 0));
    entries.into_iter().flatten().map(<[u8]>::to_vec).collect()
}

/// The first that is there, as the C library takes it.
fn variable<'a>(environment: &'a [Vec<u8>], name: &str) -> Option<&'a [u8]> {
    let mut values = environment
        .iter()
        .filter_map(|entry| entry.strip_prefix(name.as_bytes())?.strip_prefix(b"="));
    values.next()
}

impl InputReading {
    fn of(process: &Path) -> io::Result<Self> {
        let link = process.join("fd/0");
        let stat = rustix::fs::stat(&link)?;
        let kind = kind(&stat, || {
            let mode = rustix::fs::lstat(&link).map(|link| link.st_mode);
            mode.is_ok_and(|mode| mode & 0o400 != 0)
        });
        let version = match kind {
            Input::File => Some((facts(&stat), position(&process.join("fdinfo/0"))?)),
            _ => None,
        };
        Ok(Self {
            kind,
            path: std::fs::read_link(&link)?,
            version,
        })
    }
}

fn kind(stat: &Stat, is_readable: impl FnOnce() -> bool) -> Input {
    let device = (
        rustix::fs::major(stat.st_rdev),
        rustix::fs::minor(stat.st_rdev),
    );
    match FileType::from_raw_mode(stat.st_mode) {
        FileType::CharacterDevice if device == NULL => Input::Empty,
        // What the C library opens in the place of a closed input: only for writing.
        FileType::CharacterDevice if device == FULL && !is_readable() => Input::Empty,
        FileType::CharacterDevice if TERMINALS.iter().any(|major| major.contains(&device.0)) => {
            Input::Terminal
        }
        FileType::Fifo => Input::Pipe,
        FileType::RegularFile => Input::File,
        _ => Input::Other,
    }
}

fn position(fdinfo: &Path) -> io::Result<i128> {
    let text = std::fs::read_to_string(fdinfo)?;
    let position = text.lines().find_map(|line| line.strip_prefix("pos:"));
    let position = position.and_then(|position| position.trim().parse().ok());
    position.ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// The terminal that controls the process, also if its input is something else.
fn terminal(pid: u32) -> Option<String> {
    let device: i64 = ProcTree::system().stat_field(pid, 7)?.parse().ok()?;
    let device = u64::try_from(device).ok().filter(|device| *device != 0)?;
    let (major, minor) = (rustix::fs::major(device), rustix::fs::minor(device));
    match major {
        major if PSEUDO_TERMINALS.contains(&major) => {
            let number = (major - PSEUDO_TERMINALS.start()) * 256 + minor;
            Some(format!("/dev/pts/{number}"))
        }
        4 if minor < 64 => Some(format!("/dev/tty{minor}")),
        4 => Some(format!("/dev/ttyS{}", minor - 64)),
        _ => None,
    }
}
