//! Reading a sudo process through `/proc`, while it waits for PAM. Nothing here consumes its input or
//! changes anything. sudo runs as root, so its user cannot rewrite its arguments or environment.

use std::{
    ffi::OsStr,
    io,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use alohomora_protocol::{Input, Operation, Sudo, Variable};
use rustix::fs::{FileType, Stat};
use sha2::{Digest, Sha256};

use super::{
    accounts::{group_named, group_with_gid, Account},
    files::{facts, resolve, Budget, Found, Root},
    options::{Options, UnknownOptions},
    processes,
    sudoers::{SecurePath, Sudoers},
};
use crate::{process_tree::ProcTree, root_core::requests::text};

/// The number of the device behind `/dev/null`, and behind `/dev/full`.
const NULL: (u32, u32) = (1, 3);
const FULL: (u32, u32) = (1, 7);
/// Consoles, `/dev/tty` and its like, and pseudo-terminals.
const TERMINALS: [std::ops::RangeInclusive<u32>; 2] = [4..=5, 136..=143];
const PSEUDO_TERMINALS: std::ops::RangeInclusive<u32> = 136..=143;

pub struct Reading {
    pub uid: u32,
    arguments: Vec<Vec<u8>>,
    environment: Vec<Vec<u8>>,
    options: Result<Options, UnknownOptions>,
    working: Place,
    input: InputReading,
    /// How the command is called, and the file that this is now.
    command: Option<(PathBuf, Option<Found>)>,
    shell: Option<Vec<u8>>,
    /// Files among the arguments of the command that the requester can change.
    changeable: Vec<Found>,
    terminal: Option<String>,
    grace_seconds: u32,
}

struct Place {
    path: PathBuf,
    device: u64,
    inode: u64,
}

struct InputReading {
    kind: Input,
    path: PathBuf,
    /// Which one it is. For a file also its version, and how much of it was read. What waits in a
    /// pipe may grow at any time, so that is no change.
    identity: Vec<i128>,
}

impl Reading {
    pub fn of(pid: u32) -> io::Result<Self> {
        let directory = ProcTree::system().pid_dir(pid);
        let arguments = list(&std::fs::read(directory.join("cmdline"))?);
        let environment = list(&std::fs::read(directory.join("environ"))?);
        let uid = processes::real_uid(pid)?;
        let working = Place::of(&directory.join("cwd"))?;
        let options = Options::read(&arguments);
        let sudoers = Sudoers::read();
        let mut reading = Self {
            uid,
            input: InputReading::of(&directory)?,
            command: None,
            shell: None,
            changeable: Vec::new(),
            terminal: terminal(pid),
            grace_seconds: sudoers.grace_seconds,
            arguments,
            environment,
            options,
            working,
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
        let mut budget = Budget::new();
        let command = command.and_then(|command| resolve(root, command, &self.working.path, path));
        // sudo changes the directory only after it has found the command.
        let working = options.directory.as_ref().map_or_else(
            || self.working.path.clone(),
            |directory| self.working.path.join(directory),
        );
        let arguments = match options.operation() {
            Operation::Run => options.command.get(1..).unwrap_or_default(),
            // The files that it edits, or what the shell is to run.
            _ => &options.command[..],
        };
        let files = arguments.iter().filter_map(|argument| {
            let path = working.join(OsStr::from_bytes(argument));
            root.find(&path, self.uid, &mut budget)
        });
        self.changeable = files.filter(|file| file.is_changeable).collect();
        self.command = command.map(|command| {
            let file = root.find(&command, self.uid, &mut budget);
            (command, file)
        });
        self.shell = shell;
    }

    /// What must still be so when an approval counts (6.6).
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
        add(self.working.path.as_os_str().as_bytes());
        add(&self.working.device.to_be_bytes());
        add(&self.working.inode.to_be_bytes());
        for number in &self.input.identity {
            add(&number.to_be_bytes());
        }
        if let Some((path, _)) = &self.command {
            add(path.as_os_str().as_bytes());
        }
        let command = self.command.iter().filter_map(|(_, file)| file.as_ref());
        for file in command.chain(&self.changeable) {
            add(file.path.as_os_str().as_bytes());
            for fact in file.version.facts {
                add(&fact.to_be_bytes());
            }
            add(file.version.hash.as_ref().map_or(&[], |hash| &hash[..]));
        }
        hasher.finalize().into()
    }

    /// For the phone (6.1). `writers` is not read here, because it takes longest and cannot change
    /// what was seen.
    pub fn to_request(&self, writers: Vec<alohomora_protocol::Process>) -> Sudo {
        let mut sudo = Sudo {
            argv: self
                .arguments
                .iter()
                .map(|argument| text(argument))
                .collect(),
            working_directory: bytes(&self.working.path),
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
        if let Some((path, file)) = &self.command {
            sudo.resolved_command = Some(bytes(path));
            let target = file.as_ref().map(|file| &file.path);
            sudo.command_target = target
                .filter(|target| *target != path)
                .map(|path| bytes(path));
        }
        let command = self.command.iter().filter_map(|(_, file)| file.as_ref());
        let command = command.filter(|file| file.is_changeable);
        let mut changeable: Vec<_> = command.chain(&self.changeable).collect();
        let mut listed = std::collections::BTreeSet::new();
        changeable.retain(|file| listed.insert(&file.path));
        sudo.changeable_files = changeable.iter().map(|file| bytes(&file.path)).collect();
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
fn list(entries: &[u8]) -> Vec<Vec<u8>> {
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

impl Place {
    fn of(link: &Path) -> io::Result<Self> {
        let stat = rustix::fs::stat(link)?;
        #[allow(clippy::unnecessary_cast)]
        Ok(Self {
            path: std::fs::read_link(link)?,
            device: stat.st_dev as u64,
            inode: stat.st_ino as u64,
        })
    }
}

impl InputReading {
    fn of(process: &Path) -> io::Result<Self> {
        let link = process.join("fd/0");
        let stat = rustix::fs::stat(&link)?;
        let kind = kind(&stat, || {
            let mode = rustix::fs::lstat(&link).map(|link| link.st_mode);
            mode.is_ok_and(|mode| mode & 0o400 != 0)
        });
        let facts = facts(&stat);
        let identity = match kind {
            Input::File => {
                let position = position(&process.join("fdinfo/0"))?;
                facts.into_iter().chain([position]).collect()
            }
            _ => facts[..2].to_vec(),
        };
        Ok(Self {
            kind,
            path: std::fs::read_link(&link)?,
            identity,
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
