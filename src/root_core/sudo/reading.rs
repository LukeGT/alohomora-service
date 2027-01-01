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
    guesses::{may_be_cut, Guesses},
    kind::Kind,
    options::{file_name, Options, UnknownOptions},
    runs::{Runs, LOADED},
    scope::Caller,
    sudoers::{Meaning, SecurePath, Sudoers},
    typed::{typed, Typed},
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
/// How many variables, and how long a name, by the schema.
const MOST_VARIABLES: usize = 64;
const LONGEST_NAME: usize = 256;
const PSEUDO_TERMINALS: std::ops::RangeInclusive<u32> = 136..=143;

pub struct Reading {
    pub uid: u32,
    kind: Kind,
    /// As sudo got them.
    arguments: Vec<Vec<u8>>,
    /// Which of those in `/proc` are pieces of a list.
    pub pieces: Vec<usize>,
    environment: Vec<Vec<u8>>,
    options: Result<Options, UnknownOptions>,
    /// Whether it is certain for this sudo what the options mean. Otherwise the phone shows only the arguments.
    is_understood: bool,
    /// Without this, no approval counts, and nobody is asked.
    pub can_be_checked: bool,
    working: PathBuf,
    working_identity: [i128; 2],
    input: InputReading,
    command: Option<CommandReading>,
    shell: Option<Vec<u8>>,
    /// The names of the requester's variables that the command gets.
    kept: Vec<String>,
    /// What decides what the command does. If any of it changes, an approval does not count.
    running: Vec<Running>,
    runs_input: bool,
    /// Where the command may start, which is looked up only once PAM is done: `--chdir`, for example.
    chosen_directories: Vec<Option<[i128; 2]>>,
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
        let kind = Kind::of(pid);
        Self::with(pid, kind, &Sudoers::read(kind))
    }

    pub fn with(pid: u32, kind: Kind, sudoers: &Sudoers) -> io::Result<Self> {
        let directory = ProcTree::system().pid_dir(pid);
        let arguments = list(&std::fs::read(directory.join("cmdline"))?);
        let environment = list(&std::fs::read(directory.join("environ"))?);
        Self::called_with(pid, kind, sudoers, typed(pid).ok_or(arguments), environment)
    }

    /// The arguments are an error if they are only what `/proc` shows, because the memory of the process cannot be
    /// read. Then nobody can tell whether a list was cut.
    pub fn called_with(
        pid: u32,
        kind: Kind,
        sudoers: &Sudoers,
        arguments: Result<Typed, Vec<Vec<u8>>>,
        environment: Vec<Vec<u8>>,
    ) -> io::Result<Self> {
        let directory = ProcTree::system().pid_dir(pid);
        let uid = processes::real_uid(pid)?;
        let working = std::fs::read_link(directory.join("cwd"))?;
        let [device, inode, ..] = facts(&rustix::fs::stat(directory.join("cwd"))?);
        let working_identity = [device, inode];
        let may_be_cut = match &arguments {
            Err(shown) if kind == Kind::Other => may_be_cut(shown.get(1..).unwrap_or_default()),
            _ => false,
        };
        let Typed { arguments, pieces } = arguments.unwrap_or_else(|arguments| Typed {
            arguments,
            pieces: Vec::new(),
        });
        let options = match may_be_cut {
            true => Err(UnknownOptions::Cut),
            false => Options::read(&arguments),
        };
        let mut reading = Self {
            uid,
            kind,
            is_understood: false,
            can_be_checked: true,
            input: InputReading::of(&directory)?,
            command: None,
            shell: None,
            kept: Vec::new(),
            running: Vec::new(),
            runs_input: false,
            chosen_directories: Vec::new(),
            changeable: Vec::new(),
            data_directory: PathBuf::new(),
            terminal: terminal(pid),
            grace_seconds: sudoers.grace_seconds,
            arguments,
            pieces,
            environment,
            options,
            working,
            working_identity,
        };
        reading.find_files(&Root::of(pid)?, sudoers, processes::groups(pid)?);
        Ok(reading)
    }

    /// What sudo does, and with which shell.
    fn operation(&self, options: &Options) -> (Operation, Option<Vec<u8>>) {
        // Without a command, the older sudo can be set to start a shell.
        let has_command = options.operation() != Operation::Run || !options.command.is_empty();
        let operation = match has_command {
            true => options.operation(),
            false => Operation::Shell,
        };
        let shell = match operation {
            Operation::Login => target(options, self.uid).map(|account| account.shell),
            Operation::Shell => self.own_shell(),
            _ => None,
        };
        (operation, shell)
    }

    /// What the sudoers file adds to this call. A line counts unless it is certain that it is for another.
    fn meaning(&self, sudoers: &Sudoers, groups: Vec<u32>) -> Meaning {
        let command = self.options.as_ref().ok().and_then(|options| {
            let (operation, shell) = self.operation(options);
            match operation {
                Operation::Run => options.command.first().cloned(),
                // That is how a sudoers file calls it.
                Operation::Edit => Some(b"sudoedit".to_vec()),
                _ => shell,
            }
        });
        let name = command.as_deref().map(file_name);
        let name = name.filter(|name| ![&b""[..], b".", b".."].contains(name));
        sudoers.meaning(&Caller::new(self.uid, groups), name)
    }

    fn find_files(&mut self, root: &Root, sudoers: &Sudoers, groups: Vec<u32>) {
        let own_path = own_path(&self.environment).map(str::to_owned);
        let path = match &sudoers.secure_path {
            SecurePath::Set(path) => Some(path.as_str()),
            SecurePath::Unset => own_path.as_deref(),
            SecurePath::Unknown => None,
        };
        let mut runs = Runs {
            root,
            working: self.working.clone(),
            path,
            budget: Budget::new(),
            files: Vec::new(),
            reads_input: false,
        };
        let meaning = self.meaning(sudoers, groups);
        // Nothing is looked for in another root directory.
        if self.kind == Kind::Other && meaning.has_root {
            self.can_be_checked = false;
            return;
        }
        let Ok(options) = &self.options else {
            match self.guess(&mut runs, &meaning) {
                Some(directories) if !runs.budget.is_spent() => {
                    self.chosen_directories = directories;
                }
                _ => self.can_be_checked = false,
            }
            self.runs_input = runs.reads_input;
            self.running = runs.files;
            return;
        };
        let has_command = options.operation() != Operation::Run || !options.command.is_empty();
        let (operation, shell) = self.operation(options);
        // The older sudo then edits files after all.
        let is_editor = shell
            .as_deref()
            .is_some_and(|shell| file_name(shell) == b"sudoedit");
        let is_odd = options.keeps_environment || is_editor;
        let kept = self.kept(options, operation, sudoers, &meaning);
        self.is_understood = has_command
            && !meaning.is_changed
            && (self.kind == Kind::Rs || !is_odd)
            && kept.is_some();
        let kept = kept.unwrap_or_default();

        // What runs, and with which arguments.
        let call = match (operation, &shell) {
            (Operation::Run, _) => options
                .command
                .split_first()
                .map(|(name, arguments)| (name, arguments.to_vec())),
            // The shell gets the command as text.
            (_, Some(shell)) if !options.command.is_empty() => Some((shell, vec![b"-c".to_vec()])),
            (_, Some(shell)) => Some((shell, Vec::new())),
            (_, None) => None,
        };
        let working = match (&options.directory, operation) {
            (Some(directory), _) => self.expand(directory.as_bytes(), target(options, self.uid)),
            (None, Operation::Login) => target(options, self.uid).map_or_else(
                || self.working.clone(),
                |target| PathBuf::from(OsStr::from_bytes(&target.home)),
            ),
            (None, _) => self.working.clone(),
        };
        // sudo-rs changes the directory only after it has found the command. The older one finds it in the
        // old directory, and then runs what has its name in the new one.
        let moves = self.kind == Kind::Other && options.directory.is_some();
        let start = if moves { &working } else { &self.working };
        let typed = call.as_ref().map(|(name, _)| *name);
        let command = typed.map(|name| {
            let mut program = resolve(root, name, start, path);
            // The path of the directory may lead elsewhere by now, or is not complete.
            let is_here = root.identity(&self.working).ok() == Some(self.working_identity);
            let is_sure = is_here && !(moves && name.contains(&b'/'));
            program.is_certain &= is_sure || name.starts_with(b"/");
            program
        });
        if let Some((name, arguments)) = &call {
            let program = command.as_ref().and_then(|program| program.path.as_deref());
            runs.working = working.clone();
            runs.program(name, program, arguments, 0);
            if moves && !name.starts_with(b"/") {
                let old = resolve(root, name, &self.working, path).path;
                runs.working = working.clone();
                runs.program(name, old.as_deref(), arguments, 0);
            }
        }
        let others = self.directories_of(&meaning, target(options, self.uid));
        for (at, directory) in [&working].into_iter().chain(&others).enumerate() {
            if let Some((name, arguments)) = call.as_ref().filter(|_| at > 0) {
                runs.working = directory.clone();
                let words = [*name].into_iter().chain(arguments).cloned();
                runs.command(&words.collect::<Vec<_>>(), 0);
            }
            if operation != Operation::Run && shell.is_some() {
                runs.working = directory.clone();
                runs.command(&options.command, 0);
            }
            runs.working = directory.clone();
            for (name, value) in &options.assignments {
                runs.variable(name, value);
            }
            let names = kept.iter().map(String::as_str);
            // If that is not certain, any of them could be kept.
            let all = LOADED.iter().copied().filter(|_| !self.is_understood);
            for name in names.chain(all) {
                for value in variables(&self.environment, name) {
                    runs.variable(name, value);
                }
            }
        }
        self.can_be_checked = !runs.budget.is_spent();
        let chosen = options.directory.iter().map(|_| &working).chain(&others);
        self.chosen_directories = chosen
            .map(|directory| root.identity(directory).ok())
            .collect();

        let running = runs.files.iter().map(|running| running.file.clone());
        self.command = command
            .zip(typed)
            .map(|(Program { path, is_certain }, typed)| {
                let typed = Path::new(OsStr::from_bytes(typed));
                // A name without a slash was looked for, and has no place that is certain.
                let typed = match typed.components().count() {
                    1 if !typed.has_root() => typed.to_owned(),
                    _ => start.join(typed).components().collect(),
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
        self.kept = kept;
    }

    /// The variables of the requester that the command gets by an option or a setting, and that are set. `None` if
    /// it is not certain what their values are there, or if there are too many for a request.
    fn kept(
        &self,
        options: &Options,
        operation: Operation,
        sudoers: &Sudoers,
        meaning: &Meaning,
    ) -> Option<Vec<String>> {
        let has = |name| variable(&self.environment, name).is_some();
        // What the option names, every sudo sets last, also over what `SUDO_PS1` gives.
        let is_own_prompt = has("PS1") && options.preserved.iter().any(|name| name == "PS1");
        let mut by_setting = Vec::new();
        let runs = matches!(
            operation,
            Operation::Run | Operation::Shell | Operation::Login
        );
        if runs {
            // Root's `PS1` gets the value of the first one. A shell runs what is in any of them.
            // `PATH` decides which programs a script gets.
            by_setting.extend((!is_own_prompt).then_some("SUDO_PS1"));
            by_setting.extend(["PS1", "PS2", "PATH"]);
            by_setting.extend(meaning.kept.iter().map(String::as_str));
            // The older sudo keeps both of them or none.
            let account = ["USER", "LOGNAME"];
            if self.kind == Kind::Other && account.iter().any(|name| by_setting.contains(name)) {
                by_setting.extend(account);
            }
        }
        by_setting.retain(|name| match *name {
            // sudo sets these itself then.
            "PATH" => !matches!(sudoers.secure_path, SecurePath::Set(_)),
            "HOME" | "SHELL" | "USER" | "LOGNAME" => operation != Operation::Login,
            _ => true,
        });
        let is_another = |(name, value): &(String, String)| {
            // What a setting keeps, PAM does not replace.
            options.preserved.contains(name)
                && !by_setting.contains(&name.as_str())
                && variable(&self.environment, name).is_some_and(|own| own != value.as_bytes())
        };
        if sudoers.preferred.iter().any(is_another) {
            return None;
        }
        let mut kept: Vec<String> = Vec::new();
        let by_option = options.preserved.iter().map(String::as_str);
        for name in by_option.chain(by_setting) {
            if name == "PS1" && has("SUDO_PS1") && !is_own_prompt {
                continue;
            }
            let values = variables(&self.environment, name).count();
            // One sudo takes the first, and another the last.
            if values > 1 || name.len() > LONGEST_NAME && values > 0 {
                return None;
            }
            if values == 1 && !kept.iter().any(|other| other == name) {
                kept.push(name.to_owned());
            }
        }
        let shells = variables(&self.environment, "SHELL").count();
        let is_certain = operation != Operation::Shell || shells <= 1;
        (is_certain && kept.len() <= MOST_VARIABLES).then_some(kept)
    }

    /// The shell of `sudo -s`.
    fn own_shell(&self) -> Option<Vec<u8>> {
        let named = variable(&self.environment, "SHELL").filter(|shell| match self.kind {
            Kind::Rs => std::str::from_utf8(shell).is_ok(),
            Kind::Other => !shell.is_empty(),
        });
        let named = named.map(<[u8]>::to_vec);
        named.or_else(|| Account::with_uid(self.uid).map(|account| account.shell))
    }

    /// A directory as sudo reads it: `~` is the home of the target, and `~user` of somebody else.
    fn expand(&self, directory: &[u8], target: Option<Account>) -> PathBuf {
        let Some(rest) = directory.strip_prefix(b"~") else {
            return self.working.join(OsStr::from_bytes(directory));
        };
        let end = rest.iter().position(|&byte| byte == b'/');
        let (user, rest) = rest.split_at(end.unwrap_or(rest.len()));
        let account = match user {
            b"" => target,
            user => std::str::from_utf8(user).ok().and_then(Account::named),
        };
        let home = account.map(|account| account.home).unwrap_or_default();
        PathBuf::from(OsStr::from_bytes(&[&home, rest].concat()))
    }

    /// Where the sudoers file may let a command start.
    fn directories_of(&self, meaning: &Meaning, target: Option<Account>) -> Vec<PathBuf> {
        let directories = meaning.directories.iter();
        directories
            .map(|directory| self.expand(directory.as_bytes(), target.clone()))
            .collect()
    }

    /// Adds all that could run if the options are not understood. Which directories these are in, or `None` if
    /// there is too much.
    fn guess(&self, runs: &mut Runs, meaning: &Meaning) -> Option<Vec<Option<[i128; 2]>>> {
        let arguments = self.arguments.get(1..).unwrap_or_default();
        let may_be_cut = matches!(self.options, Err(UnknownOptions::Cut));
        let guesses = Guesses::of(arguments, may_be_cut)?;
        if guesses.may_change_root {
            return None;
        }
        let users = guesses.users.iter();
        let users = users.filter_map(|user| Account::named(std::str::from_utf8(user).ok()?));
        let always = [self.uid, 0].into_iter().filter_map(Account::with_uid);
        let accounts: Vec<_> = always.chain(users).collect();
        let mut directories = vec![self.working.clone()];
        // One that is not there can still be made.
        for target in &accounts {
            if guesses.may_log_in {
                directories.push(PathBuf::from(OsStr::from_bytes(&target.home)));
            }
            directories.extend(self.directories_of(meaning, Some(target.clone())));
            let named = guesses.directories.iter();
            directories.extend(named.map(|name| self.expand(name, Some(target.clone()))));
        }
        directories.sort_unstable();
        directories.dedup();
        let identities: Vec<_> = directories
            .iter()
            .map(|directory| runs.root.identity(directory).ok())
            .collect();
        let mut shells: BTreeSet<_> = accounts.into_iter().map(|account| account.shell).collect();
        shells.extend(variables(&self.environment, "SHELL").map(<[u8]>::to_vec));

        let exist = directories.iter().zip(&identities);
        for (directory, _) in exist.filter(|(_, identity)| identity.is_some()) {
            let mut run = |command: &[Vec<u8>]| {
                runs.working = directory.clone();
                runs.command(command, 0);
            };
            for start in &guesses.starts {
                run(&arguments[*start..]);
            }
            for shell in &shells {
                run(&[shell.clone(), b"-c".to_vec()]);
                if guesses.may_be_shell {
                    run(std::slice::from_ref(shell));
                }
            }
            runs.working = directory.clone();
            for (name, value) in &guesses.variables {
                runs.variable(name, value);
            }
            for name in LOADED {
                for value in variables(&self.environment, name) {
                    runs.variable(name, value);
                }
            }
        }
        Some(identities)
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
        for directory in &self.chosen_directories {
            add(&[u8::from(directory.is_some())]);
            for number in directory.iter().flatten() {
                add(&number.to_be_bytes());
            }
        }
        for number in input {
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
        sudo.non_interactive = options.non_interactive;
        if !self.is_understood {
            return sudo;
        }
        sudo.set_operation(options.operation());
        sudo.shell = self.shell.clone();
        let target = target(options, self.uid);
        sudo.target_group = match &options.group {
            Some(group) => group_named(group),
            None => target
                .as_ref()
                .and_then(|target| group_with_gid(target.group)),
        };
        sudo.target_user = target.map(|target| target.name);
        let kept = self.kept.iter().filter_map(|name| {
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

    /// For `tests/vm/calls.py`: which sudo it is, and where relative names in the arguments start.
    #[cfg(test)]
    pub fn kind_and_directory(&self) -> (Kind, &Path) {
        (self.kind, &self.data_directory)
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

/// `None` if not every sudo takes the same: one takes the first that is there, another the last, and not every one
/// takes what is no text.
fn own_path(environment: &[Vec<u8>]) -> Option<&str> {
    let mut paths = environment
        .iter()
        .filter_map(|entry| entry.strip_prefix(b"PATH="));
    let path = paths.next()?;
    let path = paths.next().is_none().then_some(path)?;
    std::str::from_utf8(path).ok()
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
fn variable<'a>(environment: &'a [Vec<u8>], name: &'a str) -> Option<&'a [u8]> {
    variables(environment, name).next()
}

fn variables<'a>(environment: &'a [Vec<u8>], name: &'a str) -> impl Iterator<Item = &'a [u8]> {
    environment
        .iter()
        .filter_map(move |entry| entry.strip_prefix(name.as_bytes())?.strip_prefix(b"="))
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
