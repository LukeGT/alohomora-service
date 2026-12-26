//! Reads sudo's own options the way sudo-rs 0.2.13 does (`src/sudo/cli/mod.rs`).
//! Anything it does not understand is an error, never a guess.

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum Operation {
    Run,
    Shell,
    Login,
    Edit,
    List,
    Validate,
}

#[derive(Debug, Default, Clone)]
pub struct Options {
    pub user: Option<String>,
    pub group: Option<String>,
    pub chdir: Option<String>,
    /// Names given to `--preserve-env=`. Their values are NOT in the arguments.
    pub preserve_env: Vec<String>,
    /// `NAME=value` arguments.
    pub set_env: Vec<(String, String)>,
    pub shell: bool,
    pub login: bool,
    pub edit: bool,
    pub list: bool,
    pub validate: bool,
    pub non_interactive: bool,
    pub password_from_stdin: bool,
    pub background: bool,
    pub command: Vec<Vec<u8>>,
}

impl Options {
    pub fn operation(&self) -> Operation {
        // The same precedence as sudo-rs's SudoOptions::validate.
        if self.validate {
            Operation::Validate
        } else if self.list {
            Operation::List
        } else if self.edit {
            Operation::Edit
        } else if self.login {
            Operation::Login
        } else if self.shell {
            Operation::Shell
        } else {
            Operation::Run
        }
    }

    fn flag(&mut self, flag: &str) -> Result<(), String> {
        match flag {
            "-A" | "--askpass" | "-B" | "--bell" | "-E" | "--preserve-env" | "-H"
            | "--set-home" | "-k" | "--reset-timestamp" | "-K" | "--remove-timestamp" | "-h"
            | "--help" | "-V" | "--version" => {}
            "-b" | "--background" => self.background = true,
            "-e" | "--edit" => self.edit = true,
            "-i" | "--login" => self.login = true,
            "-l" | "--list" => self.list = true,
            "-n" | "--non-interactive" => self.non_interactive = true,
            "-S" | "--stdin" => self.password_from_stdin = true,
            "-s" | "--shell" => self.shell = true,
            "-v" | "--validate" => self.validate = true,
            other => return Err(format!("unknown option {other}")),
        }
        Ok(())
    }

    fn value(&mut self, option: &str, value: String) -> Result<(), String> {
        match option {
            "-D" | "--chdir" => self.chdir = Some(value),
            "--preserve-env" => self
                .preserve_env
                .extend(value.split(',').map(str::to_owned)),
            "-g" | "--group" => self.group = Some(value),
            "-p" | "--prompt" | "-U" | "--other-user" => {}
            "-u" | "--user" => self.user = Some(value),
            other => return Err(format!("unknown option {other}")),
        }
        Ok(())
    }
}

const SHORT_WITH_VALUE: [char; 7] = ['D', 'g', 'h', 'p', 'R', 'U', 'u'];
const LONG_WITH_VALUE: [&str; 7] = [
    "chdir",
    "group",
    "host",
    "chroot",
    "other-user",
    "user",
    "prompt",
];

fn utf8(arg: &[u8]) -> Result<&str, String> {
    std::str::from_utf8(arg).map_err(|_| "option is not valid UTF-8".to_owned())
}

fn is_sudoedit(path: &[u8]) -> bool {
    let name = path.rsplit(|&b| b == b'/').next().unwrap_or_default();
    name == b"sudoedit" || name == b"sudoedit-rs"
}

pub fn parse(argv: &[Vec<u8>]) -> Result<Options, String> {
    let mut o = Options::default();
    let mut args = argv.iter();
    o.edit = args.next().is_some_and(|a| is_sudoedit(a));

    while let Some(arg) = args.next() {
        if arg == b"--" {
            o.command = args.cloned().collect();
            break;
        } else if let Some(long) = arg.strip_prefix(b"--") {
            let long = utf8(long)?;
            if let Some((name, value)) = long.split_once('=') {
                o.value(&format!("--{name}"), value.to_owned())?;
            } else if LONG_WITH_VALUE.contains(&long) {
                let value = args.next().ok_or("option without its value")?;
                o.value(&format!("--{long}"), utf8(value)?.to_owned())?;
            } else {
                o.flag(&format!("--{long}"))?;
            }
        } else if let Some(short) = arg.strip_prefix(b"-") {
            let mut chars = utf8(short)?.chars();
            while let Some(c) = chars.next() {
                if !SHORT_WITH_VALUE.contains(&c) {
                    o.flag(&format!("-{c}"))?;
                    continue;
                }
                let value = match chars.as_str() {
                    "" => utf8(args.next().ok_or("option without its value")?)?.to_owned(),
                    rest => rest.to_owned(),
                };
                o.value(&format!("-{c}"), value)?;
                break;
            }
        } else if let Some((name, value)) = env_assignment(arg)? {
            o.set_env.push((name, value));
        } else {
            o.command = std::iter::once(arg).chain(args).cloned().collect();
            break;
        }
    }
    // `sudo sudoedit file` is turned into `sudoedit file`.
    if !o.edit && o.command.first().is_some_and(|c| is_sudoedit(c)) {
        o.edit = true;
        o.command.remove(0);
    }
    Ok(o)
}

fn env_assignment(arg: &[u8]) -> Result<Option<(String, String)>, String> {
    if !arg.contains(&b'=') {
        return Ok(None);
    }
    let (name, value) = utf8(arg)?.split_once('=').ok_or("no =")?;
    let valid = name.chars().all(|c| c.is_alphanumeric() || c == '_');
    Ok(valid.then(|| (name.to_owned(), value.to_owned())))
}

/// What `-s cmd args` and `-i cmd args` hand to the shell after `-c`.
pub fn shell_escaped(args: &[Vec<u8>]) -> Vec<u8> {
    let escape = |arg: &Vec<u8>| {
        arg.iter()
            .flat_map(|&b| match b {
                b'_' | b'-' | b'$' => vec![b],
                b if b.is_ascii_alphanumeric() => vec![b],
                b => vec![b'\\', b],
            })
            .collect::<Vec<u8>>()
    };
    args.iter().map(escape).collect::<Vec<_>>().join(&b' ')
}
