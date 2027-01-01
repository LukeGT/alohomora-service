//! sudo's own options, read as sudo-rs 0.2.13 reads them (its `src/sudo/cli/mod.rs`). Anything that it
//! does not know is an error here and never a guess: the phone then shows the raw arguments and says so.
//!
//! **The same goes for what the older sudo reads in another way** (its `src/parse_args.c`). Otherwise the
//! phone could show one command while sudo runs another.

use alohomora_protocol::Operation;

/// What is wrong with the arguments, for the log.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UnknownOptions {
    #[error("there is no option {0}")]
    Unknown(String),
    #[error("an option lacks its value")]
    NoValue,
    #[error("an option is not text")]
    NotText,
    /// Whoever calls sudo chooses it, and it could pass for the command.
    #[error("sudo was started by another name")]
    OtherName,
    /// Of the older sudo, if its memory cannot be read.
    #[error("a list of variables may look like several arguments")]
    Cut,
    #[error("not every sudo reads {0} alike")]
    Ambiguous(String),
}

type Result<T> = std::result::Result<T, UnknownOptions>;

/// Only what matters for a request. The rest is read, so that it is not taken for the command.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub user: Option<String>,
    pub group: Option<String>,
    pub directory: Option<String>,
    /// The names in `--preserve-env=`. The arguments do not have their values.
    pub preserved: Vec<String>,
    /// `NAME=value` before the command.
    pub assignments: Vec<(String, Vec<u8>)>,
    pub non_interactive: bool,
    /// A bare `-E`. sudo-rs ignores it, and the older one then keeps every variable.
    pub keeps_environment: bool,
    pub command: Vec<Vec<u8>>,
    shell: bool,
    login: bool,
    edit: bool,
    list: bool,
    validate: bool,
}

const SHORT_WITH_VALUE: &[char] = &['D', 'g', 'h', 'p', 'R', 'U', 'u'];
const LONG_WITH_VALUE: &[&str] = &[
    "chdir",
    "group",
    "host",
    "chroot",
    "other-user",
    "user",
    "prompt",
];

impl Options {
    pub fn read(arguments: &[Vec<u8>]) -> Result<Self> {
        let mut options = Self::default();
        let mut arguments = arguments.iter();
        options.edit = edits(arguments.next().map_or(b"", |name| name))?;
        while let Some(argument) = arguments.next() {
            if argument == b"-" {
                // An option for sudo-rs, and the command for the older one.
                return Err(ambiguous(argument));
            } else if argument == b"--" {
                options.command = arguments.cloned().collect();
                break;
            } else if let Some(long) = argument.strip_prefix(b"--") {
                options.long(text(long)?, &mut arguments)?;
            } else if let Some(short) = argument.strip_prefix(b"-") {
                options.short(text(short)?, &mut arguments)?;
            } else if let Some(assignment) = assignment(argument)? {
                options.assignments.push(assignment);
            } else if argument.contains(&b'=') && !argument.starts_with(b"/") {
                // The older one takes more names of variables.
                return Err(ambiguous(argument));
            } else {
                options.command = [argument].into_iter().chain(arguments).cloned().collect();
                break;
            }
        }
        // sudo turns `sudo sudoedit file` into `sudoedit file`. But `sudo -s sudoedit file` runs the shell,
        // or nothing.
        if !(options.edit || options.shell || options.login) {
            match options.command.first().map(|name| file_name(name)) {
                Some(b"sudoedit") => {
                    options.edit = true;
                    options.command.remove(0);
                }
                // Only for sudo-rs is it the same.
                Some(name @ b"sudoedit-rs") => return Err(ambiguous(name)),
                _ => {}
            }
        }
        Ok(options)
    }

    /// With the precedence that sudo gives them.
    pub fn operation(&self) -> Operation {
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

    fn long<'a>(
        &mut self,
        option: &str,
        rest: &mut impl Iterator<Item = &'a Vec<u8>>,
    ) -> Result<()> {
        if let Some((name, value)) = option.split_once('=') {
            self.value(&format!("--{name}"), value)
        } else if LONG_WITH_VALUE.contains(&option) {
            self.value(&format!("--{option}"), next(rest)?)
        } else {
            self.flag(&format!("--{option}"))
        }
    }

    /// Several can be in one argument, and the last of them may have its value there or in the next.
    fn short<'a>(
        &mut self,
        options: &str,
        rest: &mut impl Iterator<Item = &'a Vec<u8>>,
    ) -> Result<()> {
        let mut options = options.chars();
        while let Some(option) = options.next() {
            let name = format!("-{option}");
            if !SHORT_WITH_VALUE.contains(&option) {
                self.flag(&name)?;
                continue;
            }
            return match options.as_str() {
                "" => self.value(&name, next(rest)?),
                value => self.value(&name, value),
            };
        }
        Ok(())
    }

    fn flag(&mut self, option: &str) -> Result<()> {
        match option {
            "-e" | "--edit" => self.edit = true,
            "-i" | "--login" => self.login = true,
            "-l" | "--list" => self.list = true,
            "-n" | "--non-interactive" => self.non_interactive = true,
            "-s" | "--shell" => self.shell = true,
            "-v" | "--validate" => self.validate = true,
            "-E" | "--preserve-env" => self.keeps_environment = true,
            "-A" | "--askpass" | "-B" | "--bell" | "-b" | "--background" | "-H" | "--set-home"
            | "-k" | "--reset-timestamp" | "-K" | "--remove-timestamp" | "-S" | "--stdin" => {}
            unknown => return Err(UnknownOptions::Unknown(unknown.to_owned())),
        }
        Ok(())
    }

    fn value(&mut self, option: &str, value: &str) -> Result<()> {
        match option {
            "-D" | "--chdir" => self.directory = Some(value.to_owned()),
            "-g" | "--group" => self.group = Some(value.to_owned()),
            "-u" | "--user" => self.user = Some(value.to_owned()),
            "--preserve-env" => self.preserved.extend(value.split(',').map(str::to_owned)),
            "-p" | "--prompt" | "-U" | "--other-user" => {}
            unknown => return Err(UnknownOptions::Unknown(unknown.to_owned())),
        }
        Ok(())
    }
}

fn text(argument: &[u8]) -> Result<&str> {
    std::str::from_utf8(argument).map_err(|_| UnknownOptions::NotText)
}

/// The value of an option, in an argument of its own. **The older sudo takes the value `--` for the end of the
/// options too**, and then no variable comes before the command.
fn next<'a>(rest: &mut impl Iterator<Item = &'a Vec<u8>>) -> Result<&'a str> {
    match rest.next().ok_or(UnknownOptions::NoValue)? {
        value if value == b"--" => Err(ambiguous(value)),
        value => text(value),
    }
}

fn ambiguous(argument: &[u8]) -> UnknownOptions {
    UnknownOptions::Ambiguous(String::from_utf8_lossy(argument).into_owned())
}

pub fn file_name(path: &[u8]) -> &[u8] {
    path.rsplit(|&byte| byte == b'/').next().unwrap_or(path)
}

/// Whether sudo edits files when it is started by this name.
fn edits(name: &[u8]) -> Result<bool> {
    let is_plain = |byte: &u8| byte.is_ascii_alphanumeric() || b"/._-+".contains(byte);
    match file_name(name) {
        _ if !name.iter().all(is_plain) => Err(UnknownOptions::OtherName),
        b"sudo" | b"sudo-rs" | b"sudo.ws" => Ok(false),
        b"sudoedit" => Ok(true),
        _ => Err(UnknownOptions::OtherName),
    }
}

fn assignment(argument: &[u8]) -> Result<Option<(String, Vec<u8>)>> {
    if !argument.contains(&b'=') {
        return Ok(None);
    }
    let assignment = text(argument)?.split_once('=');
    let is_name =
        |name: &str| !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || c == '_');
    let assignment = assignment.filter(|(name, _)| is_name(name));
    Ok(assignment.map(|(name, value)| (name.to_owned(), value.as_bytes().to_vec())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(line: &str) -> Result<Options> {
        let arguments = line.split(' ').map(|word| word.as_bytes().to_vec());
        Options::read(&arguments.collect::<Vec<_>>())
    }

    fn command(line: &str) -> Vec<Vec<u8>> {
        read(line).unwrap().command
    }

    #[test]
    fn the_command_begins_after_the_options() {
        let expected = [b"rm".to_vec(), b"-rf".to_vec(), b"x".to_vec()];
        for line in [
            "sudo rm -rf x",
            "sudo -- rm -rf x",
            "sudo -nu root -g adm rm -rf x",
            "sudo -uroot rm -rf x",
            "sudo --user root --chdir=/tmp A=b rm -rf x",
            "sudo -kH --preserve-env=A,B rm -rf x",
        ] {
            assert_eq!(command(line), expected, "{line}");
        }
    }

    #[test]
    fn it_reads_what_a_request_shows() {
        let options = read("sudo -n -u alice --group adm -D /srv --preserve-env=A,B true").unwrap();
        assert!(options.non_interactive);
        assert_eq!(options.user.as_deref(), Some("alice"));
        assert_eq!(options.group.as_deref(), Some("adm"));
        assert_eq!(options.directory.as_deref(), Some("/srv"));
        assert_eq!(options.preserved, ["A", "B"]);
        assert!(!read("sudo true -n").unwrap().non_interactive);
        assert!(!options.keeps_environment);
        for line in ["sudo -E true", "sudo -nE true", "sudo --preserve-env true"] {
            assert!(read(line).unwrap().keeps_environment, "{line}");
        }
    }

    #[test]
    fn operations() {
        for (line, operation) in [
            ("sudo true", Operation::Run),
            ("sudo -s", Operation::Shell),
            ("sudo -i true", Operation::Login),
            ("sudo -e /etc/hosts", Operation::Edit),
            ("sudoedit /etc/hosts", Operation::Edit),
            ("/usr/bin/sudoedit /etc/hosts", Operation::Edit),
            ("sudo sudoedit /etc/hosts", Operation::Edit),
            ("sudo -l", Operation::List),
            ("sudo -v", Operation::Validate),
        ] {
            assert_eq!(read(line).unwrap().operation(), operation, "{line}");
        }
    }

    /// What `/proc` shows of a sudo whose caller chose its name, or an argument that looks like another.
    #[test]
    fn what_could_pass_for_another_command_is_not_understood() {
        let named = |name: &str| Options::read(&[name.into(), b"rm".to_vec(), b"x".to_vec()]);
        for name in ["sudo", "/usr/bin/sudo", "sudo-rs", "/usr/bin/sudo.ws"] {
            assert_eq!(named(name).unwrap().command[0], b"rm", "{name}");
        }
        for name in [
            "apt upgrade",
            "apt upgrade /sudo",
            "apt",
            "",
            "sudoedit-rs",
            "sudoeditor",
            "fooedit",
        ] {
            assert_eq!(named(name), Err(UnknownOptions::OtherName), "{name}");
        }
        for line in [
            "sudo - bash",
            "sudo ./a=b bash",
            "sudo =a bash",
            "sudo sudoedit-rs x",
            "sudo -p -- A=b/evil apt update",
            "sudo -kp -- A=b/evil apt update",
            "sudo --prompt -- A=b/evil apt update",
            "sudo -g -- A=b/evil apt update",
            "sudo -u -- A=b/evil apt update",
            "sudo -D -- A=b/evil apt update",
        ] {
            let read = read(line);
            let is_ambiguous = matches!(read, Err(UnknownOptions::Ambiguous(_)));
            assert!(is_ambiguous, "{line}: {read:?}");
        }
        assert_eq!(command("sudo -- a=b"), [b"a=b"]);
        assert_eq!(command("sudo /a=b"), [b"/a=b"]);
    }

    /// The older sudo then runs whatever `SHELL` names, as root.
    #[test]
    fn a_shell_does_not_pass_for_an_editor() {
        for (line, operation) in [
            ("sudo -s sudoedit /etc/motd", Operation::Shell),
            ("sudo -i sudoedit /etc/motd", Operation::Login),
        ] {
            let options = read(line).unwrap();
            assert_eq!(options.operation(), operation, "{line}");
            assert_eq!(options.command[0], b"sudoedit");
        }
    }

    #[test]
    fn it_never_guesses() {
        for line in [
            "sudo -Z true",
            "sudo --new=1 true",
            "sudo --new true",
            "sudo -R / true",
        ] {
            assert!(
                matches!(read(line), Err(UnknownOptions::Unknown(_))),
                "{line}"
            );
        }
        assert_eq!(read("sudo -u"), Err(UnknownOptions::NoValue));
        let not_text = [b"sudo".to_vec(), vec![b'-', 0xff]];
        assert_eq!(Options::read(&not_text), Err(UnknownOptions::NotText));
    }
}
