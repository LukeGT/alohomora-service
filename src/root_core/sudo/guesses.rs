//! What sudo could run when its options are not understood. The phone then shows only the arguments. But what
//! they name may not change all the same while a request waits (6.6), **whatever the options mean**.
//!
//! Every option has at most one argument as its value. So an argument is the command, or comes after it, if it is
//! no option, no variable, and does not follow an option that may have a value. Every argument up to there may be
//! the command.

use super::runs::LOADED;

/// Nobody needs as many, and each of them is looked at with each of the others.
const MOST: usize = 32;
/// The options that have no value for any sudo that knows them.
const FLAGS: &[u8] = b"ABbEeHiKklNnPSsVv";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Guesses<'a> {
    /// The arguments with which the command can begin.
    pub starts: Vec<usize>,
    /// There may be no command, and so a shell that reads its input.
    pub may_be_shell: bool,
    /// The values that could be a directory for the command.
    pub directories: Vec<&'a [u8]>,
    /// The values that could be the user that the command runs as.
    pub users: Vec<&'a [u8]>,
    /// It may start in that user's home directory.
    pub may_log_in: bool,
    /// Variables for the command that name a file.
    pub variables: Vec<(&'a str, &'a [u8])>,
}

impl<'a> Guesses<'a> {
    /// `arguments` are without sudo's own name. `None` if there are too many ways to read them.
    pub fn of(arguments: &'a [Vec<u8>]) -> Option<Self> {
        let mut guesses = Self {
            may_be_shell: true,
            ..Self::default()
        };
        let mut may_be_value = false;
        for (at, argument) in arguments.iter().enumerate() {
            guesses.starts.push(at);
            let is_option = argument.starts_with(b"-");
            if !is_option && !argument.contains(&b'=') && !may_be_value {
                guesses.may_be_shell = false;
                break;
            }
            let is_flag = |byte: &u8| FLAGS.contains(byte);
            may_be_value = is_option && argument != b"--" && !argument[1..].iter().all(is_flag);
            guesses.directories.extend(values(argument, b'D'));
            guesses.users.extend(values(argument, b'u'));
            guesses.may_log_in |= match argument.strip_prefix(b"--") {
                Some(long) => long.starts_with(b"l"),
                None => is_option && argument.contains(&b'i'),
            };
            let variable = std::str::from_utf8(argument).ok();
            let variable = variable.and_then(|text| text.split_once('='));
            let variable = variable.filter(|(name, _)| LOADED.contains(name));
            let variable = variable.map(|(name, value)| (name, value.as_bytes()));
            guesses.variables.extend(variable);
            let values = guesses.directories.len().max(guesses.users.len());
            if guesses.starts.len() > MOST || values > 2 * MOST {
                return None;
            }
        }
        Some(guesses)
    }
}

/// What could be the value of the option with this letter: the whole argument, or what comes behind the letter or
/// an equals sign.
fn values(argument: &[u8], letter: u8) -> impl Iterator<Item = &[u8]> {
    let is_short = argument.starts_with(b"-") && !argument.starts_with(b"--");
    let letters = argument.iter().enumerate();
    let letters = letters.filter(move |(_, &byte)| is_short && byte == letter);
    let behind_letters = letters.map(|(at, _)| &argument[at + 1..]);
    let equals = argument.iter().position(|&byte| byte == b'=');
    let behind_equals = equals.map(|at| &argument[at + 1..]);
    [argument]
        .into_iter()
        .chain(behind_equals)
        .chain(behind_letters)
        .filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<Vec<u8>> {
        line.split(' ')
            .map(|word| word.as_bytes().to_vec())
            .collect()
    }

    #[test]
    fn the_command_is_among_the_first_arguments() {
        for (line, starts, may_be_shell) in [
            ("sh a b", 1, false),
            ("-P sh a b", 2, false),
            ("-P -- sh a b", 3, false),
            ("-p -- A=b sh a b", 4, false),
            ("-PZ sh a b", 3, false),
            ("--new sh a b", 3, false),
            ("-P A=b sh a b", 3, false),
            ("-P -u root sh a b", 4, false),
            ("-P", 1, true),
            ("-P sh", 2, false),
            ("-p sh", 2, true),
            ("- sh -c a", 2, false),
        ] {
            let words = words(line);
            let guesses = Guesses::of(&words).unwrap();
            assert_eq!(guesses.starts.len(), starts, "{line}");
            assert_eq!(guesses.may_be_shell, may_be_shell, "{line}");
        }
    }

    #[test]
    fn directories_users_and_variables_are_found_in_every_form() {
        for line in ["-PD dir a", "-PD/dir a", "--chd=dir a", "--chd dir a"] {
            let words = words(line);
            let guesses = Guesses::of(&words).unwrap();
            assert!(
                guesses
                    .directories
                    .iter()
                    .any(|name| name.ends_with(b"dir")),
                "{line}"
            );
        }
        for line in ["-Piu alice a", "-i -Pualice a", "--log --us=alice a"] {
            let words = words(line);
            let guesses = Guesses::of(&words).unwrap();
            assert!(guesses.users.contains(&&b"alice"[..]), "{line}");
            assert!(guesses.may_log_in, "{line}");
        }
        let words = words("-P BASH_ENV=file A=b a");
        let guesses = Guesses::of(&words).unwrap();
        assert_eq!(guesses.variables, [("BASH_ENV", &b"file"[..])]);
    }

    #[test]
    fn too_many_ways_are_none() {
        assert!(Guesses::of(&words(&"-n ".repeat(40))).is_none());
        assert!(Guesses::of(&words(&format!("-{} a", "D".repeat(100)))).is_none());
        // Files are not the matter.
        assert!(Guesses::of(&words(&format!("-P rm {}", "a ".repeat(1000)))).is_some());
    }
}
