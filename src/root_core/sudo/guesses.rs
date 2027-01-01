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
    /// It may run in another root directory, where nothing is looked for.
    pub may_change_root: bool,
    /// Variables for the command that name a file.
    pub variables: Vec<(&'a str, &'a [u8])>,
}

impl<'a> Guesses<'a> {
    /// `arguments` are without sudo's own name. They may be cut if a list of variables may look like several of
    /// them ([`super::typed`]). `None` if there are too many ways to read them.
    pub fn of(arguments: &'a [Vec<u8>], may_be_cut: bool) -> Option<Self> {
        let mut guesses = Self {
            may_be_shell: true,
            ..Self::default()
        };
        let mut may_be_value = false;
        let mut is_in_list = false;
        for (at, argument) in arguments.iter().enumerate() {
            guesses.starts.push(at);
            let is_option = argument.starts_with(b"-");
            let may_be_piece = is_in_list && is_piece(argument);
            is_in_list = may_be_cut && (is_list(argument) || may_be_piece);
            if !is_option && !argument.contains(&b'=') && !may_be_value && !may_be_piece {
                guesses.may_be_shell = false;
                break;
            }
            let is_flag = |byte: &u8| FLAGS.contains(byte);
            let has_value = argument.starts_with(b"--") && argument.contains(&b'=');
            let is_flags = is_option && argument[1..].iter().all(is_flag);
            may_be_value = is_option && argument != b"--" && !is_flags && !has_value;
            guesses.directories.extend(values(argument, b'D'));
            guesses.users.extend(values(argument, b'u'));
            guesses.may_change_root |= may_change_root(argument);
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

/// Whether the argument after a list of variables may be a part of it, so that nobody can tell what sudo got.
pub fn may_be_cut(arguments: &[Vec<u8>]) -> bool {
    let starts =
        Guesses::of(arguments, true).map_or(arguments.len(), |guesses| guesses.starts.len());
    let pairs = arguments[..starts].iter().zip(&arguments[1.min(starts)..]);
    pairs
        .into_iter()
        .any(|(list, next)| is_list(list) && is_piece(next))
}

/// `--preserve-env=A`, or shorter, if it has a name.
pub fn is_list(argument: &[u8]) -> bool {
    let value = argument.iter().position(|&byte| byte == b'=');
    let value = value.map(|at| &argument[at + 1..]).unwrap_or_default();
    argument.starts_with(b"--preserve-e") && value.iter().any(|&byte| byte != b',')
}

/// sudo refuses a name with an equals sign. Only commas that follow another are still there.
fn is_piece(argument: &[u8]) -> bool {
    let name = argument.iter().position(|&byte| byte != b',');
    let name = &argument[name.unwrap_or(argument.len())..];
    !name.iter().any(|byte| b"=,".contains(byte))
}

fn may_change_root(argument: &[u8]) -> bool {
    const WITH_VALUE: &[u8] = b"aCcDghprTtUu";
    if let Some(long) = argument.strip_prefix(b"--") {
        return long.starts_with(b"chr");
    }
    let letters = argument.strip_prefix(b"-").unwrap_or_default().iter();
    let mut options = letters.take_while(|letter| !WITH_VALUE.contains(letter));
    options.any(|&letter| letter == b'R')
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
            let guesses = Guesses::of(&words, false).unwrap();
            assert_eq!(guesses.starts.len(), starts, "{line}");
            assert_eq!(guesses.may_be_shell, may_be_shell, "{line}");
        }
    }

    #[test]
    fn directories_users_and_variables_are_found_in_every_form() {
        for line in ["-PD dir a", "-PD/dir a", "--chd=dir a", "--chd dir a"] {
            let words = words(line);
            let guesses = Guesses::of(&words, false).unwrap();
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
            let guesses = Guesses::of(&words, false).unwrap();
            assert!(guesses.users.contains(&&b"alice"[..]), "{line}");
            assert!(guesses.may_log_in, "{line}");
        }
        let words = words("-P BASH_ENV=file A=b a");
        let guesses = Guesses::of(&words, false).unwrap();
        assert_eq!(guesses.variables, [("BASH_ENV", &b"file"[..])]);
    }

    #[test]
    fn too_many_ways_are_none() {
        assert!(Guesses::of(&words(&"-n ".repeat(40)), false).is_none());
        assert!(Guesses::of(&words(&format!("-{} a", "D".repeat(100))), false).is_none());
        // Files are not the matter.
        assert!(Guesses::of(&words(&format!("-P rm {}", "a ".repeat(1000))), false).is_some());
    }

    #[test]
    fn a_list_that_was_cut_can_go_on() {
        for (line, starts) in [
            ("--preserve-env=A sh a b", 4),
            ("--preserve-en=A B C sh a", 5),
            ("--preserve-env=A B,C sh", 2),
            ("--preserve-env= sh a", 2),
            ("-n sh --preserve-env=A b", 2),
        ] {
            let words = words(line);
            assert_eq!(
                Guesses::of(&words, true).unwrap().starts.len(),
                starts,
                "{line}"
            );
        }
        for (line, expected) in [
            ("--preserve-env=A tool", true),
            ("-n --preserve-env=A ,B", true),
            ("--preserve-env=A V=x tool", false),
            ("--preserve-env=A", false),
            ("--preserve-env= tool", false),
            ("tool --preserve-env=A B", false),
            ("", false),
        ] {
            assert_eq!(may_be_cut(&words(line)), expected, "{line}");
        }
        assert!(!may_be_cut(&[]));
    }

    #[test]
    fn another_root_directory_is_seen() {
        for (line, expected) in [
            ("-R /jail sh", true),
            ("-nR/jail sh", true),
            ("--chroot=/jail sh", true),
            ("--chr /jail sh", true),
            ("-P -pR sh", false),
            ("-P --chdir=/R sh -R", false),
        ] {
            let words = words(line);
            let guesses = Guesses::of(&words, false).unwrap();
            assert_eq!(guesses.may_change_root, expected, "{line}");
        }
    }
}
