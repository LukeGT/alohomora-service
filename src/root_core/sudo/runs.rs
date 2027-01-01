//! Which files decide what a command does, as far as its arguments tell (6.6). If one of them changes
//! while a request waits, the approval does not count. **Any other file may change**: a log that grows,
//! or data that is being copied. The phone only warns about those.
//!
//! These are found:
//!
//! - the program, and what the first line of a script names (`#!`);
//! - the script that a shell or another interpreter is given, and files that its options load;
//! - the file at its standard input, if it reads its script from there;
//! - the command behind `env`, `timeout` and the like;
//! - files that some variables name, such as `BASH_ENV`.
//!
//! **Where an option is not known, or programs differ in how they read one, every file among the
//! arguments counts**, because any of them could be the script.
//!
//! **Everything else is not found**: code in the arguments (`bash -c`, `python -c`) and what it names,
//! modules (`python -m`), a `Makefile`, a configuration file that names a command, files that a script
//! loads by itself, and directories that programs are looked for in (`PATH`, `PYTHONPATH`).

use std::{
    ffi::OsStr,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use super::files::{resolve, Budget, Found, Root, Running};

/// A command that starts a script that starts another, and so on.
const DEEPEST: usize = 8;

/// What a program does with its options. An option that is in none of the lists is not known.
///
/// In `flags`, `attached` and `next`, each letter is an option.
struct Options {
    /// What an option can begin with.
    signs: &'static [char],
    /// They have no value.
    flags: &'static str,
    long_flags: &'static [&'static str],
    /// The value is the rest of the same argument, which can be empty.
    attached: &'static str,
    /// The value is always the next argument.
    next: &'static str,
    /// The value is the rest of the same argument, or if there is none the next.
    values: &'static [&'static str],
    /// As `values`, and the value is a file that it loads.
    loads: &'static [&'static str],
    /// What follows is code, so there is no script.
    code: &'static [&'static str],
}

const NONE: Options = Options {
    signs: &['-'],
    flags: "",
    long_flags: &[],
    attached: "",
    next: "",
    values: &[],
    loads: &[],
    code: &[],
};

struct Interpreter {
    names: &'static [&'static str],
    options: Options,
    /// The first argument is code and not a script.
    begins_with_code: bool,
}

const INTERPRETERS: &[Interpreter] = &[
    Interpreter {
        names: &["bash", "dash", "sh"],
        options: Options {
            signs: &['-', '+'],
            flags: "abefhiklmnprstuvxBCEHPT",
            long_flags: &[
                "login",
                "noediting",
                "noprofile",
                "norc",
                "posix",
                "restricted",
                "verbose",
            ],
            next: "oO",
            loads: &["rcfile", "init-file"],
            code: &["c"],
            ..NONE
        },
        begins_with_code: false,
    },
    Interpreter {
        names: &["ash", "fish", "ksh", "mksh", "zsh"],
        options: Options {
            signs: &['-', '+'],
            code: &["c"],
            ..NONE
        },
        begins_with_code: false,
    },
    Interpreter {
        names: &["python"],
        options: Options {
            flags: "bBdEiIOPqsSuvx",
            values: &["W", "X", "check-hash-based-pycs"],
            code: &["c", "m"],
            ..NONE
        },
        begins_with_code: false,
    },
    Interpreter {
        names: &["perl"],
        options: Options {
            flags: "0123456789acflnpsStTuUwWX",
            attached: "FimM",
            values: &["I"],
            code: &["e", "E"],
            ..NONE
        },
        begins_with_code: false,
    },
    Interpreter {
        names: &["ruby"],
        options: Options {
            flags: "acdlnpsSvwy",
            long_flags: &["verbose"],
            attached: "FiKTW",
            values: &["C", "E", "I", "X"],
            loads: &["r"],
            code: &["e"],
            ..NONE
        },
        begins_with_code: false,
    },
    Interpreter {
        names: &["node", "nodejs"],
        options: Options {
            flags: "ci",
            values: &["C"],
            loads: &["r", "require", "import", "loader", "experimental-loader"],
            code: &["e", "p", "eval", "print"],
            ..NONE
        },
        begins_with_code: false,
    },
    Interpreter {
        names: &["php"],
        options: Options {
            flags: "aCeHlnqsw",
            values: &["d", "z"],
            loads: &["f", "c"],
            code: &["r"],
            ..NONE
        },
        begins_with_code: false,
    },
    Interpreter {
        names: &["lua"],
        options: Options {
            flags: "EivW",
            values: &["e"],
            loads: &["l"],
            ..NONE
        },
        begins_with_code: false,
    },
    Interpreter {
        names: &["awk", "gawk", "mawk", "nawk"],
        options: Options {
            values: &["v", "F", "assign", "field-separator"],
            loads: &["f", "file"],
            ..NONE
        },
        begins_with_code: true,
    },
    Interpreter {
        names: &["sed"],
        options: Options {
            flags: "nErsuz",
            long_flags: &[
                "debug",
                "follow-symlinks",
                "in-place",
                "null-data",
                "posix",
                "quiet",
                "regexp-extended",
                "sandbox",
                "separate",
                "silent",
                "unbuffered",
            ],
            attached: "i",
            values: &["e", "l", "expression", "line-length"],
            loads: &["f", "file"],
            ..NONE
        },
        begins_with_code: true,
    },
];

/// Programs that run the command behind their own options.
struct Wrapper {
    names: &'static [&'static str],
    options: Options,
    /// Arguments of its own before the command.
    own: usize,
}

const WRAPPERS: &[Wrapper] = &[
    Wrapper {
        names: &["env"],
        options: Options {
            flags: "0iv",
            long_flags: &["debug", "ignore-environment", "null"],
            values: &["u", "unset", "C", "chdir", "S", "split-string"],
            ..NONE
        },
        own: 0,
    },
    Wrapper {
        names: &["timeout"],
        options: Options {
            flags: "fpv",
            long_flags: &["foreground", "preserve-status", "verbose"],
            values: &["k", "kill-after", "s", "signal"],
            ..NONE
        },
        own: 1,
    },
    Wrapper {
        names: &["nice"],
        options: Options {
            flags: "0123456789",
            values: &["n", "adjustment"],
            ..NONE
        },
        own: 0,
    },
    Wrapper {
        names: &["ionice"],
        options: Options {
            flags: "t",
            long_flags: &["ignore"],
            values: &["c", "class", "n", "classdata"],
            ..NONE
        },
        own: 0,
    },
    Wrapper {
        names: &["stdbuf"],
        options: Options {
            values: &["i", "input", "o", "output", "e", "error"],
            ..NONE
        },
        own: 0,
    },
    Wrapper {
        names: &["time"],
        options: Options {
            flags: "apqv",
            long_flags: &["append", "portability", "quiet", "verbose"],
            values: &["f", "format", "o", "output"],
            ..NONE
        },
        own: 0,
    },
    Wrapper {
        names: &["nohup", "setsid"],
        options: Options {
            flags: "cfw",
            long_flags: &["ctty", "fork", "wait"],
            ..NONE
        },
        own: 0,
    },
];

/// Names of standard input. What they lead to depends on who asks.
const INPUT: &[&[u8]] = &[b"-", b"/dev/stdin", b"/dev/fd/0", b"/proc/self/fd/0"];

/// Variables whose value names files that programs load as code.
pub const LOADED: &[&str] = &[
    "BASH_ENV",
    "ENV",
    "PYTHONSTARTUP",
    "LD_PRELOAD",
    "LD_AUDIT",
    "APT_CONFIG",
];

/// What the search has found so far.
pub struct Runs<'a> {
    pub root: &'a Root,
    /// Where relative names start.
    pub working: PathBuf,
    /// Where commands are looked for, if that is known.
    pub path: Option<&'a str>,
    pub budget: Budget,
    pub files: Vec<Running>,
    /// An interpreter takes its script from standard input.
    pub reads_input: bool,
}

/// One argument, as a program reads it.
enum Read<'a> {
    /// These options with their values, of which one argument can have several.
    Options(Vec<(&'a str, Option<Vec<u8>>)>),
    /// `--`, after which there are no options.
    End,
    Plain,
    NotKnown,
}

impl Options {
    /// Takes the next argument too, if that is the value of an option.
    fn read<'a>(&self, argument: &'a [u8], rest: &mut std::slice::Iter<Vec<u8>>) -> Read<'a> {
        // Options are text.
        let Ok(text) = std::str::from_utf8(argument) else {
            return Read::Plain;
        };
        if text == "--" {
            return Read::End;
        }
        if let Some(long) = text.strip_prefix("--") {
            return self.long(long, rest);
        }
        match text.strip_prefix(self.signs) {
            Some(letters) if !letters.is_empty() => self.short(letters, rest),
            _ => Read::Plain,
        }
    }

    fn has_value(&self, option: &str) -> bool {
        [self.values, self.loads].concat().contains(&option)
    }

    fn long<'a>(&self, option: &'a str, rest: &mut std::slice::Iter<Vec<u8>>) -> Read<'a> {
        let (name, value) = match option.split_once('=') {
            Some((name, value)) => (name, Some(value.as_bytes().to_vec())),
            None => (option, None),
        };
        if self.long_flags.contains(&name) || self.code.contains(&name) {
            Read::Options(vec![(name, None)])
        } else if self.has_value(name) {
            Read::Options(vec![(name, value.or_else(|| rest.next().cloned()))])
        } else {
            Read::NotKnown
        }
    }

    fn short<'a>(&self, letters: &'a str, rest: &mut std::slice::Iter<Vec<u8>>) -> Read<'a> {
        let mut found = Vec::new();
        for (at, letter) in letters.char_indices() {
            let (option, after) = letters[at..].split_at(letter.len_utf8());
            if self.code.contains(&option) {
                found.push((option, None));
                break;
            } else if self.flags.contains(option) {
                found.push((option, None));
            } else if self.next.contains(option) {
                found.push((option, rest.next().cloned()));
            } else if self.attached.contains(option) {
                break;
            } else if self.has_value(option) {
                let value = match after {
                    "" => rest.next().cloned(),
                    after => Some(after.as_bytes().to_vec()),
                };
                found.push((option, value));
                break;
            } else {
                return Read::NotKnown;
            }
        }
        Read::Options(found)
    }
}

impl Runs<'_> {
    /// A command as somebody types it.
    pub fn command(&mut self, command: &[Vec<u8>], depth: usize) {
        let Some((name, arguments)) = command.split_first() else {
            return;
        };
        if !self.budget.allows(8 * arguments.len()) {
            return;
        }
        let program = resolve(self.root, name, &self.working, self.path);
        if program.path.is_none() && name.contains(&b'/') {
            // It may be there when it is needed.
            self.named(name);
        } else if !program.is_certain && !name.contains(&b'/') {
            // In the directories that are searched, there may be another by then.
            self.files.push(Running {
                file: Found {
                    path: OsStr::from_bytes(name).into(),
                    is_certain: false,
                },
                version: None,
                start: Vec::new(),
            });
        }
        self.program(name, program.path.as_deref(), arguments, depth);
    }

    /// The same, with the file that this is. If it could not be found, its name still says what it does.
    pub fn program(
        &mut self,
        name: &[u8],
        program: Option<&Path>,
        arguments: &[Vec<u8>],
        depth: usize,
    ) {
        let first_line = program.and_then(|program| self.file(program));
        if depth >= DEEPEST {
            return;
        }
        if let Some((mut interpreter, program)) = first_line.zip(program) {
            interpreter.push(program.as_os_str().as_bytes().to_vec());
            return self.command(&interpreter, depth + 1);
        }
        let is_named = |names: &[&str]| {
            let file = program.and_then(Path::file_name).map(OsStr::as_bytes);
            let name = name.rsplit(|&byte| byte == b'/').next();
            [name, file].into_iter().flatten().any(|name| {
                // `python3.14` is `python`, and a login shell is `-bash`.
                let name = String::from_utf8_lossy(name);
                let name = name.trim_start_matches('-');
                let name = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
                names.contains(&name)
            })
        };
        if let Some(wrapper) = WRAPPERS.iter().find(|wrapper| is_named(wrapper.names)) {
            self.wrapped(wrapper, arguments, depth);
        } else if let Some(kind) = INTERPRETERS.iter().find(|kind| is_named(kind.names)) {
            self.interpreted(kind, arguments);
        }
    }

    /// Adds a file, also if it is not there. The words of its first line, if that says what runs it.
    fn file(&mut self, path: &Path) -> Option<Vec<Vec<u8>>> {
        let path = self.working.join(path);
        if !self.budget.allows(path.as_os_str().len()) {
            return None;
        }
        let running = self.root.find_running(&path, &mut self.budget);
        let line = running.start.strip_prefix(b"#!").and_then(|rest| {
            let line = rest.split(|&byte| byte == b'\n').next()?.trim_ascii();
            // The kernel splits it once.
            let mut words = line.splitn(2, |byte| byte.is_ascii_whitespace());
            let program = words.next().filter(|program| !program.is_empty())?;
            let rest = words.next().map(<[u8]>::trim_ascii);
            let words = [Some(program), rest].into_iter().flatten();
            Some(words.map(<[u8]>::to_vec).collect())
        });
        self.files.push(running);
        line
    }

    /// Any of these could be what runs.
    fn all(&mut self, arguments: &[Vec<u8>]) {
        self.reads_input = true;
        for argument in arguments {
            if !self.budget.allows(0) {
                return;
            }
            // Behind an option, it may be the option's value.
            let value = argument.iter().position(|&byte| byte == b'=');
            let value = value.map(|at| &argument[at + 1..]);
            for name in [Some(&argument[..]), value].into_iter().flatten() {
                let path = self.working.join(OsStr::from_bytes(name));
                if !name.starts_with(b"-") || self.root.find(&path).is_some() {
                    self.named(name);
                }
            }
        }
    }

    fn named(&mut self, name: &[u8]) {
        if INPUT.contains(&name) {
            self.reads_input = true;
        } else {
            self.file(Path::new(OsStr::from_bytes(name)));
        }
    }

    pub fn variable(&mut self, name: &str, value: &[u8]) {
        if LOADED.contains(&name) {
            // Two of them can be lists.
            let files = match name.starts_with("LD_") {
                true => value.split(|byte| b": ".contains(byte)).collect(),
                false => vec![value],
            };
            files
                .into_iter()
                .filter(|file| !file.is_empty())
                .for_each(|file| self.named(file));
        }
    }

    fn wrapped(&mut self, wrapper: &Wrapper, arguments: &[Vec<u8>], depth: usize) {
        let mut rest = arguments.iter();
        let mut own = wrapper.own;
        let start = self.working.clone();
        // After `--` or an argument that is no option, there are no more.
        let mut has_options = true;
        while let Some(argument) = rest.next() {
            if !has_options && argument.starts_with(b"-") {
                // Some versions take it for an option, and others for the command.
                return self.all(arguments);
            }
            if argument == b"-" && wrapper.names == ["env"] {
                // As `-i`.
                has_options = false;
                continue;
            }
            let options = match wrapper.options.read(argument, &mut rest) {
                Read::Options(options) => options,
                Read::End => {
                    has_options = false;
                    continue;
                }
                Read::NotKnown => return self.all(arguments),
                Read::Plain => {
                    has_options = false;
                    let assignment = std::str::from_utf8(argument).ok();
                    let assignment = assignment.and_then(|text| text.split_once('='));
                    match assignment.filter(|_| wrapper.names == ["env"]) {
                        Some((name, value)) => self.variable(name, value.as_bytes()),
                        None if own > 0 => own -= 1,
                        None => {
                            let command = [argument].into_iter().chain(rest).cloned();
                            return self.command(&command.collect::<Vec<_>>(), depth + 1);
                        }
                    }
                    continue;
                }
            };
            for (option, value) in options {
                let value = value.unwrap_or_default();
                match option {
                    "S" | "split-string" => {
                        // Its quotes and variables are not worked out.
                        if value.iter().any(|byte| b"'\"\\$#".contains(byte)) {
                            let is_between =
                                |byte: &u8| byte.is_ascii_whitespace() || b"'\"\\".contains(byte);
                            let words = value.split(is_between).filter(|word| !word.is_empty());
                            self.all(&words.map(<[u8]>::to_vec).collect::<Vec<_>>());
                            return self.all(arguments);
                        }
                        let words = value.split(u8::is_ascii_whitespace);
                        let words = words.filter(|word| !word.is_empty()).map(<[u8]>::to_vec);
                        let all: Vec<_> = words.chain(rest.cloned()).collect();
                        // It can name itself again, as often as there is room.
                        return match depth {
                            DEEPEST => self.all(&all),
                            _ => self.wrapped(wrapper, &all, depth + 1),
                        };
                    }
                    "C" | "chdir" => {
                        // Only the last one counts.
                        self.working = start.join(OsStr::from_bytes(&value));
                    }
                    _ => {}
                }
            }
        }
    }

    fn interpreted(&mut self, kind: &Interpreter, arguments: &[Vec<u8>]) {
        let mut rest = arguments.iter();
        while let Some(argument) = rest.next() {
            match kind.options.read(argument, &mut rest) {
                Read::NotKnown => return self.all(arguments),
                Read::Options(options) => {
                    let is_code = |(option, _): &(&str, _)| kind.options.code.contains(option);
                    let has_code = options.iter().any(is_code);
                    // `sh -s` has arguments for the script at its input.
                    let is_input = kind.names.contains(&"sh")
                        && !has_code
                        && options.iter().any(|(option, _)| *option == "s");
                    for (option, value) in options {
                        if let Some(value) = value.filter(|_| kind.options.loads.contains(&option))
                        {
                            self.named(&value);
                        }
                    }
                    if has_code {
                        return;
                    }
                    if is_input {
                        break;
                    }
                }
                Read::End => match rest.next().filter(|_| !kind.begins_with_code) {
                    Some(script) => return self.named(script),
                    None => break,
                },
                // Most shells take it as `--`, and other programs as their input.
                Read::Plain if argument == b"-" && kind.options.signs.contains(&'+') => {
                    return self.all(arguments)
                }
                Read::Plain if kind.begins_with_code => return,
                Read::Plain => return self.named(argument),
            }
        }
        self.reads_input |= !kind.begins_with_code;
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt};

    use super::*;
    use crate::test_support::TempDir;

    /// The files in the directory that `line` runs, in the order in which they are found, and whether
    /// it runs its input. Each name is also the name of a file.
    fn runs(line: &str) -> (Vec<String>, bool) {
        let directory = TempDir::new();
        let place = directory.path().canonicalize().unwrap();
        let write = |name: &str, text: &str| {
            fs::write(place.join(name), text).unwrap();
            let mode = fs::Permissions::from_mode(0o755);
            fs::set_permissions(place.join(name), mode).unwrap();
        };
        for name in ["a", "b", "data", "python3"] {
            write(name, "");
        }
        write("script", &format!("#!{}/python3 -u\n", place.display()));
        write("by-env", "#!/usr/bin/env -S bash -x\n");
        let root = Root::of(std::process::id()).unwrap();
        let mut runs = Runs {
            root: &root,
            working: place.clone(),
            path: Some("/usr/bin:/bin"),
            budget: Budget::new(),
            files: Vec::new(),
            reads_input: false,
        };
        let words: Vec<_> = line
            .split(' ')
            .map(|word| word.as_bytes().to_vec())
            .collect();
        runs.command(&words, 0);
        let files = runs.files.iter();
        let own = files.filter_map(|running| running.file.path.strip_prefix(&place).ok());
        let own = own.map(|path| path.to_str().unwrap().to_owned());
        (own.collect(), runs.reads_input)
    }

    #[test]
    fn only_what_runs_is_found() {
        for (line, expected) in [
            ("./a b data", &["a"][..]),
            ("rm a b", &[]),
            ("tail -f data", &[]),
            ("cp a b", &[]),
            ("bash a data", &["a"]),
            ("sh -ex a data", &["a"]),
            ("bash -o pipefail a data", &["a"]),
            ("bash --rcfile b -- a data", &["b", "a"]),
            ("bash --init-file=b a", &["b", "a"]),
            ("perl -w -I data a b", &["a"]),
            // `-i` takes nothing from the next argument, and `-o` nothing from its own.
            ("perl -i a data", &["a"]),
            ("perl -pi.bak -e s/x/y/ data", &[]),
            ("perl -0777 -Mstrict a data", &["a"]),
            ("bash -oe pipefail a data", &["a"]),
            ("sh /dev/stdin a", &[]),
            ("perl -ne print data", &[]),
            ("sed -i s/x/y/ data", &[]),
            ("sed -f a data", &["a"]),
            ("env -u Y X=1 ./a data", &["a"]),
            ("env -u Y BASH_ENV=b bash a", &["b", "a"]),
            ("env LD_PRELOAD=a:b true", &["a", "b"]),
            ("env - ./a data", &["a"]),
            ("env -u Y - X=1 bash a data", &["a"]),
            ("env -S - ./a data", &["a"]),
            ("env -- X=1 ./a data", &["a"]),
            ("env -C /usr -C . ./a data", &["a"]),
            ("timeout -k 5 10 bash a data", &["a"]),
            ("timeout -- 5 ./a data", &["a"]),
            ("nice -n5 nohup ./a", &["a"]),
            ("./script data", &["script", "python3", "script"]),
            ("./by-env data", &["by-env", "by-env"]),
            // Only shells have options with a plus.
            ("python3 +x a", &["+x"]),
            // Not found, as the specification says.
            ("bash -c ./a", &[]),
            ("bash -lc ./a", &[]),
            ("make -f a", &[]),
        ] {
            let is_input = line.contains("stdin");
            assert_eq!(
                runs(line),
                (expected.iter().map(|&name| name.into()).collect(), is_input),
                "{line}"
            );
        }
    }

    /// Only the first of these is known not to be the script.
    #[test]
    fn with_an_option_that_is_not_known_everything_counts() {
        for line in [
            "bash --new a data",
            "bash -xZ a data",
            "zsh -f a data",
            "python3 --new=a data",
            "node --inspect a data",
            "perl -0x41ne a data",
            "env --new a data",
            "env -S 'a' data",
            "env - - a data",
            "env X=1 - a data",
            "env X=1 -u a data",
            "env - -u a data",
            "env -- - a data",
            "timeout -Z 5 a data",
            "timeout 5 -k a data",
            "nice -- -n a data",
            "bash - a data",
            "sh -x - a data",
            "zsh - a data",
            "zsh +x a data",
        ] {
            let (files, reads_input) = runs(line);
            for name in ["a", "data"] {
                assert!(files.iter().any(|file| file == name), "{line}: {files:?}");
            }
            assert!(reads_input, "{line}");
        }
    }

    #[test]
    fn what_is_not_there_counts_too() {
        for line in [
            "./gone data",
            "bash gone data",
            "env -C . ./gone",
            "env - ./gone",
            "nice perl -w gone",
        ] {
            assert_eq!(runs(line).0, ["gone"], "{line}");
        }
    }

    #[test]
    fn a_script_at_the_input_is_found() {
        for (line, expected) in [
            ("bash", true),
            ("bash -x", true),
            ("sh -s a", true),
            ("env bash -", true),
            ("bash /dev/stdin", true),
            ("bash a", false),
            ("bash -c true", false),
            ("cat", false),
            ("sed s/x/y/", false),
        ] {
            assert_eq!(runs(line).1, expected, "{line}");
        }
    }

    #[test]
    fn a_script_that_runs_itself_ends() {
        let directory = TempDir::new();
        let place = directory.path().canonicalize().unwrap().join("loop");
        fs::write(&place, format!("#!{}\n", place.display())).unwrap();
        let root = Root::of(std::process::id()).unwrap();
        let mut runs = Runs {
            root: &root,
            working: "/".into(),
            path: None,
            budget: Budget::new(),
            files: Vec::new(),
            reads_input: false,
        };
        runs.program(b"loop", Some(&place), &[], 0);
        assert_eq!(runs.files.len(), DEEPEST + 1);
    }
}
