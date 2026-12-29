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
//! **Everything else is not found**: code in the arguments (`bash -c`, `python -c`) and what it names,
//! modules (`python -m`), a `Makefile`, a configuration file that names a command, files that a script
//! loads by itself, and directories that programs are looked for in (`PATH`, `PYTHONPATH`).

use std::{
    ffi::OsStr,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use super::files::{resolve, Budget, Root, Running, User};

/// A command that starts a script that starts another, and so on.
const DEEPEST: usize = 8;

/// Options that matter for finding the script. A short one is a letter.
struct Interpreter {
    names: &'static [&'static str],
    /// What follows is code, so there is no script.
    code: &'static [&'static str],
    /// The value is a file that it loads.
    loads: &'static [&'static str],
    /// The value is something else.
    takes_value: &'static [&'static str],
    /// The first argument is code and not a script.
    begins_with_code: bool,
}

const INTERPRETERS: &[Interpreter] = &[
    Interpreter {
        names: &["ash", "bash", "dash", "fish", "ksh", "mksh", "sh", "zsh"],
        code: &["c"],
        loads: &["rcfile", "init-file"],
        takes_value: &["o", "O"],
        begins_with_code: false,
    },
    Interpreter {
        names: &["python"],
        code: &["c", "m"],
        loads: &[],
        takes_value: &["W", "X", "check-hash-based-pycs"],
        begins_with_code: false,
    },
    Interpreter {
        names: &["perl"],
        code: &["e", "E"],
        loads: &[],
        takes_value: &["I", "M", "m", "F", "i"],
        begins_with_code: false,
    },
    Interpreter {
        names: &["ruby"],
        code: &["e"],
        loads: &["r", "require"],
        takes_value: &["I", "C", "E", "encoding"],
        begins_with_code: false,
    },
    Interpreter {
        names: &["node", "nodejs"],
        code: &["e", "p", "eval", "print"],
        loads: &[
            "r",
            "require",
            "import",
            "loader",
            "experimental-loader",
            "env-file",
        ],
        takes_value: &["C", "conditions"],
        begins_with_code: false,
    },
    Interpreter {
        names: &["php"],
        code: &["r", "run"],
        loads: &["f", "file", "c", "php-ini"],
        takes_value: &["d", "z", "define"],
        begins_with_code: false,
    },
    Interpreter {
        names: &["lua"],
        code: &[],
        loads: &["l"],
        takes_value: &["e"],
        begins_with_code: false,
    },
    Interpreter {
        names: &["awk", "gawk", "mawk", "nawk", "sed"],
        code: &[],
        loads: &["f", "file"],
        takes_value: &["v", "F", "e", "expression", "assign", "field-separator"],
        begins_with_code: true,
    },
];

/// Programs that run the command behind their own options.
struct Wrapper {
    names: &'static [&'static str],
    takes_value: &'static [&'static str],
    /// Arguments of its own before the command.
    own: usize,
}

const WRAPPERS: &[Wrapper] = &[
    Wrapper {
        names: &["env"],
        takes_value: &["u", "unset", "C", "chdir", "S", "split-string"],
        own: 0,
    },
    Wrapper {
        names: &["timeout"],
        takes_value: &["k", "kill-after", "s", "signal"],
        own: 1,
    },
    Wrapper {
        names: &["nice"],
        takes_value: &["n", "adjustment"],
        own: 0,
    },
    Wrapper {
        names: &["ionice"],
        takes_value: &["c", "class", "n", "classdata"],
        own: 0,
    },
    Wrapper {
        names: &["stdbuf"],
        takes_value: &["i", "input", "o", "output", "e", "error"],
        own: 0,
    },
    Wrapper {
        names: &["time"],
        takes_value: &["f", "format", "o", "output"],
        own: 0,
    },
    Wrapper {
        names: &["nohup", "setsid"],
        takes_value: &[],
        own: 0,
    },
];

/// Variables whose value names files that programs load as code.
const LOADED: &[&str] = &["BASH_ENV", "ENV", "PYTHONSTARTUP", "LD_PRELOAD", "LD_AUDIT"];

/// What the search has found so far.
pub struct Runs<'a> {
    pub root: &'a Root,
    pub user: &'a User,
    /// Where relative names start.
    pub working: PathBuf,
    /// Where commands are looked for, if that is known.
    pub path: Option<&'a str>,
    pub budget: Budget,
    pub files: Vec<Running>,
    /// An interpreter takes its script from standard input.
    pub reads_input: bool,
}

/// An option, if an argument is one, and what is in the same argument behind it.
enum Argument<'a> {
    Long(&'a str, Option<&'a str>),
    Short(&'a str),
    Plain,
}

impl<'a> Argument<'a> {
    fn of(argument: &'a [u8]) -> Self {
        // Options are text.
        let Ok(text) = std::str::from_utf8(argument) else {
            return Self::Plain;
        };
        if let Some(long) = text.strip_prefix("--") {
            return match long.split_once('=') {
                Some((name, value)) => Self::Long(name, Some(value)),
                None => Self::Long(long, None),
            };
        }
        match text.strip_prefix(['-', '+']) {
            Some(letters) if !letters.is_empty() => Self::Short(letters),
            _ => Self::Plain,
        }
    }
}

impl Runs<'_> {
    /// A command as somebody types it.
    pub fn command(&mut self, command: &[Vec<u8>], depth: usize) {
        let Some((name, arguments)) = command.split_first() else {
            return;
        };
        let program = resolve(self.root, name, &self.working, self.path, self.user);
        let program = program.as_ref().map(|program| program.path.as_path());
        self.program(name, program, arguments, depth);
    }

    /// The same, with the file that this is. If it could not be found, its name still says what it does.
    pub fn program(
        &mut self,
        name: &[u8],
        program: Option<&Path>,
        arguments: &[Vec<u8>],
        depth: usize,
    ) {
        let first_line = program.and_then(|program| self.file(program)).flatten();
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

    /// Adds a file, if there is one. The words of its first line, if that says what runs it.
    fn file(&mut self, path: &Path) -> Option<Option<Vec<Vec<u8>>>> {
        let path = self.working.join(path);
        let running = self.root.find_running(&path, self.user, &mut self.budget)?;
        let line = running.start.strip_prefix(b"#!").and_then(|rest| {
            let line = rest.split(|&byte| byte == b'\n').next()?.trim_ascii();
            // The kernel splits it once.
            let mut words = line.splitn(2, |byte| byte.is_ascii_whitespace());
            let program = words.next().filter(|program| !program.is_empty())?;
            let rest = words.next().map(<[u8]>::trim_ascii);
            Some(
                [Some(program), rest]
                    .into_iter()
                    .flatten()
                    .map(<[u8]>::to_vec)
                    .collect(),
            )
        });
        self.files.push(running);
        Some(line)
    }

    fn named(&mut self, name: &[u8]) {
        let _ = self.file(Path::new(OsStr::from_bytes(name)));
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
        while let Some(argument) = rest.next() {
            let (option, value) = match Argument::of(argument) {
                Argument::Long("", None) => continue,
                Argument::Long(name, value) => (name, value),
                Argument::Short(letters) => {
                    // The first letter that takes a value has the rest of them for it.
                    let at = letters.char_indices().find(|(at, letter)| {
                        wrapper
                            .takes_value
                            .contains(&&letters[*at..at + letter.len_utf8()])
                    });
                    let Some((at, letter)) = at else {
                        continue;
                    };
                    let (option, value) = letters[at..].split_at(letter.len_utf8());
                    (option, Some(value).filter(|value| !value.is_empty()))
                }
                Argument::Plain => {
                    let assignment = std::str::from_utf8(argument).ok();
                    let assignment = assignment.and_then(|text| text.split_once('='));
                    match assignment.filter(|_| wrapper.names == ["env"]) {
                        Some((name, value)) => self.variable(name, value.as_bytes()),
                        None if own > 0 => own -= 1,
                        None => {
                            let command: Vec<_> =
                                [argument].into_iter().chain(rest).cloned().collect();
                            return self.command(&command, depth + 1);
                        }
                    }
                    continue;
                }
            };
            if !wrapper.takes_value.contains(&option) {
                continue;
            }
            let value = match value {
                Some(value) => value.as_bytes().to_vec(),
                None => rest.next().cloned().unwrap_or_default(),
            };
            match option {
                "S" | "split-string" => {
                    let words = value.split(u8::is_ascii_whitespace);
                    let words = words.filter(|word| !word.is_empty()).map(<[u8]>::to_vec);
                    let all: Vec<_> = words.chain(rest.cloned()).collect();
                    return self.wrapped(wrapper, &all, depth);
                }
                "C" | "chdir" => self.working.push(OsStr::from_bytes(&value)),
                _ => {}
            }
        }
    }

    fn interpreted(&mut self, kind: &Interpreter, arguments: &[Vec<u8>]) {
        let mut rest = arguments.iter();
        while let Some(argument) = rest.next() {
            match Argument::of(argument) {
                Argument::Long("", None) => {
                    if let Some(script) = rest.next().filter(|_| !kind.begins_with_code) {
                        return self.named(script);
                    }
                    break;
                }
                Argument::Long(name, _) if kind.code.contains(&name) => return,
                Argument::Long(name, value) => {
                    let takes_value =
                        kind.loads.contains(&name) || kind.takes_value.contains(&name);
                    let value = match value {
                        None if takes_value => rest.next().map(Vec::as_slice),
                        value => value.map(str::as_bytes),
                    };
                    if let Some(value) = value.filter(|_| kind.loads.contains(&name)) {
                        self.named(value);
                    }
                }
                Argument::Short(letters) => {
                    for (at, letter) in letters.char_indices() {
                        let (_, value) = letters.split_at(at + letter.len_utf8());
                        let letter = &letters[at..at + letter.len_utf8()];
                        if kind.code.contains(&letter) {
                            return;
                        }
                        let is_loaded = kind.loads.contains(&letter);
                        if is_loaded || kind.takes_value.contains(&letter) {
                            let value = match value {
                                "" => rest.next().map(Vec::as_slice),
                                value => Some(value.as_bytes()),
                            };
                            if let Some(value) = value.filter(|_| is_loaded) {
                                self.named(value);
                            }
                            break;
                        }
                    }
                    // `sh -s` has arguments for the script at its input.
                    if kind.names.contains(&"sh") && letters.contains('s') {
                        break;
                    }
                }
                Argument::Plain if argument == b"-" => break,
                Argument::Plain if kind.begins_with_code => return,
                Argument::Plain => return self.named(argument),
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
        let user = User {
            uid: rustix::process::geteuid().as_raw(),
            groups: vec![],
        };
        let mut runs = Runs {
            root: &root,
            user: &user,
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
            ("perl -ne print data", &[]),
            ("sed -i s/x/y/ data", &[]),
            ("sed -f a data", &["a"]),
            ("env X=1 -u Y ./a data", &["a"]),
            ("env -u Y BASH_ENV=b bash a", &["b", "a"]),
            ("env LD_PRELOAD=a:b true", &["a", "b"]),
            ("timeout -k 5 10 bash a data", &["a"]),
            ("nice -n5 nohup ./a", &["a"]),
            ("./script data", &["script", "python3", "script"]),
            ("./by-env data", &["by-env", "by-env"]),
            // Not found, as the specification says.
            ("bash -c ./a", &[]),
            ("bash -lc ./a", &[]),
            ("make -f a", &[]),
        ] {
            assert_eq!(
                runs(line),
                (expected.iter().map(|&name| name.into()).collect(), false),
                "{line}"
            );
        }
    }

    #[test]
    fn a_script_at_the_input_is_found() {
        for (line, expected) in [
            ("bash", true),
            ("bash -x", true),
            ("sh -s a", true),
            ("env bash -", true),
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
        let user = User {
            uid: rustix::process::geteuid().as_raw(),
            groups: vec![],
        };
        let mut runs = Runs {
            root: &root,
            user: &user,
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
