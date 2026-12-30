//! The two settings of the sudoers file that a request shows. sudo itself does not tell them.
//!
//! **A grace period counts unless it is certain that sudo ignores it.** Among the lines for everybody the last
//! one counts. The two kinds of sudo do not agree on when a line for some users, hosts, targets or commands comes
//! before another, so each of those counts, wherever it is.

use std::{
    borrow::Cow,
    fmt, fs,
    path::{Path, PathBuf},
};

/// Where sudo-rs looks, in this order. Only the first that is there counts. The older sudo knows only the last.
const FILES: [&str; 2] = ["/etc/sudoers-rs", "/etc/sudoers"];
/// Where the older sudo finds out whether rules also come from a server.
const SOURCES: &str = "/etc/nsswitch.conf";
/// What sudo uses if nothing is set: 15 minutes.
const DEFAULT_GRACE: u32 = 15 * 60;
/// How deep files may include others, as in sudo.
const DEEPEST: usize = 128;
const GRACE: &str = "timestamp_timeout";
const PATH: &str = "secure_path";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecurePath {
    /// sudo looks for commands in the requester's own `PATH`.
    Unset,
    Set(String),
    /// It depends on the user, host or command, or could not be read.
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sudoers {
    pub secure_path: SecurePath,
    /// The longest that may count, whomever it is for.
    pub grace_seconds: u32,
}

impl Sudoers {
    pub fn read() -> Self {
        let found = FILES.iter().find(|file| Path::new(file).exists());
        let lines = found.and_then(|file| whole(Path::new(file), None, 0).ok());
        lines.map_or(Self::UNKNOWN, |lines| Self::of(&lines))
    }

    const UNKNOWN: Self = Self {
        secure_path: SecurePath::Unknown,
        grace_seconds: DEFAULT_GRACE,
    };

    fn of(lines: &[Line]) -> Self {
        let graces = graces_in(lines);
        Self {
            secure_path: secure_path_in(lines),
            grace_seconds: graces.iter().map(|grace| grace.seconds).max().unwrap_or(0),
        }
    }
}

/// A file, and a line in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    file: PathBuf,
    line: usize,
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}, line {}", self.file.display(), self.line)
    }
}

/// A time for which sudo asks nobody again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grace {
    /// The largest number is for ever.
    pub seconds: u32,
    /// Where it is set, and whether that line sets nothing else. `None` if it is set nowhere.
    pub set_in: Option<(Place, bool)>,
}

/// Why nobody can tell.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unclear {
    #[error("{} cannot be read", .0.display())]
    Unreadable(PathBuf),
    /// Not every sudo takes the next line for a part of it.
    #[error("{0} is a comment that ends with a backslash")]
    LongComment(Place),
    #[error("{SOURCES}, line {0}, lets sudo take rules from a server")]
    Server(usize),
}

/// Every grace period that may count, with any kind of sudo. `file` is one that is not there yet, or has another
/// text.
pub fn graces(file: Option<(&Path, &str)>) -> Result<Vec<Grace>, Unclear> {
    if let Some(line) = fs::read_to_string(SOURCES)
        .ok()
        .and_then(|text| line_with_a_server(&text))
    {
        return Err(Unclear::Server(line));
    }
    let mut found = Vec::new();
    for main in FILES.map(Path::new) {
        if main.exists() {
            for grace in graces_in(&whole(main, file, 0)?) {
                if !found.contains(&grace) {
                    found.push(grace);
                }
            }
        }
    }
    Ok(found)
}

/// The lines with NOPASSWD that come after this file, so that they win over what it says. `names` tells whether a
/// word at the start of a rule may mean the user.
pub fn free_rules_after(file: &Path, names: impl Fn(&str) -> bool) -> Result<Vec<Place>, Unclear> {
    let mut found = Vec::new();
    for main in FILES.map(Path::new) {
        if main.exists() {
            let lines = whole(main, None, 0)?;
            let after = lines.iter().rposition(|line| line.place.file == file);
            for line in &lines[after.map_or(0, |at| at + 1)..] {
                if is_free_rule(&line.text, &names) && !found.contains(&line.place) {
                    found.push(line.place.clone());
                }
            }
        }
    }
    Ok(found)
}

fn is_free_rule(line: &str, names: impl Fn(&str) -> bool) -> bool {
    // Up to the hosts it is a list of users.
    let users = line.split('=').next().unwrap_or_default();
    let mut words = users
        .split([',', ' ', '\t'])
        .filter(|word| !word.is_empty());
    !line.starts_with('#') && line.contains("NOPASSWD") && words.any(names)
}

fn line_with_a_server(sources: &str) -> Option<usize> {
    let is_one = |line: &str| {
        let line = line.split('#').next().unwrap_or_default();
        let sources = line.trim_start().strip_prefix("sudoers:");
        sources.is_some_and(|sources| sources.split_whitespace().any(|source| source != "files"))
    };
    sources.lines().position(is_one).map(|at| at + 1)
}

fn graces_in(lines: &[Line]) -> Vec<Grace> {
    let mut for_all = Grace {
        seconds: DEFAULT_GRACE,
        set_in: None,
    };
    let mut for_some = Vec::new();
    for line in lines {
        let Some((is_for_all, settings)) = settings(&line.text) else {
            continue;
        };
        for (at, setting) in settings.iter().enumerate() {
            let Some(value) = value_of(GRACE, setting, is_for_all) else {
                continue;
            };
            // Before it there may be a list of those whom it is for.
            let is_one = |other: &String| !is_for_all && !other.contains(char::is_whitespace);
            let is_alone = at + 1 == settings.len() && settings[..at].iter().all(is_one);
            let grace = Grace {
                seconds: value.map_or(0, seconds),
                set_in: Some((line.place.clone(), is_alone)),
            };
            match is_for_all {
                true => for_all = grace,
                false => for_some.push(grace),
            }
        }
    }
    for_some.insert(0, for_all);
    for_some.retain(|grace| grace.seconds > 0);
    for_some
}

/// They are minutes, with decimals. A negative number never ends.
fn seconds(value: &str) -> u32 {
    let minutes: f64 = unquoted(value).parse().unwrap_or(-1.0);
    match minutes < 0.0 || minutes.is_nan() {
        true => u32::MAX,
        // A number that is too large becomes the largest.
        false => (minutes * 60.0).ceil() as u32,
    }
}

fn secure_path_in(lines: &[Line]) -> SecurePath {
    let mut path = SecurePath::Unset;
    for line in lines {
        let Some((is_for_all, settings)) = settings(&line.text) else {
            continue;
        };
        for setting in &settings {
            match value_of(PATH, setting, is_for_all) {
                None => {}
                Some(_) if !is_for_all => return SecurePath::Unknown,
                Some(Some(value)) => path = SecurePath::Set(unquoted(value)),
                Some(None) => path = SecurePath::Unset,
            }
        }
    }
    path
}

/// What a setting gives this name: `Some(None)` if it turns it off, and `None` if it is another setting. **If it
/// is not for everybody, whom it is for stands before the first one**, in lists that may have blanks. So the name
/// may then be anywhere.
fn value_of<'a>(name: &str, setting: &'a str, is_for_all: bool) -> Option<Option<&'a str>> {
    let at = setting.find(name)?;
    let (before, after) = (&setting[..at], setting[at + name.len()..].trim_start());
    let before = before.trim_end();
    if is_for_all && !before.trim_start_matches(['!', ' ', '\t']).is_empty() {
        return None;
    }
    let value = after.trim_start_matches(['+', '-']).strip_prefix('=');
    if is_for_all && value.is_none() && !after.is_empty() {
        return None;
    }
    let is_off = before.ends_with('!') && value.is_none();
    Some((!is_off).then(|| value.unwrap_or_default()))
}

/// With those that follow it after a backslash.
struct Line {
    place: Place,
    text: String,
}

/// A file with those that it includes in their places. `other` has another text than on the disk.
fn whole(path: &Path, other: Option<(&Path, &str)>, depth: usize) -> Result<Vec<Line>, Unclear> {
    let unreadable = || Unclear::Unreadable(path.to_owned());
    if depth > DEEPEST {
        return Err(unreadable());
    }
    let text = match other.filter(|(file, _)| *file == path) {
        Some((_, text)) => Cow::Borrowed(text.as_bytes()),
        None => Cow::Owned(fs::read(path).map_err(|_| unreadable())?),
    };
    let directory = path.parent().ok_or_else(unreadable)?;
    let mut whole_file = Vec::new();
    let text = String::from_utf8_lossy(&text);
    let mut lines = text.lines().zip(1..);
    while let Some((line, number)) = lines.next() {
        let place = Place {
            file: path.to_owned(),
            line: number,
        };
        let mut line = line.trim_start().to_owned();
        let words = line.strip_prefix(['@', '#']);
        let included = words.and_then(|words| words.split_once(char::is_whitespace));
        match included {
            Some(("include", file)) => {
                let file = directory.join(unquoted(file));
                whole_file.extend(whole(&file, other, depth + 1)?);
                continue;
            }
            Some(("includedir", included)) => {
                for file in files_in(&directory.join(unquoted(included)), other)? {
                    whole_file.extend(whole(&file, other, depth + 1)?);
                }
                continue;
            }
            _ => {}
        }
        if line.starts_with('#') && line.ends_with('\\') {
            return Err(Unclear::LongComment(place));
        }
        while line.ends_with('\\') {
            line.pop();
            let Some((next, _)) = lines.next() else {
                break;
            };
            line += next;
        }
        whole_file.push(Line { place, text: line });
    }
    Ok(whole_file)
}

fn files_in(directory: &Path, other: Option<(&Path, &str)>) -> Result<Vec<PathBuf>, Unclear> {
    let unreadable = |_| Unclear::Unreadable(directory.to_owned());
    let entries = fs::read_dir(directory).map_err(unreadable)?;
    let mut files = Vec::new();
    for entry in entries {
        files.push(entry.map_err(unreadable)?.path());
    }
    files.retain(|file| file.is_file());
    if let Some((file, _)) = other.filter(|(file, _)| file.parent() == Some(directory)) {
        files.push(file.to_owned());
    }
    // sudo leaves these out: backups of editors and package managers.
    files.retain(|file| {
        let name = file.file_name().unwrap_or_default().to_string_lossy();
        !name.contains('.') && !name.ends_with('~')
    });
    files.sort();
    files.dedup();
    Ok(files)
}

/// The settings of a `Defaults` line, and whether they are for everybody.
fn settings(line: &str) -> Option<(bool, Vec<String>)> {
    let rest = line.trim_start().strip_prefix("Defaults")?;
    let is_for_all = rest.starts_with(char::is_whitespace);
    // `Defaults:user`, `Defaults@host`, `Defaults>target` or `Defaults!command`.
    if !is_for_all && !rest.starts_with([':', '@', '>', '!']) {
        return None;
    }
    let mut settings = vec![String::new()];
    let (mut is_quoted, mut is_escaped) = (false, false);
    let mut letters = rest.chars().peekable();
    while let Some(c) = letters.next() {
        match c {
            _ if is_escaped => is_escaped = false,
            '\\' => is_escaped = true,
            '"' => is_quoted = !is_quoted,
            ',' if !is_quoted => {
                settings.push(String::new());
                continue;
            }
            // `#1000` is a user.
            '#' if !is_quoted => {
                let is_number = letters.peek().is_some_and(char::is_ascii_digit);
                if is_for_all || !is_number {
                    break;
                }
            }
            _ => {}
        }
        if let Some(setting) = settings.last_mut() {
            setting.push(c);
        }
    }
    let settings = settings.iter().map(|setting| setting.trim().to_owned());
    Some((is_for_all, settings.collect()))
}

fn unquoted(value: &str) -> String {
    let value = value.trim();
    let quoted = value.strip_prefix('"').and_then(|v| v.strip_suffix('"'));
    quoted.unwrap_or(value).replace('\\', "")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    fn read(text: &str) -> Sudoers {
        let lines = whole(
            Path::new("/sudoers"),
            Some((Path::new("/sudoers"), text)),
            0,
        );
        Sudoers::of(&lines.unwrap())
    }

    fn grace(text: &str) -> u32 {
        read(text).grace_seconds
    }

    fn secure_path(text: &str) -> SecurePath {
        read(text).secure_path
    }

    #[test]
    fn the_last_path_for_everybody_counts() {
        let set = |path: &str| SecurePath::Set(path.to_owned());
        assert_eq!(secure_path("root ALL=(ALL) ALL"), SecurePath::Unset);
        let ubuntu = "Defaults\tenv_reset\nDefaults\tsecure_path=\"/usr/sbin:/bin\"\n";
        assert_eq!(secure_path(ubuntu), set("/usr/sbin:/bin"));
        let two = "Defaults secure_path=/a\nDefaults env_reset, secure_path = /b\\:/c, use_pty";
        assert_eq!(secure_path(two), set("/b:/c"));
        assert_eq!(secure_path("Defaults secure_path=\\\n/a"), set("/a"));
        assert_eq!(
            secure_path("Defaults secure_path=/a\nDefaults !secure_path"),
            SecurePath::Unset
        );
        assert_eq!(
            secure_path("Defaults secure_path=/a\nDefaults:alice secure_path=/b"),
            SecurePath::Unknown
        );
        assert_eq!(secure_path("# Defaults secure_path=/a"), SecurePath::Unset);
    }

    #[test]
    fn the_longest_grace_period_is_shown() {
        assert_eq!(grace(""), 900);
        assert_eq!(grace("Defaults timestamp_timeout=0"), 0);
        assert_eq!(grace("Defaults !timestamp_timeout"), 0);
        assert_eq!(grace("Defaults timestamp_timeout=2.5"), 150);
        assert_eq!(grace("Defaults timestamp_timeout=-1"), u32::MAX);
        let two = "Defaults timestamp_timeout=0\nDefaults:alice timestamp_timeout=1";
        assert_eq!(grace(two), 60);
        // It comes later, or is not for everybody.
        assert_eq!(
            grace("Defaults timestamp_timeout=5\nDefaults timestamp_timeout=0"),
            0
        );
        assert_eq!(
            grace("Defaults timestamp_timeout=0\nDefaults timestamp_timeout=5"),
            300
        );
        for whom in [
            ":alice",
            ":alice, bob",
            ": alice",
            ":%admin",
            ":#1000",
            ":\"a, b\"",
            "@host",
            ">root",
            "!/bin/ls",
            "!/bin/a\\=b",
            "!LIST",
            ":!alice",
        ] {
            for setting in [
                "timestamp_timeout=5",
                "env_reset, timestamp_timeout = 5",
                "!lecture,timestamp_timeout=\"5\"",
            ] {
                let text = format!("Defaults{whom} {setting}\nDefaults timestamp_timeout=0");
                assert_eq!(grace(&text), 300, "{text}");
            }
            assert_eq!(
                grace(&format!(
                    "Defaults{whom} !timestamp_timeout\nDefaults timestamp_timeout=0"
                )),
                0
            );
        }
        // Nor does one for the path hide it.
        let hidden = "Defaults timestamp_timeout=0\nDefaults:bob secure_path=/a\nDefaults:bob timestamp_timeout=5";
        assert_eq!(grace(hidden), 300);
        assert_eq!(
            grace("Defaults timestamp_timeout=0 # not timestamp_timeout=5"),
            0
        );
    }

    #[test]
    fn it_says_where_a_grace_period_is_set() {
        let directory = TempDir::new();
        let place = |name: &str| directory.path().join(name);
        fs::create_dir(place("d")).unwrap();
        fs::write(
            place("d/x"),
            "# one\n\nDefaults:alice, bob \\\n  timestamp_timeout=5\n",
        )
        .unwrap();
        fs::write(place("d/zzz"), "Defaults env_reset, timestamp_timeout=-1\n").unwrap();
        let ours = (place("d/zz-own"), "Defaults timestamp_timeout=0\n");
        let found = |main: &str| {
            fs::write(place("sudoers"), main).unwrap();
            let lines = whole(&place("sudoers"), Some((&ours.0, ours.1)), 0)?;
            let said = graces_in(&lines).into_iter().map(|grace| {
                let place = grace
                    .set_in
                    .map(|(place, is_alone)| (place.to_string(), is_alone));
                (grace.seconds, place)
            });
            Ok(said.collect::<Vec<_>>())
        };
        let at = |name: &str, line: u32| format!("{}, line {line}", place(name).display());
        assert_eq!(
            found("Defaults timestamp_timeout=9\n@includedir d\n").unwrap(),
            [
                (u32::MAX, Some((at("d/zzz", 1), false))),
                (300, Some((at("d/x", 3), true)))
            ]
        );
        fs::remove_file(place("d/zzz")).unwrap();
        fs::remove_file(place("d/x")).unwrap();
        assert_eq!(
            found("Defaults timestamp_timeout=9\n#includedir d\n").unwrap(),
            []
        );
        assert_eq!(
            found("@includedir d\nDefaults timestamp_timeout=9\n").unwrap(),
            [(540, Some((at("sudoers", 2), true)))]
        );
        // Ours is not read.
        assert_eq!(found("root ALL=(ALL) ALL\n").unwrap(), [(900, None)]);
        // It cannot tell.
        assert!(matches!(
            found("@include gone\n"),
            Err(Unclear::Unreadable(_))
        ));
        assert!(matches!(
            found("@includedir gone\n"),
            Err(Unclear::Unreadable(_))
        ));
        let long = "@includedir d\n# one \\\nDefaults timestamp_timeout=5\n";
        assert!(matches!(found(long), Err(Unclear::LongComment(_))));
        assert_eq!(
            line_with_a_server("passwd: files sss\nsudoers: files # sss\n"),
            None
        );
        assert_eq!(
            line_with_a_server("passwd: files\nsudoers: files sss\n"),
            Some(2)
        );
    }

    #[test]
    fn a_rule_that_asks_for_nothing_is_found() {
        let is_ours = |word: &str| ["alice", "ALL", "%admin"].contains(&word);
        for free in [
            "alice ALL=(ALL) NOPASSWD: ALL",
            "bob, alice\tALL = NOPASSWD:ALL",
            "%admin ALL=NOPASSWD:ALL",
        ] {
            assert!(is_free_rule(free, is_ours), "{free}");
        }
        for other in [
            "bob x=(ALL) NOPASSWD: ALL",
            "alice ALL=(ALL) ALL",
            "# alice ALL=NOPASSWD: ALL",
        ] {
            assert!(!is_free_rule(other, is_ours), "{other}");
        }
    }

    #[test]
    fn included_files_count_where_they_are_included() {
        let directory = TempDir::new();
        let file = |name: &str, text: &str| {
            let path = directory.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, text).unwrap();
            path
        };
        let main = file("sudoers", "@includedir d\n#include other\n");
        file("d/20", "Defaults secure_path=/20");
        file("d/10", "Defaults secure_path=/10");
        file("d/30.bak", "Defaults secure_path=/30");
        file("other", "Defaults timestamp_timeout=0");
        let read = Sudoers::of(&whole(&main, None, 0).unwrap());
        let expected = Sudoers {
            secure_path: SecurePath::Set("/20".into()),
            grace_seconds: 0,
        };
        assert_eq!(read, expected);
        // One that includes itself, and one that is not there.
        assert!(whole(&file("loop", "@include loop"), None, 0).is_err());
        assert!(whole(&file("gone", "@include nothing"), None, 0).is_err());
    }
}
