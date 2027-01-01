//! What matters of the sudoers file: two settings that a request shows, and whether others change what a command
//! means. sudo itself does not tell them.
//!
//! **A grace period counts unless it is certain that sudo ignores it.** Among the lines for everybody the last
//! one counts. The two kinds of sudo do not agree on when a line for some users, hosts, targets or commands comes
//! before another, so each of those counts, wherever it is.
//!
//! **Only what every sudo reads alike is read.** Around comments, quotes, and lines that go on in the next, they
//! differ, and one can hide a setting there from the other ([`Unclear::Odd`]). `tests/vm/sudoers.py` compares
//! this with the real ones.

use std::{
    borrow::Cow,
    fmt, fs,
    path::{Path, PathBuf},
};

use super::{
    kind::Kind,
    scope::{self, Caller, Scope},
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
const DEFAULTS: &str = "Defaults";
/// What makes sudo run another program in another directory than its arguments say: a setting, and what a rule has.
const DIRECTORY: [&str; 2] = ["runcwd", "CWD"];
const ROOT: [&str; 2] = ["runchroot", "CHROOT"];
/// Other settings that change what a command means. The last ones are about variables, and no list of names says
/// what they come to.
const OTHERS: [&str; 6] = [
    "runas_default",
    "exempt_group",
    "env_check",
    "env_delete",
    "env_file",
    "restricted_env_file",
];
const ALIASES: [&str; 5] = [
    "User_Alias",
    "Runas_Alias",
    "Host_Alias",
    "Cmnd_Alias",
    "Cmd_Alias",
];
/// With it, a plugin of the older sudo may say of any group that the user is in it.
const ANY_GROUP: &str = "always_query_group_plugin";
const KEEP: &str = "env_keep";
const RESET: &str = "env_reset";
/// From here PAM gives variables to the older sudo. They replace those that `--preserve-env=` names.
const ENVIRONMENT: &str = "/etc/environment";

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
    /// What the lines add that have anything to add, and whom each is for.
    pub meanings: Vec<(Scope, Meaning)>,
    /// Variables with the values that the older sudo may prefer to those that `--preserve-env=` names.
    pub preferred: Vec<(String, String)>,
}

/// What lines add to a command. Nothing, if it means what sudo's arguments say.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Meaning {
    /// It may mean something else.
    pub is_changed: bool,
    /// The directories that it may start in.
    pub directories: Vec<String>,
    /// It may run in another root directory.
    pub has_root: bool,
    /// The user's variables that are kept. **Not those that sudo keeps anyway.**
    pub kept: Vec<String>,
}

impl Sudoers {
    pub fn read(kind: Kind) -> Self {
        let files = match kind {
            Kind::Rs => &FILES[..],
            Kind::Other => &FILES[1..],
        };
        let found = files.iter().find(|file| Path::new(file).exists());
        let lines = found.map(|file| whole(Path::new(file), None, 0));
        let (Some(Ok(lines)), Ok(graces)) = (lines, graces(None)) else {
            return Self::unknown();
        };
        Self {
            secure_path: secure_path_in(&lines),
            grace_seconds: longest(&graces),
            meanings: meanings_in(&lines, kind),
            preferred: match kind {
                Kind::Rs => Vec::new(),
                Kind::Other => preferred(),
            },
        }
    }

    fn unknown() -> Self {
        let meaning = Meaning {
            is_changed: true,
            ..Meaning::default()
        };
        Self {
            secure_path: SecurePath::Unknown,
            grace_seconds: DEFAULT_GRACE,
            meanings: vec![(Scope::default(), meaning)],
            preferred: Vec::new(),
        }
    }

    /// Of every line that may be for this call. `program` is as in [`Scope::may_include`].
    pub fn meaning(&self, caller: &Caller, program: Option<&[u8]>) -> Meaning {
        let mut all = Meaning::default();
        for (scope, meaning) in &self.meanings {
            if scope.may_include(caller, program) {
                all.is_changed |= meaning.is_changed;
                all.has_root |= meaning.has_root;
                all.directories.extend_from_slice(&meaning.directories);
                all.kept.extend_from_slice(&meaning.kept);
            }
        }
        all
    }
}

fn longest(graces: &[Grace]) -> u32 {
    graces.iter().map(|grace| grace.seconds).max().unwrap_or(0)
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
    #[error("{0} is written in a way that not every sudo understands alike")]
    Odd(Place),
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
            for grace in graces_in(&whole(main, file, 0)?)? {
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
        // The older sudo makes no difference between small and large letters.
        let entry = line.trim_start().split_once(':');
        let sources = entry.filter(|(name, _)| name.eq_ignore_ascii_case("sudoers"));
        sources
            .is_some_and(|(_, sources)| sources.split_whitespace().any(|source| source != "files"))
    };
    sources.lines().position(is_one).map(|at| at + 1)
}

fn graces_in(lines: &[Line]) -> Result<Vec<Grace>, Unclear> {
    // The last one that every sudo knows, and those after it that maybe not every sudo does: one with a word that
    // it does not know makes sudo-rs ignore the whole line.
    let mut for_all = vec![Grace {
        seconds: DEFAULT_GRACE,
        set_in: None,
    }];
    let mut for_some = Vec::new();
    for line in lines {
        if !line.text.contains(GRACE) || line.text.starts_with('#') {
            continue;
        }
        let odd = || Unclear::Odd(line.place.clone());
        let Defaults {
            is_for_all,
            settings,
            comment,
        } = settings(&line.text).ok_or_else(odd)?;
        // sudo 1.9 takes `#1` for a user, and not for a comment.
        let is_comment = |text: &str| !text.starts_with(|c: char| c.is_ascii_digit() || c == '-');
        let has_plain_end = comment.as_deref().is_none_or(is_comment);
        if !has_plain_end && comment.is_some_and(|text| text.contains(GRACE)) {
            return Err(odd());
        }
        for (at, setting) in settings.iter().enumerate() {
            let Some(value) = value_of(GRACE, setting, is_for_all) else {
                if setting.contains(GRACE) {
                    return Err(odd());
                }
                continue;
            };
            // Before it there may be a list of those whom it is for.
            let is_one = |other: &String| !is_for_all && !other.contains(char::is_whitespace);
            let is_alone = at + 1 == settings.len() && settings[..at].iter().all(is_one);
            let grace = Grace {
                seconds: value.map_or(Some(0), seconds).ok_or_else(odd)?,
                set_in: Some((line.place.clone(), is_alone)),
            };
            if !is_for_all {
                for_some.push(grace);
            } else if settings.len() == 1 && has_plain_end && is_plain(setting) {
                for_all = vec![grace];
            } else {
                for_all.push(grace);
            }
        }
    }
    for_all.append(&mut for_some);
    for_all.retain(|grace| grace.seconds > 0);
    Ok(for_all)
}

/// Whether every sudo knows it: `!timestamp_timeout`, or a number without a sign and quotes.
fn is_plain(setting: &str) -> bool {
    if let Some(name) = setting.strip_prefix('!') {
        return name.trim_start() == GRACE;
    }
    let value = setting.strip_prefix(GRACE).map(str::trim_start);
    let value = value.and_then(|value| value.strip_prefix('='));
    value.map(str::trim_start).is_some_and(is_number)
}

/// More than anybody needs, and far from where one sudo or the other gives up: sudo-rs takes 18 characters.
const LONGEST_NUMBER: usize = 9;

/// They are minutes, with decimals. A negative number never ends. **`None` if it is not written so that every
/// sudo that knows it reads the same**: one that does not know it leaves the earlier one as it is.
fn seconds(value: &str) -> Option<u32> {
    let value = value.trim();
    let quoted = value.strip_prefix('"').and_then(|v| v.strip_suffix('"'));
    let value = quoted.unwrap_or(value);
    let (is_negative, number) = match value.strip_prefix('-') {
        Some(number) => (true, number),
        None => (false, value.strip_prefix('+').unwrap_or(value)),
    };
    if number.len() > LONGEST_NUMBER || !is_number(number) {
        return None;
    }
    let minutes: f64 = number.parse().ok()?;
    Some(match is_negative && minutes > 0.0 {
        true => u32::MAX,
        // A number that is too large becomes the largest.
        false => (minutes * 60.0).ceil() as u32,
    })
}

/// Digits, and maybe a point with more of them.
fn is_number(text: &str) -> bool {
    let mut parts = text.splitn(2, '.');
    parts.all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

fn meanings_in(lines: &[Line], kind: Kind) -> Vec<(Scope, Meaning)> {
    let lines = lines.iter().filter(|line| !is_comment(&line.text));
    let asks_a_plugin = kind == Kind::Other
        && lines
            .clone()
            .any(|line| words(ANY_GROUP, &line.text).next().is_some());
    let meanings = lines.flat_map(|line| {
        let text = line.text.as_str();
        let rest = text.strip_prefix(DEFAULTS);
        match rest {
            // `Defaults_1` is a name.
            Some(rest) if !rest.starts_with(is_of_a_word) => vec![of_settings(text, kind)],
            _ if ALIASES.contains(&text.split([' ', '\t']).next().unwrap_or_default()) => {
                Vec::new()
            }
            _ => of_a_rule(text),
        }
    });
    let is_something = |(_, meaning): &(_, Meaning)| *meaning != Meaning::default();
    let mut meanings: Vec<_> = meanings.filter(is_something).collect();
    if asks_a_plugin {
        for (scope, _) in &mut meanings {
            let users = scope.users.take();
            scope.users = users.filter(|users| !users.iter().any(|user| user.starts_with('%')));
        }
    }
    meanings
}

impl Meaning {
    /// The value `*` only allows the user to choose, which then is among the arguments.
    fn add_directory(&mut self, value: &str) {
        if value != "*" {
            self.is_changed = true;
            self.directories.push(value.to_owned());
        }
    }

    fn add_root(&mut self, value: &str) {
        if value != "*" {
            self.is_changed = true;
            self.has_root = true;
        }
    }
}

/// A line that begins with `Defaults`.
fn of_settings(line: &str, kind: Kind) -> (Scope, Meaning) {
    let mut meaning = Meaning::default();
    let rest = &line[DEFAULTS.len()..];
    let listed = match rest.chars().next() {
        Some(':') => scope::users(&rest[1..]),
        Some('!') => scope::commands(&rest[1..]),
        _ => None,
    };
    let (scope, line) = match listed {
        Some((list, rest)) => {
            let is_for_users = line[DEFAULTS.len()..].starts_with(':');
            let scope = match is_for_users {
                true => Scope {
                    users: Some(list),
                    commands: None,
                },
                false => Scope {
                    users: None,
                    commands: Some(list),
                },
            };
            (scope, Cow::Owned(format!("{DEFAULTS} {rest}")))
        }
        None => (Scope::default(), Cow::Borrowed(line)),
    };
    let Some(defaults) = settings(&line) else {
        // Nobody knows what this is.
        meaning.is_changed = true;
        meaning.has_root = line.contains(ROOT[0]);
        return (scope, meaning);
    };
    // For sudo 1.9 `#1` can be a user, and no comment.
    let goes_on = defaults
        .comment
        .filter(|comment| comment.starts_with(|c: char| c.is_ascii_digit() || c == '-'));
    if let Some(more) = goes_on {
        let names = [DIRECTORY[0], KEEP, RESET].into_iter().chain(OTHERS);
        meaning.has_root = more.contains(ROOT[0]);
        meaning.is_changed = meaning.has_root || names.into_iter().any(|name| more.contains(name));
    }
    let is_for_all = defaults.is_for_all;
    for setting in &defaults.settings {
        let value = |name| value_of(name, setting, is_for_all);
        if let Some(Some(directory)) = value(DIRECTORY[0]) {
            meaning.add_directory(&unquoted(directory));
        }
        if let Some(Some(root)) = value(ROOT[0]) {
            meaning.add_root(&unquoted(root));
        }
        meaning.is_changed |= OTHERS.iter().any(|name| value(name).is_some());
        // `Some("")` is the setting alone.
        let is_reset = value(RESET).is_none_or(|value| value == Some(""));
        meaning.is_changed |= kind == Kind::Other && !is_reset;
        if value(KEEP).is_some() {
            match kept_by(setting, is_for_all) {
                Some(names) => meaning.kept.extend(names),
                None => meaning.is_changed = true,
            }
        }
    }
    (scope, meaning)
}

/// A rule with `CWD=` or `CHROOT=`, each of which also holds for the commands after it.
fn of_a_rule(line: &str) -> Vec<(Scope, Meaning)> {
    let users = scope::users(line).map(|(users, _)| users);
    // `#1` is a user.
    let end = line.match_indices('#').find(|&(at, _)| {
        line[..at].ends_with([' ', '\t']) && !line[..at].contains('"') && is_comment(&line[at..])
    });
    let line = &line[..end.map_or(line.len(), |(at, _)| at)];
    let mut meanings = Vec::new();
    for word in [DIRECTORY[1], ROOT[1]] {
        for at in words(word, line) {
            let Some(rest) = line[at + word.len()..].trim_start().strip_prefix('=') else {
                continue;
            };
            let rest = rest.trim_start();
            let (value, rest) = match rest.strip_prefix('"') {
                Some(quoted) => quoted.split_once('"').unwrap_or((quoted, "")),
                None => rest.split_at(rest.find([' ', '\t', ',', ':']).unwrap_or(rest.len())),
            };
            let mut meaning = Meaning::default();
            match word == ROOT[1] {
                true => meaning.add_root(value),
                false => meaning.add_directory(value),
            }
            let scope = Scope {
                users: users.clone(),
                commands: scope::commands_of_a_rule(rest),
            };
            meanings.push((scope, meaning));
        }
    }
    meanings
}

fn is_of_a_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Where this is a word of its own.
fn words<'a>(word: &'a str, text: &'a str) -> impl Iterator<Item = usize> + 'a {
    let found = text.match_indices(word).map(|(at, _)| at);
    found.filter(move |&at| {
        let (before, after) = (&text[..at], &text[at + word.len()..]);
        !before.ends_with(is_of_a_word) && !after.starts_with(is_of_a_word)
    })
}

/// `#1000` at the start of a rule is a user.
fn is_comment(line: &str) -> bool {
    let rest = line.strip_prefix('#');
    rest.is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_digit() || c == '-'))
}

/// The names in `env_keep += "A B"`. `None` if it is anything but a list of plain names.
fn kept_by(setting: &str, is_for_all: bool) -> Option<Vec<String>> {
    let Some(value) = value_of(KEEP, setting, is_for_all)? else {
        // None but what the command line says.
        return Some(Vec::new());
    };
    let after = &setting[setting.find(KEEP)? + KEEP.len()..];
    if after.trim_start().starts_with('-') {
        return Some(Vec::new());
    }
    let value = unquoted(value);
    let is_plain = |name: &&str| name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    let names: Vec<_> = value.split_whitespace().collect();
    let all_plain = !names.is_empty() && names.iter().all(is_plain);
    all_plain.then(|| names.into_iter().map(str::to_owned).collect())
}

fn preferred() -> Vec<(String, String)> {
    let text = fs::read(ENVIRONMENT).unwrap_or_default();
    preferred_in(&String::from_utf8_lossy(&text))
}

fn preferred_in(text: &str) -> Vec<(String, String)> {
    let variables = text.lines().filter_map(|line| {
        let line = line.trim();
        let line = line.strip_prefix("export").map_or(line, str::trim_start);
        let (name, value) = line.split_once('=')?;
        let quoted = ['"', '\'']
            .iter()
            .find_map(|quote| value.strip_prefix(*quote)?.strip_suffix(*quote));
        Some((name.to_owned(), quoted.unwrap_or(value).to_owned()))
    });
    variables.collect()
}

fn secure_path_in(lines: &[Line]) -> SecurePath {
    let mut path = SecurePath::Unset;
    for line in lines {
        let Some(Defaults {
            is_for_all,
            settings,
            ..
        }) = settings(&line.text)
        else {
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
fn value_of<'a>(name: &'a str, setting: &'a str, is_for_all: bool) -> Option<Option<&'a str>> {
    let at = words(name, setting).next()?;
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
    // sudo-rs reads no other file at all.
    let text = std::str::from_utf8(&text).map_err(|_| unreadable())?;
    let mut whole_file = Vec::new();
    let mut lines = text.split_terminator('\n').zip(1..);
    while let Some((line, number)) = lines.next() {
        let place = Place {
            file: path.to_owned(),
            line: number,
        };
        let odd = || Unclear::Odd(place.clone());
        let line = plain(line).ok_or_else(odd)?;
        match statement(line).ok_or_else(odd)? {
            Statement::Include(file) => {
                whole_file.extend(whole(&directory.join(file), other, depth + 1)?);
                continue;
            }
            Statement::IncludeDirectory(included) => {
                for file in files_in(&directory.join(included), other)? {
                    whole_file.extend(whole(&file, other, depth + 1)?);
                }
                continue;
            }
            Statement::Other => {}
        }
        if line.starts_with('#') && line.trim_end().ends_with('\\') {
            return Err(Unclear::LongComment(place));
        }
        let mut text = line.to_owned();
        let mut splits_a_word = false;
        while text.trim_end().ends_with('\\') {
            text = text.strip_suffix('\\').ok_or_else(odd)?.to_owned();
            let next = lines.next().and_then(|(next, _)| plain(next));
            let next = next.ok_or_else(odd)?;
            let start = next.trim_start();
            // What one sudo takes for a part of this line is a line of its own for the other.
            let is_own =
                start.is_empty() || start.starts_with(['#', '@']) || start.starts_with(DEFAULTS);
            if is_own || text.contains('#') || text.ends_with('\\') {
                return Err(odd());
            }
            // They do not agree on whether the blanks around it count.
            splits_a_word |= !text.ends_with([' ', '\t', ',']) && start == next;
            splits_a_word |= text.matches('"').count() % 2 == 1;
            text += next;
        }
        if splits_a_word && text.starts_with(DEFAULTS) {
            return Err(odd());
        }
        whole_file.push(Line { place, text });
    }
    Ok(whole_file)
}

/// Without the blanks at the start. `None` if there is something in it that only looks like a blank or the end of
/// a line, or cannot be seen.
fn plain(line: &str) -> Option<&str> {
    let line = match line.strip_suffix('\r') {
        // Not every sudo goes on in the next line then.
        Some(line) if !line.trim_end().ends_with('\\') => line,
        _ => line,
    };
    let is_odd = |c: char| c != ' ' && c != '\t' && (c.is_whitespace() || c.is_control());
    (!line.contains(is_odd)).then(|| line.trim_start())
}

enum Statement {
    Include(String),
    IncludeDirectory(String),
    Other,
}

/// `None` if not every sudo understands it alike.
fn statement(line: &str) -> Option<Statement> {
    let Some(words) = line.strip_prefix(['@', '#']) else {
        return Some(Statement::Other);
    };
    let (kind, rest): (fn(String) -> Statement, _) = match words.strip_prefix("includedir") {
        Some(rest) => (Statement::IncludeDirectory, rest),
        None => match words.strip_prefix("include") {
            Some(rest) => (Statement::Include, rest),
            None => return line.starts_with('#').then_some(Statement::Other),
        },
    };
    if !rest.starts_with([' ', '\t']) {
        // `#includes` is a comment, and sudo takes `#include"file"`.
        let is_comment = line.starts_with('#') && !rest.starts_with(['"', '\\']);
        return is_comment.then_some(Statement::Other);
    }
    let file = rest.trim();
    let quoted = file
        .strip_prefix('"')
        .and_then(|file| file.strip_suffix('"'));
    let may_have_blanks = quoted.is_some();
    let file = quoted.unwrap_or(file);
    // `%h` is the name of the host.
    let is_odd = |c: char| "\"\\#%".contains(c) || (!may_have_blanks && c.is_whitespace());
    (!file.is_empty() && !file.contains(is_odd)).then(|| kind(file.to_owned()))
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

/// What a `Defaults` line sets.
struct Defaults {
    is_for_all: bool,
    settings: Vec<String>,
    /// What comes after the number sign.
    comment: Option<String>,
}

fn settings(line: &str) -> Option<Defaults> {
    let rest = line.trim_start().strip_prefix(DEFAULTS)?;
    let is_for_all = rest.starts_with([' ', '\t']);
    // `Defaults:user`, `Defaults@host`, `Defaults>target` or `Defaults!command`.
    if !is_for_all && !rest.starts_with([':', '@', '>', '!']) {
        return None;
    }
    let mut settings = vec![String::new()];
    let (mut is_quoted, mut is_escaped) = (false, false);
    let mut comment = None;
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
                    comment = Some(letters.collect());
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
    Some(Defaults {
        is_for_all,
        settings: settings.collect(),
        comment,
    })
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

    /// For `tests/vm/sudoers.py`, which compares it with the real sudo.
    #[test]
    #[ignore = "reads the files of the machine"]
    fn what_this_machine_says() {
        let certainty = graces(None).map_or("unclear", |_| "certain");
        println!(
            "GRACE {} {certainty}",
            Sudoers::read(Kind::Rs).grace_seconds
        );
    }

    fn read(text: &str) -> Sudoers {
        let lines = whole(
            Path::new("/sudoers"),
            Some((Path::new("/sudoers"), text)),
            0,
        );
        let lines = lines.unwrap();
        Sudoers {
            secure_path: secure_path_in(&lines),
            grace_seconds: longest(&graces_in(&lines).unwrap()),
            meanings: meanings_in(&lines, Kind::Other),
            preferred: Vec::new(),
        }
    }

    /// Of every line, whomever it is for.
    fn meaning(text: &str) -> Meaning {
        let mut sudoers = read(text);
        for (scope, _) in &mut sudoers.meanings {
            *scope = Scope::default();
        }
        sudoers.meaning(&Caller::new(0, vec![]), None)
    }

    /// As `alice` or whoever else, each line says whom it is for.
    #[test]
    fn a_word_counts_only_where_it_is_a_setting() {
        for text in [
            "Cmnd_Alias CHROOTS = /usr/bin/id, /usr/sbin/chroot\nbob ALL=(ALL) CHROOTS\n",
            "%CHROOT_USERS ALL=(ALL) ALL\n",
            "%CWD ALL=(ALL) ALL\n",
            "User_Alias CWD_USERS = alice\nCWD_USERS ALL=(ALL) ALL\n",
            "Cmnd_Alias A = /bin/env CHROOT\\=/a\n",
            "alice ALL=(ALL) /bin/runchroot, /etc/env_file/x # CHROOT=/a\n",
            "Defaults badpass_message=\"runchroot=/a env_file, CWD=/b\"\n",
            "Defaults:runchroot env_reset\n",
            "Defaults:my_env_file !lecture\n",
            "Defaults env_reset # runcwd=/a\n",
            "Defaults !runcwd, !runchroot\n",
        ] {
            assert_eq!(read(text).meanings, [], "{text}");
        }
        for (text, has_root) in [
            ("alice ALL=(ALL)CHROOT = /a ALL\n", true),
            ("alice ALL=NOPASSWD:CHROOT=/a ALL\n", true),
            ("alice ALL=CHROOT=\"/a # b\" ALL\n", true),
            ("Defaults_x ALL=(ALL) CHROOT=/a ALL\n", true),
            ("User_Alias_x ALL=(ALL) CHROOT=/a ALL\n", true),
            ("Defaults env_reset #1, runchroot=/a\n", true),
            ("Defaults\"runchroot\"=/a\n", true),
            ("Defaults@host runchroot=/a\n", true),
            ("Defaults:runchroot runchroot=/a\n", true),
            ("Defaults:!bob runcwd=/a\n", false),
            ("Defaults !env_check\n", false),
        ] {
            let meaning = meaning(text);
            assert_eq!(
                (meaning.is_changed, meaning.has_root),
                (true, has_root),
                "{text}"
            );
        }
    }

    #[test]
    fn each_line_says_whom_it_is_for() {
        let of = |users: &[&str], commands: &[&str]| {
            let owned = |list: &[&str]| {
                (!list.is_empty()).then(|| list.iter().map(|&item| item.to_owned()).collect())
            };
            Scope {
                users: owned(users),
                commands: owned(commands),
            }
        };
        for (text, expected) in [
            (
                "bob ALL=(ALL) CHROOT=/a /bin/id\n",
                of(&["bob"], &["/bin/id"]),
            ),
            (
                "bob, %adm ALL=(ALL) CWD=/a NOPASSWD: /bin/id -u, /bin/ls\n",
                of(&["bob", "%adm"], &["/bin/id", "/bin/ls"]),
            ),
            (
                "#1000 ALL=(ALL) /bin/ls, CWD=/a /bin/id, ALL\n",
                of(&["#1000"], &[]),
            ),
            (
                "bob, ADMINS ALL=(ALL) CWD=\"/a b\" /bin/id\n",
                of(&[], &["/bin/id"]),
            ),
            (
                "Defaults!/bin/id, /bin/ls runchroot=/a\n",
                of(&[], &["/bin/id", "/bin/ls"]),
            ),
            (
                "Defaults:bob,%adm env_keep += A\n",
                of(&["bob", "%adm"], &[]),
            ),
            ("Defaults: bob env_check += A\n", of(&["bob"], &[])),
            ("Defaults!LIST runcwd=/a\n", of(&[], &[])),
            ("Defaults>bob runcwd=/a\n", of(&[], &[])),
        ] {
            let found = read(text).meanings;
            assert_eq!(found.len(), 1, "{text}");
            assert_eq!(found[0].0, expected, "{text}");
        }
        // Then a plugin is asked about every group.
        let asks = "Defaults always_query_group_plugin\n";
        for (rule, expected) in [
            (
                "bob, %adm ALL=(ALL) CWD=/a /bin/id\n",
                of(&[], &["/bin/id"]),
            ),
            ("bob ALL=(ALL) CWD=/a /bin/id\n", of(&["bob"], &["/bin/id"])),
        ] {
            for text in [format!("{asks}{rule}"), format!("{rule}{asks}")] {
                assert_eq!(read(&text).meanings[0].0, expected, "{text}");
            }
        }
    }

    fn grace(text: &str) -> u32 {
        read(text).grace_seconds
    }

    #[test]
    fn settings_that_change_what_a_command_means() {
        for text in [
            "",
            "# Defaults runcwd=/srv\n",
            "alice ALL=(ALL) CWD=* ALL\n",
            "Defaults runcwd = \"*\", runchroot=*\n",
        ] {
            assert!(!meaning(text).is_changed, "{text}");
        }
        for (text, directories) in [
            ("Defaults runcwd=/srv\n", &["/srv"][..]),
            ("Defaults:alice env_reset, runcwd = \"/a b\"\n", &["/a b"]),
            ("alice ALL=(ALL) CWD=~ ALL, CWD=/b /bin/c\n", &["~", "/b"]),
            ("alice ALL=(ALL) CHROOT=/jail ALL\n", &[]),
            ("#1000 ALL=(ALL) CWD=/srv ALL\n", &["/srv"]),
            ("Defaults runas_default=bob\n", &[]),
            ("Defaults !env_reset\n", &[]),
            ("Defaults mail_badpass, ! env_reset\n", &[]),
            ("Defaults env_file=/etc/more\n", &[]),
            ("Defaults restricted_env_file=/etc/more\n", &[]),
            ("Defaults env_check += \"A\"\n", &[]),
            ("Defaults env_delete -= \"LD_*\"\n", &[]),
            ("Defaults env_keep += \"LC_* A\"\n", &[]),
            ("Defaults env_keep += \"A=b\"\n", &[]),
            ("Defaults:alice env_keep = *\n", &[]),
            ("Defaults exempt_group=admin\n", &[]),
        ] {
            let meaning = meaning(text);
            assert!(meaning.is_changed, "{text}");
            assert_eq!(meaning.directories, directories, "{text}");
            assert_eq!(meaning.has_root, text.contains("CHROOT"), "{text}");
        }
    }

    #[test]
    fn the_variables_that_settings_keep() {
        for (text, kept) in [
            ("Defaults env_reset\n", &[][..]),
            ("# Defaults env_keep += \"A\"\n", &[]),
            ("Defaults !env_keep\n", &[]),
            ("Defaults env_keep -= \"A\"\n", &[]),
            ("Defaults env_keep += \"A B_1\"\n", &["A", "B_1"]),
            ("Defaults env_reset, env_keep = A # B\n", &["A"]),
            ("Defaults:%sudo env_keep += \"A  B\"\n", &["A", "B"]),
            (
                "Defaults env_keep += A\nDefaults env_keep+=\"B\"\n",
                &["A", "B"],
            ),
        ] {
            let meaning = meaning(text);
            assert!(!meaning.is_changed, "{text}");
            assert_eq!(meaning.kept, kept, "{text}");
        }
        // sudo-rs always clears the environment.
        let lines = |text| whole(Path::new("/s"), Some((Path::new("/s"), text)), 0).unwrap();
        assert!(meanings_in(&lines("Defaults !env_reset\n"), Kind::Rs).is_empty());

        let text = "A=b\n# c\nexport B = c\nC=\"d e\"\nD='f'\n";
        let expected = [("A", "b"), ("B ", " c"), ("C", "d e"), ("D", "f")];
        assert_eq!(
            preferred_in(text),
            expected.map(|(name, value)| (name.into(), value.into()))
        );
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
        assert_eq!(secure_path("Defaults \\\n secure_path=/a"), set("/a"));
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

    /// sudo-rs ignores a number of more than 18 characters, for example, and then an earlier one counts.
    #[test]
    fn a_number_that_not_every_sudo_reads_alike_is_unclear() {
        for number in [
            "0000000000000000000",
            "0.0000000000000000000",
            "99999999999999999999",
            "",
            ".",
            ".5",
            "5.",
            "0e1",
            "1e3",
            "0x5",
            "0a",
            "inf",
            "nan",
            "1.2.3",
            "\\0",
            "0 other",
            "\" 0\"",
            "--0",
            "0\u{660}",
        ] {
            let text =
                format!("Defaults timestamp_timeout=5\nDefaults timestamp_timeout={number}\n");
            let lines = whole(Path::new("/s"), Some((Path::new("/s"), &text)), 0).unwrap();
            let found = graces_in(&lines);
            assert!(matches!(found, Err(Unclear::Odd(_))), "{number}: {found:?}");
        }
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
            let said = graces_in(&lines)?.into_iter().map(|grace| {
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
        assert_eq!(line_with_a_server("SUDOers: files sss\n"), Some(1));
    }

    /// Each of these hid 5 minutes from this, or 0 from a sudo. `tests/vm/sudoers.py` has more.
    #[test]
    fn what_a_sudo_could_read_otherwise_is_unclear() {
        let file = Path::new("/sudoers");
        let graces = |text: &str| graces_in(&whole(file, Some((file, text)), 0)?);
        for odd in [
            "Defaults env_reset, \\ \n timestamp_timeout=5",
            "Defaults env_reset, \\\t\n timestamp_timeout=5",
            "# one \\ \nDefaults timestamp_timeout=5",
            "Defaults env_reset # one \\\nDefaults timestamp_timeout=5",
            "root ALL=(ALL) ALL # one \\\nDefaults timestamp_timeout=5",
            "root ALL=(ALL) ALL \\\nDefaults timestamp_timeout=5",
            "root ALL=(ALL) ALL, \\\n@include x",
            "Defaults badpass_message=\"a \\\n b\", timestamp_timeout=5",
            "Defaults badpass_message=\"a, timestamp_timeout=5",
            "Defaults badpass_message=a\\, timestamp_timeout=5",
            "Defaults\\\ntimestamp_timeout=5",
            "Defaults timestamp_\\\ntimeout=0",
            "Defaults env_reset, \\\\\n timestamp_timeout=5",
            "Defaults env_reset, \\\r\n timestamp_timeout=5",
            "Defaults env_reset #1, timestamp_timeout=5",
            "Defaults timestamp_timeout=5 \\",
            "Defaults\u{a0}timestamp_timeout=0",
            "\u{feff}Defaults timestamp_timeout=0",
            "# one\rDefaults timestamp_timeout=5",
            "# one\0",
            "@include\"x\"",
            "#include\"x\"",
            "@include /etc/%h",
            "@include a\\ b",
            "@include a # one",
        ] {
            assert!(graces(odd).is_err(), "{odd}");
        }
        // Not every sudo knows such a line, so what comes before still counts.
        for maybe in [
            "timestamp_timeout=\"0\"",
            "timestamp_timeout=-0",
            "timestamp_timeout=0,",
            "!!timestamp_timeout",
            "unknown, timestamp_timeout=0",
            "timestamp_timeout=0 #1 one",
        ] {
            let text = format!("Defaults timestamp_timeout=5\nDefaults {maybe}\n");
            assert_eq!(grace(&text), 300, "{text}");
            assert_eq!(grace(&format!("{text}Defaults timestamp_timeout=0")), 0);
        }
        for fine in [
            "Cmnd_Alias A = /bin/a, \\\n\t/bin/b # one\r\n#1000 ALL = A\n#includes nothing",
            "Defaults env_reset, \\\n  !lecture # timestamp_timeout",
            "Defaults badpass_message=\"a # b\"",
            "# Defaults timestamp_timeout=5",
        ] {
            let text = format!("Defaults timestamp_timeout=0\n{fine}\n");
            assert_eq!(grace(&text), 0, "{text}");
        }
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
        let lines = whole(&main, None, 0).unwrap();
        let read = Sudoers {
            secure_path: secure_path_in(&lines),
            grace_seconds: longest(&graces_in(&lines).unwrap()),
            meanings: meanings_in(&lines, Kind::Other),
            preferred: Vec::new(),
        };
        let expected = Sudoers {
            secure_path: SecurePath::Set("/20".into()),
            grace_seconds: 0,
            meanings: Vec::new(),
            preferred: Vec::new(),
        };
        assert_eq!(read, expected);
        // One that includes itself, and one that is not there.
        assert!(whole(&file("loop", "@include loop"), None, 0).is_err());
        assert!(whole(&file("gone", "@include nothing"), None, 0).is_err());
    }
}
