//! The two settings of the sudoers file that a request shows. sudo itself does not tell them.

use std::{fs, path::Path};

/// Where sudo-rs looks, in this order. Only the first that is there counts.
const FILES: [&str; 2] = ["/etc/sudoers-rs", "/etc/sudoers"];
/// What sudo uses if nothing is set: 15 minutes.
const DEFAULT_GRACE: u32 = 15 * 60;
/// How deep files may include others, as in sudo.
const DEEPEST: usize = 128;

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
    /// The longest that any line allows, whomever it is for.
    pub grace_seconds: u32,
}

impl Sudoers {
    pub fn read() -> Self {
        let found = FILES.iter().find(|file| Path::new(file).exists());
        let text = found.and_then(|file| whole(Path::new(file), 0));
        text.map_or(Self::UNKNOWN, |text| Self::parse(&text))
    }

    const UNKNOWN: Self = Self {
        secure_path: SecurePath::Unknown,
        grace_seconds: DEFAULT_GRACE,
    };

    fn parse(text: &str) -> Self {
        let mut secure_path = SecurePath::Unset;
        let mut grace = None;
        for (is_for_all, setting) in text.replace("\\\n", "").lines().flat_map(settings) {
            let (name, value) = setting.split_once('=').unwrap_or((&setting, ""));
            match (name.trim_end_matches(['+', '-']).trim(), is_for_all) {
                ("secure_path", true) => secure_path = SecurePath::Set(unquoted(value)),
                ("!secure_path", true) => secure_path = SecurePath::Unset,
                ("secure_path" | "!secure_path", false) => {
                    return Self {
                        grace_seconds: grace.unwrap_or(DEFAULT_GRACE),
                        ..Self::UNKNOWN
                    }
                }
                ("timestamp_timeout", _) => {
                    // In minutes, with decimals. A negative one never ends.
                    let minutes: f64 = unquoted(value).parse().unwrap_or(-1.0);
                    let seconds = match minutes < 0.0 {
                        true => u32::MAX,
                        // A number that is too large becomes the largest.
                        false => (minutes * 60.0).ceil() as u32,
                    };
                    grace = grace.max(Some(seconds));
                }
                ("!timestamp_timeout", _) => grace = grace.max(Some(0)),
                _ => {}
            }
        }
        Self {
            secure_path,
            grace_seconds: grace.unwrap_or(DEFAULT_GRACE),
        }
    }
}

/// A file with those that it includes in their places. `None` if one cannot be read.
fn whole(path: &Path, depth: usize) -> Option<String> {
    if depth > DEEPEST {
        return None;
    }
    let mut text = String::new();
    for line in String::from_utf8_lossy(&fs::read(path).ok()?).lines() {
        let line = line.trim_start();
        let words = line.strip_prefix(['@', '#']);
        let included = words.and_then(|words| words.split_once(char::is_whitespace));
        let directory = path.parent()?;
        match included {
            Some(("include", file)) => {
                text += &whole(&directory.join(unquoted(file)), depth + 1)?;
            }
            Some(("includedir", included)) => {
                let entries = fs::read_dir(directory.join(unquoted(included))).ok()?;
                let mut files: Vec<_> = entries.flatten().map(|entry| entry.path()).collect();
                // sudo leaves these out: backups of editors and package managers.
                files.retain(|file| {
                    let name = file.file_name().unwrap_or_default().to_string_lossy();
                    file.is_file() && !name.contains('.') && !name.ends_with('~')
                });
                files.sort();
                for file in files {
                    text += &whole(&file, depth + 1)?;
                }
            }
            _ => text += line,
        }
        text.push('\n');
    }
    Some(text)
}

/// The settings of a `Defaults` line, each with whether it is for everybody.
fn settings(line: &str) -> Vec<(bool, String)> {
    let Some(rest) = line.trim_start().strip_prefix("Defaults") else {
        return Vec::new();
    };
    let is_for_all = rest.starts_with(char::is_whitespace);
    let rest = match is_for_all {
        true => rest,
        // `Defaults:user`, `Defaults@host`, `Defaults>target` or `Defaults!command`.
        false => rest
            .split_once(char::is_whitespace)
            .map_or("", |(_, rest)| rest),
    };
    let mut settings = vec![String::new()];
    let (mut is_quoted, mut is_escaped) = (false, false);
    for c in rest.chars() {
        match c {
            _ if is_escaped => is_escaped = false,
            '\\' => is_escaped = true,
            '"' => is_quoted = !is_quoted,
            ',' if !is_quoted => {
                settings.push(String::new());
                continue;
            }
            '#' if !is_quoted => break,
            _ => {}
        }
        if let Some(setting) = settings.last_mut() {
            setting.push(c);
        }
    }
    let settings = settings.into_iter();
    settings
        .map(|setting| (is_for_all, setting.trim().to_owned()))
        .collect()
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

    fn grace(text: &str) -> u32 {
        Sudoers::parse(text).grace_seconds
    }

    fn secure_path(text: &str) -> SecurePath {
        Sudoers::parse(text).secure_path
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
        let read = Sudoers::parse(&whole(&main, 0).unwrap());
        let expected = Sudoers {
            secure_path: SecurePath::Set("/20".into()),
            grace_seconds: 0,
        };
        assert_eq!(read, expected);
        // One that includes itself, and one that is not there.
        assert!(whole(&file("loop", "@include loop"), 0).is_none());
        assert!(whole(&file("gone", "@include nothing"), 0).is_none());
    }
}
