//! With which rules a user goes around the phone, and what else could. This only looks.
//!
//! **Finding nothing proves nothing.** It does not see the rules of other users, a password of root's
//! that somebody knows, or a service that runs what the user can change.

use std::{io, path::Path, process::Command};

/// One rule, as `sudo -l` shows it: `(ALL : ALL) NOPASSWD: ALL`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Rule {
    /// With the brackets.
    target: String,
    tags: String,
    commands: String,
}

impl Rule {
    fn read(line: &str) -> Option<Self> {
        let (target, rest) = line.strip_prefix('(')?.split_once(')')?;
        let is_tag = |word: &&str| word.len() > 1 && word.ends_with(':');
        let words: Vec<_> = rest.split_whitespace().collect();
        let tags = words.iter().take_while(|word| is_tag(word)).count();
        Some(Self {
            target: format!("({target})"),
            tags: words[..tags].join(" "),
            commands: words[tags..].join(" "),
        })
    }

    fn is_for_all(&self) -> bool {
        self.commands == "ALL"
    }

    fn is_free(&self) -> bool {
        // Among several commands, a tag can come later.
        format!("{} {}", self.tags, self.commands)
            .split_whitespace()
            .any(|word| word == "NOPASSWD:")
    }

    /// The same rule, but asking.
    fn asking(&self) -> String {
        let tags = self.tags.replace("NOPASSWD:", "PASSWD:");
        format!("{} {tags} {}", self.target, self.commands)
    }
}

/// How a user can run sudo without being asked.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Free {
    /// Whether there are any rules for this user.
    pub may_use_sudo: bool,
    /// What to write behind `<user> ALL=` in a last rule, which then counts instead of these. Each
    /// allows exactly what the user may already do.
    pub asking_instead: Vec<String>,
    /// Rules for some commands only, which somebody probably wants to be free.
    pub some_commands: Vec<String>,
    /// `Defaults !authenticate`
    pub never_asks: bool,
}

/// What sudo itself makes of all its files and groups.
pub fn free(sudo: &Path, user: &str) -> io::Result<Free> {
    let output = Command::new(sudo)
        .args(["-n", "-l", "-U", user])
        .env_clear()
        .env("LC_ALL", "C")
        .output()?;
    // It also ends with an error for a user without any rule.
    Ok(read(&String::from_utf8_lossy(&output.stdout)))
}

fn read(listed: &str) -> Free {
    let lines = listed.lines().map(str::trim);
    let rules: Vec<_> = lines.clone().filter_map(Rule::read).collect();
    // The last rule that fits is the one that counts.
    let counts = |at: &usize| {
        let later = rules[at + 1..].iter();
        let same = |later: &Rule| later.target == rules[*at].target;
        !later
            .filter(|later| later.is_for_all() && !later.is_free())
            .any(same)
    };
    let free = (0..rules.len()).filter(|at| rules[*at].is_free());
    let free: Vec<_> = free.filter(counts).map(|at| &rules[at]).collect();
    let (all, some): (Vec<_>, Vec<_>) = free.into_iter().partition(|rule| rule.is_for_all());
    let show = |rule: &Rule| format!("{} {} {}", rule.target, rule.tags, rule.commands);
    Free {
        may_use_sudo: !rules.is_empty(),
        asking_instead: all.into_iter().map(Rule::asking).collect(),
        some_commands: some.into_iter().map(show).collect(),
        never_asks: lines
            .filter(|line| !line.starts_with('('))
            .any(|line| line.contains("!authenticate")),
    }
}

/// Whoever is in one of these can become root without sudo.
const AS_GOOD_AS_ROOT: [&str; 4] = ["docker", "disk", "incus-admin", "lxd"];

pub fn groups_as_good_as_root(user: &str) -> io::Result<Vec<String>> {
    let output = Command::new("id").args(["-nG", "--", user]).output()?;
    let groups = String::from_utf8_lossy(&output.stdout).into_owned();
    let groups = groups.split_whitespace();
    let found = groups.filter(|group| AS_GOOD_AS_ROOT.contains(group));
    Ok(found.map(ToOwned::to_owned).collect())
}

/// Whether the user can log in with a password. `shadow` is the text of that file.
pub fn has_linux_password(shadow: &str, user: &str) -> bool {
    let mut lines = shadow.lines().map(|line| line.split(':'));
    let password =
        lines.find_map(|mut fields| (fields.next() == Some(user)).then(|| fields.next()));
    password
        .flatten()
        .is_some_and(|password| !password.starts_with(['!', '*']))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str =
        "Matching Defaults entries for alice on host:\n    env_reset, mail_badpass\n\n\
                        User alice may run the following commands on host:\n";

    #[test]
    fn rules_that_ask_for_nothing_are_found() {
        let asks = read(&format!(
            "{HEAD}    (ALL : ALL) ALL\n    (root) PASSWD: /bin/ls\n"
        ));
        let may_use_sudo = true;
        let none = || Free {
            may_use_sudo,
            ..Free::default()
        };
        assert_eq!(asks, none());
        assert_eq!(
            read("User bob is not allowed to run sudo on host.\n"),
            Free::default()
        );

        let cloud = format!("{HEAD}    (ALL : ALL) ALL\n    (ALL) NOPASSWD: ALL\n");
        let asking_instead = vec!["(ALL) PASSWD: ALL".to_owned()];
        assert_eq!(
            read(&cloud),
            Free {
                asking_instead,
                ..none()
            }
        );
        // What this command adds at the end.
        assert_eq!(read(&format!("{cloud}    (ALL) PASSWD: ALL\n")), none());
        assert_eq!(read(&format!("{cloud}    (ALL) ALL\n")), none());
        // That is for another target, or for less.
        assert_ne!(read(&format!("{cloud}    (bob) PASSWD: ALL\n")), none());
        assert_ne!(read(&format!("{cloud}    (ALL) PASSWD: /bin/ls\n")), none());

        for some in [
            "(root) NOPASSWD: /usr/bin/apt",
            "(ALL) NOPASSWD: ALL, !/usr/bin/su",
            "(root) SETENV: /bin/a, NOPASSWD: /bin/b",
        ] {
            let found = read(&format!("{HEAD}    {some}\n"));
            assert_eq!(
                (found.some_commands, found.asking_instead),
                (vec![some.to_owned()], vec![])
            );
        }
        let kept = read(&format!("{HEAD}    (root) SETENV: NOPASSWD: ALL\n"));
        assert_eq!(kept.asking_instead, ["(root) SETENV: PASSWD: ALL"]);
        let never = format!("{HEAD}    (ALL) ALL\n").replace("env_reset", "!authenticate");
        assert!(read(&never).never_asks);
    }

    #[test]
    fn an_account_without_a_password_is_recognised() {
        let shadow =
            "root:*:1::::::\nubuntu:!:1::::::\nalice:$y$j9T$x:1::::::\nnew:!$y$x:1::::::\n";
        let has = |user| has_linux_password(shadow, user);
        assert!(has("alice"));
        assert!(!has("root") && !has("ubuntu") && !has("new") && !has("nobody") && !has("ali"));
    }
}
