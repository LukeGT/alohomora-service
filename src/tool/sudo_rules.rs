//! With which rules a user goes around the phone, and what else could. This only looks.
//!
//! **Finding nothing proves nothing.** It does not see the rules of other users, a password of root's
//! that somebody knows, or a service that runs what the user can change.

use std::{io, path::Path, process::Command};

use super::show::escape;
use crate::root_core::sudo::sudoers::{self, Grace};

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

/// Settings with which sudo would ask nobody for a while, each as whole sentences with the way out. If it cannot
/// tell, that is one too. `file` is what `on` is about to write.
pub fn grace_periods(file: Option<(&Path, &str)>) -> Vec<String> {
    match sudoers::graces(file) {
        Ok(graces) => graces.iter().map(about).collect(),
        Err(why) => vec![format!(
            "Cannot tell whether sudo is set to skip approval for a while after each command: {}. Put that \
             right first.",
            escape(why.to_string().as_bytes())
        )],
    }
}

fn about(grace: &Grace) -> String {
    let time = match grace.seconds {
        u32::MAX => "without a time limit".to_owned(),
        60 => "for 1 minute".to_owned(),
        seconds if seconds % 60 == 0 => format!("for {} minutes", seconds / 60),
        1 => "for 1 second".to_owned(),
        seconds => format!("for {seconds} seconds"),
    };
    let set = format!("sudo is set to skip approval {time} after each command");
    match &grace.set_in {
        Some((place, is_alone)) => {
            let what = match is_alone {
                true => "that line",
                false => "timestamp_timeout from that line",
            };
            format!("{set}: {}. Remove {what}.", escape(place.to_string().as_bytes()))
        }
        None => format!(
            "{set}, because it does not read /etc/sudoers.d. Put this at the end of /etc/sudoers, with sudo \
             visudo: @includedir /etc/sudoers.d"
        ),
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

/// What an account can do at sudo's password prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxPassword {
    Usable,
    /// Or what is there is the hash of none.
    None,
    Locked,
    /// sudo asks for a new one first, or refuses.
    Expired,
    /// Anybody gets in without one.
    Empty,
}

/// `shadow` is the text of that file, and `today` the days since 1970.
pub fn linux_password(shadow: &str, user: &str, today: i64) -> LinuxPassword {
    let mut lines = shadow
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>());
    let Some(fields) = lines.find(|fields| fields.first() == Some(&user)) else {
        return LinuxPassword::None;
    };
    let hash = fields.get(1).copied().unwrap_or_default();
    let is_hash = |text: &str| text.starts_with(['$', '_']) || text.len() == 13;
    let days = |at: usize| fields.get(at).and_then(|days| days.parse::<i64>().ok());
    let is_expired = match (days(2), days(4)) {
        // Whoever set it wants another.
        (Some(0), _) => true,
        (Some(changed), Some(most)) if most >= 0 => today > changed + most,
        _ => false,
    };
    match hash {
        "" => LinuxPassword::Empty,
        _ if hash
            .strip_prefix('!')
            .is_some_and(|rest| is_hash(rest.trim_start_matches('!'))) =>
        {
            LinuxPassword::Locked
        }
        _ if !is_hash(hash) => LinuxPassword::None,
        _ if is_expired => LinuxPassword::Expired,
        _ => LinuxPassword::Usable,
    }
}

/// Where the rules are that win over ours, as a part of a sentence.
pub fn free_rules_after(file: &Path, user: &str) -> String {
    let output = Command::new("id").args(["-Gn", "--", user]).output();
    let groups = output.map(|output| output.stdout).unwrap_or_default();
    let groups = String::from_utf8_lossy(&groups).into_owned();
    let names = |word: &str| match word.strip_prefix('%') {
        Some(group) => group.starts_with('#') || groups.split_whitespace().any(|own| own == group),
        // Another user. Everything else can be an alias or a number.
        None => word == user || !word.starts_with(|first: char| first.is_ascii_lowercase()),
    };
    match sudoers::free_rules_after(file, names) {
        Ok(places) if !places.is_empty() => {
            let places: Vec<_> = places.iter().map(ToString::to_string).collect();
            escape(places.join(" and ").as_bytes())
        }
        Ok(_) => "it was not found".to_owned(),
        Err(why) => escape(why.to_string().as_bytes()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str =
        "Matching Defaults entries for alice on host:\n    env_reset, mail_badpass\n\n\
                        User alice may run the following commands on host:\n";

    #[test]
    fn a_grace_period_is_said_in_plain_words() {
        let said = |seconds| {
            about(&Grace {
                seconds,
                set_in: None,
            })
        };
        assert!(
            said(60).starts_with("sudo is set to skip approval for 1 minute after each command,")
        );
        assert!(said(300).contains(" for 5 minutes after"));
        assert!(said(90).contains(" for 90 seconds after"));
        assert!(said(u32::MAX).contains(" without a time limit after"));
    }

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
        let of = |user| linux_password(shadow, user, 20_000);
        assert_eq!(of("alice"), LinuxPassword::Usable);
        for user in ["root", "ubuntu", "nobody", "ali"] {
            assert_eq!(of(user), LinuxPassword::None, "{user}");
        }
        assert_eq!(of("new"), LinuxPassword::Locked);
        let with = |fields: &str| linux_password(&format!("bob:{fields}"), "bob", 20_000);
        assert_eq!(with(":1::::::"), LinuxPassword::Empty);
        assert_eq!(with("x:1::::::"), LinuxPassword::None);
        assert_eq!(with("$y$x:0:0:99999:7:::"), LinuxPassword::Expired);
        assert_eq!(with("$y$x:19970:0:29:7:::"), LinuxPassword::Expired);
        assert_eq!(with("$y$x:19970:0:30:7:::"), LinuxPassword::Usable);
        assert_eq!(with("$y$x:1:0:-1:7:::"), LinuxPassword::Usable);
    }
}
