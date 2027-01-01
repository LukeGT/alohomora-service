//! Whom and which commands a line of the sudoers file is for. **A line is left out only if it is certain that it is
//! for somebody or something else.** Aliases, patterns and negations are not looked into, so such a line counts.

use super::options::file_name;
use crate::root_core::accounts::{self, Account};

/// `None` if it may be for anybody, or for any command.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    pub users: Option<Vec<String>>,
    pub commands: Option<Vec<String>>,
}

/// Who calls sudo.
pub struct Caller {
    uid: u32,
    /// `None` if it cannot be looked up. Then every line counts.
    known: Option<(String, Vec<u32>)>,
}

impl Caller {
    /// `groups` are those of the process, which can have more than the ones in the system's list.
    pub fn new(uid: u32, mut groups: Vec<u32>) -> Self {
        let known = Account::with_uid(uid).and_then(|account| {
            groups.extend(account.groups()?);
            Some((account.name, groups))
        });
        Self { uid, known }
    }

    /// `user` is one that [`users`] found.
    fn may_be(&self, user: &str) -> bool {
        let Some((name, groups)) = &self.known else {
            return true;
        };
        if let Some(uid) = user.strip_prefix('#') {
            return uid.parse() == Ok(self.uid);
        }
        let Some(group) = user.strip_prefix('%') else {
            // By default the older sudo makes no difference between small and large letters.
            return user.eq_ignore_ascii_case(name);
        };
        if let Some(gid) = group.strip_prefix('#') {
            return gid.parse().is_ok_and(|gid| groups.contains(&gid));
        }
        // More than one name can have the same number.
        accounts::gid_of(group).is_some_and(|gid| groups.contains(&gid))
            || groups.iter().any(|gid| {
                let other = accounts::group_with_gid(*gid);
                other.is_some_and(|other| other.eq_ignore_ascii_case(group))
            })
    }
}

impl Scope {
    /// `program` is the name of what sudo runs, without its directory, or `None` if that is not certain. **No sudo
    /// takes a command for one that has another name**, also if a link leads to the same file.
    pub fn may_include(&self, caller: &Caller, program: Option<&[u8]>) -> bool {
        let is_for_user = match &self.users {
            Some(users) => users.iter().any(|user| caller.may_be(user)),
            None => true,
        };
        let is_for_program = match (&self.commands, program) {
            (Some(commands), Some(name)) => commands
                .iter()
                .any(|command| file_name(command.as_bytes()) == name),
            _ => true,
        };
        is_for_user && is_for_program
    }
}

/// The items at the start, if each of them is plain, and what follows after a blank.
fn list(text: &str, is_plain: fn(&str) -> bool) -> Option<(Vec<String>, &str)> {
    let mut items = Vec::new();
    let mut rest = text.trim_start();
    loop {
        let (item, after) = rest.split_at(rest.find([' ', '\t', ','])?);
        if !is_plain(item) {
            return None;
        }
        items.push(item.to_owned());
        let after = after.trim_start();
        match after.strip_prefix(',') {
            Some(next) => rest = next.trim_start(),
            None => return (!after.is_empty()).then_some((items, after)),
        }
    }
}

/// Names of users, `%` and a group, or numbers behind `#`. What has no small letter may be an alias.
pub fn users(text: &str) -> Option<(Vec<String>, &str)> {
    list(text, |item| {
        let name = item.strip_prefix('%').unwrap_or(item);
        if let Some(number) = name.strip_prefix('#') {
            return number.parse::<u32>().is_ok();
        }
        let is_plain = |c: char| c.is_ascii_alphanumeric() || "_-.".contains(c);
        name.chars().all(is_plain) && name.contains(|c: char| c.is_ascii_lowercase())
    })
}

pub fn commands(text: &str) -> Option<(Vec<String>, &str)> {
    list(text, is_plain_path)
}

fn is_plain_path(item: &str) -> bool {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "/_-.+".contains(c);
    item.starts_with('/') && !item.ends_with('/') && item.chars().all(is_plain)
}

/// The commands at the end of a rule, each maybe with tags before it and arguments behind it.
pub fn commands_of_a_rule(text: &str) -> Option<Vec<String>> {
    let commands = text.split(',').map(|item| {
        let mut item = item.trim();
        while let Some((tag, rest)) = item.split_once(':') {
            let tag = tag.trim_end();
            if tag.is_empty() || !tag.bytes().all(|c| c.is_ascii_uppercase() || c == b'_') {
                return None;
            }
            item = rest.trim_start();
        }
        let (path, arguments) = item.split_once([' ', '\t']).unwrap_or((item, ""));
        let is_plain = is_plain_path(path) && !arguments.contains(|c| "\\\"=()#!".contains(c));
        is_plain.then(|| path.to_owned())
    });
    commands.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_lists_are_certain() {
        for (text, items, rest) in [
            ("alice ALL=(ALL) ALL", &["alice"][..], "ALL=(ALL) ALL"),
            (
                " alice ,\tbob.x, %adm,#1000 x y",
                &["alice", "bob.x", "%adm", "#1000"],
                "x y",
            ),
        ] {
            let found = users(text).unwrap();
            assert_eq!(
                (&found.0[..], found.1),
                (
                    &items
                        .iter()
                        .map(|&item| item.to_owned())
                        .collect::<Vec<_>>()[..],
                    rest
                )
            );
        }
        for odd in [
            "ALL x",
            "ADMINS x",
            "!bob x",
            "alice, !bob x",
            "+net x",
            "\"a\" x",
            "a\\ b x",
            "%:a x",
            "alice",
            "alice,",
            "",
            "#x y",
            "a=b x",
        ] {
            assert!(users(odd).is_none(), "{odd}");
        }
        assert_eq!(
            commands("/bin/a,/bin/b-c x").unwrap().0,
            ["/bin/a", "/bin/b-c"]
        );
        for odd in [
            "/bin/ x",
            "/bin/* x",
            "LIST x",
            "!/bin/a x",
            "/bin/[a] x",
            "sudoedit x",
            "ALL x",
        ] {
            assert!(commands(odd).is_none(), "{odd}");
        }
        let rule = " NOPASSWD: SETENV : /bin/a -x, /bin/b \"\"";
        assert!(commands_of_a_rule(rule).is_none());
        assert_eq!(
            commands_of_a_rule("NOPASSWD: SETENV : /bin/a -x, /bin/b").unwrap(),
            ["/bin/a", "/bin/b"]
        );
        for odd in [
            "ALL",
            "/bin/a, ALL",
            "/bin/a, !/bin/b",
            "sha224:aa /bin/a",
            "/bin/a : HOST = ALL",
            "CWD=/a /bin/b",
            "(bob) /bin/a",
            "^/bin/a$",
            "/bin/a,",
            "",
        ] {
            assert!(commands_of_a_rule(odd).is_none(), "{odd}");
        }
    }

    #[test]
    fn a_line_for_somebody_else_does_not_count() {
        let of = |users: &[&str], commands: &[&str]| {
            let owned = |list: &[&str]| {
                (!list.is_empty()).then(|| list.iter().map(|&item| item.to_owned()).collect())
            };
            Scope {
                users: owned(users),
                commands: owned(commands),
            }
        };
        // Of the group `adm` only as a process.
        let caller = Caller::new(0, vec![accounts::gid_of("adm").unwrap()]);
        for (users, commands, expected) in [
            (&[][..], &[][..], true),
            (&["nobody"], &[], false),
            (&["nobody", "Root"], &[], true),
            (&["#0"], &[], true),
            (&["#1"], &[], false),
            (&["%root"], &[], true),
            (&["%ADM"], &[], true),
            (&["%#0"], &[], true),
            (&["%#65534", "%nogroup", "%no-such-group"], &[], false),
            (&[], &["/bin/id", "/bin/cat"], false),
            (&[], &["/bin/id", "/somewhere/env"], true),
            (&["nobody"], &["/usr/bin/env"], false),
        ] {
            let scope = of(users, commands);
            let found = scope.may_include(&caller, Some(b"env"));
            assert_eq!(found, expected, "{scope:?}");
        }
        assert!(of(&[], &["/bin/id"]).may_include(&caller, None));
        let nobody_knows = Caller::new(4_000_000_000, vec![]);
        assert!(of(&["nobody"], &[]).may_include(&nobody_knows, None));
    }
}
