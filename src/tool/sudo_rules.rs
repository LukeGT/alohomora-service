//! Whether the user can run sudo without a password and without the phone, which would make the phone
//! useless for it. This only looks, and changes nothing.
//!
//! **Finding nothing proves nothing**, so then nothing is said. It does not see:
//!
//! - the rules of other users, or a password of root's that somebody knows
//! - other ways to become root, such as the group `docker`, `polkit`, or a service that runs what the
//!   user can change
//! - whether PAM asks Alohomora at all when sudo asks for a password

use std::{io, process::Command};

use super::{show::escape, Console};

/// What to say after a setup. Nothing if nothing was found.
pub fn warning(console: &Console) -> Vec<String> {
    let Some(caller) = &console.caller else {
        // Root itself needs no sudo.
        return Vec::new();
    };
    let user = escape(caller.as_bytes());
    let rules = match list(console, caller) {
        Ok(listed) => free_rules(&listed),
        Err(error) => {
            return vec![format!(
                "Note: whether {user} can run sudo without the phone could not be checked: {error}"
            )]
        }
    };
    if rules.is_empty() {
        return Vec::new();
    }
    let first = format!(
        "Warning: {user} can run sudo without a password and without your phone, by these rules:"
    );
    let last = "To make your phone count, change them with: sudo visudo. They may be in a file in \
                /etc/sudoers.d. Take out NOPASSWD: and !authenticate.";
    let rules = rules
        .iter()
        .map(|rule| format!("  {}", escape(rule.as_bytes())));
    [first]
        .into_iter()
        .chain(rules)
        .chain([last.to_owned()])
        .collect()
}

/// What sudo itself makes of all its files and groups.
fn list(console: &Console, user: &str) -> io::Result<String> {
    let output = Command::new(&console.sudo)
        .args(["-n", "-l", "-U", user])
        .env_clear()
        .env("LC_ALL", "C")
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "sudo ended with {}",
            output.status
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The lines of `sudo -l` with a rule that asks for nothing.
fn free_rules(listed: &str) -> Vec<String> {
    let lines = listed.lines().map(str::trim);
    let free = lines.filter(|line| line.contains("NOPASSWD:") || line.contains("!authenticate"));
    free.map(ToOwned::to_owned).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_that_ask_for_nothing_are_found() {
        let head = "Matching Defaults entries for alice on host:\n    env_reset, mail_badpass\n\n\
                    User alice may run the following commands on host:\n";
        let all = format!("{head}    (ALL : ALL) ALL\n    (root) PASSWD: /bin/ls\n");
        assert_eq!(free_rules(&all), Vec::<String>::new());
        let free = format!("{all}    (ALL) NOPASSWD: ALL\n");
        assert_eq!(free_rules(&free), ["(ALL) NOPASSWD: ALL"]);
        let free = all.replace("env_reset", "!authenticate");
        assert_eq!(free_rules(&free), ["!authenticate, mail_badpass"]);
    }
}
