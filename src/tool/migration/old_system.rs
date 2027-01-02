//! What the old daemon is made of, besides its store: its files, its unit, and its lines in sudo's.

use std::path::Path;

use super::{
    super::{failed, sudo_rules::LinuxPassword, ToolError},
    system::Machine,
};

pub const UNIT: &str = "alohomora-service.service";
pub const UNIT_FILE: &str = "/etc/systemd/system/alohomora-service.service";
/// Its keys, and in it the store.
pub const STATE: &str = "/var/lib/alohomora-service";
pub const PASSWORD_STORE: &str = "/var/lib/alohomora-service/password-store";
/// It is there once the daemon answers sudo.
pub const SOCKET: &str = "/run/alohomora/sudo-auth.sock";
/// The scripts that upgrade the old daemon have this file while an upgrade is not finished.
const UPGRADE_UNDER_WAY: &str = "/opt/alohomora-upgrade/phase";

pub const PAM: &str = "/etc/pam.d/sudo";
/// Whatever belongs together, and is put back together. Not all of it has to be there.
pub const FILES: [&str; 7] = [
    "/usr/local/lib/alohomora",
    UNIT_FILE,
    "/etc/systemd/system/alohomora-service.service.d",
    PAM,
    "/etc/pam.d/sudo-i",
    "/etc/sudoers.d/90-cloud-init-users",
    "/etc/dbus-1/session-local.conf",
];

/// The old daemon's lines in [`PAM`]. The rest of that file is what every sudo has.
const PAM_LINES: &str = r#"auth       [success=done default=ignore] pam_exec.so quiet /usr/local/lib/alohomora/sudo-alohomora-auth
# Without a tty a password prompt cannot work, and sudo-rs would only say "A terminal is required".
# Skip the deny below when PAM_TTY is a device (password fallback is possible); otherwise fail
# fast. pam_exec always returns PAM_SYSTEM_ERR, which sudo-rs reports once without retrying
# (pam_deny would be retried 3 times, re-sending the push each time).
auth       [success=1 default=ignore] pam_succeed_if.so quiet tty =~ /dev/*
auth       requisite  pam_exec.so quiet /bin/false
"#;
/// How they are recognised, if they are others.
const HELPER: &str = "sudo-alohomora-auth";

/// The file without the old daemon's lines. An unknown version of them is refused, and not guessed at.
pub fn without_pam_lines(pam: &str) -> Result<String, ToolError> {
    let rest = pam.replacen(PAM_LINES, "", 1);
    match rest.contains(HELPER) {
        false => Ok(rest),
        true => Err(failed(format!(
            "{PAM} has lines of an unknown version of the old Alohomora. Install its current version first."
        ))),
    }
}

/// The user whose programs the old daemon served, from its unit. It also has to have its store where this
/// looks for it.
pub fn served_user(machine: &impl Machine) -> Result<u32, ToolError> {
    let environment = machine.run("systemctl", &["show", "-P", "Environment", UNIT])?;
    let value = |name: &str| {
        let mut all = environment.split_whitespace();
        all.find_map(|one| one.strip_prefix(name)?.strip_prefix('='))
    };
    for (name, expected) in [
        ("PASSWORD_STORE_DIR", PASSWORD_STORE),
        ("ALOHOMORA_KEY_DIR", STATE),
    ] {
        if let Some(other) = value(name).filter(|value| *value != expected) {
            return Err(failed(format!(
                "The old daemon has {name}={other}. Only {expected} can be moved."
            )));
        }
    }
    value("DBUS_SESSION_BUS_ADDRESS")
        .and_then(|bus| {
            bus.strip_prefix("unix:path=/run/user/")?
                .strip_suffix("/bus")?
                .parse()
                .ok()
        })
        .ok_or_else(|| {
            failed(format!(
                "{UNIT_FILE} does not say whose programs the old daemon serves."
            ))
        })
}

/// Everything that can be known before the old daemon is stopped.
pub fn check(machine: &impl Machine) -> Result<(), ToolError> {
    let is_there = |path: &str| std::fs::symlink_metadata(machine.at(path)).is_ok();
    let problem = if !is_there(UNIT_FILE) || !is_there(PASSWORD_STORE) {
        "There is no old Alohomora here, so there is nothing to move."
    } else if !is_there("/usr/bin/alohomora")
        || !is_there("/usr/lib/systemd/system/alohomora-core.service")
    {
        "Install the new Alohomora first."
    } else if is_there(super::CURRENT) {
        "The new Alohomora is set up here already. Move /var/lib/alohomora away first."
    } else if is_there(UPGRADE_UNDER_WAY) {
        "An upgrade of the old Alohomora was cut short. Finish it or roll it back first."
    } else {
        ""
    };
    if !problem.is_empty() {
        return Err(failed(format!("{problem} Nothing was changed.")));
    }
    machine.run("gpg", &["--version"])?;
    served_user(machine)?;
    without_pam_lines(&read(&machine.at(PAM))?)?;
    // For a while only that gets anybody into sudo.
    match machine.linux_password()? {
        Some((_, LinuxPassword::Usable)) | None => Ok(()),
        Some((user, _)) => Err(failed(format!(
            "{user} has no Linux password that works, and sudo needs it until a phone is paired. Set one: \
             sudo passwd {user}. Nothing was changed."
        ))),
    }
}

pub fn read(path: &Path) -> Result<String, ToolError> {
    std::fs::read_to_string(path).map_err(|error| super::copies::about(path, &error))
}
