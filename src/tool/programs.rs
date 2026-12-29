//! `alohomora programs on` and `off`: whose programs may ask for their secrets (6.16). The first `setup`
//! chooses whoever ran it with sudo.
//!
//! **systemd holds the choice and nothing else does**: `SocketUser=` in [`DROP_IN`], and which instance of
//! the go-between is enabled. A keyring that has the name already keeps it, and the user is told.

use std::{fs, io, path::Path};

use argh::FromArgs;

use super::{
    failed, output_of,
    show::escape,
    sudo_switch::{read_if_there, remove, replace},
    systemctl, Console, ToolError,
};

const SOCKET: &str = "alohomora-programs.socket";
const SOCKET_UNIT: &str = "/usr/lib/systemd/system/alohomora-programs.socket";
const DROP_IN_DIRECTORY: &str = "/etc/systemd/system/alohomora-programs.socket.d";
const DROP_IN: &str = "/etc/systemd/system/alohomora-programs.socket.d/user.conf";
/// The name on the session bus that programs ask for their secrets.
const NAME: &str = "org.freedesktop.secrets";
/// Programs that the bus starts when somebody asks for their name.
const STARTED_BY_THE_BUS: [&str; 2] = [
    "/usr/share/dbus-1/services",
    "/usr/local/share/dbus-1/services",
];

/// Let one user's programs get their secrets from Alohomora, or stop that.
#[derive(FromArgs)]
#[argh(subcommand, name = "programs")]
pub struct ProgramsCommand {
    #[argh(subcommand)]
    switch: Switch,
}

#[derive(FromArgs)]
#[argh(subcommand)]
enum Switch {
    On(On),
    Off(Off),
}

/// Let the programs of one user ask. If another user was chosen, that one's cannot any more.
#[derive(FromArgs)]
#[argh(subcommand, name = "on")]
struct On {
    /// whose programs (default: who ran this with sudo)
    #[argh(option)]
    user: Option<String>,
}

/// Let no program ask.
#[derive(FromArgs)]
#[argh(subcommand, name = "off")]
struct Off {}

pub fn run(command: ProgramsCommand, console: &Console) -> Result<String, ToolError> {
    if !is_there() {
        return Err(failed("This version cannot give programs their secrets."));
    }
    match command.switch {
        Switch::On(On { user }) => {
            let user = user.as_ref().or(console.caller.as_ref());
            let user = user.ok_or_else(|| {
                failed("Say whose programs may ask: alohomora programs on --user <name>")
            })?;
            let uid = choose(user)?;
            start(uid)?;
            let user = escape(user.as_bytes());
            Ok(format!("Programs of {user} can now ask for their secrets."))
        }
        Switch::Off(Off {}) => {
            let Some(uid) = chosen()? else {
                return Ok("No program could ask. Nothing was changed.".to_owned());
            };
            systemctl(&["disable", "--now", &go_between(uid)])?;
            remove(DROP_IN)?;
            apply()?;
            Ok("Now no program can ask.".to_owned())
        }
    }
}

/// Whether this version comes with the go-between.
pub fn is_there() -> bool {
    Path::new(SOCKET_UNIT).exists()
}

/// Whose programs may ask.
pub fn chosen() -> io::Result<Option<u32>> {
    Ok(uid_in(&read_if_there(DROP_IN)?))
}

fn uid_in(drop_in: &str) -> Option<u32> {
    let mut lines = drop_in.lines();
    lines.find_map(|line| line.strip_prefix("SocketUser=")?.parse().ok())
}

/// Starts nothing yet, because the core may have no store.
pub fn choose(user: &str) -> Result<u32, ToolError> {
    let uid = output_of("id", &["-u", "--", user])?;
    let uid = String::from_utf8_lossy(uid.trim_ascii()).parse();
    let uid: u32 = uid.map_err(|_| ToolError::OutOfPlace)?;
    let name = escape(user.as_bytes());
    if uid == 0 {
        return Err(failed("Programs of root cannot ask. Choose another user."));
    }
    let old = chosen()?;
    if old != Some(uid) {
        if let Some(keyring) = other_keyring(user, uid)? {
            return Err(failed(format!(
                "Programs of {name} get their secrets from another keyring ({keyring}), and that was not \
                 changed. To use Alohomora instead, remove that one, and run: \
                 sudo alohomora programs on --user {name}"
            )));
        }
        if let Some(old) = old {
            systemctl(&["disable", "--now", &go_between(old)])?;
        }
        fs::create_dir_all(DROP_IN_DIRECTORY)?;
        let text = format!("# `alohomora programs on` writes this.\n[Socket]\nSocketUser={uid}\n");
        replace(DROP_IN, &text, 0o644)?;
        apply()?;
    }
    systemctl(&["enable", &go_between(uid)])?;
    Ok(uid)
}

/// The user's manager starts it at the next login, if the user is not there now.
pub fn start(uid: u32) -> Result<(), ToolError> {
    if systemctl(&["is-active", "--quiet", &format!("user@{uid}.service")]).is_err() {
        return Ok(());
    }
    systemctl(&["start", &go_between(uid)])
}

fn go_between(uid: u32) -> String {
    format!("alohomora-programs@{uid}.service")
}

/// The core needs the socket, so it is restarted with it. What waits for a phone goes on afterwards.
fn apply() -> Result<(), ToolError> {
    systemctl(&["daemon-reload"])?;
    systemctl(&["try-restart", SOCKET])
}

/// What else gives this user's programs their secrets, or would as soon as one asks.
fn other_keyring(user: &str, uid: u32) -> Result<Option<String>, ToolError> {
    for directory in STARTED_BY_THE_BUS {
        let files = match fs::read_dir(directory) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            files => files?,
        };
        for file in files {
            let file = file?.path();
            let text = fs::read(&file)?;
            if is_started_for_the_name(&String::from_utf8_lossy(&text)) {
                return Ok(Some(escape(file.as_os_str().as_encoded_bytes())));
            }
        }
    }
    let bus = format!("/run/user/{uid}/bus");
    if !Path::new(&bus).exists() {
        return Ok(None);
    }
    // The bus answers nobody but its user.
    let group = output_of("id", &["-g", "--", user])?;
    let group = String::from_utf8_lossy(group.trim_ascii()).into_owned();
    let has_owner = output_of(
        "setpriv",
        &[
            &format!("--reuid={uid}"),
            &format!("--regid={group}"),
            "--clear-groups",
            "busctl",
            &format!("--address=unix:path={bus}"),
            "call",
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "NameHasOwner",
            "s",
            NAME,
        ],
    )?;
    Ok((has_owner.trim_ascii() == b"b true").then(|| "it is running".to_owned()))
}

fn is_started_for_the_name(service: &str) -> bool {
    let mut names = service.lines().filter_map(|line| line.split_once('='));
    names.any(|(key, name)| key.trim() == "Name" && name.trim() == NAME)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_chosen_user_is_read_from_the_drop_in() {
        assert_eq!(uid_in("# by\n[Socket]\nSocketUser=1000\n"), Some(1000));
        assert_eq!(uid_in(""), None);
    }

    #[test]
    fn a_keyring_is_known_by_the_name_that_it_takes() {
        let keyring =
            "[D-BUS Service]\nName=org.freedesktop.secrets\nExec=/usr/bin/gnome-keyring-daemon\n";
        assert!(is_started_for_the_name(keyring));
        assert!(!is_started_for_the_name(
            &keyring.replace("secrets", "portal")
        ));
    }
}
