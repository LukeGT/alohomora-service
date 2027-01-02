//! `alohomora programs on` and `off`: whose programs may ask for their secrets (6.16). The first `setup`
//! chooses whoever ran it with sudo.
//!
//! **systemd holds the choice and nothing else does**: `SocketUser=` in [`DROP_IN`], and which instance of
//! the go-between is enabled.
//!
//! **No other keyring may take the name while the go-between is away**, or programs would find an empty
//! one and make new keys in it. So for this user nothing is started for [`NAMES`] or as one of [`UNITS`]:
//! whoever asks gets an error. No file of another package is changed, and other users keep their keyring.
//! One that has the name already keeps it, and the user is told. So is one that a desktop starts at each
//! login ([`KEYRINGS`]): it would be there first, and only the user should change that.
//!
//! **The user can make anything of their own files and bus**, also something that never answers. So
//! whatever is asked there has [`PATIENCE`], and `off` goes on without it.

use std::{
    fs, io,
    io::Write,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    time::Duration,
};

use argh::FromArgs;
use rustix::process::{kill_process_group, Pid, Signal};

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
/// The bus would start a program for these that takes [`NAME`] too: gnome-keyring does for each of them.
const NAMES: [&str; 3] = [
    NAME,
    "org.gnome.keyring",
    "org.freedesktop.impl.portal.Secret",
];
/// Where the bus finds what to start. The user's own directory comes before them.
const OF_ALL_USERS: [&str; 2] = [
    "/usr/share/dbus-1/services",
    "/usr/local/share/dbus-1/services",
];
const OF_THE_USER: &str = ".local/share/dbus-1/services";
/// The first line of our files there, by which they are known again.
const OURS: &str = "# Alohomora wrote this. `sudo alohomora programs off` removes it.";
/// Units of the user's manager that start such a program, for example when PAM asks at a login.
const UNITS: [&str; 2] = [
    "gnome-keyring-daemon.service",
    "gnome-keyring-daemon.socket",
];

/// Programs that take [`NAME`] when a desktop starts them.
const KEYRINGS: [&str; 6] = [
    "gnome-keyring-daemon",
    "ksecretd",
    "kwalletd",
    "kwalletd5",
    "kwalletd6",
    "pam_kwallet_init",
];
/// Where a desktop finds what to start, for every user. The user's own file of the same name wins.
const STARTED_BY_A_DESKTOP: &str = "/etc/xdg";
const PATIENCE: Duration = Duration::from_secs(10);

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
    /// go on although a desktop would start another keyring, because this user does not use one here
    #[argh(switch)]
    without_desktop: bool,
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
        Switch::On(On {
            user,
            without_desktop,
        }) => {
            let user = user.as_ref().or(console.caller.as_ref());
            let user = user.ok_or_else(|| {
                failed("Say whose programs may ask: alohomora programs on --user <name>")
            })?;
            let before = started_by_the_bus()?;
            let uid = choose(user, without_desktop)?;
            start(uid)?;
            let user = escape(user.as_bytes());
            let mut text = format!("Programs of {user} can now ask for their secrets.");
            if let Some(file) = before {
                text += &format!(
                    "\nNote: they don't get any from the other keyring here any more ({file}). What it \
                     holds stays there. To go back: sudo alohomora programs off"
                );
            }
            Ok(text)
        }
        Switch::Off(Off {}) => {
            let Some(uid) = chosen()? else {
                return Ok("No program could ask. Nothing was changed.".to_owned());
            };
            let left = leave(uid)?;
            remove(DROP_IN)?;
            let _ = fs::remove_dir(DROP_IN_DIRECTORY);
            apply()?;
            Ok(format!("Now no program can ask.{left}"))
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

/// For the first setup, which nobody asked to replace a keyring.
pub fn choose_if_there_is_no_other(user: &str) -> Result<u32, ToolError> {
    match started_by_the_bus()? {
        None => choose(user, false),
        Some(file) => Err(failed(format!(
            "programs still get their secrets from another keyring ({file}). To use Alohomora instead: \
             sudo alohomora programs on"
        ))),
    }
}

/// Starts nothing yet, because the core may have no store.
fn choose(user: &str, without_desktop: bool) -> Result<u32, ToolError> {
    let account = Account::of(user)?;
    let uid = account.uid;
    let name = escape(user.as_bytes());
    if uid == 0 {
        return Err(failed("Programs of root cannot ask. Choose another user."));
    }
    let starts = match without_desktop {
        true => None,
        false => account.started_at_login()?,
    };
    if let Some((entry, name_of_it)) = starts {
        return Err(failed(format!(
            "If {name} logs in to a desktop on this machine, that starts another keyring ({entry}), and \
             programs would use that one. Nothing was changed.\n\n\
             If {name} uses no desktop here, as on most servers, this does not matter. Run:\n  \
             sudo alohomora programs on --user {name} --without-desktop\n\n\
             Otherwise disable that keyring. Run this as {name}, without sudo, and log in again:\n  \
             mkdir -p ~/.config/autostart && printf '[Desktop Entry]\\nType=Application\\n\
             Name=Keyring\\nHidden=true\\n' > ~/.config/autostart/{name_of_it}\n\
             Then run: sudo alohomora programs on --user {name}"
        )));
    }
    let old = chosen()?;
    if old != Some(uid) {
        if let Some(keyring) = account.running_keyring()? {
            return Err(failed(format!(
                "Programs of {name} get their secrets from another keyring that is running ({keyring}). \
                 Nothing was changed. To use Alohomora instead, end that program, and run: \
                 sudo alohomora programs on --user {name}"
            )));
        }
        if let Some(old) = old {
            leave(old)?;
        }
        fs::create_dir_all(DROP_IN_DIRECTORY)?;
        let text = format!("# `alohomora programs on` writes this.\n[Socket]\nSocketUser={uid}\n");
        replace(DROP_IN, &text, 0o644)?;
        apply()?;
    }
    // Also if it was cut short the last time.
    for unit in UNITS {
        fs::create_dir_all(format!("/etc/systemd/user/{unit}.d"))?;
        let text = format!("{OURS}\n[Unit]\nConditionUser=!{uid}\n");
        replace(&not_for_the_user(unit), &text, 0o644)?;
    }
    account.tells_the_manager(&["daemon-reload"])?;
    // What listens already goes on doing so. If it is not there, that is as good.
    let _ = account.tells_the_manager(&[&["stop"], &UNITS[..]].concat());
    account.keep_the_name_free()?;
    systemctl(&["enable", &go_between(uid)])?;
    Ok(uid)
}

/// What [`choose`] did outside of [`DROP_IN`].
/// Returns what is left, as a text for the user: nothing of theirs may keep the package from being removed.
fn leave(uid: u32) -> Result<String, ToolError> {
    systemctl(&["disable", "--now", &go_between(uid)])?;
    for unit in UNITS {
        let file = not_for_the_user(unit);
        remove(&file)?;
        // Another package may have something in it.
        let _ = fs::remove_dir(Path::new(&file).parent().unwrap_or(Path::new("")));
    }
    // Without the account there is no home directory to clean either.
    match Account::of(&uid.to_string()) {
        Ok(account) => {
            let reloaded = account.tells_the_manager(&["daemon-reload"]);
            let given_back = account.give_the_name_back();
            Ok(match reloaded.and(given_back) {
                Ok(()) => String::new(),
                Err(why) => format!(
                    "\nNote: something of ours may be left in {}: {why}",
                    escape(account.directory().as_bytes())
                ),
            })
        }
        Err(_) => Ok(String::new()),
    }
}

fn not_for_the_user(unit: &str) -> String {
    format!("/etc/systemd/user/{unit}.d/alohomora.conf")
}

/// `None` if the user is not there now, or has no session bus.
pub fn is_running(uid: u32) -> Option<bool> {
    let is_active = || systemctl(&["is-active", "--quiet", &go_between(uid)]).is_ok();
    Path::new(&bus_of(uid)).exists().then(is_active)
}

fn bus_of(uid: u32) -> String {
    format!("/run/user/{uid}/bus")
}

/// Another program that has the name on this user's bus. Programs then use that one.
pub fn another_owner(uid: u32) -> Result<Option<String>, ToolError> {
    let Ok(account) = Account::of(&uid.to_string()) else {
        return Ok(None);
    };
    let Some(owner) = account.owner()? else {
        return Ok(None);
    };
    let ours = output_of("systemctl", &["show", "-P", "MainPID", &go_between(uid)])?;
    let ours = String::from_utf8_lossy(ours.trim_ascii()).into_owned();
    Ok((owner != ours).then(|| name_of(&owner)))
}

/// What to say of it, if there is one.
pub fn warning() -> Result<Option<String>, ToolError> {
    let Some(uid) = chosen()? else {
        return Ok(None);
    };
    Ok(another_owner(uid)?.map(|owner| {
        format!(
            "another program has the name {NAME} for user {uid} ({owner}), so programs use that keyring \
             and not Alohomora. End it, and run: sudo alohomora programs on --user $(id -nu {uid})"
        )
    }))
}

fn name_of(pid: &str) -> String {
    let name = fs::read(format!("/proc/{pid}/comm")).unwrap_or_default();
    format!("{}, process {pid}", escape(name.trim_ascii()))
}

pub fn uid_of(user: &str) -> Result<u32, ToolError> {
    Account::of(user).map(|account| account.uid)
}

/// The user's manager starts it at the next login, if the user is not there now.
pub fn start(uid: u32) -> Result<(), ToolError> {
    if is_running(uid).is_none() {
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

/// Somebody whose programs may ask. **What is in their home directory or on their bus is only touched as
/// that user**, so that a link they made leads nowhere they could not go themselves.
struct Account {
    uid: u32,
    group: u32,
    home: String,
}

impl Account {
    /// By name or number.
    fn of(user: &str) -> Result<Self, ToolError> {
        let entry = output_of("getent", &["passwd", "--", user])?;
        let entry = String::from_utf8_lossy(&entry).into_owned();
        Self::from_entry(entry.trim_end()).ok_or(ToolError::OutOfPlace)
    }

    fn from_entry(entry: &str) -> Option<Self> {
        let fields: Vec<_> = entry.split(':').collect();
        let [_, _, uid, group, _, home, _] = fields[..] else {
            return None;
        };
        Some(Self {
            uid: uid.parse().ok()?,
            group: group.parse().ok()?,
            home: home.to_owned(),
        })
    }

    fn runs(&self, input: &str, command: &[&str]) -> Result<String, ToolError> {
        let mut child = Command::new("setpriv")
            .args([
                format!("--reuid={}", self.uid),
                format!("--regid={}", self.group),
            ])
            .args(["--clear-groups", "--"])
            .args(command)
            // Root's own may be in the environment.
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()?;
        // It is less than a pipe holds.
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input.as_bytes())?;
        }
        let group = Pid::from_child(&child);
        let (tell, told) = mpsc::channel();
        std::thread::spawn(move || tell.send(child.wait_with_output()));
        let Ok(output) = told.recv_timeout(PATIENCE) else {
            // What it left behind too.
            let _ = kill_process_group(group, Signal::KILL);
            return Err(failed(format!("{} does not end", command[0])));
        };
        let output = output?;
        if !output.status.success() {
            let why = escape(output.stderr.trim_ascii());
            return Err(failed(format!("{}: {why}", command[0])));
        }
        Ok(String::from_utf8_lossy(output.stdout.trim_ascii()).into_owned())
    }

    /// Asks the user's session bus itself. `None` if there is none now.
    fn asks_the_bus(&self, method: &str, arguments: &[&str]) -> Result<Option<String>, ToolError> {
        let bus = bus_of(self.uid);
        if !Path::new(&bus).exists() {
            return Ok(None);
        }
        let address = format!("--address=unix:path={bus}");
        let mut command = vec!["busctl", &address, "call", "org.freedesktop.DBus"];
        command.extend(["/org/freedesktop/DBus", "org.freedesktop.DBus", method]);
        command.extend(arguments);
        self.runs("", &command).map(Some)
    }

    /// The user's own systemd, if it runs.
    fn tells_the_manager(&self, arguments: &[&str]) -> Result<(), ToolError> {
        let runtime = format!("/run/user/{}", self.uid);
        if !Path::new(&runtime).join("systemd/private").exists() {
            return Ok(());
        }
        let runtime = format!("XDG_RUNTIME_DIR={runtime}");
        let command = [&["env", &runtime, "systemctl", "--user"], arguments].concat();
        self.runs("", &command).map(drop)
    }

    /// The process that has the name now.
    fn owner(&self) -> Result<Option<String>, ToolError> {
        let has_owner = self.asks_the_bus("NameHasOwner", &["s", NAME])?;
        if has_owner.as_deref() != Some("b true") {
            return Ok(None);
        }
        let pid = self.asks_the_bus("GetConnectionUnixProcessID", &["s", NAME])?;
        Ok(pid.map(|pid| pid.replace("u ", "")))
    }

    fn running_keyring(&self) -> Result<Option<String>, ToolError> {
        Ok(self.owner()?.map(|pid| name_of(&pid)))
    }

    /// The file with which a desktop starts another keyring, and its name alone.
    fn started_at_login(&self) -> Result<Option<(String, String)>, ToolError> {
        let mut all = Vec::new();
        let mut places = vec![format!("{STARTED_BY_A_DESKTOP}/autostart")];
        for place in directory(STARTED_BY_A_DESKTOP.as_ref())? {
            places.push(format!("{}/autostart", place.to_string_lossy()));
        }
        for place in places {
            for file in directory(place.as_ref())? {
                if let (true, Some(name)) = (file.is_file(), file.file_name()) {
                    let text = String::from_utf8_lossy(&fs::read(&file)?).into_owned();
                    all.push((place.clone(), name.to_string_lossy().into_owned(), text));
                }
            }
        }
        // A file has no line that begins with a zero, or it is no desktop entry.
        let script = r#"cd "$1/.config/autostart" 2> /dev/null || exit 0
            for file in *.desktop; do
                [ ! -f "$file" ] || { printf '\0%s\n' "$file"; head -c 65536 "$file"; }
            done"#;
        let own = self.runs("", &["sh", "-c", script, "sh", &self.home])?;
        let own: Vec<_> = own
            .split('\0')
            .filter_map(|file| file.split_once('\n'))
            .collect();
        let place = format!("{}/.config/autostart", self.home);
        Ok(first_keyring(&place, &all, &own))
    }

    /// The bus takes the first file for a name, and the user's directory is before all others.
    fn keep_the_name_free(&self) -> Result<(), ToolError> {
        for name in NAMES {
            let text = format!("{OURS}\n[D-BUS Service]\nName={name}\nExec=/bin/false\n");
            // Another file of that name is the user's own.
            let script = r#"mkdir -p "$1" && cd "$1" || exit
                if [ -e "$2" ] && { [ ! -f "$2" ] || ! grep -qxF "$3" "$2"; }; then
                    echo "$1/$2 is in the way. Move it away first." >&2; exit 1
                fi
                cat > "$2""#;
            let file = format!("{name}.service");
            self.runs(
                &text,
                &["sh", "-c", script, "sh", &self.directory(), &file, OURS],
            )?;
        }
        self.asks_the_bus("ReloadConfig", &[]).map(drop)
    }

    fn give_the_name_back(&self) -> Result<(), ToolError> {
        for name in NAMES {
            let script = r#"[ ! -f "$1" ] || ! grep -qsxF "$2" "$1" || rm "$1""#;
            let file = format!("{}/{name}.service", self.directory());
            self.runs("", &["sh", "-c", script, "sh", &file, OURS])?;
        }
        // Those that are empty now. Something of the user's keeps the others.
        let script = r#"cd "$1" && [ ! -d "$2" ] || rmdir -p --ignore-fail-on-non-empty "$2""#;
        self.runs("", &["sh", "-c", script, "sh", &self.home, OF_THE_USER])?;
        self.asks_the_bus("ReloadConfig", &[]).map(drop)
    }

    fn directory(&self) -> String {
        format!("{}/{OF_THE_USER}", self.home)
    }
}

/// What is in it, or nothing if it is not there.
fn directory(path: &Path) -> io::Result<Vec<PathBuf>> {
    let absent = [io::ErrorKind::NotFound, io::ErrorKind::NotADirectory];
    let entries = match fs::read_dir(path) {
        Err(error) if absent.contains(&error.kind()) => return Ok(Vec::new()),
        entries => entries?,
    };
    entries.map(|entry| Ok(entry?.path())).collect()
}

/// `all` has directory, name and text of what is for every user, and `own` name and text of the user's.
fn first_keyring(
    place: &str,
    all: &[(String, String, String)],
    own: &[(&str, &str)],
) -> Option<(String, String)> {
    let replaced = |name: &str| own.iter().any(|(own, _)| *own == name);
    let all = all.iter().filter(|(_, name, _)| !replaced(name));
    let all = all.map(|(place, name, text)| (place.as_str(), name.as_str(), text.as_str()));
    let own = own.iter().map(|(name, text)| (place, *name, *text));
    let (place, name, _) = all.chain(own).find(|(_, _, text)| starts_a_keyring(text))?;
    let escaped = |text: &str| escape(text.as_bytes());
    Some((
        format!("{}/{}", escaped(place), escaped(name)),
        escaped(name),
    ))
}

fn starts_a_keyring(entry: &str) -> bool {
    let value = |key: &str| {
        let mut lines = entry.lines().filter_map(|line| line.split_once('='));
        lines.find_map(|(own, value)| (own.trim() == key).then(|| value.trim()))
    };
    let is_off =
        value("Hidden") == Some("true") || value("X-GNOME-Autostart-enabled") == Some("false");
    let exec = value("Exec").unwrap_or_default();
    let mut words = exec.split([' ', '"', '\'', '=', '/']);
    // The same program has other parts, each with an entry of its own.
    let has_secrets = exec.split_once("--components=").is_none_or(|(_, parts)| {
        let parts = parts.split_whitespace().next().unwrap_or_default();
        parts
            .split(',')
            .any(|part| part.trim_matches('"') == "secrets")
    });
    !is_off && has_secrets && words.any(|word| KEYRINGS.contains(&word))
}

/// The file with which the bus starts another keyring, for every user.
fn started_by_the_bus() -> io::Result<Option<String>> {
    for place in OF_ALL_USERS {
        for file in directory(place.as_ref())? {
            if !file.is_file() {
                continue;
            }
            let text = fs::read(&file)?;
            if is_started_for_the_name(&String::from_utf8_lossy(&text)) {
                return Ok(Some(escape(file.as_os_str().as_encoded_bytes())));
            }
        }
    }
    Ok(None)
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
    fn an_account_is_read_whole_or_not_at_all() {
        let account = Account::from_entry("me:x:1000:1001:Me,,,:/home/me:/bin/bash").unwrap();
        assert_eq!((account.uid, account.group), (1000, 1001));
        assert_eq!(account.directory(), "/home/me/.local/share/dbus-1/services");
        assert!(Account::from_entry("me:x:1000:1001:/home/me").is_none());
    }

    #[test]
    fn a_keyring_that_a_desktop_starts_is_found_unless_the_user_disabled_it() {
        let gnome =
            "[Desktop Entry]\nExec=/usr/bin/gnome-keyring-daemon --start --components=secrets\n\
                     OnlyShowIn=GNOME;\n";
        assert!(starts_a_keyring(gnome));
        assert!(starts_a_keyring(
            "Exec=sh -c \"/usr/bin/gnome-keyring-daemon --start\"\n"
        ));
        assert!(starts_a_keyring("Exec=/usr/lib/libexec/pam_kwallet_init\n"));
        assert!(!starts_a_keyring(&gnome.replace("=secrets", "=pkcs11")));
        assert!(!starts_a_keyring(&format!("{gnome}Hidden=true\n")));
        assert!(!starts_a_keyring("Exec=/usr/bin/other\n"));

        let all = [(
            "/etc/xdg/autostart".into(),
            "k.desktop".into(),
            gnome.into(),
        )];
        let found = |own: &[_]| first_keyring("/home/me/.config/autostart", &all, own);
        let name = "k.desktop".to_owned();
        assert_eq!(
            found(&[]),
            Some(("/etc/xdg/autostart/k.desktop".into(), name))
        );
        assert_eq!(found(&[("k.desktop", "Hidden=true\n")]), None);
        let own = found(&[("k.desktop", "Hidden=true\n"), ("mine.desktop", gnome)]).unwrap();
        assert_eq!(own.0, "/home/me/.config/autostart/mine.desktop");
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
