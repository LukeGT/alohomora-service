//! The machine that is migrated, so that the tests can have another.

use std::{
    io::{stderr, stdin, BufRead, IsTerminal, Write},
    path::{Path, PathBuf},
    thread::sleep,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use zeroize::Zeroizing;

use super::{
    super::{
        failed, output_of,
        show::escape,
        store::SystemdCreds,
        sudo_rules::{linux_password, LinuxPassword},
        ToolError,
    },
    old_store::LOCAL_KEY,
};
use crate::root_core::keys::{Argon2Cost, LocalKeySealer};

const PATIENCE: Duration = Duration::from_secs(30);

pub trait Machine {
    /// For the backup password.
    const COST: Argon2Cost;

    /// Where the file with this absolute path is.
    fn at(&self, path: &str) -> PathBuf;
    /// Runs a program that has to succeed, and returns what it printed.
    fn run(&self, program: &str, arguments: &[&str]) -> Result<String, ToolError>;
    fn sealer(&self) -> Result<impl LocalKeySealer, ToolError>;
    fn unseal_old(&self, file: &Path) -> Result<Zeroizing<Vec<u8>>, ToolError>;
    /// Of who ran this with sudo, if anybody did.
    fn linux_password(&self) -> Result<Option<(String, LinuxPassword)>, ToolError>;
    fn wait_until(&self, is_so: impl Fn() -> bool) -> bool;
    /// In milliseconds since 1970.
    fn now(&self) -> u64;
    fn say(&self, text: &str);
    fn agrees(&self, question: &str) -> Result<bool, ToolError>;

    /// From now on, Ctrl+C or a terminal that goes away do not stop this half-way.
    fn finish_what_follows(&self) {}

    /// Before each step that changes something. The tests stop or disturb it here.
    fn step(&self, _name: &str) -> Result<(), ToolError> {
        Ok(())
    }
}

/// The real one.
pub struct ThisMachine;

impl Machine for ThisMachine {
    const COST: Argon2Cost = Argon2Cost::STANDARD;

    fn at(&self, path: &str) -> PathBuf {
        path.into()
    }

    fn run(&self, program: &str, arguments: &[&str]) -> Result<String, ToolError> {
        let printed = output_of(program, arguments)?;
        Ok(String::from_utf8_lossy(printed.trim_ascii()).into_owned())
    }

    fn sealer(&self) -> Result<impl LocalKeySealer, ToolError> {
        Ok(SystemdCreds::of_this_machine()?)
    }

    fn unseal_old(&self, file: &Path) -> Result<Zeroizing<Vec<u8>>, ToolError> {
        let file = file.to_str().ok_or(ToolError::OutOfPlace)?;
        let name = format!("--name={LOCAL_KEY}");
        output_of("systemd-creds", &["decrypt", &name, file, "-"]).map(Zeroizing::new)
    }

    fn linux_password(&self) -> Result<Option<(String, LinuxPassword)>, ToolError> {
        let Ok(user) = std::env::var("SUDO_USER") else {
            return Ok(None);
        };
        let shadow = Zeroizing::new(std::fs::read_to_string("/etc/shadow")?);
        let today = i64::try_from(self.now() / 86_400_000).unwrap_or(i64::MAX);
        let password = linux_password(&shadow, &user, today);
        Ok((user != "root").then(|| (escape(user.as_bytes()), password)))
    }

    fn wait_until(&self, is_so: impl Fn() -> bool) -> bool {
        let start = std::time::Instant::now();
        while !is_so() {
            if start.elapsed() > PATIENCE {
                return false;
            }
            sleep(Duration::from_millis(200));
        }
        true
    }

    fn now(&self) -> u64 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        u64::try_from(now.unwrap_or_default().as_millis()).unwrap_or(u64::MAX)
    }

    fn say(&self, text: &str) {
        // Whoever reads it may have gone, which is no reason to stop half-way.
        let _ = writeln!(stderr(), "{text}");
    }

    fn agrees(&self, question: &str) -> Result<bool, ToolError> {
        if !stdin().is_terminal() {
            return Err(failed(
                "Nobody can answer here. Add --yes to go on. Nothing was changed.",
            ));
        }
        let _ = write!(stderr(), "{question} [y/N] ");
        let mut answer = String::new();
        stdin().lock().read_line(&mut answer)?;
        Ok(["y", "yes"].contains(&answer.trim().to_lowercase().as_str()))
    }

    fn finish_what_follows(&self) {
        for signal in [
            libc::SIGINT,
            libc::SIGTERM,
            libc::SIGHUP,
            libc::SIGQUIT,
            libc::SIGTSTP,
        ] {
            // SAFETY: ignoring a signal runs no code of ours.
            unsafe { libc::signal(signal, libc::SIG_IGN) };
        }
    }
}
