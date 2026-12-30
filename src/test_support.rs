//! Helpers shared by unit tests.

use std::{
    fs,
    io::{BufRead, BufReader},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU32, Ordering},
};

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// Minimal self-cleaning temp dir (avoids a new dev-dependency).
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "alohomora-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Serialises unit tests that change process-wide environment variables
/// such as `ALOHOMORA_KEY_DIR`.
pub static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Names that must never reach the filesystem as they are.
pub fn hostile_names() -> Vec<String> {
    [
        "",
        ".",
        "..",
        "../x",
        "../../x",
        "a/../../x",
        "a/b",
        "a/",
        "/",
        "/absolute",
        "..\\x",
        "nul\0byte",
        "new\nline",
        "with space",
        ".hidden",
        "x.gpg",
        "%2e%2e%2fx",
        // fullwidth and one-dot-leader lookalikes, overline, right-to-left override
        "\u{ff0e}\u{ff0e}\u{ff0f}x",
        "\u{2024}\u{2024}\u{2215}x",
        "x\u{0305}",
        "\u{202e}x",
        "caf\u{e9}",
    ]
    .map(String::from)
    .into_iter()
    .chain(["a".repeat(100_000), "../".repeat(5_000)])
    .collect()
}

/// Ends with the test, whatever happens to that.
pub fn tied(command: &mut Command) -> &mut Command {
    // SAFETY: only this one call, which is allowed there.
    unsafe {
        command.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        })
    }
}

/// A session bus that nothing else is on. It can start no services, since it knows none.
pub struct PrivateBus {
    pub address: String,
    daemon: Child,
}

const BUS: &str = r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path=PATH</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
"#;

impl PrivateBus {
    pub fn is_installed() -> bool {
        let mut version = Command::new("dbus-daemon");
        version.arg("--version").stdout(Stdio::null());
        version.status().is_ok()
    }

    pub fn start(directory: &Path) -> Self {
        let config = directory.join("bus.conf");
        let path = directory.join("bus");
        fs::write(&config, BUS.replace("PATH", path.to_str().unwrap())).unwrap();
        let mut command = Command::new("dbus-daemon");
        command
            .arg(format!("--config-file={}", config.display()))
            .args(["--nofork", "--print-address"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut daemon = tied(&mut command).spawn().unwrap();
        let mut address = String::new();
        let mut output = BufReader::new(daemon.stdout.take().unwrap());
        output.read_line(&mut address).unwrap();
        Self {
            address: address.trim().to_owned(),
            daemon,
        }
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}
