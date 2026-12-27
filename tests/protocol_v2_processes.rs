//! The two processes of Protocol v2 as they really run, and their units.

use std::{
    cell::RefCell,
    fs::{self, DirBuilder},
    io::{BufRead, BufReader},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::{channel, Receiver},
    time::Duration,
};

use pass_secret_service::root_core::{
    disk::PrivateDirectory,
    keys::{LocalKey, LocalKeySealer},
    store::Store,
    Result,
};
use rustix::process::{geteuid, getrlimit, kill_process, Pid, Resource, Signal};
use zeroize::Zeroizing;

const CORE: &str = env!("CARGO_BIN_EXE_alohomora-core");
const NETWORK: &str = env!("CARGO_BIN_EXE_alohomora-network");

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("alohomora-processes-{}", uuid::Uuid::new_v4()));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn directory(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&path)
            .unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Keeps the dummy key, for the credentials directory.
#[derive(Default)]
struct Keep(RefCell<Vec<u8>>);

impl LocalKeySealer for Keep {
    fn seal(&self, local_key: &LocalKey) -> Result<Vec<u8>> {
        *self.0.borrow_mut() = local_key.expose(<[u8]>::to_vec);
        Ok(b"sealed".to_vec())
    }

    fn unseal(&self, _sealed: &[u8]) -> Result<LocalKey> {
        LocalKey::from_unsealed(Zeroizing::new(self.0.borrow().clone()))
    }
}

/// A process, and what it logs.
struct Process {
    child: Child,
    lines: Receiver<String>,
}

impl Process {
    fn start(command: &mut Command) -> Self {
        let mut child = command.stderr(Stdio::piped()).spawn().unwrap();
        let stderr = BufReader::new(child.stderr.take().unwrap());
        let (give, lines) = channel();
        std::thread::spawn(move || {
            for line in stderr.lines().map_while(std::result::Result::ok) {
                let _ = give.send(line);
            }
        });
        Self { child, lines }
    }

    fn wait_for(&self, text: &str) {
        let mut seen = Vec::new();
        while !seen.last().is_some_and(|line: &String| line.contains(text)) {
            let line = self.lines.recv_timeout(Duration::from_secs(30));
            seen.push(line.unwrap_or_else(|_| panic!("no {text:?} after {seen:#?}")));
        }
    }

    fn signal(&self, signal: Signal) {
        kill_process(Pid::from_child(&self.child), signal).unwrap();
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_network(socket: &Path) -> Process {
    Process::start(
        Command::new(NETWORK)
            .arg("--core-socket")
            .arg(socket)
            .args(["--core-user", &geteuid().as_raw().to_string()]),
    )
}

#[test]
fn the_core_does_not_start_if_it_cannot_lock_its_memory() {
    let output = Command::new("sh")
        .args(["-c", "ulimit -l 0; exec \"$0\"", CORE])
        .output()
        .unwrap();
    if geteuid().is_root() {
        return; // Root may lock memory whatever the limit is.
    }
    assert!(!output.status.success());
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(text.contains("Cannot keep memory off the disk"), "{text}");
    assert_eq!(text.lines().count(), 1, "it went on: {text}");
}

/// Needs `ulimit -l unlimited`, which CI sets.
#[test]
fn either_process_can_end_and_come_back() {
    if getrlimit(Resource::Memlock).current.is_some() {
        assert!(
            std::env::var_os("CI").is_none(),
            "CI has to raise the limit"
        );
        eprintln!("SKIPPED: the core may not lock enough memory here");
        return;
    }
    let scratch = Scratch::new();
    let state = scratch.directory("state");
    let current = scratch.directory("state/current");
    let credentials = scratch.directory("credentials");
    let keep = Keep::default();
    drop(Store::create(PrivateDirectory::open(&current).unwrap(), &keep).unwrap());
    fs::write(credentials.join("local_key"), &*keep.0.borrow()).unwrap();
    let socket = scratch.0.join("socket");

    // As the socket unit does, it opens the socket and becomes the core on the first connection.
    let start_core = || {
        let _ = fs::remove_file(&socket);
        let core = Process::start(
            Command::new("systemd-socket-activate")
                .arg("--listen")
                .arg(&socket)
                .arg(format!("--setenv=STATE_DIRECTORY={}", state.display()))
                .arg(format!(
                    "--setenv=CREDENTIALS_DIRECTORY={}",
                    credentials.display()
                ))
                .arg("--setenv=ALOHOMORA_RELAY=relay.example")
                .arg(CORE),
        );
        core.wait_for("Listening on");
        core
    };

    let mut core = start_core();
    for signal in [Signal::KILL, Signal::TERM] {
        let network = start_network(&socket);
        core.wait_for("The network process is connected");
        network.signal(signal);
        core.wait_for("The connection to the network process ended");
        assert!(core.child.try_wait().unwrap().is_none());
    }

    let mut network = start_network(&socket);
    core.wait_for("The network process is connected");
    core.signal(Signal::KILL);
    core.child.wait().unwrap();
    assert!(!network.child.wait().unwrap().success());

    let mut core = start_core();
    let _network = start_network(&socket);
    core.wait_for("The network process is connected");
    core.signal(Signal::TERM);
    core.child.wait().unwrap();
}

fn repository() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn both_units_are_sandboxed() {
    for unit in ["alohomora-core.service", "alohomora-network.service"] {
        let output = Command::new("systemd-analyze")
            // 1.5 of 10, where 10 is no protection at all.
            .args(["security", "--offline=yes", "--no-pager", "--threshold=15"])
            .arg(repository().join("systemd/protocol-v2").join(unit))
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{unit}: {text}");
    }
}

#[test]
fn nothing_installs_the_new_units() {
    let scripts = fs::read_dir(repository().join("pam")).unwrap();
    for script in scripts.map(|entry| entry.unwrap().path()) {
        let text = fs::read_to_string(&script).unwrap();
        for new in ["protocol-v2", "alohomora-core", "alohomora-network"] {
            assert!(!text.contains(new), "{script:?} mentions {new}");
        }
    }
}
