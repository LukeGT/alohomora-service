//! The two processes of Protocol v2 as they really run, and their units.

use std::{
    cell::RefCell,
    fs::{self, DirBuilder},
    io::{BufRead, BufReader, Write},
    os::fd::AsFd,
    os::unix::{
        fs::DirBuilderExt,
        net::{UnixDatagram, UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::{channel, Receiver},
    time::{Duration, Instant},
};

use p256::pkcs8::EncodePublicKey;
use pass_secret_service::{
    boundary::{Message, ToNetwork},
    root_core::{
        disk::PrivateDirectory,
        keys::{FingerprintKey, LocalKey, LocalKeySealer, Passphrase, TransportKey},
        store::{Attestation, NewDevice, Phone, Store},
        sudo::report::Report,
        Result,
    },
    sudo_socket::{send, FromHelper, ToHelper, Token},
};
use rustix::process::{geteuid, getrlimit, kill_process, Pid, Resource, Signal};
use zeroize::Zeroizing;

const CORE: &str = env!("CARGO_BIN_EXE_alohomora-core");
const PROGRAMS: &str = env!("CARGO_BIN_EXE_alohomora-programs");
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
    Process::start(&mut network_command(socket))
}

fn network_command(socket: &Path) -> Command {
    let mut command = Command::new(NETWORK);
    command
        .arg("--core-socket")
        .arg(socket)
        .args(["--core-user", &geteuid().as_raw().to_string()]);
    command
}

#[test]
fn whoever_has_secrets_does_not_start_if_it_cannot_lock_its_memory() {
    if geteuid().is_root() {
        return; // Root may lock memory whatever the limit is.
    }
    for program in [CORE, PROGRAMS] {
        let output = Command::new("sh")
            .args(["-c", "ulimit -l 0; exec \"$0\"", program])
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
            .output()
            .unwrap();
        assert!(!output.status.success());
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(text.contains("Cannot keep memory off the disk"), "{text}");
        assert_eq!(text.lines().count(), 1, "it went on: {text}");
    }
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
    let runtime = scratch.directory("runtime");
    let keep = Keep::default();
    pair_a_phone(&Store::create(PrivateDirectory::open(&current).unwrap(), &keep).unwrap());
    fs::write(credentials.join("local_key"), &*keep.0.borrow()).unwrap();
    let socket = scratch.0.join("socket");
    let sudo_socket = scratch.0.join("sudo");
    let programs_socket = scratch.0.join("programs");

    // As the socket unit does, it opens the socket and becomes the core on the first connection.
    let start_core = || {
        let _ = fs::remove_file(&socket);
        let _ = fs::remove_file(&sudo_socket);
        let _ = fs::remove_file(&programs_socket);
        let core = Process::start(
            Command::new("systemd-socket-activate")
                .arg("--listen")
                .arg(&socket)
                .arg("--listen")
                .arg(&sudo_socket)
                .arg("--listen")
                .arg(&programs_socket)
                .arg("--fdname=alohomora-core.socket:alohomora-sudo.socket:alohomora-programs.socket")
                .arg(format!("--setenv=STATE_DIRECTORY={}", state.display()))
                .arg(format!(
                    "--setenv=CREDENTIALS_DIRECTORY={}",
                    credentials.display()
                ))
                .arg("--setenv=ALOHOMORA_RELAY=relay.example")
                .arg("--setenv=ALOHOMORA_LINK_HOST=link.example")
                .arg(format!("--setenv=RUNTIME_DIRECTORY={}", runtime.display()))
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
    // In the place of sudo's helper, for the process that started this one.
    let (mut helper, token) = ask_as_helper(&sudo_socket, &FromHelper::Ask);
    core.signal(Signal::KILL);
    core.child.wait().unwrap();
    assert_eq!(next(&mut helper), None);

    let mut core = start_core();
    let (mut helper, again) = ask_as_helper(&sudo_socket, &FromHelper::AskAgain(token.clone()));
    assert_eq!(again, token);
    let _network = start_network(&socket);
    core.wait_for("The network process is connected");
    // Told to stop, it does so by itself.
    core.signal(Signal::TERM);
    assert!(core.child.wait().unwrap().success());
    // That is no answer.
    assert_eq!(next(&mut helper), None);
}

/// One that never comes. Without any, the core would not ask.
fn pair_a_phone(store: &Store<PrivateDirectory>) {
    let keys = include_str!("../protocol/vectors/keys.json");
    let keys: serde_json::Value = serde_json::from_str(keys).unwrap();
    let key = |key: &serde_json::Value| hex::decode(key["publicSpki"].as_str().unwrap()).unwrap();
    let passphrase = || Passphrase::new(Zeroizing::new("dummy".to_owned()));
    let emergency = store.enrol_first_device(NewDevice::Emergency {
        name: "Emergency".into(),
        passphrase: passphrase(),
    });
    let master = store.open_emergency(&emergency.unwrap(), &passphrase());
    let phone = NewDevice::Phone(Phone {
        name: "Phone".into(),
        model: "Model".into(),
        transport_key: TransportKey::from_spki(&key(&keys["transport"])).unwrap(),
        fingerprint_key: FingerprintKey::from_spki(&key(&keys["fingerprint"]["rsa2048"])).unwrap(),
        relay_token: [1; 16],
        push_id: [2; 16],
        attestation: Attestation::Failed { warnings: vec![] },
    });
    store.add_device(&master.unwrap(), phone, None).unwrap();
}

/// What the core says next, leaving out how it goes. `None` once it has ended.
fn next(helper: &mut BufReader<UnixStream>) -> Option<ToHelper> {
    loop {
        let mut line = String::new();
        if helper.read_line(&mut line).unwrap() == 0 {
            return None;
        }
        match serde_json::from_str(&line).unwrap() {
            ToHelper::Is(_) => {}
            said => return Some(said),
        }
    }
}

fn ask_as_helper(socket: &Path, question: &FromHelper) -> (BufReader<UnixStream>, Token) {
    let stream = UnixStream::connect(socket).unwrap();
    let report = Report::of(std::os::unix::process::parent_id());
    let report = report.unwrap().to_file().unwrap();
    let (_, checks) = UnixStream::pair().unwrap();
    send(&stream, question, &[report.as_fd(), checks.as_fd()]).unwrap();
    let limit = Some(Duration::from_secs(20));
    stream.set_read_timeout(limit).unwrap();
    let mut helper = BufReader::new(stream);
    match next(&mut helper) {
        Some(ToHelper::Keep(token)) => (helper, token),
        other => panic!("{other:?}"),
    }
}

/// Makes what the two units need, for `systemd/protocol-v2/test-units.sh`.
#[test]
#[ignore = "run by that script, in a virtual machine"]
fn make_a_dummy_store() {
    let target = PathBuf::from(std::env::var_os("DUMMY_STORE").unwrap());
    let keep = Keep::default();
    let store = Store::create(PrivateDirectory::open(&target).unwrap(), &keep).unwrap();
    // The script approves with this password.
    let emergency = NewDevice::Emergency {
        name: "Emergency".into(),
        passphrase: Passphrase::new(Zeroizing::new("dummy".to_owned())),
    };
    store.enrol_first_device(emergency).unwrap();
    fs::write(target.join("dummy_local_key"), &*keep.0.borrow()).unwrap();
}

#[test]
fn the_network_process_tells_systemd_that_it_is_alive() {
    let scratch = Scratch::new();
    let core = UnixListener::bind(scratch.0.join("core")).unwrap();
    let manager = UnixDatagram::bind(scratch.0.join("manager")).unwrap();
    manager
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let _network = Process::start(
        network_command(&scratch.0.join("core"))
            .env("NOTIFY_SOCKET", scratch.0.join("manager"))
            .env("WATCHDOG_USEC", "600000"),
    );
    let receive = || {
        let mut text = [0; 64];
        let length = manager.recv(&mut text).unwrap();
        String::from_utf8(text[..length].to_vec()).unwrap()
    };

    let (mut stream, _) = core.accept().unwrap();
    // Not ready before the core has answered.
    manager.set_nonblocking(true).unwrap();
    assert!(manager.recv(&mut [0]).is_err());
    manager.set_nonblocking(false).unwrap();
    let key = p256::SecretKey::from_slice(&[1; 32]).unwrap().public_key();
    let host_public_key = key.to_public_key_der().unwrap().into_vec();
    let host_public_key = host_public_key.try_into().unwrap();
    let welcome = ToNetwork::Welcome {
        host_public_key,
        relay: "relay.example".to_owned().try_into().unwrap(),
    };
    let (kind, body) = welcome.encode();
    let length = u32::try_from(1 + body.len()).unwrap().to_be_bytes();
    stream
        .write_all(&[&length[..], &[kind], &body].concat())
        .unwrap();

    assert_eq!(receive(), "READY=1");
    let start = Instant::now();
    for _ in 0..4 {
        assert_eq!(receive(), "WATCHDOG=1");
    }
    // Three pauses of a third of the limit, each well before the limit itself.
    assert!(start.elapsed() >= Duration::from_millis(550));
    assert!(start.elapsed() < Duration::from_millis(1700));
}

fn repository() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn every_unit_is_sandboxed() {
    for unit in [
        "alohomora-core.service",
        "alohomora-network.service",
        "alohomora-programs@.service",
    ] {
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

/// The settings that the design rests on. The score above would hardly notice if one went.
#[test]
fn the_units_keep_what_the_design_needs() {
    let required: [(&str, &[&str]); 6] = [
        (
            "alohomora-core.socket",
            &[
                "ListenStream=/run/alohomora-network.sock",
                "SocketUser=alohomora-network",
                "SocketMode=0600",
            ],
        ),
        (
            "alohomora-sudo.socket",
            &[
                "ListenStream=/run/alohomora-sudo.sock",
                "Service=alohomora-core.service",
                "SocketUser=root",
                "SocketMode=0600",
            ],
        ),
        (
            "alohomora-programs.socket",
            &[
                "ListenStream=/run/alohomora-programs.sock",
                "Service=alohomora-core.service",
                // Until somebody says whose programs may ask.
                "SocketUser=root",
                "SocketMode=0600",
            ],
        ),
        (
            "alohomora-programs@.service",
            &[
                "Type=notify",
                "WatchdogSec=60",
                "Restart=always",
                "User=%i",
                "BindsTo=user@%i.service",
                "LimitMEMLOCK=infinity",
                "LimitCORE=0",
                "CapabilityBoundingSet=",
                "NoNewPrivileges=yes",
                "PrivateNetwork=yes",
                "RestrictAddressFamilies=AF_UNIX",
                "ProtectSystem=strict",
                "ProtectHome=tmpfs",
            ],
        ),
        (
            "alohomora-core.service",
            &[
                "Sockets=alohomora-core.socket alohomora-sudo.socket alohomora-programs.socket",
                "Type=notify",
                "WatchdogSec=60",
                "LimitMEMLOCK=infinity",
                "LimitCORE=0",
                "StateDirectoryMode=0700",
                "RuntimeDirectory=alohomora",
                "RuntimeDirectoryMode=0700",
                "CapabilityBoundingSet=",
                "NoNewPrivileges=yes",
                "PrivateNetwork=yes",
                "RestrictAddressFamilies=AF_UNIX",
                "ProtectSystem=strict",
            ],
        ),
        (
            "alohomora-network.service",
            &[
                "Type=notify",
                "WatchdogSec=60",
                "Restart=always",
                "User=alohomora-network",
                "Group=alohomora-network",
                "LimitCORE=0",
                "MemoryMax=256M",
                "CapabilityBoundingSet=",
                "NoNewPrivileges=yes",
                "ProtectSystem=strict",
                "ProtectHome=yes",
                "ProtectProc=invisible",
                "InaccessiblePaths=-/var/lib/alohomora -/var/lib/alohomora-service -/run/alohomora -/run/credentials",
                "IPAddressDeny=localhost",
                "IPAddressDeny=link-local",
                "IPAddressAllow=127.0.0.53/32 127.0.0.54/32",
                "NoExecPaths=/",
            ],
        ),
    ];
    for (unit, settings) in required {
        let path = repository().join("systemd/protocol-v2").join(unit);
        let text = fs::read_to_string(path).unwrap();
        for setting in settings {
            assert!(
                text.lines().any(|line| line == *setting),
                "{unit} lacks {setting}"
            );
        }
        // A second line could undo the first: only these settings add up.
        let adds_up = [
            "IPAddress",
            "SystemCallFilter=",
            "InaccessiblePaths=",
            "ExecPaths=",
        ];
        let names: Vec<_> = text
            .lines()
            .filter(|line| !line.starts_with('#') && line.contains('='))
            .filter(|line| !adds_up.iter().any(|name| line.starts_with(name)))
            .map(|line| line.split_once('=').unwrap().0)
            .collect();
        let once: std::collections::BTreeSet<_> = names.iter().collect();
        assert_eq!(names.len(), once.len(), "{unit} repeats a setting");
    }
}

#[test]
fn nothing_installs_the_new_units() {
    let scripts = fs::read_dir(repository().join("pam")).unwrap();
    let scripts = scripts.map(|entry| entry.unwrap().path());
    for script in scripts.filter(|path| path.is_file()) {
        let text = fs::read_to_string(&script).unwrap();
        for new in [
            "protocol-v2",
            "alohomora-core",
            "alohomora-network",
            "alohomora-sudo.",
            "alohomora-programs",
        ] {
            assert!(!text.contains(new), "{script:?} mentions {new}");
        }
    }
}
