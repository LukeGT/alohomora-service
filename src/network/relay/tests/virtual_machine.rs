//! The phone's end for `tests/vm/test_sudo.py` and `tests/vm/test_install.py`, which test the real
//! sudo, the real core and its units in a throwaway virtual machine. This takes the place of the network process there, with a
//! stand-in for the relay and a simulated phone. The files in its directory are how the scripts talk to it:
//!
//! | File | What it holds |
//! | --- | --- |
//! | `phone` | A [`Habit`] |
//! | `link` | What `alohomora setup` printed, if the phone is to be paired |
//! | `token` | What the phone keeps from that pairing |
//! | `log` | One line of JSON for everything that happens |

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

use alohomora_protocol::{approval_request::Action, host_message::Body, Shown};
use zeroize::Zeroizing;

use super::{
    phone::{Session, Way},
    relays::{Kind, Relay},
    RelayTransport,
};
use crate::{
    network,
    root_core::{
        disk::PrivateDirectory,
        keys::{LocalKey, LocalKeySealer, Passphrase},
        pairing::{attestation::tests::Maker, tests::phone::NewPhone},
        requests::tests::phone::{check, Shows},
        store::{NewDevice, Store},
        tests::support::{NEW_PASSWORD, PHONE},
        Result,
    },
    service_manager::ready_and_alive,
};

const DIRECTORY: &str = "ALOHOMORA_TEST_DIRECTORY";

fn directory() -> PathBuf {
    std::env::var_os(DIRECTORY).unwrap().into()
}

/// Leaves the dummy key in the directory, for the script to seal.
struct Leave(PathBuf);

impl LocalKeySealer for Leave {
    fn seal(&self, local_key: &LocalKey) -> Result<Vec<u8>> {
        local_key.expose(|key| fs::write(self.0.join("dummy_local_key"), key))?;
        Ok(b"sealed".to_vec())
    }

    fn unseal(&self, _sealed: &[u8]) -> Result<LocalKey> {
        LocalKey::from_unsealed(Zeroizing::new(fs::read(self.0.join("dummy_local_key"))?))
    }
}

#[test]
#[ignore = "run in a virtual machine"]
fn make_a_store_with_a_phone() {
    let place = directory();
    let store = Store::create(
        PrivateDirectory::open(&place).unwrap(),
        &Leave(place.clone()),
    );
    let store = store.unwrap();
    let passphrase = || Passphrase::new(Zeroizing::new("backup of the tests".to_owned()));
    let emergency = store.enrol_first_device(NewDevice::Emergency {
        name: "Emergency".into(),
        passphrase: passphrase(),
    });
    let master = store
        .open_emergency(&emergency.unwrap(), &passphrase())
        .unwrap();
    store.add_device(&master, PHONE.new_device(), None).unwrap();
    let address = &PHONE.firebase_id;
    store.set_push_address(&PHONE.id(), address).unwrap();
}

/// What the phone does with a request, as the file `phone` says.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Habit {
    Approve,
    Deny,
    /// It denies the newer of two, and blocks the user. The other stays.
    Block,
    /// It looks at them.
    Hold,
    /// It is not connected.
    Away,
}

impl Habit {
    fn now(directory: &Path) -> Self {
        match fs::read_to_string(directory.join("phone")).unwrap().trim() {
            "approve" => Self::Approve,
            "deny" => Self::Deny,
            "block" => Self::Block,
            "hold" => Self::Hold,
            "away" => Self::Away,
            other => panic!("{other:?}"),
        }
    }
}

struct Log(PathBuf);

impl Log {
    /// One line of JSON.
    fn note(&self, event: &serde_json::Value) {
        let file = OpenOptions::new().append(true).create(true).open(&self.0);
        file.unwrap()
            .write_all(format!("{event}\n").as_bytes())
            .unwrap();
    }

    fn request(&self, shows: &Shows) {
        let Some(Action::Sudo(sudo)) = &shows.request.action else {
            // What a program asks. The script knows what that was.
            let id = hex::encode(&shows.request.request_id);
            return self.note(&serde_json::json!({ "event": "program", "id": id }));
        };
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        let maybe = |bytes: &Option<Vec<u8>>| bytes.as_deref().map(text);
        let arguments = sudo.argv.iter().map(|argument| text(&argument.start));
        let kept = sudo.preserved_environment.iter();
        let kept = kept.map(|kept| (kept.name.clone(), text(&kept.value.as_ref().unwrap().start)));
        let requester = shows.request.requester.as_ref().unwrap();
        self.note(&serde_json::json!({
            "event": "request",
            "id": hex::encode(&shows.request.request_id),
            "hash": shows.hash.to_string(),
            "remaining": shows.remaining_ms,
            "user": requester.username,
            "chain": requester.chain.iter().map(|process| &process.comm).collect::<Vec<_>>(),
            "argv": arguments.collect::<Vec<_>>(),
            "operation": sudo.operation().as_str_name(),
            "input": sudo.standard_input().as_str_name(),
            "input_path": maybe(&sudo.input_path),
            "writers": sudo.input_writers.iter().map(|writer| &writer.comm).collect::<Vec<_>>(),
            "directory": text(&sudo.working_directory),
            "command": maybe(&sudo.resolved_command),
            "command_target": maybe(&sudo.command_target),
            "shell": maybe(&sudo.shell),
            "target": sudo.target_user,
            "group": sudo.target_group,
            "terminal": sudo.terminal,
            "grace": sudo.grace_seconds,
            "non_interactive": sudo.non_interactive,
            "omitted": sudo.omitted_arguments.as_ref().map(|omitted| omitted.count),
            "more_changeable": sudo.omitted_changeable_files,
            "changeable": sudo.changeable_files.iter().map(|file| text(file)).collect::<Vec<_>>(),
            "kept": kept.collect::<Vec<_>>(),
        }));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run in a virtual machine"]
async fn act_as_the_network_and_a_phone() {
    let directory = directory();
    let log = Log(directory.join("log"));
    let relay = Relay::start(Kind::StandIn, None).await;
    let address = relay.address;
    tokio::spawn(async move {
        loop {
            let socket = Path::new("/run/alohomora-network.sock");
            let transport = RelayTransport::local(address);
            let _ = network::run(socket, 0, transport, ready_and_alive()).await;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    let pushes = relay.pushes.clone();
    let push_log = Log(directory.join("log"));
    tokio::spawn(async move {
        let mut noted = 0;
        loop {
            let new: Vec<_> = {
                let pushes = pushes.lock().unwrap();
                pushes[noted..].iter().map(|push| push.is_urgent).collect()
            };
            noted += new.len();
            for is_urgent in new {
                push_log.note(&serde_json::json!({ "event": "push", "urgent": is_urgent }));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    log.note(&serde_json::json!({ "event": "ready" }));
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let host = relay.host_key.lock().unwrap().clone();
        let Some(host) = host.filter(|_| Habit::now(&directory) != Habit::Away) else {
            continue;
        };
        let relay = relay.address;
        let way = Way { host, relay };
        let link = fs::read_to_string(directory.join("link")).ok();
        let token = fs::read(directory.join("token")).ok();
        let session = match (link, token) {
            (Some(link), None) => pair(&way, &link, &directory, &log).await,
            (_, Some(token)) => way.connect_with(&PHONE, &token).await.ok(),
            (None, None) => way.connect(&PHONE).await.ok(),
        };
        if let Some(session) = session {
            visit(session, &way, &directory, &log).await;
        }
    }
}

/// Opens the link, shows the code, and chooses the backup password once the code was passed on. `None` if
/// the host does not go on with it.
async fn pair(way: &Way, link: &str, directory: &Path, log: &Log) -> Option<Session<'static>> {
    let new = NewPhone::new(&PHONE, &Maker::new(), link.trim());
    let mut session = way.connect_to_pair(&PHONE, &new.pair_token()).await.ok()?;
    let Some(Body::PairCommit(commit)) = session.next().await else {
        return None;
    };
    let sent = new.request(&commit);
    session.say(sent.request.clone()).await;
    let Some(Body::PairReveal(reveal)) = session.next().await else {
        return None;
    };
    let code = new.code(&sent, &reveal).unwrap();
    log.note(&serde_json::json!({ "event": "code", "code": code, "host": reveal.host_name }));
    let Some(Body::PairTrial(trial)) = session.next().await else {
        return None;
    };
    let answer = new.trial(&way.host, &trial);
    session.say(answer.approve_with(&PHONE, NEW_PASSWORD)).await;
    let Some(Body::PairComplete(_)) = session.next().await else {
        return None;
    };
    fs::write(directory.join("token"), &trial.relay_token).unwrap();
    log.note(&serde_json::json!({ "event": "paired" }));
    Some(session)
}

/// Until the host closes the connection, or the phone is to be away.
async fn visit(mut session: Session<'static>, way: &Way, directory: &Path, log: &Log) {
    let mut open: Vec<Shows> = Vec::new();
    loop {
        let habit = Habit::now(directory);
        if habit == Habit::Away {
            return session.leave().await;
        }
        let answers: Vec<_> = match habit {
            Habit::Approve => open.drain(..).map(|shows| shows.approve(&PHONE)).collect(),
            Habit::Deny => open.drain(..).map(|shows| shows.deny(false)).collect(),
            Habit::Block if open.len() > 1 => {
                open.pop().iter().map(|shows| shows.deny(true)).collect()
            }
            Habit::Block | Habit::Hold | Habit::Away => Vec::new(),
        };
        for answer in answers {
            session.say(answer).await;
        }
        let tick = tokio::time::sleep(Duration::from_millis(20));
        let body = tokio::select! {
            body = session.next() => body,
            () = tick => continue,
        };
        match body {
            Some(Body::Pending(pending)) => {
                let shows = check(&PHONE, &way.host, pending).unwrap();
                log.request(&shows);
                session.say(shows.received(Shown::Notified)).await;
                open.push(shows);
            }
            Some(Body::Settled(settled)) => {
                open.retain(|shows| shows.hash.as_bytes()[..] != settled.request_hash);
                log.note(&serde_json::json!({
                    "event": "settled",
                    "hash": hex::encode(&settled.request_hash),
                    "outcome": settled.outcome().as_str_name(),
                }));
            }
            Some(Body::AllPendingSent(_)) => {
                log.note(&serde_json::json!({ "event": "listed", "waiting": open.len() }));
            }
            None => return log.note(&serde_json::json!({ "event": "disconnected" })),
            Some(other) => panic!("{other:?}"),
        }
    }
}
