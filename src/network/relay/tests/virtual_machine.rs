//! The phone's end for `pam/protocol-v2/test_sudo.py`, which tests the real sudo, the real core and its
//! units in a throwaway virtual machine. This takes the place of the network process there, with a
//! stand-in for the relay and a simulated phone.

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
        requests::tests::phone::{check, Shows},
        store::{NewDevice, Store},
        tests::support::PHONE,
        Result,
    },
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
    let key = store.host_key().public_key().unwrap();
    fs::write(place.join("host_public_key"), key).unwrap();
}

/// What the phone does with a request, as the file `phone` says.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Habit {
    Approve,
    Deny,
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
            panic!("not sudo");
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
    let way = Way {
        host: fs::read(directory.join("host_public_key")).unwrap(),
        relay: relay.address,
    };
    let address = relay.address;
    tokio::spawn(async move {
        loop {
            let socket = Path::new("/run/alohomora-network.sock");
            let transport = RelayTransport::local(address);
            let _ = network::run(socket, 0, transport, std::future::pending()).await;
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
        if Habit::now(&directory) != Habit::Away {
            if let Ok(session) = way.connect(&PHONE).await {
                visit(session, &way, &directory, &log).await;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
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
            Habit::Hold | Habit::Away => Vec::new(),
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
