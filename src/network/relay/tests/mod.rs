//! The network process, the core and a phone together, through a relay.
//!
//! Each scenario is there twice: against a stand-in for the relay, and against the relay's own code. That is
//! not published yet, so those tests are ignored unless asked for:
//!
//! ```sh
//! (cd <the relay's directory> && npm ci && npm run generate)
//! ALOHOMORA_RELAY_CODE=<the relay's directory> cargo test --lib with_the_real_relay -- --ignored --test-threads=1
//! ```

mod handshakes;
mod pairing;
mod phone;
mod relays;
mod scenarios;
mod transport;

use std::{io, sync::Arc, time::Duration};

use rustix::process::geteuid;
use tokio::{
    net::UnixListener,
    sync::watch,
    task::{JoinHandle, JoinSet},
    time::timeout,
};

use self::{
    phone::Way,
    relays::{Kind, Relay, RELAY},
};
use super::RelayTransport;
use crate::{
    control::SOCKET_NAME,
    network,
    root_core::{
        commands,
        network_link::{serve, NetworkUser},
        pairing::{
            attestation::tests::Maker, tests::settings as pairing_settings, Pairing, WINDOW,
        },
        requests::{Question, Requests, Settings, Status, Ticket},
        store::Store,
        tests::{sim_disk::SimDisk, support::Sample},
    },
};

/// A relay, and a host with [`crate::root_core::tests::support::PHONE`] paired.
struct World {
    relay: Relay,
    requests: Requests,
    store: Arc<Store<SimDisk>>,
    way: Way,
    /// Where the `alohomora` command finds the core.
    commands: std::path::PathBuf,
    /// Whose keys count as genuine.
    maker: Maker,
    worker: JoinHandle<io::Result<()>>,
    host: JoinSet<()>,
    _directory: Directory,
}

struct Directory(std::path::PathBuf);

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The real times, but for those that a test would have to wait for.
fn settings() -> Settings {
    let mut settings = Settings::default();
    settings.times.push = Duration::from_millis(100);
    settings.times.farewell = Duration::from_millis(500);
    settings.times.linger = Duration::from_secs(2);
    settings
}

impl World {
    async fn new(kind: Kind) -> Self {
        Self::with(kind, Sample::new().store, settings(), None).await
    }

    async fn with(
        kind: Kind,
        store: Store<SimDisk>,
        settings: Settings,
        wakes_today: Option<usize>,
    ) -> Self {
        Self::with_window(kind, store, settings, wakes_today, WINDOW).await
    }

    /// `window` is how long a pairing may take.
    async fn with_window(
        kind: Kind,
        store: Store<SimDisk>,
        settings: Settings,
        wakes_today: Option<usize>,
        window: Duration,
    ) -> Self {
        let relay = Relay::start(kind, wakes_today).await;
        let store = Arc::new(store);
        let name = format!("alohomora-end-to-end-{}", uuid::Uuid::new_v4());
        let directory = Directory(std::env::temp_dir().join(name));
        std::fs::create_dir(&directory.0).unwrap();
        let socket = directory.0.join("socket");
        let listener = UnixListener::bind(&socket).unwrap();
        let (requests, worker) = Requests::new(store.clone(), settings);

        let mut host = JoinSet::new();
        let worker = tokio::spawn(worker);
        host.spawn({
            let (store, requests) = (store.clone(), requests.clone());
            async move {
                let user = NetworkUser::owning(&listener).unwrap();
                let relay = RELAY.to_owned().try_into().unwrap();
                match serve(&listener, user, &*store, &relay, &requests).await {}
            }
        });
        let address = relay.address;
        host.spawn(async move {
            // As systemd does.
            loop {
                let transport = RelayTransport::local(address);
                let user = geteuid().as_raw();
                let _ = network::run(&socket, user, transport, std::future::pending()).await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        let maker = Maker::new();
        let commands = commands::listen(&directory.0).unwrap();
        let pairing = Arc::new(Pairing {
            store: store.clone(),
            requests: requests.clone(),
            settings: pairing_settings(RELAY, &maker, window),
        });
        let user = geteuid().as_raw();
        host.spawn(async move { match commands::serve(&commands, user, pairing).await {} });
        let way = Way {
            host: store.host_key().public_key().unwrap(),
            relay: address,
        };
        Self {
            relay,
            requests,
            store,
            way,
            commands: directory.0.join(SOCKET_NAME),
            maker,
            worker,
            host,
            _directory: directory,
        }
    }

    async fn ask(&self, question: Question) -> Ticket {
        self.requests.ask(question).await.unwrap()
    }
}

async fn reaches(status: &mut watch::Receiver<Status>, wanted: Status) {
    let reached = status.wait_for(|status| *status == wanted);
    let reached = timeout(Duration::from_secs(20), reached).await;
    assert!(matches!(reached, Ok(Ok(_))), "not {wanted:?}");
}

/// Makes a test of each scenario for each relay.
macro_rules! with_each_relay {
    ($($name:ident),+ $(,)?) => {
        mod with_a_stand_in {
            $(#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn $name() {
                super::within_time(super::$name(super::Kind::StandIn)).await;
            })+
        }

        mod with_the_real_relay {
            $(#[ignore = "needs the relay's code"]
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn $name() {
                super::within_time(super::$name(super::Kind::Real)).await;
            })+
        }
    };
}
use with_each_relay;
