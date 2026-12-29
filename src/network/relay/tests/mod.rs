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
mod phone;
mod relays;
mod restarts;
mod scenarios;
mod transport;
mod virtual_machine;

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
    network,
    root_core::{
        network_link::{serve, NetworkUser},
        requests::{Question, Requests, Settings, Status, Ticket},
        store::Store,
        sudo,
        tests::{sim_disk::SimDisk, support::Sample},
    },
};

/// A relay, and a host with [`crate::root_core::tests::support::PHONE`] paired.
struct World {
    relay: Relay,
    requests: Requests,
    store: Arc<Store<SimDisk>>,
    way: Way,
    worker: JoinHandle<io::Result<()>>,
    settings: Settings,
    /// The sockets of the network process and of sudo's helpers. As with systemd, they stay open
    /// while there is no core.
    sockets: [std::os::unix::net::UnixListener; 2],
    /// What the core does, apart from `worker`.
    core: JoinSet<()>,
    _network: JoinSet<()>,
    directory: Directory,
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
    // For the tests of restarts, which set it.
    settings.times.gather = Duration::ZERO;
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
        let relay = Relay::start(kind, wakes_today).await;
        let store = Arc::new(store);
        let name = format!("alohomora-end-to-end-{}", uuid::Uuid::new_v4());
        let directory = Directory(std::env::temp_dir().join(name));
        std::fs::create_dir(&directory.0).unwrap();
        let socket = directory.0.join("socket");
        let sockets = [&socket, &directory.0.join("sudo")].map(|path| {
            let socket = std::os::unix::net::UnixListener::bind(path).unwrap();
            socket.set_nonblocking(true).unwrap();
            socket
        });
        let (requests, worker, core) = start_core(&store, &settings, &sockets);

        let address = relay.address;
        let mut network = JoinSet::new();
        network.spawn(async move {
            // As systemd does.
            loop {
                let transport = RelayTransport::local(address);
                let user = geteuid().as_raw();
                let _ = network::run(&socket, user, transport, std::future::pending()).await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        let way = Way {
            host: store.host_key().public_key().unwrap(),
            relay: address,
        };
        Self {
            relay,
            requests,
            store,
            way,
            worker,
            settings,
            sockets,
            core,
            _network: network,
            directory,
        }
    }

    /// As if the core was killed. Nobody is told anything, and all that it knew is gone.
    async fn kill_core(&mut self) {
        self.worker.abort();
        let _ = (&mut self.worker).await;
        self.core.shutdown().await;
    }

    /// As systemd does before an upgrade.
    async fn stop_core(&mut self) {
        self.requests.stop().await;
        let end = timeout(Duration::from_secs(5), &mut self.worker).await;
        end.expect("it went on").unwrap().unwrap();
        self.core.shutdown().await;
    }

    fn start_core(&mut self) {
        let started = start_core(&self.store, &self.settings, &self.sockets);
        (self.requests, self.worker, self.core) = started;
    }

    async fn ask(&self, question: Question) -> Ticket {
        self.requests.ask(question).await.unwrap()
    }
}

fn start_core(
    store: &Arc<Store<SimDisk>>,
    settings: &Settings,
    sockets: &[std::os::unix::net::UnixListener; 2],
) -> (Requests, JoinHandle<io::Result<()>>, JoinSet<()>) {
    let [network, helpers] = sockets
        .each_ref()
        .map(|socket| UnixListener::from_std(socket.try_clone().unwrap()).unwrap());
    let (requests, worker) = Requests::new(store.clone(), settings.clone());
    let mut core = JoinSet::new();
    core.spawn({
        let (store, requests) = (store.clone(), requests.clone());
        async move {
            let user = NetworkUser::owning(&network).unwrap();
            let relay = RELAY.to_owned().try_into().unwrap();
            match serve(&network, user, &*store, &relay, &requests).await {}
        }
    });
    core.spawn({
        let (store, requests) = (store.clone(), requests.clone());
        async move { match sudo::serve(&helpers, &requests, store, geteuid()).await {} }
    });
    (requests, tokio::spawn(worker), core)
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
