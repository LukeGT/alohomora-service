//! The root core of Protocol v2. It holds every key and never touches the network; see
//! `pass_secret_service::root_core` and `systemd/protocol-v2/`.
//!
//! So far it only opens the store and serves the network process. It creates no request, so it asks
//! for no connection to a phone and answers none.

use std::{
    env,
    error::Error,
    path::{Path, PathBuf},
    process::ExitCode,
};

use pass_secret_service::{
    boundary::RelayName,
    root_core::{
        disk::PrivateDirectory,
        keys::LocalKey,
        network_link::{self, Event, Link, NetworkUser, Phones},
        process::protect_memory,
        store::Store,
    },
    service_manager,
};
use tokio::net::UnixListener;
use zeroize::Zeroizing;

fn main() -> ExitCode {
    // Before anything else, also before there are threads: no key may exist without it.
    if let Err(error) = protect_memory() {
        eprintln!("Cannot keep memory off the disk, so the core does not start: {error}");
        return ExitCode::FAILURE;
    }
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            log::error!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let listener = service_manager::listener()?;
    listener.set_nonblocking(true)?;
    let relay = RelayName::try_from(env::var("ALOHOMORA_RELAY")?)?;
    let state = directory("STATE_DIRECTORY")?.join("current");
    let store = Store::open(PrivateDirectory::open(&state)?, local_key()?)?;

    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?
        .block_on(async {
            let listener = UnixListener::from_std(listener)?;
            let user = NetworkUser::owning(&listener)?;
            tokio::select! {
                never = network_link::serve(&listener, user, &store, &relay, &NoPhones) => match never {},
                end = service_manager::ready_and_alive() => match end? {},
            }
        })
}

/// One that systemd made for this service.
fn directory(variable: &str) -> Result<PathBuf, Box<dyn Error>> {
    env::var_os(variable)
        .map(PathBuf::from)
        .ok_or_else(|| format!("{variable} is not set").into())
}

/// The local key, as `LoadCredentialEncrypted=` unsealed it.
fn local_key() -> Result<LocalKey, Box<dyn Error>> {
    let path: &Path = &directory("CREDENTIALS_DIRECTORY")?.join("local_key");
    Ok(LocalKey::from_unsealed(Zeroizing::new(std::fs::read(
        path,
    )?))?)
}

/// Stands in until the core makes requests. It lets nobody in.
struct NoPhones;

impl Phones for NoPhones {
    async fn handle(&self, link: &Link, event: Event) {
        if let Event::PhoneConnected(phone) = event {
            log::warn!("A phone connected, though none may");
            let _ = link.close_phone(phone.id).await;
        }
    }
}
