//! The root core of Protocol v2. It holds every key and never touches the network; see
//! `pass_secret_service::root_core` and `systemd/protocol-v2/`.
//!
//! So far only sudo's helper can ask it for an approval, and the Secret Service is not connected yet.
//!
//! | Variable | What it sets |
//! | --- | --- |
//! | `ALOHOMORA_RELAY` | The relay's host name |
//! | `ALOHOMORA_REQUESTS_PER_MINUTE` | New requests of one user in a minute (5) |
//! | `ALOHOMORA_REQUEST_LIFETIME_SECONDS` | How long a request waits (3600, which is also the most) |

use std::{
    env,
    error::Error,
    ops::RangeInclusive,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use pass_secret_service::{
    boundary::RelayName,
    root_core::{
        disk::PrivateDirectory,
        keys::LocalKey,
        network_link::{self, NetworkUser},
        process::protect_memory,
        requests::{Requests, Settings},
        store::Store,
        sudo,
    },
    service_manager,
};
use rustix::process::geteuid;
use tokio::{
    net::UnixListener,
    signal::unix::{signal, Signal, SignalKind},
};
use zeroize::Zeroizing;

const STOP_TIMEOUT: Duration = Duration::from_secs(3);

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
    let [listener, helpers] =
        service_manager::listeners(["alohomora-core.socket", "alohomora-sudo.socket"])?;
    listener.set_nonblocking(true)?;
    helpers.set_nonblocking(true)?;
    let relay = RelayName::try_from(env::var("ALOHOMORA_RELAY")?)?;
    let state = directory("STATE_DIRECTORY")?.join("current");
    let store = Arc::new(Store::open(PrivateDirectory::open(&state)?, local_key()?)?);
    let settings = settings()?;

    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?
        .block_on(async {
            let listener = UnixListener::from_std(listener)?;
            let helpers = UnixListener::from_std(helpers)?;
            let user = NetworkUser::owning(&listener)?;
            // Before anything else runs, so that it never ends without closing the connections.
            let told = signal(SignalKind::terminate())?;
            let (requests, worker) = Requests::new(store.clone(), settings);
            tokio::select! {
                never = network_link::serve(&listener, user, &*store, &relay, &requests) => match never {},
                never = sudo::serve(&helpers, &requests, store.clone(), geteuid()) => match never {},
                end = worker => Ok(end?),
                () = stop_when_told(told, &requests) => Ok(()),
                end = service_manager::ready_and_alive() => match end? {},
            }
        })
}

/// When systemd stops the service, the phones' connections end. sudo's requests go on when it is
/// started again (6.6).
async fn stop_when_told(mut told: Signal, requests: &Requests) {
    told.recv().await;
    requests.stop().await;
    // The work ends by itself before that, unless a phone does not take the message.
    tokio::time::sleep(STOP_TIMEOUT).await;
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

/// A whole number from the environment, if it is set.
fn number(variable: &str, allowed: RangeInclusive<u32>) -> Result<Option<u32>, Box<dyn Error>> {
    let Some(text) = env::var_os(variable) else {
        return Ok(None);
    };
    let number = text.to_str().and_then(|text| text.parse().ok());
    let number = number.filter(|number| allowed.contains(number));
    let wrong = || {
        format!(
            "{variable} must be from {} to {}",
            allowed.start(),
            allowed.end()
        )
    };
    Ok(Some(number.ok_or_else(wrong)?))
}

fn settings() -> Result<Settings, Box<dyn Error>> {
    let default = Settings::default();
    let per_minute = number("ALOHOMORA_REQUESTS_PER_MINUTE", 1..=1000)?;
    let lifetime = number("ALOHOMORA_REQUEST_LIFETIME_SECONDS", 1..=3600)?;
    Ok(Settings {
        requests_per_minute: per_minute.map_or(default.requests_per_minute, |most| most as usize),
        lifetime: lifetime.map_or(default.lifetime, |seconds| {
            Duration::from_secs(seconds.into())
        }),
        ..default
    })
}
