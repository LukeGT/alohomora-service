//! Asking a phone during a restore, when there is no core yet.
//!
//! The phone is asked for a new backup password ([`alohomora_protocol::SetBackupPassword`]), since its
//! answer also brings the master key. The network process is the same as always, in its own sandbox. Here it
//! finds the store that is still in memory, and nobody else can ask for anything meanwhile: the sockets for
//! sudo and for programs are closed.

use std::{
    io,
    os::unix::fs::{chown, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use alohomora_protocol::{approval_request::Action, SetBackupPassword};
use rustix::process::getpid;
use tokio::{net::UnixListener, time::timeout};

use super::{failed, output_of, systemctl, Console, ToolError};
use crate::{
    boundary::RelayName,
    root_core::{
        commands::requester,
        disk::Disk,
        keys::{MasterKey, Passphrase},
        network_link::{self, NetworkUser},
        requests::{Question, Requests, Settings},
        store::Store,
        tasks::chosen_password,
    },
    wording,
};

/// Where the network process looks for the core. Its unit runs while this is there.
const SOCKET: &str = "/run/alohomora-network.sock";
const UNIT: &str = "alohomora-network.service";
/// They belong to a store that was moved away, and the first has the socket's place.
const OTHERS: [&str; 5] = [
    UNIT,
    "alohomora-core.socket",
    "alohomora-sudo.socket",
    "alohomora-programs.socket",
    "alohomora-core.service",
];
/// As for a pairing.
const LIFETIME: Duration = Duration::from_secs(15 * 60);
/// For telling the phone how it ended.
const STOP_TIMEOUT: Duration = Duration::from_secs(3);

/// The socket for the network process. Dropping it closes that, and stops the process.
pub struct Network {
    listener: UnixListener,
    user: NetworkUser,
    socket: PathBuf,
    settings: Settings,
    stop: fn(),
}

impl Drop for Network {
    fn drop(&mut self) {
        (self.stop)();
        let _ = std::fs::remove_file(&self.socket);
    }
}

impl Network {
    pub fn start() -> Result<Self, ToolError> {
        systemctl(&[&["stop"], &OTHERS[..]].concat())?;
        let user = output_of("systemctl", &["show", "-P", "User", UNIT])?;
        let user = String::from_utf8_lossy(&user).trim().to_owned();
        let uid = super::programs::uid_of(&user)?;
        let settings = Settings {
            lifetime: LIFETIME,
            ..Settings::default()
        };
        let network = Self::at(Path::new(SOCKET), uid, settings, || {
            let _ = systemctl(&["stop", UNIT]);
        })?;
        systemctl(&["start", "--no-block", UNIT])?;
        Ok(network)
    }

    pub(crate) fn at(
        socket: &Path,
        uid: u32,
        settings: Settings,
        stop: fn(),
    ) -> Result<Self, ToolError> {
        match std::fs::remove_file(socket) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
        let listener = UnixListener::bind(socket)?;
        // Until then it belongs to root, and the core's end compares who connects as well.
        std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
        chown(socket, Some(uid), None)?;
        Ok(Self {
            user: NetworkUser::owning(&listener)?,
            listener,
            socket: socket.to_owned(),
            settings,
            stop,
        })
    }

    /// Waits until a phone has chosen a password. Then `finish` stores everything, and the phone hears that
    /// it was approved only if that has worked.
    pub async fn choose_password<D: Disk + Send + Sync + 'static, T>(
        self,
        store: &Arc<Store<D>>,
        relay: &RelayName,
        console: &Console,
        finish: impl AsyncFnOnce(MasterKey, Passphrase) -> Result<T, ToolError>,
    ) -> Result<T, ToolError> {
        let (requests, worker) = Requests::new(store.clone(), self.settings.clone());
        let worker = tokio::spawn(worker);
        let work = async {
            let action = Action::SetBackupPassword(SetBackupPassword {});
            let question = Question::by_root(requester(getpid()), action, None);
            let question = question.map_err(|error| failed(error.to_string()))?;
            let ticket = requests.ask(question).await;
            let ticket = ticket.map_err(|error| {
                failed(format!("{}: {error}. {}", wording::NOT_ASKED, UNCHANGED))
            })?;
            let chosen = chosen_password(ticket, |status| {
                let _ = console.say(&format!("Request: {}.", wording::status(status)));
            });
            let (master, password, unstored) = chosen
                .await
                .map_err(|why| failed(format!("The request was {why}. {UNCHANGED}")))?;
            let finished = finish(master, password).await?;
            unstored.stored();
            Ok(finished)
        };
        let result = tokio::select! {
            never = network_link::serve(&self.listener, self.user, &**store, relay, &requests) => {
                match never {}
            }
            result = async {
                let result = tokio::select! {
                    result = work => result,
                    _ = tokio::signal::ctrl_c() => Err(ToolError::Interrupted),
                };
                // The phone hears how it ended.
                requests.stop().await;
                let _ = timeout(STOP_TIMEOUT, worker).await;
                result
            } => result,
        };
        result
    }
}

const UNCHANGED: &str = "Nothing was changed.";
