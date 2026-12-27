//! The network process: it carries messages between the core and the phones, and holds no secret of
//! the host's (5.7).
//!
//! It runs as a user of its own, in a sandbox (`systemd/protocol-v2/`), and uses nothing of
//! [`crate::root_core`]. If anything goes wrong with the core's connection it stops, and systemd
//! starts a new one, which knows nothing of the old one's phones.
//!
//! The way to the phones is a [`Transport`]. There is no real one yet, only [`NoTransport`].

mod core;
#[cfg(test)]
pub mod fake;
#[cfg(test)]
mod tests;

use std::{convert::Infallible, future::Future, io, path::Path};

use tokio::{net::UnixStream, sync::mpsc, task::JoinSet};

use crate::boundary::{
    read_frame, Admission, ConnectionId, FirebaseId, FrameError, Payload, PushId, RelayName,
    ToNetwork, Urgency, WakeId, WakeOutcome, HOST_PUBLIC_KEY_BYTES,
};
pub use core::{Core, CoreGone};

#[derive(Debug, thiserror::Error)]
pub enum NetworkError {
    #[error("cannot reach the core: {0}")]
    Connect(io::Error),
    #[error("the core's socket belongs to user {0}")]
    WrongUser(u32),
    #[error("the core: {0}")]
    Core(#[from] FrameError),
    #[error("the core sent something out of place")]
    OutOfPlace,
    #[error("the transport stopped")]
    TransportStopped,
}

/// What a transport needs to know about the host. None of it is secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    /// DER SubjectPublicKeyInfo. Its hash is the host's pin.
    pub public_key: [u8; HOST_PUBLIC_KEY_BYTES],
    pub relay: RelayName,
}

/// What the core wants done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Be connected to the relay, and let only these phones in. Replaces the admission before it;
    /// connections of phones that are not in it any more have to end.
    Listen(Admission),
    /// End every connection.
    Disconnect,
    Send {
        connection: ConnectionId,
        message: Payload,
    },
    ClosePhone(ConnectionId),
    Wake {
        wake: WakeId,
        push_id: PushId,
        firebase_id: FirebaseId,
        ttl_seconds: u32,
        urgency: Urgency,
    },
}

/// The way to the phones: the relay, TLS and the frames of 6.13.
pub trait Transport: Send + 'static {
    /// Does what `commands` say and reports to `core`, for as long as the core is there. It runs as a
    /// task of its own, which is stopped when the core goes away.
    fn run(
        self,
        host: Host,
        core: Core,
        commands: mpsc::UnboundedReceiver<Command>,
    ) -> impl Future<Output = ()> + Send;
}

/// Reaches nobody. Every wake fails.
pub struct NoTransport;

impl Transport for NoTransport {
    async fn run(self, _host: Host, core: Core, mut commands: mpsc::UnboundedReceiver<Command>) {
        while let Some(command) = commands.recv().await {
            if let Command::Wake { wake, .. } = command {
                if core.wake_result(wake, WakeOutcome::Failed).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// Connects to the core at `socket`, which has to run as `core_user`, and works until one of the two
/// fails. `ready` runs along once the core has answered.
pub async fn run(
    socket: &Path,
    core_user: u32,
    transport: impl Transport,
    ready: impl Future<Output = io::Result<Infallible>>,
) -> Result<Infallible, NetworkError> {
    let stream = UnixStream::connect(socket)
        .await
        .map_err(NetworkError::Connect)?;
    let peer = stream.peer_cred().map_err(NetworkError::Connect)?.uid();
    if peer != core_user {
        return Err(NetworkError::WrongUser(peer));
    }
    let (mut reader, writer) = stream.into_split();
    let (
        ToNetwork::Welcome {
            host_public_key: public_key,
            relay,
        },
        _,
    ) = read_frame(&mut reader).await?
    else {
        return Err(NetworkError::OutOfPlace);
    };

    let (core, writing) = Core::new(writer);
    // Without a limit, so that a transport which waits for a signature cannot hold up its own answer.
    // The core is trusted not to send more than it should.
    let (give, commands) = mpsc::unbounded_channel();
    let reading = async {
        loop {
            let command = match read_frame(&mut reader).await?.0 {
                ToNetwork::Welcome { .. } => return Err(NetworkError::OutOfPlace),
                ToNetwork::Signature { call, signature } => {
                    core.answered(call, signature);
                    continue;
                }
                ToNetwork::Listen(admission) => Command::Listen(admission),
                ToNetwork::Disconnect => Command::Disconnect,
                ToNetwork::Send {
                    connection,
                    message,
                } => Command::Send {
                    connection,
                    message,
                },
                ToNetwork::ClosePhone { connection } => Command::ClosePhone(connection),
                ToNetwork::Wake {
                    wake,
                    push_id,
                    ttl_seconds,
                    urgency,
                    firebase_id,
                } => Command::Wake {
                    wake,
                    push_id,
                    firebase_id,
                    ttl_seconds,
                    urgency,
                },
            };
            give.send(command)
                .map_err(|_| NetworkError::TransportStopped)?;
        }
    };
    let host = Host { public_key, relay };
    // Not in this task: a transport that waits in `sign_tls_blocking` would hold up its own answer.
    let mut transport_task = JoinSet::new();
    transport_task.spawn(transport.run(host, core.clone(), commands));
    tokio::select! {
        end = reading => end,
        end = writing => Err(end.into()),
        _ = transport_task.join_next() => Err(NetworkError::TransportStopped),
        end = ready => end.map_err(NetworkError::Connect),
    }
}
