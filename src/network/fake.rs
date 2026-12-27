//! A transport that the test plays itself.

use tokio::sync::{mpsc, oneshot};

use super::{Command, Core, Host, Transport};
use crate::boundary::WakeOutcome;

/// What the network process gave its transport.
pub struct Playing {
    pub host: Host,
    pub core: Core,
    pub commands: mpsc::UnboundedReceiver<Command>,
    /// Dropping it stops the transport.
    pub _running: oneshot::Sender<()>,
}

pub struct FakeTransport(oneshot::Sender<Playing>);

impl FakeTransport {
    /// The second value arrives once the core has answered.
    pub fn new() -> (Self, oneshot::Receiver<Playing>) {
        let (give, playing) = oneshot::channel();
        (Self(give), playing)
    }
}

impl Transport for FakeTransport {
    async fn run(self, host: Host, core: Core, commands: mpsc::UnboundedReceiver<Command>) {
        let (running, stopped) = oneshot::channel();
        let playing = Playing {
            host,
            core,
            commands,
            _running: running,
        };
        if self.0.send(playing).is_ok() {
            let _ = stopped.await;
        }
    }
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
