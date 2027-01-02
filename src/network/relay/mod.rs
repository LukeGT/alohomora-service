//! The real transport: through the relay (9), with TLS to each phone inside (9.3).
//!
//! | Module | What it does |
//! | --- | --- |
//! | [`control`] | The one control connection: proof, admission, wakes, and which phones wait |
//! | [`phone`] | One phone: its data connection, TLS, and messages both ways |
//! | [`heartbeat`] | The WebSocket with a phone, and whether the phone is still there |
//! | [`tls`] | Who the two sides are to each other |
//! | [`dial`], [`socket`] | WebSockets to the relay |
//! | [`wire`], [`frame`] | The relay's frames, and the padded messages of a phone |
//!
//! It decides nothing: the core says when to be connected, who may connect and whom to wake.

mod control;
mod dial;
mod frame;
mod heartbeat;
mod phone;
mod socket;
#[cfg(test)]
mod tests;
mod tls;
mod wire;

#[cfg(test)]
use std::net::SocketAddr;
use std::{sync::Arc, time::Duration};

use log::{error, warn};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinSet,
    time::{timeout_at, Instant},
};
use tokio_rustls::TlsAcceptor;

use self::{
    control::{Taken, WakeOrder},
    dial::Dial,
    phone::PhoneQueues,
    tls::{acceptor, Admitted, TlsError},
};
#[cfg(test)]
use dial::Pipes;

use super::{Core, Host, Transport};
use crate::boundary::{Command, RelayName, WakeOutcome, HOST_PUBLIC_KEY_BYTES, WAKE_TIMEOUT};

/// Within [`WAKE_TIMEOUT`], with time left to say so.
const WAKE_ANSWER_TIMEOUT: Duration = WAKE_TIMEOUT.saturating_sub(Duration::from_secs(5));

/// What every part of the transport uses.
struct Station {
    host: Host,
    core: Core,
    dial: Dial,
    acceptor: TlsAcceptor,
    /// The last `Listen` or `Disconnect`.
    admitted: Admitted,
    phones: PhoneQueues,
}

/// For `alohomora doctor`: whether the relay answers. It needs no core.
pub async fn check_relay(relay: RelayName) -> Result<(), String> {
    // No host has this key, and nothing is signed with it.
    let public_key = [0; HOST_PUBLIC_KEY_BYTES];
    let dial = Dial::https(&Host { public_key, relay }).map_err(|error| error.to_string())?;
    control::answers(&dial).await
}

enum Reach {
    Https,
    #[cfg(test)]
    Local(SocketAddr),
    #[cfg(test)]
    Piped(Pipes),
}

pub struct RelayTransport(Reach);

impl RelayTransport {
    /// To the relay that the core names.
    pub fn https() -> Self {
        Self(Reach::Https)
    }

    /// To a relay in the same test, whatever name the core signs for.
    #[cfg(test)]
    pub fn local(address: SocketAddr) -> Self {
        Self(Reach::Local(address))
    }

    /// Without sockets, so that a test can also let the time pass.
    #[cfg(test)]
    fn piped(pipes: Pipes) -> Self {
        Self(Reach::Piped(pipes))
    }

    fn station(self, host: Host, core: Core, admitted: Admitted) -> Result<Station, TlsError> {
        let dial = match self.0 {
            Reach::Https => Dial::https(&host)?,
            #[cfg(test)]
            Reach::Local(address) => Dial::local(&host, address),
            #[cfg(test)]
            Reach::Piped(pipes) => Dial::piped(&host, pipes),
        };
        Ok(Station {
            acceptor: acceptor(&host, core.clone(), admitted.clone())?,
            dial,
            host,
            core,
            admitted,
            phones: PhoneQueues::default(),
        })
    }
}

impl Transport for RelayTransport {
    async fn run(self, host: Host, core: Core, commands: mpsc::UnboundedReceiver<Command>) {
        let (admit, admitted) = watch::channel(None);
        let station = match self.station(host, core, admitted) {
            Ok(station) => Arc::new(station),
            Err(error) => return error!("Cannot set up TLS: {error}"),
        };
        let (order, orders) = mpsc::unbounded_channel();
        tokio::select! {
            () = obey(&station, commands, &admit, &order) => {}
            never = control::keep_registered(&station, orders) => match never {},
        }
    }
}

/// What became of a wake, in time for the core.
async fn outcome_of(has_taken: Taken) -> WakeOutcome {
    let deadline = Instant::now() + WAKE_ANSWER_TIMEOUT;
    match timeout_at(deadline, has_taken).await {
        Ok(Ok(answer)) => match timeout_at(deadline, answer).await {
            Ok(Ok(outcome)) => outcome,
            // The relay has it, and may have sent it.
            _ => WakeOutcome::Failed,
        },
        _ => WakeOutcome::NotSent,
    }
}

/// Does what the core says, in its order. Nothing here waits for a phone or the relay.
async fn obey(
    station: &Station,
    mut commands: mpsc::UnboundedReceiver<Command>,
    admit: &watch::Sender<Option<crate::boundary::Admission>>,
    order: &mpsc::UnboundedSender<WakeOrder>,
) {
    let mut wakes = JoinSet::new();
    loop {
        let command = tokio::select! {
            command = commands.recv() => command,
            Some(_) = wakes.join_next() => continue,
        };
        match command {
            None => return,
            // Also if it says the same as before: with each new request, a pause has to end.
            Some(Command::Listen(admission)) => drop(admit.send_replace(Some(admission))),
            Some(Command::Disconnect) => drop(admit.send_replace(None)),
            Some(Command::Send {
                connection,
                message,
            }) => {
                if !station.phones.send(connection, message).await {
                    warn!("A phone does not take its messages, so its connection ends");
                }
            }
            Some(Command::ClosePhone { connection }) => station.phones.close(connection).await,
            Some(Command::Wake {
                wake,
                push_id,
                ttl_seconds,
                urgency,
                firebase_id,
            }) => {
                let (taken, has_taken) = oneshot::channel();
                // If this fails, so does the wait for it.
                let _ = order.send(WakeOrder {
                    wake,
                    push_id,
                    ttl_seconds,
                    urgency,
                    firebase_id,
                    taken,
                });
                let core = station.core.clone();
                wakes.spawn(async move {
                    let outcome = outcome_of(has_taken).await;
                    // Without the core, this process ends anyway.
                    let _ = core.wake_result(wake, outcome).await;
                });
            }
        }
    }
}
