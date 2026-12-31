//! The host's control connection to the relay (9.2, 9.3), held while the core wants to be reachable.

use std::{collections::BTreeMap, convert::Infallible, sync::Arc, time::Duration};

use log::{info, warn};
use rand::{thread_rng, Rng};
use sha2::{Digest, Sha256};
use tokio::{
    sync::{mpsc, oneshot, Semaphore},
    task::JoinSet,
    time::{sleep, sleep_until, timeout, Instant},
};

use super::{
    dial::{Dial, End},
    phone,
    socket::{Ended, Socket},
    tls::admission_is,
    wire::{self, RelayWakeOutcome, Said, ToRelayBody, WakePriority, CLOSED_OVER_LIMIT},
    Station,
};
use crate::{
    boundary::{Admission, FirebaseId, PushId, Urgency, WakeId, WakeOutcome},
    network::CoreGone,
};

/// For connecting, the proof and the relay's word that it holds.
const REGISTER_TIMEOUT: Duration = Duration::from_secs(15);
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(60);
/// A connection that lasted this long was a good one, so the next pause is short again.
const LASTED: Duration = Duration::from_secs(60);
/// If the day's wakes are used up, the relay refuses a wake and then closes the connection. So a
/// refusal is only told once this has passed without that.
const REFUSAL_PAUSE: Duration = Duration::from_secs(2);
/// How many phones may be in the middle of connecting. Each holds up a thread while the core signs.
const MAX_ATTEMPTS: usize = 8;

/// One wake that the core asked for.
pub struct WakeOrder {
    pub wake: WakeId,
    pub push_id: PushId,
    pub ttl_seconds: u32,
    pub urgency: Urgency,
    pub firebase_id: FirebaseId,
    /// Told when the order goes to the relay, with where the outcome will come. Dropping this one
    /// means [`WakeOutcome::NotSent`], and dropping that one [`WakeOutcome::Failed`].
    pub taken: oneshot::Sender<oneshot::Receiver<WakeOutcome>>,
}

pub type Taken = oneshot::Receiver<oneshot::Receiver<WakeOutcome>>;

impl WakeOrder {
    fn frame(&self) -> ToRelayBody {
        let priority = match self.urgency {
            Urgency::High => WakePriority::High,
            Urgency::Normal => WakePriority::Normal,
        };
        let wake = wire::Wake {
            id: Some(self.wake.0),
            fid: self.firebase_id.as_str().to_owned(),
            ttl_seconds: self.ttl_seconds,
            data: self.push_id.as_bytes().to_vec(),
            priority: priority.into(),
        };
        ToRelayBody::Wake(wake)
    }
}

fn admit(admission: &Admission) -> ToRelayBody {
    let paired = admission.phones().iter().map(|phone| &phone.relay_token);
    let token_hashes = paired
        .chain(admission.pairing())
        .map(|token| Sha256::digest(token.as_bytes()).to_vec())
        .collect();
    ToRelayBody::Admit(wire::Admit { token_hashes })
}

#[derive(Debug, thiserror::Error)]
enum Lost {
    #[error(transparent)]
    Ended(#[from] Ended),
    #[error("it did not answer in time")]
    TooSlow,
    #[error("it sent a frame that is out of place")]
    OutOfPlace,
    #[error(transparent)]
    CoreGone(#[from] CoreGone),
}

/// Connects whenever the core wants it, and again whenever the connection is lost.
pub async fn keep_registered(
    station: &Arc<Station>,
    mut orders: mpsc::UnboundedReceiver<WakeOrder>,
) -> Infallible {
    // They outlive the control connection: the relay goes on carrying what it has joined.
    let mut phones = JoinSet::new();
    let mut admitted = station.admitted.clone();
    // The core says who may connect with every new request, which must not wait for a long pause.
    let mut asked = station.admitted.clone();
    let mut pause = FIRST_PAUSE;
    loop {
        admission_is(&mut admitted, |now| now.is_some()).await;
        asked.mark_unchanged();
        let start = Instant::now();
        let held = tokio::select! {
            lost = hold(station, &mut orders, &mut phones) => Some(lost),
            () = admission_is(&mut admitted, |now| now.is_none()) => None,
        };
        let Some(lost) = held else {
            info!("The relay is not needed any more");
            pause = FIRST_PAUSE;
            continue;
        };
        if start.elapsed() >= LASTED {
            pause = FIRST_PAUSE;
        }
        // Not the same for every host, or all would come back at once after an outage.
        let wait = pause.mul_f64(thread_rng().gen_range(0.75..=1.0));
        warn!("The relay: {lost}. Trying again in {} ms", wait.as_millis());
        tokio::select! {
            () = sleep(wait) => pause = LONGEST_PAUSE.min(pause * 2),
            _ = asked.changed() => pause = FIRST_PAUSE,
        }
    }
}

/// Whether a relay answers there, as far as it goes without a key.
pub async fn answers(dial: &Dial) -> Result<(), String> {
    let hello = async {
        let mut socket = dial.connect(End::Control).await?;
        match wire::load(&socket.receive().await?) {
            Some(Said::Challenge(_)) => Ok(()),
            _ => Err(Lost::OutOfPlace),
        }
    };
    let answer = timeout(REGISTER_TIMEOUT, hello).await;
    answer
        .unwrap_or(Err(Lost::TooSlow))
        .map_err(|lost| lost.to_string())
}

async fn register(station: &Station) -> Result<Socket, Lost> {
    let mut socket = station.dial.connect(End::Control).await?;
    let Some(Said::Challenge(nonce)) = wire::load(&socket.receive().await?) else {
        return Err(Lost::OutOfPlace);
    };
    let signature = station.core.sign_relay_proof(nonce).await?;
    socket
        .send(wire::host_proof(&station.host.public_key, &signature))
        .await?;
    match wire::load(&socket.receive().await?) {
        Some(Said::Registered) => Ok(socket),
        _ => Err(Lost::OutOfPlace),
    }
}

/// One control connection, until it is lost.
async fn hold(
    station: &Arc<Station>,
    orders: &mut mpsc::UnboundedReceiver<WakeOrder>,
    phones: &mut JoinSet<()>,
) -> Lost {
    let socket = match timeout(REGISTER_TIMEOUT, register(station)).await {
        Ok(Ok(socket)) => socket,
        Ok(Err(lost)) => return lost,
        Err(_) => return Lost::TooSlow,
    };
    info!("Registered at the relay");
    let mut refused = Vec::new();
    let Err(lost) = serve(station, socket, orders, phones, &mut refused).await;
    let outcome = match lost {
        Lost::Ended(Ended::Closed(CLOSED_OVER_LIMIT)) => WakeOutcome::DayUsedUp,
        _ => WakeOutcome::RateLimited,
    };
    tell_all(&mut refused, outcome);
    lost
}

fn tell_all(waiting: &mut Vec<oneshot::Sender<WakeOutcome>>, outcome: WakeOutcome) {
    for answer in waiting.drain(..) {
        let _ = answer.send(outcome);
    }
}

/// `refused` is left with the wakes that the relay refused just now.
async fn serve(
    station: &Arc<Station>,
    mut socket: Socket,
    orders: &mut mpsc::UnboundedReceiver<WakeOrder>,
    phones: &mut JoinSet<()>,
    refused: &mut Vec<oneshot::Sender<WakeOutcome>>,
) -> Result<Infallible, Lost> {
    let mut admitted = station.admitted.clone();
    // So that the first round of the loop sends it, before anybody is woken.
    admitted.mark_changed();
    let attempts = Arc::new(Semaphore::new(MAX_ATTEMPTS));
    let (proven, mut established) = mpsc::unbounded_channel();
    // Dropping these on the way out answers them with `Failed`.
    let mut waiting = BTreeMap::new();
    let mut told_at = Instant::now();
    loop {
        tokio::select! {
            biased;
            // It holds a sender itself, so there is always a change to wait for.
            _ = admitted.changed() => {
                let frame = admitted.borrow_and_update().as_ref().map(admit);
                if let Some(frame) = frame {
                    socket.send(frame).await?;
                }
            }
            Some(secret) = established.recv() => socket.send(wire::established(&secret)).await?,
            Some(order) = orders.recv() => {
                let (wake, frame) = (order.wake, order.frame());
                let (answer, answered) = oneshot::channel();
                // One that was ordered long before the relay was there has been given up, and the
                // core will order another.
                if order.taken.send(answered).is_ok() {
                    waiting.insert(wake, answer);
                    socket.send(frame).await?;
                }
            }
            () = sleep_until(told_at), if !refused.is_empty() => {
                tell_all(refused, WakeOutcome::RateLimited);
            }
            Some(_) = phones.join_next() => {}
            said = socket.receive() => match wire::load(&said?) {
                Some(Said::Open(secret)) => match attempts.clone().try_acquire_owned() {
                    Ok(attempt) => {
                        let phone = phone::serve(station.clone(), secret, proven.clone(), attempt);
                        phones.spawn(phone);
                    }
                    // The relay lets it go after a while, and the phone tries again.
                    Err(_) => warn!("Too many phones connect at once"),
                },
                Some(Said::WakeResult(wake, outcome)) => {
                    let answer = waiting.remove(&WakeId(wake)).ok_or(Lost::OutOfPlace)?;
                    let outcome = match outcome {
                        RelayWakeOutcome::Sent => WakeOutcome::Sent,
                        RelayWakeOutcome::Unregistered => WakeOutcome::Unregistered,
                        RelayWakeOutcome::RateLimited => {
                            refused.push(answer);
                            told_at = Instant::now() + REFUSAL_PAUSE;
                            continue;
                        }
                        RelayWakeOutcome::Failed | RelayWakeOutcome::Unspecified => {
                            WakeOutcome::Failed
                        }
                    };
                    let _ = answer.send(outcome);
                }
                _ => return Err(Lost::OutOfPlace),
            },
        }
    }
}
