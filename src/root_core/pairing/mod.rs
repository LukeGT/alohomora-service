//! Pairing a phone (7).
//!
//! | Module | What it holds |
//! | --- | --- |
//! | [`exchange`] | The secret of the QR code, the proof, the commitment and the code |
//! | [`attestation`] | What the phone's certificates say about its keys. It only warns |
//!
//! [`Pairing::run`] is one pairing from its start to its end. Everything that it remembers is local to
//! that call, so ending the call, for whatever reason, closes the window and forgets the secret. **It
//! stores the phone in one step at the very end**, once the phone has shown that its key works.
//!
//! What arrives from the network process is hostile. It never learns the secret, so it can stop a
//! pairing, but neither take part in it nor change what a phone says.

pub mod attestation;
mod exchange;
#[cfg(test)]
pub(crate) mod tests;

use std::{sync::Arc, time::Duration};

use alohomora_protocol::{
    answer, approval_request::Action, host_message::Body, load, phone_message, Answer, ChainEnd,
    ConfirmPairing, PairCommit, PairComplete, PairDevice, PairRequest, PairReveal, PairTrial,
    PhoneMessage, Process, Registration, Requester,
};
use log::{info, warn};
use rustix::process::Pid;
use tokio::sync::{mpsc, watch};

use self::{
    attestation::App,
    exchange::{Code, HostNonce, PairingSecret},
};
use super::{
    crypto,
    disk::Disk,
    ids::DeviceId,
    keys::{FingerprintKey, InnerBlob, MasterKey, Passphrase, TransportKey},
    network_link::{self, Link, PhoneConnection},
    requests::{
        approval::Returned,
        clock::{sleep_until, BootTime},
        message::{payload, text, Kind, Prepared},
        Approval, Ended, NoWindow, Question, RequesterProcess, Requests, Status, Ticket, Window,
    },
    store::{Attestation, Device, Phone, Store},
    StoreError,
};
use crate::boundary::{FirebaseId, Payload, RelayName};

/// How long a pairing may take, from the QR code to the fingerprint (7.1). Making the phone's key can
/// take half a minute of it.
pub const WINDOW: Duration = Duration::from_secs(5 * 60);
const MAX_WRONG_PROOFS: u32 = 3;
/// For a device's name and model, and for the host's name.
pub const MAX_NAME_BYTES: usize = 256;

/// What stays the same for every pairing.
#[derive(Clone)]
pub struct Settings {
    pub relay: RelayName,
    /// The host name in the QR code's link, which opens the app.
    pub link_host: RelayName,
    pub app: App,
    /// [`WINDOW`]. Tests cannot wait for it.
    pub window: Duration,
}

pub struct Pairing<D: Disk> {
    pub store: Arc<Store<D>>,
    pub requests: Requests,
    pub settings: Settings,
}

/// What the user asked for.
pub struct Wanted {
    /// What the phone will call this host.
    pub host_name: String,
    pub replaces: Option<DeviceId>,
    /// The command that the user runs, for the request on another phone.
    pub command: Pid,
}

/// What the terminal is told on the way.
pub enum Progress {
    /// For the QR code. **It holds the secret.**
    Link(String),
    Found(Found),
    /// Of the request on the other phones.
    Asked(Status),
    WrongPassphrase,
    /// By the device of this name. The new phone's turn is next.
    Approved(String),
}

/// The phone that took the window.
pub struct Found {
    pub name: String,
    pub model: String,
    pub attestation: Attestation,
    /// The names of the phones that can approve it. If there is none, it takes the passphrase.
    pub asked: Vec<String>,
}

/// An approval by the emergency passphrase, typed in the terminal with the code (7.2, step 5b).
pub struct Typed {
    pub code: String,
    pub passphrase: Passphrase,
}

pub struct Paired {
    pub id: DeviceId,
    /// A file could not be deleted yet, although the old device is refused already.
    pub unfinished: Option<String>,
}

/// Why nothing was paired. The texts are for the user.
#[derive(Debug, thiserror::Error)]
pub enum PairingError {
    #[error("{0}.")]
    NoWindow(#[from] NoWindow),
    #[error("It took longer than 5 minutes.")]
    TooLate,
    #[error("The connection to the phone was lost.")]
    Lost,
    #[error("Too many attempts by something that has not seen the QR code.")]
    WrongProofs,
    #[error("The phone sent something that does not belong here.")]
    OutOfPlace,
    #[error("The phone did not say correctly who it is: {0}.")]
    Unsuitable(&'static str),
    #[error("That is not the code that the new phone shows.")]
    WrongCode,
    #[error("The other phone said no, or a wrong code was typed there.")]
    Denied,
    #[error("The request on the other phone ended without an answer.")]
    NotApproved,
    #[error("The new phone did not confirm. Its key does not work, or you cancelled.")]
    TrialFailed,
    #[error("The command was stopped.")]
    Stopped,
    #[error("{0}")]
    Store(#[from] StoreError),
}

/// A phone whose proof holds.
struct Claimed {
    link: Link,
    connection: PhoneConnection,
    registration: Registered,
    code: Code,
    attestation: Attestation,
}

/// What a phone says about itself, checked.
struct Registered {
    name: String,
    model: String,
    firebase_id: Option<FirebaseId>,
    transport_key: TransportKey,
    fingerprint_key: FingerprintKey,
}

/// One run of [`Pairing::run`].
struct Run<'a> {
    window: Window,
    closes_at: BootTime,
    wanted: &'a Wanted,
    tell: &'a mpsc::Sender<Progress>,
}

impl<D: Disk + Send + Sync + 'static> Pairing<D> {
    /// Pairs one phone. `typed` is what the user types; it closes if the command ends. If this is
    /// dropped, nothing was paired, unless the phone was stored at that very moment.
    pub async fn run(
        &self,
        wanted: Wanted,
        tell: mpsc::Sender<Progress>,
        mut typed: mpsc::Receiver<Typed>,
    ) -> Result<Paired, PairingError> {
        if let Some(old) = &wanted.replaces {
            let Device::Phone { .. } = self.store.device(old)? else {
                return Err(StoreError::NotFound("phone").into());
            };
        }
        let secret = PairingSecret::generate()?;
        let window = self.requests.open_window(secret.relay_token()?).await?;
        let mut run = Run {
            window,
            closes_at: BootTime::now() + self.settings.window,
            wanted: &wanted,
            tell: &tell,
        };
        let too_late = sleep_until(run.closes_at);
        let (paired, link, connection) = tokio::select! {
            result = self.exchange(&mut run, &secret, &mut typed) => result?,
            _ = too_late => return Err(PairingError::TooLate),
        };
        // It is stored. If the phone does not hear this, it finds out when it connects again (7.2).
        if let Some(complete) = payload(Body::PairComplete(PairComplete {})) {
            let _ = link.send(connection.id, complete).await;
        }
        self.requests.paired(link, connection).await;
        if let Some(old) = wanted.replaces {
            self.requests.removed(old).await;
        }
        info!("Paired the phone {}", paired.id);
        Ok(paired)
    }

    async fn exchange(
        &self,
        run: &mut Run<'_>,
        secret: &PairingSecret,
        typed: &mut mpsc::Receiver<Typed>,
    ) -> Result<(Paired, Link, PhoneConnection), PairingError> {
        let Settings {
            relay, link_host, ..
        } = &self.settings;
        let link = secret.link(link_host, relay, self.store.host_key().pin());
        run.say(Progress::Link(link)).await?;
        let claimed = self.claim(run, secret).await?;
        let master = self.approval(run, &claimed, typed).await?;
        let paired = self.trial(run, &claimed, master).await?;
        Ok((paired, claimed.link, claimed.connection))
    }

    /// Steps 1 to 3: the first phone with a proof that holds takes the window.
    async fn claim(
        &self,
        run: &mut Run<'_>,
        secret: &PairingSecret,
    ) -> Result<Claimed, PairingError> {
        use network_link::Event;
        let host = self.store.host_key().pin();
        let nonce = HostNonce::generate()?;
        let commitment = nonce.commitment();
        let mut wrong_proofs = 0;
        let (link, connection, request) = loop {
            let (link, event) = run.next().await?;
            match event {
                Event::PhoneConnected(phone) => {
                    let commit = PairCommit {
                        commitment: commitment.to_vec(),
                    };
                    send(&link, phone, Body::PairCommit(commit)).await?;
                }
                Event::PhoneMessage(phone, message) => {
                    if let Some(request) = pair_request(&message) {
                        if secret.proves(host, phone.pin, &commitment, &request)? {
                            break (link, phone, request);
                        }
                        wrong_proofs += 1;
                        warn!("A phone tried to pair without the QR code");
                    }
                    close(&link, phone).await;
                    if wrong_proofs >= MAX_WRONG_PROOFS {
                        return Err(PairingError::WrongProofs);
                    }
                }
                _ => {}
            }
        };
        let (registration, chains) = register(&request, connection)?;
        let reveal = PairReveal {
            host_nonce: nonce.reveal(),
            host_name: run.wanted.host_name.clone(),
        };
        send(&link, connection, Body::PairReveal(reveal)).await?;
        let challenge = secret.attestation_challenge()?;
        Ok(Claimed {
            link,
            connection,
            registration,
            code: nonce.code(host, connection.pin, &request),
            attestation: self.attest(chains, challenge).await,
        })
    }

    /// In a thread of its own, where a panic would end only the check.
    async fn attest(&self, chains: Chains, challenge: [u8; 32]) -> Attestation {
        let app = self.settings.app.clone();
        let check = tokio::task::spawn_blocking(move || {
            attestation::check(&chains.transport, &chains.fingerprint, &challenge, &app)
        });
        check.await.unwrap_or_else(|_| Attestation::Failed {
            warnings: vec!["The check of the phone's keys failed.".to_owned()],
        })
    }

    /// Step 5: an existing phone, or the passphrase with the code.
    async fn approval(
        &self,
        run: &mut Run<'_>,
        claimed: &Claimed,
        typed: &mut mpsc::Receiver<Typed>,
    ) -> Result<MasterKey, PairingError> {
        let (mut ticket, asked) = self.ask(run, claimed).await?;
        let registration = &claimed.registration;
        run.say(Progress::Found(Found {
            name: registration.name.clone(),
            model: registration.model.clone(),
            attestation: claimed.attestation.clone(),
            asked,
        }))
        .await?;
        let mut status = ticket.as_ref().map(Ticket::status);
        loop {
            tokio::select! {
                event = run.next() => {
                    if let Some(message) = claimed.message(event?).await? {
                        warn!("A phone sent {} bytes too early", message.as_bytes().len());
                        return Err(PairingError::OutOfPlace);
                    }
                }
                (ended, by) = ended_by(&mut ticket) => return match ended {
                    Ended::Approved(Approval::Release(master)) => {
                        run.say(Progress::Approved(self.name_of(by))).await?;
                        Ok(master)
                    }
                    Ended::Denied => Err(PairingError::Denied),
                    _ => Err(PairingError::NotApproved),
                },
                Some(status) = next_status(&mut status) => run.say(Progress::Asked(status)).await?,
                typed = typed.recv() => {
                    let Typed { code, passphrase } = typed.ok_or(PairingError::Stopped)?;
                    // The code first: with a wrong one, the passphrase is not even tried.
                    if code != claimed.code.as_str() {
                        return Err(PairingError::WrongCode);
                    }
                    match open_emergency(&self.store, passphrase).await {
                        Ok((device, master)) => {
                            run.say(Progress::Approved(self.name_of(Some(device)))).await?;
                            return Ok(master);
                        }
                        Err(StoreError::Refused) => run.say(Progress::WrongPassphrase).await?,
                        Err(error) => return Err(error.into()),
                    }
                }
            }
        }
    }

    fn name_of(&self, device: Option<DeviceId>) -> String {
        let device = device.and_then(|id| self.store.device(&id).ok());
        device.map_or_else(String::new, |device| device.name().to_owned())
    }

    /// Asks the phones that may approve, if there are any. The names of those that were asked.
    async fn ask(
        &self,
        run: &Run<'_>,
        claimed: &Claimed,
    ) -> Result<(Option<Ticket>, Vec<String>), PairingError> {
        let devices = self.store.devices()?;
        let replaced = run.wanted.replaces;
        let phones = devices
            .iter()
            .filter(|(id, device)| matches!(device, Device::Phone { .. }) && Some(*id) != replaced);
        let names: Vec<_> = phones.map(|(_, phone)| phone.name().to_owned()).collect();
        if names.is_empty() {
            return Ok((None, names));
        }
        let registration = &claimed.registration;
        let question = Question {
            requester: requester(run.wanted.command),
            action: Action::PairDevice(PairDevice {
                name: registration.name.clone(),
                model: registration.model.clone(),
                device_id: registration.fingerprint_key.device_id().as_bytes().to_vec(),
                code: claimed.code.as_str().to_owned(),
                replaces: replaced.map(|id| self.name_of(Some(id))),
                warnings: claimed.attestation.warnings().to_vec(),
            }),
            process: RequesterProcess::open(run.wanted.command).map_err(StoreError::Io)?,
            is_unchanged: Box::new(|| true),
            except: replaced,
        };
        match self.requests.ask(question).await {
            Ok(ticket) => Ok((Some(ticket), names)),
            // The passphrase still works.
            Err(error) => {
                warn!("The phones cannot be asked to approve another one: {error}");
                Ok((None, Vec::new()))
            }
        }
    }

    /// Steps 6 and 7: the new phone opens what would be stored for it, and only then it is stored.
    async fn trial(
        &self,
        run: &mut Run<'_>,
        claimed: &Claimed,
        master: MasterKey,
    ) -> Result<Paired, PairingError> {
        let registration = &claimed.registration;
        let phone = Phone {
            name: registration.name.clone(),
            model: registration.model.clone(),
            transport_key: registration.transport_key.clone(),
            fingerprint_key: registration.fingerprint_key.clone(),
            relay_token: crypto::random_bytes()?,
            push_id: crypto::random_bytes()?,
            attestation: claimed.attestation.clone(),
        };
        let (relay_token, push_id) = (phone.relay_token.to_vec(), phone.push_id.to_vec());
        let on_trial = self.store.wrap_for_trial(&master, phone)?;
        // It comes back from the phone, or not at all.
        drop(master);

        let device = on_trial.device();
        let id = device.0;
        let remaining = run.closes_at.since(BootTime::now());
        let action = Action::ConfirmPairing(ConfirmPairing {});
        let host_key = self.store.host_key();
        let requester = requester(run.wanted.command);
        let prepared = Prepared::new(requester, action, remaining, host_key, &[device])
            .map_err(|_| PairingError::TrialFailed)?;
        let trial = PairTrial {
            pending: prepared.pending(&id, remaining),
            relay_token,
            push_id,
        };
        send(&claimed.link, claimed.connection, Body::PairTrial(trial)).await?;

        let message = loop {
            if let Some(message) = claimed.message(run.next().await?).await? {
                break message;
            }
        };
        let blob = returned(&prepared, &id, &message).ok_or(PairingError::TrialFailed)?;
        let stored = self
            .store
            .add_tried_phone(on_trial, &blob, run.wanted.replaces.as_ref());
        let unfinished = match stored {
            Ok(_) => None,
            // The new phone is there, and the old one is refused.
            Err(error @ StoreError::NotReplaced { .. }) => Some(error.to_string()),
            Err(StoreError::Refused) => return Err(PairingError::TrialFailed),
            Err(error) => return Err(error.into()),
        };
        if let Some(firebase_id) = &registration.firebase_id {
            if let Err(error) = self.store.set_push_address(&id, firebase_id) {
                // It says it again on every connection.
                warn!("Where the new phone gets its push messages is not noted: {error}");
            }
        }
        Ok(Paired { id, unfinished })
    }
}

impl Run<'_> {
    async fn next(&mut self) -> Result<(Link, network_link::Event), PairingError> {
        // Too much happened at once, or the core is stopping.
        self.window.recv().await.ok_or(PairingError::Lost)
    }

    async fn say(&self, progress: Progress) -> Result<(), PairingError> {
        let said = self.tell.send(progress).await;
        said.map_err(|_| PairingError::Stopped)
    }
}

impl Claimed {
    /// What the phone that took the window says next. Its end is the end of the pairing, and any other
    /// phone is turned away.
    async fn message(
        &self,
        (link, event): (Link, network_link::Event),
    ) -> Result<Option<Payload>, PairingError> {
        use network_link::Event;
        match event {
            Event::PhoneGone(phone) if phone == self.connection => Err(PairingError::Lost),
            Event::LinkDown => Err(PairingError::Lost),
            Event::PhoneMessage(phone, message) if phone == self.connection => Ok(Some(message)),
            Event::PhoneConnected(phone) | Event::PhoneMessage(phone, _) => {
                warn!("Another phone came to a pairing that is taken");
                close(&link, phone).await;
                Ok(None)
            }
            _ => Ok(None),
        }
    }
}

impl Attestation {
    pub fn warnings(&self) -> &[String] {
        match self {
            Self::Verified { .. } => &[],
            Self::Failed { warnings } => warnings,
        }
    }
}

struct Chains {
    transport: Vec<Vec<u8>>,
    fingerprint: Vec<Vec<u8>>,
}

fn pair_request(message: &Payload) -> Option<PairRequest> {
    match load::<PhoneMessage>(message.as_bytes()).ok()?.body? {
        phone_message::Body::PairRequest(request) => Some(request),
        _ => None,
    }
}

/// The checks of step 2, after the proof.
fn register(
    request: &PairRequest,
    connection: PhoneConnection,
) -> Result<(Registered, Chains), PairingError> {
    let unsuitable = PairingError::Unsuitable;
    let registration: Registration =
        load(&request.registration).map_err(|_| unsuitable("its message is malformed"))?;
    let Registration {
        device_name: name,
        model,
        firebase_id,
        transport_chain: transport,
        fingerprint_key_chain: fingerprint,
    } = registration;
    if !is_name(&name) || !is_name(&model) {
        return Err(unsuitable("its name or model cannot be shown"));
    }
    let firebase_id = if firebase_id.is_empty() {
        None
    } else {
        let id = FirebaseId::try_from(firebase_id);
        Some(id.map_err(|_| unsuitable("its address for push messages is malformed"))?)
    };
    let wrong_key = || unsuitable("its keys are not of an accepted kind");
    let key_of = |chain| attestation::leaf_key(chain).ok_or_else(wrong_key);
    let transport_key = TransportKey::from_spki(key_of(&transport)?).map_err(|_| wrong_key())?;
    if transport_key.pin() != connection.pin.0 {
        return Err(unsuitable("it connected with another key"));
    }
    let fingerprint_key =
        FingerprintKey::from_spki(key_of(&fingerprint)?).map_err(|_| wrong_key())?;
    let registered = Registered {
        name,
        model,
        firebase_id,
        transport_key,
        fingerprint_key,
    };
    let chains = Chains {
        transport,
        fingerprint,
    };
    Ok((registered, chains))
}

/// Something that can be printed in a terminal and shown on a phone.
pub fn is_name(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= MAX_NAME_BYTES && !name.contains(char::is_control)
}

/// `inner_blob`, if the message is an approval of exactly this trial.
fn returned(prepared: &Prepared, id: &DeviceId, message: &Payload) -> Option<InnerBlob> {
    let message = load::<PhoneMessage>(message.as_bytes()).ok()?;
    let Some(phone_message::Body::Answer(Answer {
        request_hash,
        answer: Some(answer::Answer::SealedApproval(sealed)),
    })) = message.body
    else {
        return None;
    };
    let hash = &prepared.copies.get(id)?.hash;
    if request_hash != hash.as_bytes() {
        return None;
    }
    match prepared
        .answer_key
        .open(hash, Kind::Release, &sealed)
        .ok()?
    {
        Returned::InnerBlob(blob) => Some(blob),
        Returned::Nonce(_) => None,
    }
}

/// Root's command, as the other phone shows it.
fn requester(command: Pid) -> Requester {
    let pid = command.as_raw_nonzero().get().unsigned_abs();
    let read = |file: &str| std::fs::read(format!("/proc/{pid}/{file}")).unwrap_or_default();
    let arguments = read("cmdline");
    let arguments = arguments.strip_suffix(&[0]).unwrap_or(&arguments);
    let line: Vec<_> = arguments
        .iter()
        .map(|byte| if *byte == 0 { b' ' } else { *byte })
        .collect();
    Requester {
        uid: 0,
        username: "root".to_owned(),
        chain: vec![Process {
            pid,
            comm: String::from_utf8_lossy(&read("comm")).trim_end().to_owned(),
            command_line: Some(text(&line)),
            spoof: None,
        }],
        // The programs that started it are not looked up.
        chain_end: ChainEnd::DepthLimit.into(),
    }
}

/// The emergency device's id, and the master key that its passphrase opened. This takes a second and
/// 256 MiB, in a thread of its own.
pub async fn open_emergency<D: Disk + Send + Sync + 'static>(
    store: &Arc<Store<D>>,
    passphrase: Passphrase,
) -> Result<(DeviceId, MasterKey), StoreError> {
    let store = store.clone();
    let opened = tokio::task::spawn_blocking(move || {
        let id = emergency_device(&store)?;
        Ok((id, store.open_emergency(&id, &passphrase)?))
    });
    opened
        .await
        .map_err(|_| StoreError::Closed)
        .and_then(|opened| opened)
}

pub fn emergency_device<D: Disk>(store: &Store<D>) -> Result<DeviceId, StoreError> {
    let devices = store.devices()?.into_iter();
    let mut emergency = devices.filter(|(_, device)| matches!(device, Device::Emergency { .. }));
    let (id, _) = emergency
        .next()
        .ok_or(StoreError::NotFound("emergency passphrase"))?;
    Ok(id)
}

async fn ended_by(ticket: &mut Option<Ticket>) -> (Ended, Option<DeviceId>) {
    match ticket {
        Some(ticket) => ticket.ended_by().await,
        None => std::future::pending().await,
    }
}

/// `None` once there is no more, which is also when the request ends.
async fn next_status(status: &mut Option<watch::Receiver<Status>>) -> Option<Status> {
    let receiver = status.as_mut()?;
    if receiver.changed().await.is_err() {
        *status = None;
        return None;
    }
    Some(*receiver.borrow_and_update())
}

async fn send(link: &Link, phone: PhoneConnection, body: Body) -> Result<(), PairingError> {
    let message = payload(body).ok_or(PairingError::OutOfPlace)?;
    let sent = link.send(phone.id, message).await;
    sent.map_err(|_| PairingError::Lost)
}

async fn close(link: &Link, phone: PhoneConnection) {
    // Without a network process it is closed already.
    let _ = link.close_phone(phone.id).await;
}
