//! Pairing a phone (7).
//!
//! | Module | What it holds |
//! | --- | --- |
//! | [`exchange`] | The secret of the QR code, the proof, the commitment and the code |
//! | [`attestation`] | What the phone's certificates say about its keys. It only warns |
//!
//! [`Pairing::run`] is one pairing from its start to its end. Everything that it remembers is local to
//! that call, so its end, for whatever reason, closes the window and forgets the secret. **It stores the
//! phone in one step at the very end**, once the phone has shown that its key works. The first phone
//! brings the backup password with that, and both are stored in that one step.
//!
//! The user has to leave the app to pass the code on, and Android may stop it meanwhile. So **a phone
//! may come back while the window is open**. It has to have the same key and say exactly the same
//! ([`Guest`]), so that nobody gets a second guess at the code.
//!
//! What arrives from the network process is hostile. It never learns the secret, so it can stop a
//! pairing, but neither take part in it nor change what a phone says.

pub mod attestation;
mod exchange;
#[cfg(test)]
pub(crate) mod tests;

use std::{sync::Arc, time::Duration};

use alohomora_protocol::{
    answer, approval_request::Action, host_message::Body, load, phone_message, Answer,
    ConfirmPairing, Outcome, PairCommit, PairComplete, PairDevice, PairRequest, PairReveal,
    PairTrial, PhoneMessage, Registration, Requester, SetBackupPassword, Settled,
};
use log::{info, warn};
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
        message::{payload, Lasting, Prepared},
        Approval, Ended, NoWindow, Question, Requests, Status, Window,
    },
    store::{apart, Attestation, OnTrial, Phone, Store},
    tasks::{phones, CodeAnswer, GivenCode, NewPhone, Progress, Step, Task, BACKUP_PASSWORD},
    StoreError,
};
use crate::{
    boundary::{FirebaseId, Payload, PhonePin, RelayName},
    wording,
};

/// How long the user has until the new phone is approved, and again until it has confirmed (7.1).
/// Making the phone's key can take half a minute of the first.
pub const WINDOW: Duration = Duration::from_secs(15 * 60);
const MAX_WRONG_PROOFS: u32 = 3;
/// More than anybody needs who knows it.
const MAX_WRONG_PASSWORDS: u32 = 5;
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
    /// The command that the user ran, for the request on another phone.
    pub requester: Requester,
}

/// Who says that the new phone may be added (7.2, step 5).
pub enum Approver {
    /// Root, with the code. There is no master key yet.
    First,
    /// Another phone, on which the code is typed.
    Phone,
    /// The backup password, which is typed after the code. So no master key waits for a phone.
    BackupPassword,
}

impl Approver {
    pub fn task(&self, replaces: Option<DeviceId>) -> Task {
        match self {
            Self::First => Task::FirstPhone,
            Self::Phone | Self::BackupPassword => Task::Phone {
                by_password: matches!(self, Self::BackupPassword),
                replaces,
            },
        }
    }
}

/// A window that is open, for [`Pairing::run`].
pub struct Opened {
    secret: PairingSecret,
    window: Window,
    closes_at: BootTime,
    /// For the QR code. **It holds the secret.**
    pub link: String,
}

impl Opened {
    pub fn closes_at(&self) -> BootTime {
        self.closes_at
    }
}

/// Why nothing was paired. The texts are for the user.
#[derive(Debug, thiserror::Error)]
pub enum PairingError {
    #[error("{0}")]
    NoWindow(#[from] NoWindow),
    #[error("It took too long.")]
    TooLate,
    #[error("The connection to the relay was lost, or too much came from it at once.")]
    Lost,
    #[error("Too many attempts by something that has not seen the QR code.")]
    WrongProofs,
    /// The new phone said so, and not only left.
    #[error("{}", wording::CANCELLED_ON_PHONE)]
    Cancelled,
    #[error("The phone sent something that does not belong here.")]
    OutOfPlace,
    #[error("The phone did not say correctly who it is: {0}.")]
    Unsuitable(&'static str),
    #[error("That was not the code that the new phone shows.")]
    WrongCode,
    #[error("{}, or a wrong code was typed on the other phone", wording::DENIED)]
    Denied,
    /// What became of the request on the other phone.
    #[error("{0}")]
    NotApproved(&'static str),
    #[error("The new phone did not confirm. Its key does not work.")]
    TrialFailed,
    #[error("The backup password was wrong too often.")]
    WrongPasswords,
    #[error("{}", wording::TOO_WEAK)]
    WeakPassword,
    #[error("Another command took its place.")]
    Stopped,
    #[error("{what}: {0}", what = wording::NOT_ASKED)]
    NotAsked(String),
    #[error("{0}")]
    Store(#[from] StoreError),
}

/// What a phone says about itself, checked.
struct Registered {
    name: String,
    model: String,
    firebase_id: Option<FirebaseId>,
    transport_key: TransportKey,
    fingerprint_key: FingerprintKey,
}

/// The phone whose proof holds, and which took the window. It may come and go.
struct Guest {
    pin: PhonePin,
    /// What it said, and what it was told. Both stay the same however often it comes back.
    request: PairRequest,
    commit: PairCommit,
    reveal: PairReveal,
    registration: Registered,
    code: Code,
    shown: NewPhone,
    connection: Option<Present>,
    trial: Option<Trial>,
}

/// A connection of the phone that took the window.
struct Present {
    link: Link,
    phone: PhoneConnection,
    /// It has said again what it said first. Before that it is not told anything.
    is_known: bool,
}

/// What the new phone has to open before it is stored.
struct Trial {
    id: DeviceId,
    prepared: Prepared,
    until: BootTime,
    relay_token: Vec<u8>,
    push_id: Vec<u8>,
}

/// One run of [`Pairing::run`].
struct Run<'a> {
    window: Window,
    codes: mpsc::Receiver<GivenCode>,
    wanted: &'a Wanted,
    /// Who approves: root, with the code, or nobody but a phone.
    takes_code: bool,
    is_first: bool,
    tell: &'a watch::Sender<Progress>,
    closes_at: BootTime,
}

/// What the approval gives.
enum Approved {
    /// A master key is to be made.
    First,
    /// It is dropped before the new phone is asked for anything.
    By(DeviceId, MasterKey),
}

/// What the new phone returned.
struct Confirmed {
    blob: InnerBlob,
    /// Only from the first phone, and then always.
    password: Option<Passphrase>,
}

impl<D: Disk + Send + Sync + 'static> Pairing<D> {
    /// Opens the window. It closes when the result is dropped.
    pub async fn open(&self) -> Result<Opened, PairingError> {
        let Settings {
            relay, link_host, ..
        } = &self.settings;
        let secret = PairingSecret::generate()?;
        let window = self.requests.open_window(secret.relay_token()?).await?;
        Ok(Opened {
            link: secret.link(link_host, relay, self.store.host_key().pin()),
            secret,
            window,
            closes_at: BootTime::now() + self.settings.window,
        })
    }

    /// Pairs one phone. `codes` are what the user types. **It stops if nobody listens to `tell` any
    /// more**, and never while something is being stored.
    pub async fn run(
        &self,
        opened: Opened,
        wanted: Wanted,
        approver: Approver,
        tell: &watch::Sender<Progress>,
        codes: mpsc::Receiver<GivenCode>,
    ) -> Result<Step, PairingError> {
        let mut run = Run {
            window: opened.window,
            codes,
            wanted: &wanted,
            takes_code: !matches!(approver, Approver::Phone),
            is_first: matches!(approver, Approver::First),
            tell,
            closes_at: opened.closes_at,
        };
        let (mut guest, approved) = tokio::select! {
            approved = self.until_approved(&mut run, &opened.secret, approver) => approved?,
            _ = sleep_until(opened.closes_at) => return Err(PairingError::TooLate),
            () = tell.closed() => return Err(PairingError::Stopped),
        };
        run.closes_at = BootTime::now() + self.settings.window;
        let approved_by = match &approved {
            Approved::First => None,
            Approved::By(device, _) => Some(self.name_of(device)),
        };
        let on_trial = self.on_trial(&run, &mut guest, approved)?;
        let closes_at = run.closes_at;
        let confirmed = tokio::select! {
            confirmed = run.until_confirmed(&mut guest) => confirmed?,
            _ = sleep_until(closes_at) => return Err(PairingError::TooLate),
            () = tell.closed() => return Err(PairingError::Stopped),
        };

        // Nothing stops it from here on.
        let id = on_trial.device().0;
        let replaces = wanted.replaces.map(|old| self.name_of(&old));
        let paired = |note| Step::Paired {
            phone: guest.shown.clone(),
            id,
            approved_by,
            note,
        };
        let stored = self.store(&wanted, &guest, on_trial, confirmed).await;
        let step = match stored {
            Ok(note) => paired(note),
            // Nobody knows yet, so the phone is told nothing. It may find itself paired when it connects
            // again.
            Err(PairingError::Store(
                error @ (StoreError::DeviceUnconfirmed { .. } | StoreError::Unconfirmed(_)),
            )) => {
                return Ok(Step::Unconfirmed {
                    id,
                    why: error.to_string(),
                    replaces,
                    if_stored: Box::new(paired(None)),
                })
            }
            Err(error) => {
                // Anything else is the phone's fault, and not a failure of this host.
                if matches!(error, PairingError::Store(_)) {
                    run.catch_up(&mut guest).await;
                    guest.send_failed().await;
                }
                return Err(error);
            }
        };
        run.catch_up(&mut guest).await;
        // If the phone does not hear this, it finds out when it connects again (7.2).
        if let Some(Present { link, phone, .. }) = guest.connection {
            if let Some(complete) = payload(Body::PairComplete(PairComplete {})) {
                let _ = link.send(phone.id, complete).await;
            }
            self.requests.paired(link, phone).await;
        }
        if let Some(old) = wanted.replaces {
            self.requests.removed(old).await;
        }
        info!("Paired the phone {id}");
        Ok(step)
    }

    /// Steps 1 to 5.
    async fn until_approved(
        &self,
        run: &mut Run<'_>,
        secret: &PairingSecret,
        approver: Approver,
    ) -> Result<(Guest, Approved), PairingError> {
        let mut guest = self.claim(run, secret).await?;
        let approved = match approver {
            Approver::First => {
                self.until_code(run, &mut guest, false).await?;
                Approved::First
            }
            Approver::BackupPassword => {
                let opened = self.until_code(run, &mut guest, true).await?;
                let (device, master) = opened.ok_or(PairingError::WrongCode)?;
                Approved::By(device, master)
            }
            Approver::Phone => {
                let (device, master) = self.until_phone_approves(run, &mut guest).await?;
                Approved::By(device, master)
            }
        };
        Ok((guest, approved))
    }

    /// Steps 1 to 3: the first phone with a proof that holds takes the window.
    async fn claim(
        &self,
        run: &mut Run<'_>,
        secret: &PairingSecret,
    ) -> Result<Guest, PairingError> {
        use network_link::Event;
        let host = self.store.host_key().pin();
        let nonce = HostNonce::generate()?;
        let commitment = nonce.commitment();
        let commit = PairCommit {
            commitment: commitment.to_vec(),
        };
        let mut wrong_proofs = 0;
        let (link, connection, request) = loop {
            let (link, event) = tokio::select! {
                event = run.window.recv() => event.ok_or(PairingError::Lost)?,
                Some(given) = run.codes.recv() => {
                    let _ = given.reply.send(CodeAnswer::TooEarly);
                    continue;
                }
            };
            match event {
                Event::PhoneConnected(phone) => {
                    send(&link, phone, Body::PairCommit(commit.clone())).await;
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
        send(&link, connection, Body::PairReveal(reveal.clone())).await;
        let challenge = secret.attestation_challenge()?;
        Ok(Guest {
            pin: connection.pin,
            code: nonce.code(host, connection.pin, &request),
            request,
            commit,
            reveal,
            shown: NewPhone {
                name: registration.name.clone(),
                model: registration.model.clone(),
                attestation: self.attest(chains, challenge).await,
            },
            registration,
            connection: Some(Present {
                link,
                phone: connection,
                is_known: true,
            }),
            trial: None,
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

    /// Steps 5a and 5c: the code comes from whoever ran the command, and with `takes_password` the
    /// backup password too. The code is looked at first, and a wrong one ends it whatever comes with it.
    async fn until_code(
        &self,
        run: &mut Run<'_>,
        guest: &mut Guest,
        takes_password: bool,
    ) -> Result<Option<(DeviceId, MasterKey)>, PairingError> {
        run.say(Step::Code(guest.shown.clone()));
        let mut tries_left = MAX_WRONG_PASSWORDS;
        loop {
            let GivenCode {
                code,
                password,
                reply,
            } = tokio::select! {
                event = run.window.recv() => {
                    guest.hear(event.ok_or(PairingError::Lost)?).await?;
                    continue;
                }
                Some(given) = run.codes.recv() => given,
            };
            if code != guest.code.as_str() {
                let _ = reply.send(CodeAnswer::Wrong);
                return Err(PairingError::WrongCode);
            }
            if !takes_password {
                let _ = reply.send(run.right(guest));
                return Ok(None);
            }
            let Some(password) = password else {
                let _ = reply.send(CodeAnswer::NeedsPassword);
                continue;
            };
            match open_emergency(&self.store, password).await {
                Ok(opened) => {
                    let _ = reply.send(run.right(guest));
                    return Ok(Some(opened));
                }
                Err(StoreError::Refused) => {
                    tries_left -= 1;
                    let _ = reply.send(CodeAnswer::WrongPassword { tries_left });
                    if tries_left == 0 {
                        return Err(PairingError::WrongPasswords);
                    }
                }
                Err(error) => {
                    let _ = reply.send(CodeAnswer::NotChecked(error.to_string()));
                }
            }
        }
    }

    /// Step 5b: the code is typed on another phone.
    async fn until_phone_approves(
        &self,
        run: &mut Run<'_>,
        guest: &mut Guest,
    ) -> Result<(DeviceId, MasterKey), PairingError> {
        let replaced = run.wanted.replaces;
        let asked = phones(&self.store, replaced)?;
        let action = Action::PairDevice(PairDevice {
            name: guest.registration.name.clone(),
            model: guest.registration.model.clone(),
            device_id: guest
                .registration
                .fingerprint_key
                .device_id()
                .as_bytes()
                .to_vec(),
            code: guest.code.as_str().to_owned(),
            replaces: replaced.map(|id| self.name_of(&id)),
            warnings: guest.shown.attestation.warnings().to_vec(),
        });
        let question = Question::by_root(run.wanted.requester.clone(), action, replaced)?;
        let ticket = self.requests.ask(question).await;
        let mut ticket = ticket.map_err(|error| PairingError::NotAsked(error.to_string()))?;
        let mut status = ticket.status();
        let shown = guest.shown.clone();
        let step = |status| Step::Approval {
            phone: shown.clone(),
            asked: asked.clone(),
            status,
        };
        run.say(step(Status::Asking));
        loop {
            tokio::select! {
                event = run.window.recv() => {
                    guest.hear(event.ok_or(PairingError::Lost)?).await?;
                }
                (ended, by) = ticket.ended_by() => return match (ended, by) {
                    (Ended::Approved(Approval::Release(master)), Some(by)) => Ok((by, master)),
                    (Ended::Denied, _) => Err(PairingError::Denied),
                    (ended, _) => Err(PairingError::NotApproved(wording::ended(&ended))),
                },
                // It closes at the end, which the branch above tells.
                Ok(()) = status.changed() => {
                    run.say(step(*status.borrow_and_update()));
                }
                Some(given) = run.codes.recv() => {
                    let _ = given.reply.send(CodeAnswer::OnPhone(asked.clone()));
                }
            }
        }
    }

    fn name_of(&self, device: &DeviceId) -> String {
        let device = self.store.device(device);
        device.map_or_else(|_| String::new(), |device| device.name().to_owned())
    }

    /// Step 6: what would be stored for the new phone. It has to open that first.
    fn on_trial(
        &self,
        run: &Run<'_>,
        guest: &mut Guest,
        approved: Approved,
    ) -> Result<OnTrial, PairingError> {
        let registration = &guest.registration;
        let phone = Phone {
            name: registration.name.clone(),
            model: registration.model.clone(),
            transport_key: registration.transport_key.clone(),
            fingerprint_key: registration.fingerprint_key.clone(),
            relay_token: crypto::random_bytes()?,
            push_id: crypto::random_bytes()?,
            attestation: guest.shown.attestation.clone(),
        };
        let (relay_token, push_id) = (phone.relay_token.to_vec(), phone.push_id.to_vec());
        // The master key is dropped here. It comes back from the phone, or not at all.
        let (on_trial, action) = match approved {
            Approved::First => (
                self.store.wrap_first(phone)?,
                Action::SetBackupPassword(SetBackupPassword {}),
            ),
            Approved::By(_, master) => (
                self.store.wrap_for_trial(&master, phone)?,
                Action::ConfirmPairing(ConfirmPairing {}),
            ),
        };
        let device = on_trial.device();
        let requester = run.wanted.requester.clone();
        let host_key = self.store.host_key();
        let lasting = Lasting::once(self.settings.window)?;
        let id = device.0;
        let prepared = Prepared::new(requester, action, &lasting, host_key, &[device])
            .map_err(|_| PairingError::TrialFailed)?;
        guest.trial = Some(Trial {
            id,
            prepared,
            until: run.closes_at,
            relay_token,
            push_id,
        });
        Ok(on_trial)
    }

    /// Step 8. What is left to do is no error: the new phone is there, and the old one is refused.
    async fn store(
        &self,
        wanted: &Wanted,
        guest: &Guest,
        on_trial: OnTrial,
        Confirmed { blob, password }: Confirmed,
    ) -> Result<Option<String>, PairingError> {
        let id = on_trial.device().0;
        let store = self.store.clone();
        let replaces = wanted.replaces;
        let stored = apart(move || match password {
            Some(password) => {
                store.enrol_tried_phone(on_trial, &blob, BACKUP_PASSWORD.to_owned(), password)
            }
            None => store.add_tried_phone(on_trial, &blob, replaces.as_ref()),
        });
        let note = match stored.await {
            Ok(_) => None,
            Err(error @ StoreError::NotReplaced { .. }) => Some(error.to_string()),
            Err(StoreError::Refused) => return Err(PairingError::TrialFailed),
            Err(error) => return Err(error.into()),
        };
        if let Some(firebase_id) = &guest.registration.firebase_id {
            if let Err(error) = self.store.set_push_address(&id, firebase_id) {
                // It says it again on every connection.
                warn!("Where the new phone gets its push messages is not noted: {error}");
            }
        }
        Ok(note)
    }
}

impl Run<'_> {
    fn say(&self, step: Step) {
        let until = Some(self.closes_at);
        self.tell.send_replace(Progress { step, until });
    }

    fn right(&self, guest: &Guest) -> CodeAnswer {
        CodeAnswer::Right {
            phone: guest.shown.clone(),
            chooses_password: self.is_first,
        }
    }

    /// Step 7: what the new phone returns, checked as far as that goes without the store.
    async fn until_confirmed(&mut self, guest: &mut Guest) -> Result<Confirmed, PairingError> {
        self.say(Step::NewPhone(guest.shown.clone()));
        guest.send_trial().await;
        let message = loop {
            tokio::select! {
                event = self.window.recv() => {
                    if let Some(message) = guest.hear(event.ok_or(PairingError::Lost)?).await? {
                        break message;
                    }
                }
                Some(GivenCode { code, reply, .. }) = self.codes.recv() => {
                    // Somebody may ask again, not having seen the answer.
                    let is_right = self.takes_code && code == guest.code.as_str();
                    let _ = reply.send(if is_right {
                        self.right(guest)
                    } else {
                        CodeAnswer::NotNow
                    });
                }
            }
        };
        let trial = guest.trial.as_ref().ok_or(PairingError::OutOfPlace)?;
        match trial.returned(&message).ok_or(PairingError::TrialFailed)? {
            Returned::InnerBlob(blob) => Ok(Confirmed {
                blob,
                password: None,
            }),
            Returned::NewPassword(blob, password) => Ok(Confirmed {
                blob,
                password: Some(Passphrase::chosen(password).ok_or(PairingError::WeakPassword)?),
            }),
            Returned::Nonce(_) => Err(PairingError::TrialFailed),
        }
    }

    /// The phone may have come back while it was being stored.
    async fn catch_up(&mut self, guest: &mut Guest) {
        while let Ok(event) = self.window.try_recv() {
            // Whatever else it says does not matter any more, and it cannot cancel what is stored.
            let _ = guest.hear(event).await;
        }
    }
}

impl Guest {
    /// What the phone says that is an answer. It may leave and come back, and any other phone is turned
    /// away.
    async fn hear(
        &mut self,
        (link, event): (Link, network_link::Event),
    ) -> Result<Option<Payload>, PairingError> {
        use network_link::Event;
        let current = self.connection.as_ref().map(|present| present.phone);
        match event {
            Event::PhoneConnected(phone) if phone.pin == self.pin => {
                // The one before may be dead without anybody having noticed.
                if let Some(before) = self.connection.take() {
                    close(&before.link, before.phone).await;
                }
                send(&link, phone, Body::PairCommit(self.commit.clone())).await;
                self.connection = Some(Present {
                    link,
                    phone,
                    is_known: false,
                });
            }
            // Also if it has come back and has not said again what it said first.
            Event::PhoneMessage(phone, message) if phone.pin == self.pin && cancels(&message) => {
                return Err(PairingError::Cancelled);
            }
            Event::PhoneGone(phone) if Some(phone) == current => self.connection = None,
            Event::LinkDown => self.connection = None,
            Event::PhoneMessage(phone, message) if Some(phone) == current => {
                let Some(request) = pair_request(&message) else {
                    // Before the approval there is nothing to answer.
                    let is_expected = self.trial.is_some();
                    return is_expected
                        .then_some(Some(message))
                        .ok_or(PairingError::OutOfPlace);
                };
                if request == self.request {
                    send(&link, phone, Body::PairReveal(self.reveal.clone())).await;
                    self.connection = Some(Present {
                        link,
                        phone,
                        is_known: true,
                    });
                    self.send_trial().await;
                } else {
                    warn!("A phone came back to a pairing and said something else");
                    close(&link, phone).await;
                    self.connection = None;
                }
            }
            Event::PhoneConnected(phone) | Event::PhoneMessage(phone, _) => {
                warn!("Another phone came to a pairing that is taken");
                close(&link, phone).await;
            }
            _ => {}
        }
        Ok(None)
    }

    /// If it is there, and it is time.
    async fn send_trial(&self) {
        let (Some(trial), Some(present)) = (&self.trial, &self.connection) else {
            return;
        };
        if !present.is_known {
            return;
        }
        let remaining = trial.until.since(BootTime::now());
        let message = PairTrial {
            pending: trial.prepared.pending(&trial.id, remaining),
            relay_token: trial.relay_token.clone(),
            push_id: trial.push_id.clone(),
        };
        send(&present.link, present.phone, Body::PairTrial(message)).await;
    }

    /// The phone did all that it had to, and this host could not store it.
    async fn send_failed(&self) {
        let (Some(trial), Some(present)) = (&self.trial, &self.connection) else {
            return;
        };
        let Some(copy) = trial.prepared.copies.get(&trial.id) else {
            return;
        };
        if !present.is_known {
            return;
        }
        let settled = Settled {
            request_hash: copy.hash.as_bytes().to_vec(),
            outcome: Outcome::Failed.into(),
            answered_by: self.registration.name.clone(),
            by_another_device: false,
        };
        send(&present.link, present.phone, Body::Settled(settled)).await;
    }
}

impl Trial {
    /// What is in the message, if it is an approval of exactly this trial.
    fn returned(&self, message: &Payload) -> Option<Returned> {
        let message = load::<PhoneMessage>(message.as_bytes()).ok()?;
        let Some(phone_message::Body::Answer(Answer {
            request_hash,
            answer: Some(answer::Answer::SealedApproval(sealed)),
        })) = message.body
        else {
            return None;
        };
        let hash = &self.prepared.copies.get(&self.id)?.hash;
        if request_hash != hash.as_bytes() {
            return None;
        }
        let key = &self.prepared.answer_key;
        key.open(hash, self.prepared.kind, &sealed).ok()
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

fn cancels(message: &Payload) -> bool {
    let message = load::<PhoneMessage>(message.as_bytes()).ok();
    let body = message.and_then(|message| message.body);
    matches!(body, Some(phone_message::Body::PairCancel(_)))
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

/// The emergency device's id, and the master key that the backup password opened.
pub async fn open_emergency<D: Disk + Send + Sync + 'static>(
    store: &Arc<Store<D>>,
    password: Passphrase,
) -> Result<(DeviceId, MasterKey), StoreError> {
    let store = store.clone();
    apart(move || store.open_with_password(&password)).await
}

/// If it does not arrive, the phone has gone, which is told by itself.
async fn send(link: &Link, phone: PhoneConnection, body: Body) {
    if let Some(message) = payload(body) {
        let _ = link.send(phone.id, message).await;
    }
}

async fn close(link: &Link, phone: PhoneConnection) {
    // Without a network process it is closed already.
    let _ = link.close_phone(phone.id).await;
}
