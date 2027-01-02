//! What a command starts and does not wait for: a pairing, or a new backup password (7.5).
//!
//! `alohomora status` asks where it stands. **There is at most one task**, and a new one stops the one
//! before. Nothing of it is written down, so it ends with the core.
//!
//! [`Step`] is all that is remembered, and it goes one way:
//!
//! | Task | Steps |
//! | --- | --- |
//! | [`Task::FirstPhone`] | `Phone` → `Code` → `NewPhone` → `Paired` |
//! | [`Task::Phone`], approved by a phone | `Phone` → `Approval` → `NewPhone` → `Paired` |
//! | [`Task::Phone`], with the backup password | `Phone` → `Code` → `NewPhone` → `Paired` |
//! | [`Task::BackupPassword`] | `Password` → `PasswordSet` |
//!
//! Every step can be followed by `Failed`. If the disk fails while something is stored, `Unconfirmed`
//! may come before the last one, until the disk tells which one it is ([`Tasks::progress`]).

use std::{future::Future, sync::Arc, time::Duration};

use alohomora_protocol::{approval_request::Action, SetBackupPassword};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{mpsc, oneshot, watch, Mutex},
    task::JoinHandle,
};

use super::{
    disk::Disk,
    ids::DeviceId,
    keys::{MasterKey, Passphrase},
    pairing::{Approver, Pairing, PairingError, Wanted},
    requests::{
        clock::BootTime, Approval, Ended, NotAsked, Question, Requests, Status, Stopping, Ticket,
        Unstored,
    },
    store::{apart, Attestation, Device, Replaced, Store},
    StoreError,
};
use crate::wording;

/// How the backup password is called wherever the user sees who approved something.
pub const BACKUP_PASSWORD: &str = "Backup password";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Task {
    FirstPhone,
    Phone {
        /// It is approved with the backup password, and not by another phone.
        by_password: bool,
        /// The phone that is to go.
        replaces: Option<DeviceId>,
    },
    BackupPassword,
}

/// The phone that is being paired.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewPhone {
    pub name: String,
    pub model: String,
    pub attestation: Attestation,
}

/// Where a task stands: what it waits for, or how it ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    /// Until somebody opens the link.
    Phone,
    /// Until `alohomora code` says what the new phone shows.
    Code(NewPhone),
    /// Until a phone that is paired approves the new one. `asked` are the names of those that can.
    Approval {
        phone: NewPhone,
        asked: Vec<String>,
        status: Status,
    },
    /// Until the new phone confirms. The first one chooses the backup password with that.
    NewPhone(NewPhone),
    Paired {
        phone: NewPhone,
        id: DeviceId,
        /// The name of the device that approved it, if it was not the first.
        approved_by: Option<String>,
        /// What is left to do or to know.
        note: Option<String>,
    },
    /// Until a phone has chosen a new one.
    Password {
        asked: Vec<String>,
        status: Status,
    },
    PasswordSet {
        note: Option<String>,
    },
    /// The disk failed, so that nobody can say whether the new device counts.
    Unconfirmed {
        id: DeviceId,
        why: String,
        /// The name of the phone that the new one replaces.
        replaces: Option<String>,
        /// How it ended if the device does count. It is `Failed` if not.
        if_stored: Box<Step>,
    },
    /// Why, for the user.
    Failed(String),
}

#[derive(Clone, Debug)]
pub struct Progress {
    pub step: Step,
    /// When it fails by itself.
    pub until: Option<BootTime>,
}

/// What `alohomora code` hears.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeAnswer {
    Right {
        phone: NewPhone,
        /// The first phone does, and any other only confirms.
        chooses_password: bool,
    },
    /// That was the end of it.
    Wrong,
    /// It is right, and takes the backup password too.
    NeedsPassword,
    /// The code is right. Without any tries left, that was the end of it.
    WrongPassword { tries_left: u32 },
    /// The code is right, but the store cannot tell whether the password is, for this reason. It does
    /// no harm.
    NotChecked(String),
    /// No phone has shown one yet. It does no harm.
    TooEarly,
    /// It belongs on one of these phones. It does no harm.
    OnPhone(Vec<String>),
    /// Nothing waits for a code.
    NotNow,
}

/// A code, and where the answer goes.
pub struct GivenCode {
    pub code: String,
    pub password: Option<Passphrase>,
    pub reply: oneshot::Sender<CodeAnswer>,
}

struct Running {
    task: Task,
    /// The only one, so that dropping it stops the task.
    progress: watch::Receiver<Progress>,
    codes: mpsc::Sender<GivenCode>,
    work: JoinHandle<()>,
}

/// The task that was started last.
#[derive(Default)]
pub struct Tasks(Mutex<Option<Running>>);

/// Why there is nothing to wait for. The texts are for the user.
#[derive(Debug, thiserror::Error)]
pub enum NotStarted {
    #[error(transparent)]
    Pairing(#[from] PairingError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("{what}: {0}", what = wording::NOT_ASKED)]
    NotAsked(#[from] NotAsked),
    #[error(transparent)]
    Stopping(#[from] Stopping),
}

impl Tasks {
    /// Opens a pairing window, and returns the link for the new phone.
    pub async fn pair<D: Disk + Send + Sync + 'static>(
        &self,
        pairing: Arc<Pairing<D>>,
        wanted: Wanted,
        approver: Approver,
    ) -> Result<String, NotStarted> {
        let mut running = self.0.lock().await;
        stop(running.take()).await;
        let task = approver.task(wanted.replaces);
        let opened = pairing.open().await?;
        let link = opened.link.clone();
        let (codes, given) = mpsc::channel(1);
        let first = Progress {
            step: Step::Phone,
            until: Some(opened.closes_at()),
        };
        *running = Some(start(task, codes, first, move |tell| async move {
            let paired = pairing.run(opened, wanted, approver, &tell, given).await;
            paired.map_err(|error| error.to_string())
        }));
        Ok(link)
    }

    /// Asks the phones for a new backup password.
    pub async fn new_password<D: Disk + Send + Sync + 'static>(
        &self,
        store: Arc<Store<D>>,
        requests: &Requests,
        requester: alohomora_protocol::Requester,
    ) -> Result<(), NotStarted> {
        let mut running = self.0.lock().await;
        stop(running.take()).await;
        let asked = phones(&store, None)?;
        let action = Action::SetBackupPassword(SetBackupPassword {});
        let question = Question::by_root(requester, action, None)?;
        let ticket = requests.ask(question).await?;
        let step = move |status| Progress {
            step: Step::Password {
                asked: asked.clone(),
                status,
            },
            until: None,
        };
        // It takes no code.
        let (codes, _) = mpsc::channel(1);
        let first = step(Status::Asking);
        *running = Some(start(
            Task::BackupPassword,
            codes,
            first,
            |tell| async move {
                let (master, password, unstored) = tokio::select! {
                    chosen = chosen_password(ticket, |now| {
                        tell.send_replace(step(now));
                    }) => chosen?,
                    () = tell.closed() => return Err("Another command took its place.".to_owned()),
                };
                let name = BACKUP_PASSWORD.to_owned();
                let replaced = apart(move || {
                    let replaced = store.replace_emergency(&master, name, &password);
                    // The phone hears it from here on. The new one counts even if the old one's file
                    // is still there.
                    if matches!(replaced, Ok(_) | Err(StoreError::NotReplaced { .. })) {
                        unstored.stored();
                    }
                    replaced
                })
                .await;
                let note = match replaced {
                Ok(Replaced::Old) => None,
                Ok(Replaced::Unreadable(id)) => Some(format!(
                    "The device {id} could not be read. It was taken for the old password, and is gone."
                )),
                Ok(Replaced::OneOf(ids)) => ids_to_look_at(&ids),
                Err(error @ StoreError::NotReplaced { .. }) => Some(error.to_string()),
                Err(StoreError::DeviceUnconfirmed { device, cause }) => {
                    return Ok(Step::Unconfirmed {
                        id: device,
                        why: cause.to_string(),
                        replaces: None,
                        if_stored: Box::new(Step::PasswordSet { note: None }),
                    })
                }
                Err(error) => return Err(error.to_string()),
            };
                Ok(Step::PasswordSet { note })
            },
        ));
        Ok(())
    }

    pub async fn code(&self, code: String, password: Option<Passphrase>) -> CodeAnswer {
        // Not while it is judged, so that `status` need not wait.
        let codes = self.0.lock().await.as_ref().map(|own| own.codes.clone());
        let (reply, answer) = oneshot::channel();
        let is_sent = match codes {
            Some(codes) => {
                let given = GivenCode {
                    code,
                    password,
                    reply,
                };
                codes.send(given).await.is_ok()
            }
            None => false,
        };
        if !is_sent {
            return CodeAnswer::NotNow;
        }
        answer.await.unwrap_or(CodeAnswer::NotNow)
    }

    /// `None` if nothing was started since the core started. What was [`Step::Unconfirmed`] is looked
    /// at again, and stays decided once it is.
    pub async fn progress<D: Disk + Send + Sync + 'static>(
        &self,
        store: &Arc<Store<D>>,
    ) -> Option<(Task, Progress)> {
        let mut running = self.0.lock().await;
        let Running { task, progress, .. } = running.as_mut()?;
        let now = progress.borrow().clone();
        let Step::Unconfirmed {
            id, why, if_stored, ..
        } = &now.step
        else {
            return Some((*task, now));
        };
        let (store, id) = (store.clone(), *id);
        let step = match apart(move || store.confirm_device(&id)).await {
            Ok(true) => Step::clone(if_stored),
            Ok(false) => Step::Failed(why.clone()),
            Err(_) => return Some((*task, now)),
        };
        let decided = Progress { step, until: None };
        // The task has ended, so nobody tells anything more.
        *progress = watch::channel(decided.clone()).1;
        Some((*task, decided))
    }
}

/// Waits until a phone has chosen a new backup password. `tell` hears how far the request is. The error
/// says why there is none. Dropping it cancels the request.
pub async fn chosen_password(
    mut ticket: Ticket,
    mut tell: impl FnMut(Status),
) -> Result<(MasterKey, Passphrase, Unstored), String> {
    let mut status = ticket.status();
    let (ended, _) = loop {
        tokio::select! {
            ended = ticket.ended_by() => break ended,
            // It closes at the end, which the other branch tells.
            Ok(()) = status.changed() => tell(*status.borrow_and_update()),
        }
    };
    match ended {
        Ended::ToStore(Approval::NewPassword(master, password), unstored) => {
            Ok((master, password, unstored))
        }
        // Nothing else can be wrong with it.
        Ended::Refused => Err(wording::TOO_WEAK.to_owned()),
        ended => Err(wording::ended(&ended).to_owned()),
    }
}

fn start<F: Future<Output = Result<Step, String>> + Send + 'static>(
    task: Task,
    codes: mpsc::Sender<GivenCode>,
    first: Progress,
    work: impl FnOnce(Arc<watch::Sender<Progress>>) -> F,
) -> Running {
    let (tell, progress) = watch::channel(first);
    let tell = Arc::new(tell);
    let work = work(tell.clone());
    let work = tokio::spawn(async move {
        let step = work.await.unwrap_or_else(Step::Failed);
        tell.send_replace(Progress { step, until: None });
    });
    Running {
        task,
        progress,
        codes,
        work,
    }
}

/// Waits until it has ended, because its last step may be storing something.
async fn stop(running: Option<Running>) {
    if let Some(Running { progress, work, .. }) = running {
        drop(progress);
        let _ = work.await;
    }
}

/// The names of the phones that can approve something, or an error if there is none.
pub fn phones<D: Disk>(
    store: &Store<D>,
    except: Option<DeviceId>,
) -> Result<Vec<String>, StoreError> {
    let devices = store.devices()?.into_iter();
    let names: Vec<_> = devices
        .filter(|(id, device)| matches!(device, Device::Phone { .. }) && Some(*id) != except)
        .map(|(_, phone)| phone.name().to_owned())
        .collect();
    if names.is_empty() {
        return Err(StoreError::NoPhone);
    }
    Ok(names)
}

fn ids_to_look_at(ids: &[DeviceId]) -> Option<String> {
    let commands = ids
        .iter()
        .map(|id| format!("\n  sudo alohomora revoke {id}"))
        .collect::<String>();
    (!ids.is_empty()).then(|| {
        format!(
            "Some devices cannot be read, and one of them may be the old password. Remove them, and pair again the phones among them:{commands}"
        )
    })
}

/// In minutes, rounded up.
pub fn minutes_left(until: BootTime) -> u64 {
    let left: Duration = until.since(BootTime::now());
    left.as_secs().div_ceil(60)
}
