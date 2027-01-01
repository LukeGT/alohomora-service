//! What is kept for a program while it is on the bus: all of it ends when the program leaves.

use std::{
    collections::{BTreeMap, HashMap},
    io,
    os::fd::{AsFd, OwnedFd},
    sync::{Mutex, MutexGuard, PoisonError},
};

use rustix::process::{pidfd_open, Pid, PidfdFlags};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use zbus::{
    fdo::DBusProxy,
    names::BusName,
    zvariant::{OwnedObjectPath, Value},
};

use super::{
    core::{self, Program},
    objects::no_path,
    stores::{Asking, Stored, Stores},
};
use crate::{
    dbus_server::secret_transfer::SessionTransfer,
    program_socket::{Target, GRANT},
};

/// Most prompts that one program may have at once.
const MAX_PROMPTS: usize = 8;

/// An approval that a program was told of, for the call that follows. The core has the key, and lets go
/// of it when this connection closes.
pub struct Grant {
    pub targets: Vec<Target>,
    pub connection: core::Connection,
    pub until: Instant,
}

impl Grant {
    pub fn new(targets: Vec<Target>, connection: core::Connection) -> Self {
        Self {
            targets,
            connection,
            until: Instant::now() + GRANT,
        }
    }

    fn covers(&self, target: &Target) -> bool {
        self.until > Instant::now() && self.targets.iter().any(|own| own.covers(target))
    }
}

/// What a prompt is for.
pub enum Work {
    Unlock {
        targets: Vec<Target>,
        paths: Vec<OwnedObjectPath>,
    },
    /// The program wants this unlocked, and has a store in it on the phones.
    Store {
        stored: Stored,
        asking: Asking,
        path: OwnedObjectPath,
    },
    CreateCollection {
        label: String,
    },
}

impl Work {
    /// What a program is told if it was not done. libsecret waits forever if that is of another type
    /// than what it expects.
    fn nothing(&self) -> Value<'static> {
        match self {
            Self::Unlock { .. } | Self::Store { .. } => Value::from(Vec::<OwnedObjectPath>::new()),
            Self::CreateCollection { .. } => Value::from(no_path()),
        }
    }

    /// What a program is told if the go-between ends. If an unlock is dismissed, libsecret's lookup finds
    /// nothing and has no error, as if nothing was stored. So it is told that this is unlocked. **That approves
    /// nothing**: there is no grant, and whoever goes on gets an error, or has to ask the phone. A collection that was not made cannot be named.
    fn farewell(&self) -> Result<Value<'static>, Value<'static>> {
        match self {
            Self::Unlock { paths, .. } => Ok(Value::from(paths.clone())),
            Self::Store { path, .. } => Ok(Value::from(vec![path.clone()])),
            Self::CreateCollection { .. } => Err(self.nothing()),
        }
    }
}

/// It is gone once it has ended, and whoever takes it away says so to the program.
struct Prompt {
    /// `None` once the program has started it.
    work: Option<Work>,
    nothing: Value<'static>,
    farewell: Result<Value<'static>, Value<'static>>,
    dismissed: CancellationToken,
    /// For [`Work::Store`].
    stored: Option<Stored>,
}

#[derive(Default)]
struct Kept {
    sessions: HashMap<OwnedObjectPath, Box<dyn SessionTransfer + Send>>,
    prompts: HashMap<OwnedObjectPath, Prompt>,
    grants: Vec<Grant>,
    stores: Stores,
}

pub struct Caller {
    /// On the bus.
    pub name: String,
    number: u32,
    pidfd: OwnedFd,
    pub gone: CancellationToken,
    kept: Mutex<Kept>,
}

impl Caller {
    /// Which process is behind that name, from the bus.
    pub async fn find(bus: &DBusProxy<'_>, name: &str) -> zbus::Result<Self> {
        let unknown = || zbus::Error::Failure("the bus does not say which program asks".to_owned());
        let on_bus = BusName::try_from(name.to_owned())?;
        let arguments = (on_bus,);
        let reply = bus
            .inner()
            .call_method("GetConnectionCredentials", &arguments);
        let reply = reply.await?;
        let body = reply.body();
        let mut credentials: HashMap<String, Value> = body.deserialize()?;
        let number = credentials.remove("ProcessID").ok_or_else(unknown)?;
        let number: u32 = number.try_into()?;
        let pidfd = match credentials.remove("ProcessFD") {
            // The kernel gave the bus this one when the program connected, so it is about no other.
            Some(Value::Fd(pidfd)) => pidfd.as_fd().try_clone_to_owned()?,
            // An older bus only knows the number.
            _ => {
                let pid = i32::try_from(number).ok().and_then(Pid::from_raw);
                let pidfd = pidfd_open(pid.ok_or_else(unknown)?, PidfdFlags::NONBLOCK);
                pidfd.map_err(io::Error::from)?
            }
        };
        Ok(Self {
            name: name.to_owned(),
            number,
            pidfd,
            gone: CancellationToken::new(),
            kept: Mutex::default(),
        })
    }

    pub fn program(&self) -> Program<'_> {
        Program {
            number: self.number,
            pidfd: &self.pidfd,
        }
    }

    fn kept(&self) -> MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // Sessions

    pub fn add_session(&self, path: OwnedObjectPath, transfer: Box<dyn SessionTransfer + Send>) {
        self.kept().sessions.insert(path, transfer);
    }

    /// `None` if this program has no such session. Those of others do not exist for it.
    pub fn with_session<R>(
        &self,
        path: &OwnedObjectPath,
        run: impl FnOnce(&dyn SessionTransfer) -> R,
    ) -> Option<R> {
        Some(run(self.kept().sessions.get(path)?.as_ref()))
    }

    pub fn close_session(&self, path: &OwnedObjectPath) -> bool {
        self.kept().sessions.remove(path).is_some()
    }

    // Prompts

    /// Whether there was room for it.
    pub fn add_prompt(&self, path: OwnedObjectPath, work: Work) -> bool {
        let prompts = &mut self.kept().prompts;
        let has_room = prompts.len() < MAX_PROMPTS;
        if has_room {
            let stored = match &work {
                Work::Store { stored, .. } => Some(stored.clone()),
                Work::Unlock { .. } | Work::CreateCollection { .. } => None,
            };
            let prompt = Prompt {
                nothing: work.nothing(),
                farewell: work.farewell(),
                work: Some(work),
                dismissed: CancellationToken::new(),
                stored,
            };
            prompts.insert(path, prompt);
        }
        has_room
    }

    /// Only once for each. `None` also if there is no such prompt.
    pub fn start_prompt(&self, path: &OwnedObjectPath) -> Option<(Work, CancellationToken)> {
        let mut kept = self.kept();
        let prompt = kept.prompts.get_mut(path)?;
        Some((prompt.work.take()?, prompt.dismissed.clone()))
    }

    pub fn has_prompt(&self, path: &OwnedObjectPath) -> bool {
        self.kept().prompts.contains_key(path)
    }

    pub fn is_idle(&self, path: &OwnedObjectPath) -> bool {
        let kept = self.kept();
        kept.prompts
            .get(path)
            .is_some_and(|prompt| prompt.work.is_some())
    }

    /// What to say if it was not done, or `None` if it had ended already.
    pub fn end_prompt(&self, path: &OwnedObjectPath) -> Option<Value<'static>> {
        let prompt = self.kept().prompts.remove(path)?;
        prompt.dismissed.cancel();
        Some(prompt.nothing)
    }

    /// Ends all of them, with what to say if the go-between ends.
    #[allow(clippy::type_complexity)]
    pub fn end_prompts(&self) -> Vec<(OwnedObjectPath, Result<Value<'static>, Value<'static>>)> {
        let ended = std::mem::take(&mut self.kept().prompts).into_iter();
        let ended = ended.map(|(path, prompt)| {
            prompt.dismissed.cancel();
            (path, prompt.farewell)
        });
        ended.collect()
    }

    // Stores

    pub fn with_stores<R>(&self, run: impl FnOnce(&mut Stores) -> R) -> R {
        run(&mut self.kept().stores)
    }

    /// The prompt of a store whose second call has come, while it still waits and another one was answered.
    /// So the program has mixed up their prompts, which libsecret can do in several threads.
    pub fn mixed_up(&self, stored: &Stored) -> Option<OwnedObjectPath> {
        let kept = self.kept();
        let mut prompts = kept.prompts.iter();
        let (path, _) = prompts.find(|(_, prompt)| prompt.stored.as_ref() == Some(stored))?;
        kept.stores
            .has_answered_beside(stored)
            .then(|| path.clone())
    }

    // Grants

    pub fn add_grant(&self, grant: Grant) {
        // The core has closed those that have run out.
        self.end_grants(&[]);
        self.kept().grants.push(grant);
    }

    pub fn is_granted(&self, target: &Target) -> bool {
        self.kept().grants.iter().any(|grant| grant.covers(target))
    }

    /// Takes the grants that cover all of these, each with its part of them. `None`, and nothing is
    /// taken, if there is one that no grant covers.
    pub fn take_grants(&self, targets: &[Target]) -> Option<Vec<(Grant, Vec<Target>)>> {
        let grants = &mut self.kept().grants;
        let mut parts: BTreeMap<usize, Vec<Target>> = BTreeMap::new();
        for target in targets {
            let own = grants.iter().position(|grant| grant.covers(target))?;
            parts.entry(own).or_default().push(*target);
        }
        // From the last, so that the numbers of the others stay right.
        let taken = parts.into_iter().rev();
        Some(taken.map(|(at, part)| (grants.remove(at), part)).collect())
    }

    /// Those that have run out, or that touch one of `targets`.
    pub fn end_grants(&self, targets: &[Target]) {
        let now = Instant::now();
        let touches = |own: &Target| {
            let mut targets = targets.iter();
            targets.any(|other| own.covers(other) || other.covers(own))
        };
        let is_kept = |grant: &Grant| grant.until > now && !grant.targets.iter().any(touches);
        self.kept().grants.retain(is_kept);
    }
}
