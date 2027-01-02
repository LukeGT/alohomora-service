//! The go-between of the programs (6.16): it has the name of the Secret Service on the user's session bus,
//! and passes on what programs ask. **It decides nothing and stores nothing.** Every label, search and
//! approval is the core's.
//!
//! It is a process of its own so that the core can be restarted: a program's call fails if the owner of
//! the name goes away, and this one stays ([`core`]). It keeps in memory, for each program that is on
//! the bus ([`caller`]):
//!
//! - its sessions, which are the keys that it agreed on for the transfer of secrets;
//! - its prompts, each with what it is for;
//! - the calls that wait for an answer, one of which may bring a secret to be stored;
//! - approvals for the program's next call. The core has the key for them, not this;
//! - stores that take longer than a call may, without their values ([`stores`]).
//!
//! **It runs as the user whose programs ask, and has no rights of its own.** Its memory is locked, cannot
//! be read by the user's other processes, and is wiped as it is freed ([`wiping`]).
//!
//! It answers with an error whenever it does not know something, and never with "there is nothing": a
//! browser would then make a new key, and lose what it saved with the old one.

mod caller;
mod core;
mod objects;
mod stores;
pub mod wiping;

use std::{
    collections::{BTreeMap, HashMap},
    convert::Infallible,
    future::Future,
    io,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use futures_util::StreamExt;
use log::{info, warn};
use serde::Serialize;
use tokio::{
    signal::unix::{signal, SignalKind},
    time::{sleep, sleep_until, timeout, timeout_at, Instant},
};
use zbus::{
    fdo::{DBusProxy, RequestNameFlags, RequestNameReply},
    message::{Flags, Type as MessageType},
    names::BusName,
    zvariant::{Array, DynamicDeserialize, DynamicType, OwnedObjectPath, Value},
    Connection, Message, MessageStream,
};
use zeroize::Zeroizing;

use self::{
    caller::{Caller, Grant, Work},
    core::{Core, NoAnswer, Outcome},
    objects::{
        alias_path, collection_path, new_path, no_path, target_path, Object, Place, BASE,
        COLLECTION, INTROSPECTABLE, ITEM, PEER, PROMPT, PROPERTIES, SERVICE,
    },
    stores::{Asking, Stored, Stores},
};
use crate::{
    dbus_server::secret_transfer::{
        DhIetf1024Sha256Aes128CbcPkcs7Transfer, PlainTextTransfer, Secret, SessionTransfer,
    },
    program_socket::{
        unreadable_label, Answer, Collection, Item, Question, Refusal, Target, Use, Wanted, Write,
        DEFAULT_ALIAS, GRANT,
    },
    root_core::ids::{CollectionId, ItemId},
    secret_store::slugify,
};

pub use self::core::Patience;

pub(crate) const NAME: &str = "org.freedesktop.secrets";
/// For telling the programs that this ends.
const FAREWELL: Duration = Duration::from_secs(2);

/// What a program is told when something fails.
#[derive(Debug)]
struct Fault {
    name: &'static str,
    text: String,
}

impl Fault {
    fn new(name: &'static str, text: impl Into<String>) -> Self {
        Self {
            name,
            text: text.into(),
        }
    }

    fn unknown_object() -> Self {
        let name = "org.freedesktop.DBus.Error.UnknownObject";
        Self::new(name, "There is no such object")
    }

    fn unknown_member(name: &'static str) -> Self {
        Self::new(name, "There is no such method, interface or property")
    }

    fn invalid(text: &str) -> Self {
        Self::new("org.freedesktop.DBus.Error.InvalidArgs", text)
    }

    fn no_session() -> Self {
        let name = "org.freedesktop.Secret.Error.NoSession";
        Self::new(name, "The program has no such session")
    }

    /// libsecret's store then wants the collection unlocked, and calls once more.
    fn is_locked(why: NoAnswer) -> Self {
        Self {
            name: "org.freedesktop.Secret.Error.IsLocked",
            ..why.into()
        }
    }

    fn not_supported(text: &str) -> Self {
        Self::new("org.freedesktop.DBus.Error.NotSupported", text)
    }

    fn failed(text: impl Into<String>) -> Self {
        Self::new("org.freedesktop.DBus.Error.Failed", text)
    }

    /// The same, about something that was named in a call and is not the object that was called.
    fn of_argument(self) -> Self {
        match self.name {
            "org.freedesktop.DBus.Error.UnknownObject" => {
                Self::new("org.freedesktop.Secret.Error.NoSuchObject", self.text)
            }
            _ => self,
        }
    }
}

impl From<NoAnswer> for Fault {
    fn from(why: NoAnswer) -> Self {
        // What libraries take to mean that the service is not there, instead of the thing.
        let away = |text| Self::new("org.freedesktop.DBus.Error.NoReply", text);
        match why {
            NoAnswer::Refused(Refusal::NotFound) => Self::unknown_object(),
            NoAnswer::Refused(Refusal::NotSetUp) => {
                away("Alohomora is not set up yet. Run: sudo alohomora setup")
            }
            NoAnswer::Refused(Refusal::NotApproved(why)) => Self::new(
                "org.freedesktop.DBus.Error.AccessDenied",
                format!("Alohomora: {why}"),
            ),
            NoAnswer::Refused(Refusal::Failed(why)) => Self::failed(format!("Alohomora: {why}")),
            NoAnswer::NotRunning => away("Alohomora is not running"),
            NoAnswer::NotAnswering => away("Alohomora does not answer"),
        }
    }
}

impl From<zbus::Error> for Fault {
    fn from(error: zbus::Error) -> Self {
        Self::failed(error.to_string())
    }
}

impl From<zbus::zvariant::Error> for Fault {
    fn from(error: zbus::zvariant::Error) -> Self {
        Self::invalid(&error.to_string())
    }
}

impl From<crate::error::Error> for Fault {
    fn from(error: crate::error::Error) -> Self {
        Self::invalid(&error.to_string())
    }
}

type Answered = Result<Message, Fault>;

/// Serves the programs on `bus` until the connection to it ends, or the process gets `SIGTERM`. `ready`
/// starts once programs can ask.
pub async fn run(
    bus: Connection,
    socket: PathBuf,
    patience: Patience,
    ready: impl Future<Output = io::Result<Infallible>>,
) -> zbus::Result<()> {
    let proxy = DBusProxy::new(&bus).await?;
    // Both before the name is there, so that nothing is missed.
    let mut left = proxy
        .receive_name_owner_changed_with_args(&[(2, "")])
        .await?;
    let mut messages = MessageStream::from(&bus);
    let reply = bus
        .request_name_with_flags(NAME, RequestNameFlags::DoNotQueue.into())
        .await?;
    if !matches!(reply, RequestNameReply::PrimaryOwner) {
        return Err(zbus::Error::NameTaken);
    }
    // Not before, so that a bus that does not answer cannot hold up the end.
    let mut told = signal(SignalKind::terminate())?;
    info!("Programs can ask now");
    let own = Arc::new(GoBetween {
        core: Core { socket, patience },
        callers: Mutex::default(),
        proxy,
        bus,
    });
    tokio::pin!(ready);
    loop {
        tokio::select! {
            end = &mut ready => match end? {},
            _ = told.recv() => {
                if timeout(FAREWELL, own.end_prompts()).await.is_err() {
                    warn!("The bus does not answer, so programs may still wait for their prompts");
                }
                return Ok(());
            }
            message = messages.next() => {
                let message = message.ok_or(zbus::Error::InputOutput(Arc::new(
                    io::ErrorKind::ConnectionAborted.into(),
                )))??;
                if message.message_type() == MessageType::MethodCall {
                    tokio::spawn(own.clone().take(message));
                }
            }
            Some(signal) = left.next() => {
                if let Ok(BusName::Unique(name)) = signal.args().map(|args| args.name) {
                    own.forget(name.as_str());
                }
            }
        }
    }
}

struct GoBetween {
    bus: Connection,
    proxy: DBusProxy<'static>,
    core: Core,
    callers: Mutex<HashMap<String, Arc<Caller>>>,
}

/// What a call names, once it was looked up.
struct Resolved {
    id: CollectionId,
    /// `None` if it cannot be read.
    info: Option<Collection>,
}

fn parse<'m, B: DynamicDeserialize<'m>>(body: &'m zbus::message::Body) -> Result<B, Fault> {
    let invalid = |_| Fault::invalid("These are not the arguments of this method");
    body.deserialize().map_err(invalid)
}

fn too_late() -> NoAnswer {
    Refusal::NotApproved("not approved in time".to_owned()).into()
}

fn reply(call: &Message, body: &(impl Serialize + DynamicType)) -> Answered {
    Ok(Message::method_reply(call)?.build(body)?)
}

impl GoBetween {
    // ---- Programs ----

    fn callers(&self) -> MutexGuard<'_, HashMap<String, Arc<Caller>>> {
        self.callers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn known(&self, call: &Message) -> Option<Arc<Caller>> {
        let header = call.header();
        self.callers().get(header.sender()?.as_str()).cloned()
    }

    async fn caller(&self, call: &Message) -> Result<Arc<Caller>, Fault> {
        if let Some(known) = self.known(call) {
            return Ok(known);
        }
        let header = call.header();
        let sender = header.sender().ok_or_else(Fault::unknown_object)?;
        self.keep(Caller::find(&self.proxy, sender.as_str()).await?)
            .await
    }

    /// For as long as the program is on the bus.
    async fn keep(&self, found: Caller) -> Result<Arc<Caller>, Fault> {
        let name = BusName::try_from(found.name.clone()).map_err(zbus::Error::from)?;
        let caller = {
            let mut callers = self.callers();
            let caller = callers.entry(found.name.clone());
            caller.or_insert_with(|| Arc::new(found)).clone()
        };
        // It may have left before it was in the list, and then nobody would take it out.
        if !self
            .proxy
            .name_has_owner(name)
            .await
            .is_ok_and(|is_there| is_there)
        {
            self.forget(&caller.name);
        }
        Ok(caller)
    }

    /// Whatever it waited for ends, and its grants, prompts and sessions go.
    fn forget(&self, name: &str) {
        if let Some(caller) = self.callers().remove(name) {
            caller.gone.cancel();
        }
    }

    /// Whoever waits for a prompt hears that it is over. **libsecret would wait forever** if this just left
    /// the bus. For a call that waits, the bus says so itself.
    async fn end_prompts(&self) {
        let callers: Vec<_> = self.callers().values().cloned().collect();
        for caller in callers {
            for (path, result) in caller.end_prompts() {
                self.completed(&caller, &path, result).await;
            }
        }
    }

    // ---- Calls ----

    async fn take(self: Arc<Self>, call: Message) {
        let answered = self.answer(&call).await;
        let is_awaited = !call
            .primary_header()
            .flags()
            .contains(Flags::NoReplyExpected);
        let answer = match answered {
            Ok(None) => return,
            Ok(Some(answer)) => Ok(answer),
            Err(Fault { name, text }) => {
                Message::method_error(&call, name).and_then(|error| error.build(&(text,)))
            }
        };
        let sent = match answer {
            Ok(answer) if is_awaited => self.bus.send(&answer).await,
            Ok(_) => Ok(()),
            Err(error) => Err(error),
        };
        if let Err(error) = sent {
            warn!("Could not answer a program: {error}");
        }
    }

    /// `None` if the answer was sent already.
    async fn answer(self: &Arc<Self>, call: &Message) -> Result<Option<Message>, Fault> {
        let header = call.header();
        let path = header.path().ok_or_else(Fault::unknown_object)?;
        let member = header.member().ok_or_else(Fault::unknown_object)?;
        let member = member.as_str();
        let object = Object::at(path).ok_or_else(Fault::unknown_object)?;
        let interface = match header.interface() {
            Some(interface) => interface.as_str(),
            None => object.interface().ok_or_else(Fault::unknown_object)?,
        };
        let path: OwnedObjectPath = path.to_owned().into();
        let answer = match interface {
            PEER => self.peer(call, member),
            INTROSPECTABLE if member == "Introspect" => self.introspect(call, &object).await,
            PROPERTIES => self.properties(call, member, &object).await,
            _ if object.interface() != Some(interface) => Err(Fault::unknown_member(
                "org.freedesktop.DBus.Error.UnknownInterface",
            )),
            _ => {
                let caller = self.caller(call).await?;
                let gone = caller.gone.clone();
                let work = async {
                    if let (Object::Prompt, "Prompt") = (&object, member) {
                        return self.prompt(call, &caller, &path).await.map(|()| None);
                    }
                    let answer = match &object {
                        Object::Service => self.service(call, member, &caller).await,
                        Object::Collection(place) => {
                            self.collection(call, member, &caller, place).await
                        }
                        Object::Item(place, item) => {
                            self.item(call, member, &caller, place, item).await
                        }
                        Object::Session if member == "Close" => match caller.close_session(&path) {
                            true => reply(call, &()),
                            false => Err(Fault::unknown_object()),
                        },
                        Object::Prompt if member == "Dismiss" => match caller.end_prompt(&path) {
                            Some(nothing) => {
                                self.completed(&caller, &path, Err(nothing)).await;
                                reply(call, &())
                            }
                            None => Err(Fault::unknown_object()),
                        },
                        _ => Err(unknown_method()),
                    };
                    answer.map(Some)
                };
                // Dropping the work cancels what was asked.
                return tokio::select! {
                    answer = work => answer,
                    () = gone.cancelled() => Ok(None),
                };
            }
        };
        answer.map(Some)
    }

    fn peer(&self, call: &Message, member: &str) -> Answered {
        match member {
            "Ping" => reply(call, &()),
            "GetMachineId" => {
                let id = std::fs::read_to_string("/etc/machine-id");
                let id = id.map_err(|error| Fault::failed(error.to_string()))?;
                reply(call, &(id.trim(),))
            }
            _ => Err(unknown_method()),
        }
    }

    // ---- What the core says ----

    async fn collections(&self) -> Result<(Vec<Collection>, Vec<CollectionId>), Fault> {
        match self.core.look(&Question::Collections).await? {
            Answer::Collections {
                readable,
                unreadable,
            } => Ok((readable, unreadable)),
            _ => Err(NoAnswer::NotAnswering.into()),
        }
    }

    async fn items(&self, question: Question) -> Result<Vec<Item>, Fault> {
        match self.core.look(&question).await? {
            Answer::Items(items) => Ok(items),
            _ => Err(NoAnswer::NotAnswering.into()),
        }
    }

    /// `Ok(None)` only if it is certain that nothing has this alias.
    async fn aliased(&self, alias: &str) -> Result<Option<Collection>, Fault> {
        let (readable, unreadable) = self.collections().await?;
        let mut readable = readable.into_iter();
        let found = readable.find(|one| one.aliases.iter().any(|own| own == alias));
        // The core makes a default collection as long as nothing is stored. If there is none, it is lost.
        if found.is_none() && unreadable.is_empty() && alias == DEFAULT_ALIAS {
            return Err(Fault::failed(
                "Alohomora: there is no default collection any more, only others",
            ));
        }
        if found.is_none() && !unreadable.is_empty() {
            return Err(Fault::failed(format!(
                "Alohomora: a collection cannot be read, and it may be the one called {alias:?}. `sudo alohomora devices` says what is wrong"
            )));
        }
        Ok(found)
    }

    async fn find_collection(&self, place: &Place) -> Result<Resolved, Fault> {
        match place {
            Place::Alias(alias) => {
                let info = self.aliased(alias).await?;
                let info = info.ok_or_else(Fault::unknown_object)?;
                Ok(Resolved {
                    id: info.id,
                    info: Some(info),
                })
            }
            Place::Id(id) => {
                let (readable, unreadable) = self.collections().await?;
                let info = readable.into_iter().find(|one| one.id == *id);
                if info.is_none() && !unreadable.contains(id) {
                    return Err(Fault::unknown_object());
                }
                Ok(Resolved { id: *id, info })
            }
        }
    }

    async fn find_item(&self, place: &Place, id: &ItemId) -> Result<Item, Fault> {
        let collection = match place {
            Place::Id(id) => *id,
            Place::Alias(_) => self.find_collection(place).await?.id,
        };
        let items = self.items(Question::Item(*id)).await?;
        let mut items = items.into_iter();
        items
            .find(|item| item.collection == collection)
            .ok_or_else(Fault::unknown_object)
    }

    /// The item or collection that a call names in its arguments.
    async fn find_target(&self, path: &OwnedObjectPath) -> Result<Target, Fault> {
        let target = match Object::at(path) {
            Some(Object::Collection(place)) => {
                let found = self.find_collection(&place).await;
                found.map(|Resolved { id, .. }| Target {
                    collection: id,
                    item: None,
                })
            }
            Some(Object::Item(place, id)) => {
                let found = self.find_item(&place, &id).await;
                found.map(|item| target_of(&item))
            }
            _ => Err(Fault::unknown_object()),
        };
        target.map_err(Fault::of_argument)
    }

    async fn find_targets(&self, paths: &[OwnedObjectPath]) -> Result<Vec<Target>, Fault> {
        let mut targets = Vec::with_capacity(paths.len());
        for path in paths {
            targets.push(self.find_target(path).await?);
        }
        Ok(targets)
    }

    // ---- The service ----

    async fn service(
        self: &Arc<Self>,
        call: &Message,
        member: &str,
        caller: &Arc<Caller>,
    ) -> Answered {
        let called = Instant::now();
        let body = call.body();
        match member {
            "OpenSession" => {
                let (algorithm, input): (String, Value) = parse(&body)?;
                let (transfer, output) = open_session(&algorithm, &input)?;
                let path = new_path("session");
                caller.add_session(path.clone(), transfer);
                reply(call, &(output, path))
            }
            "SearchItems" => {
                let attributes: BTreeMap<String, String> = parse(&body)?;
                let within = None;
                let items = self.items(Question::Find { attributes, within }).await?;
                let targets = items.iter().map(target_of);
                let (unlocked, locked): (Vec<_>, Vec<_>) =
                    targets.partition(|target| caller.is_granted(target));
                reply(call, &(paths(&unlocked), paths(&locked)))
            }
            "Unlock" => self.unlock(call, caller, parse(&body)?).await,
            "Lock" => {
                let objects: Vec<OwnedObjectPath> = parse(&body)?;
                let targets = self.find_targets(&objects).await?;
                let callers: Vec<_> = self.callers().values().cloned().collect();
                for caller in callers {
                    caller.end_grants(&targets);
                }
                reply(call, &(objects, no_path()))
            }
            "GetSecrets" => {
                let (items, session): (Vec<OwnedObjectPath>, OwnedObjectPath) = parse(&body)?;
                // Before anything is asked or used up.
                caller
                    .with_session(&session, |_| ())
                    .ok_or_else(Fault::no_session)?;
                let targets = self.find_targets(&items).await?;
                if targets.iter().any(|target| target.item.is_none()) {
                    return Err(Fault::unknown_object().of_argument());
                }
                let secrets = self.read(caller, &targets, called).await?;
                let secrets = items.into_iter().zip(secrets).map(|(path, secret)| {
                    seal(caller, &session, &secret).map(|secret| (path, secret))
                });
                reply(call, &(secrets.collect::<Result<HashMap<_, _>, _>>()?,))
            }
            "CreateCollection" => {
                let (properties, alias): (HashMap<String, Value>, String) = parse(&body)?;
                let alias = slugify(&alias);
                if !alias.is_empty() {
                    // The one that has the alias already is as good.
                    return match self.aliased(&alias).await? {
                        Some(there) => reply(call, &(collection_path(&there.id), no_path())),
                        None => Err(alias_cannot_change()),
                    };
                }
                let label = text(&properties, COLLECTION, "Label")?;
                let label = label.filter(|label| !label.is_empty());
                let work = Work::CreateCollection {
                    label: label.unwrap_or_else(|| "Untitled Collection".into()),
                };
                reply(call, &(no_path(), self.new_prompt(caller, work)?))
            }
            "ReadAlias" => {
                let alias: String = parse(&body)?;
                let found = self.aliased(&slugify(&alias)).await?;
                let found = found.ok_or_else(|| Fault::unknown_object().of_argument())?;
                reply(call, &(collection_path(&found.id),))
            }
            "SetAlias" => {
                let (alias, path): (String, OwnedObjectPath) = parse(&body)?;
                let now = self.aliased(&slugify(&alias)).await?.map(|now| now.id);
                let wanted = match path == no_path() {
                    true => None,
                    false => Some(self.find_target(&path).await?.collection),
                };
                match now == wanted {
                    true => reply(call, &()),
                    false => Err(alias_cannot_change()),
                }
            }
            _ => Err(unknown_method()),
        }
    }

    async fn unlock(
        self: &Arc<Self>,
        call: &Message,
        caller: &Arc<Caller>,
        objects: Vec<OwnedObjectPath>,
    ) -> Answered {
        if let [path] = &objects[..] {
            if let Some(prompt) = self.prompt_for_store(caller, path).await? {
                return reply(call, &(Vec::<OwnedObjectPath>::new(), prompt));
            }
        }
        let targets = self.find_targets(&objects).await?;
        let all = objects.into_iter().zip(targets);
        let (unlocked, locked): (Vec<_>, Vec<_>) =
            all.partition(|(_, target)| caller.is_granted(target));
        let unlocked: Vec<_> = unlocked.into_iter().map(|(path, _)| path).collect();
        if locked.is_empty() {
            return reply(call, &(unlocked, no_path()));
        }
        let (paths, targets) = locked.into_iter().unzip();
        let prompt = self.new_prompt(caller, Work::Unlock { targets, paths })?;
        reply(call, &(unlocked, prompt))
    }

    /// If a store in this collection waits that the program was told is locked. The prompt then is for that
    /// store, and the phone is not asked anything else.
    async fn prompt_for_store(
        self: &Arc<Self>,
        caller: &Arc<Caller>,
        path: &OwnedObjectPath,
    ) -> Result<Option<OwnedObjectPath>, Fault> {
        // Without asking the core first, so that several calls stay in their order.
        let found = match caller.with_stores(|stores| stores.at_path(path)) {
            None if caller.with_stores(|stores| stores.is_waiting()) => {
                let target = self.find_target(path).await?;
                caller.with_stores(|stores| stores.in_collection(&target))
            }
            found => found,
        };
        let Some((stored, asking)) = found else {
            return Ok(None);
        };
        let work = Work::Store {
            stored,
            asking,
            path: path.clone(),
        };
        self.new_prompt(caller, work).map(Some)
    }

    // ---- Collections and items ----

    async fn collection(
        self: &Arc<Self>,
        call: &Message,
        member: &str,
        caller: &Arc<Caller>,
        place: &Place,
    ) -> Answered {
        let called = Instant::now();
        let body = call.body();
        let collection = self.find_collection(place).await?.id;
        let own = Target {
            collection,
            item: None,
        };
        match member {
            "Delete" => {
                self.other(caller, &Wanted::Delete(own), Some(called))
                    .await?;
                reply(call, &(no_path(),))
            }
            "SearchItems" => {
                let attributes: BTreeMap<String, String> = parse(&body)?;
                let within = Some(collection);
                let items = self.items(Question::Find { attributes, within }).await?;
                let targets: Vec<_> = items.iter().map(target_of).collect();
                reply(call, &(paths(&targets),))
            }
            "CreateItem" => {
                let (properties, secret, replace): (HashMap<String, Value>, Secret, bool) =
                    parse(&body)?;
                let value = open(caller, secret)?;
                let attributes = property(&properties, ITEM, "Attributes");
                let attributes = attributes.map(attributes_from).transpose();
                let write = Write::Create {
                    collection,
                    label: text(&properties, ITEM, "Label")?,
                    attributes: attributes?.unwrap_or_default(),
                    item_type: text(&properties, ITEM, "Type")?,
                    replace,
                };
                let header = call.header();
                let path = header.path().ok_or_else(Fault::unknown_object)?;
                let path = path.to_owned().into();
                let written = self
                    .create(caller, (&path, own), &write, &value, called)
                    .await?;
                reply(call, &(target_path(&written), no_path()))
            }
            _ => Err(unknown_method()),
        }
    }

    async fn item(
        self: &Arc<Self>,
        call: &Message,
        member: &str,
        caller: &Arc<Caller>,
        place: &Place,
        item: &ItemId,
    ) -> Answered {
        let called = Instant::now();
        let body = call.body();
        let own = target_of(&self.find_item(place, item).await?);
        match member {
            "Delete" => {
                self.other(caller, &Wanted::Delete(own), Some(called))
                    .await?;
                reply(call, &(no_path(),))
            }
            "GetSecret" => {
                let session: OwnedObjectPath = parse(&body)?;
                caller
                    .with_session(&session, |_| ())
                    .ok_or_else(Fault::no_session)?;
                let secrets = self.read(caller, &[own], called).await?;
                let secret = secrets.first().ok_or(NoAnswer::NotAnswering)?;
                reply(call, &(seal(caller, &session, secret)?,))
            }
            "SetSecret" => {
                let value = open(caller, parse(&body)?)?;
                let write = Write::Replace(own);
                self.write(caller, own, &write, &value, called).await?;
                reply(call, &())
            }
            _ => Err(unknown_method()),
        }
    }

    // ---- What needs an approval ----

    /// With the grants that the program has, or else with an approval of its own.
    async fn read(
        &self,
        caller: &Caller,
        targets: &[Target],
        called: Instant,
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, Fault> {
        if targets.is_empty() {
            return Ok(vec![]);
        }
        if let Some(secrets) = self.read_with_grants(caller, targets).await? {
            return Ok(secrets);
        }
        let work = core::Work {
            used: Use::Read(targets.to_vec()),
            value: Zeroizing::default(),
        };
        let wanted = Wanted::Unlock(targets.to_vec());
        match self.approved(caller, &wanted, &work, Some(called)).await? {
            Outcome::Secrets(secrets) if secrets.len() == targets.len() => Ok(secrets),
            _ => Err(NoAnswer::NotAnswering.into()),
        }
    }

    /// `None` if they do not cover it, or are gone.
    async fn read_with_grants(
        &self,
        caller: &Caller,
        targets: &[Target],
    ) -> Result<Option<Vec<Zeroizing<Vec<u8>>>>, Fault> {
        let Some(grants) = caller.take_grants(targets) else {
            return Ok(None);
        };
        let mut found = BTreeMap::new();
        for (grant, part) in grants {
            let work = core::Work {
                used: Use::Read(part.clone()),
                value: Zeroizing::default(),
            };
            match self.core.use_grant(grant.connection, &work).await {
                Some(Ok(Outcome::Secrets(secrets))) => found.extend(part.into_iter().zip(secrets)),
                Some(Err(why)) => return Err(why.into()),
                Some(Ok(_)) | None => return Ok(None),
            }
        }
        Ok(targets
            .iter()
            .map(|target| found.get(target).cloned())
            .collect())
    }

    /// The same for a write, in the item or collection that is `covered`.
    ///
    /// Without a grant, there is an answer before the program stops waiting for one ([`Patience::call`]).
    /// The value goes to the core only once it is approved in time, so nothing is stored later.
    async fn write(
        &self,
        caller: &Caller,
        covered: Target,
        write: &Write,
        value: &Zeroizing<Vec<u8>>,
        called: Instant,
    ) -> Result<Target, Fault> {
        let work = core::Work {
            used: Use::Write {
                write: write.clone(),
                length: value.len(),
            },
            value: value.clone(),
        };
        work.require_fits()?;
        if let Some(done) = self.write_with_grant(caller, covered, &work).await? {
            return self.written(done).await;
        }
        let wanted = Wanted::Write(write.clone());
        let done = self.approved(caller, &wanted, &work, Some(called)).await?;
        self.written(done).await
    }

    /// `None` if there is no grant for it, or it is gone.
    async fn write_with_grant(
        &self,
        caller: &Caller,
        covered: Target,
        work: &core::Work,
    ) -> Result<Option<Outcome>, Fault> {
        let grants = caller.take_grants(&[covered]);
        let Some((grant, _)) = grants.and_then(|mut grants| grants.pop()) else {
            return Ok(None);
        };
        let done = self.core.use_grant(grant.connection, work).await;
        Ok(done.transpose()?)
    }

    /// The same for a new item, called at `path`. **If it is not approved in time for this call, its request
    /// stays on the phones** for as long as any other, and the program is told that the collection is locked
    /// ([`stores`]). Whoever takes that for the end of it has an error, as for every other late approval, and
    /// the request is withdrawn soon.
    ///
    /// A prompt for the call itself would be simpler, but libsecret does not tell its caller if that was
    /// denied, and `secret-tool store` would then say that it stored the secret.
    async fn create(
        self: &Arc<Self>,
        caller: &Arc<Caller>,
        (path, covered): (&OwnedObjectPath, Target),
        write: &Write,
        value: &Zeroizing<Vec<u8>>,
        called: Instant,
    ) -> Result<Target, Fault> {
        let work = core::Work {
            used: Use::Write {
                write: write.clone(),
                length: value.len(),
            },
            value: value.clone(),
        };
        work.require_fits()?;
        let stored = Stored::new(write, value);
        if let Some(answer) = caller.with_stores(|stores| stores.take_answer(&stored)) {
            let done = self.core.use_grant(answer?, &work).await;
            // Never asks again.
            let lost = || NoAnswer::from(Refusal::NotApproved("the approval is lost".to_owned()));
            return self.written(done.ok_or_else(lost)??).await;
        }
        if let Some(prompt) = caller.mixed_up(&stored) {
            // The other store gets its answer once this prompt ends.
            if let Some(nothing) = caller.end_prompt(&prompt) {
                self.completed(caller, &prompt, Err(nothing)).await;
            }
            return Err(Fault::failed(
                "Alohomora: the program stores several things at once. Try this one again",
            ));
        }
        if let Some(done) = self.write_with_grant(caller, covered, &work).await? {
            return self.written(done).await;
        }
        let (own, asker, wanted) = (self.clone(), caller.clone(), Wanted::Write(write.clone()));
        let mut asking: Asking =
            Box::pin(async move { own.core.ask(asker.program(), &wanted).await });
        let in_time = timeout_at(called + self.core.patience.call, &mut asking).await;
        if let Ok(outcome) = in_time {
            let done = self.use_approval(outcome?, &work).await?;
            return self.written(done).await;
        }
        let wait = |stores: &mut Stores| stores.wait(stored, path.clone(), asking);
        let number = caller.with_stores(wait);
        let caller = caller.clone();
        let patience = self.core.patience.again;
        tokio::spawn(async move {
            tokio::select! {
                () = sleep(patience) => {}
                () = caller.gone.cancelled() => {}
            }
            caller.with_stores(|stores| stores.withdraw(number));
        });
        Err(Fault::is_locked(too_late()))
    }

    /// Does `work` with an approval of its own. `called` is when the program called, if it waits for the
    /// answer to that call. **If the approval comes too late, or the program has gone, nothing is done**:
    /// the core is told what to do only after both were checked.
    async fn approved(
        &self,
        caller: &Caller,
        wanted: &Wanted,
        work: &core::Work,
        called: Option<Instant>,
    ) -> Result<Outcome, Fault> {
        // Dropping it cancels the request.
        let asked = self.core.ask(caller.program(), wanted);
        let asked = match called {
            Some(called) => timeout_at(called + self.core.patience.call, asked).await,
            None => Ok(asked.await),
        };
        self.use_approval(asked.map_err(|_| too_late())??, work)
            .await
    }

    async fn use_approval(&self, outcome: Outcome, work: &core::Work) -> Result<Outcome, Fault> {
        match outcome {
            Outcome::Granted(connection) => {
                let done = self.core.use_grant(connection, work).await;
                Ok(done.ok_or(NoAnswer::NotAnswering)??)
            }
            // There was nothing to change.
            done => Ok(done),
        }
    }

    async fn written(&self, done: Outcome) -> Result<Target, Fault> {
        let Outcome::Done(Answer::Written { item, is_new }) = done else {
            return Err(NoAnswer::NotAnswering.into());
        };
        let signal = if is_new { "ItemCreated" } else { "ItemChanged" };
        self.tell_item(signal, &item, self.aliases(&item.collection).await)
            .await;
        Ok(item)
    }

    /// Whatever needs neither a secret nor a value. `None` unless it made a collection.
    /// `called` is as in [`Self::approved`].
    async fn other(
        &self,
        caller: &Caller,
        wanted: &Wanted,
        called: Option<Instant>,
    ) -> Result<Option<CollectionId>, Fault> {
        // They are gone after it was deleted.
        let aliases = match wanted {
            Wanted::Delete(target) | Wanted::Change { item: target, .. } => {
                self.aliases(&target.collection).await
            }
            _ => vec![],
        };
        let work = core::Work {
            used: Use::CarryOut,
            value: Zeroizing::default(),
        };
        let done = self.approved(caller, wanted, &work, called).await?;
        let Outcome::Done(Answer::Done(created)) = done else {
            return Err(NoAnswer::NotAnswering.into());
        };
        match wanted {
            Wanted::Delete(target) if target.item.is_none() => {
                self.tell_service("CollectionDeleted", &target.collection)
                    .await;
            }
            Wanted::Delete(target) => self.tell_item("ItemDeleted", target, aliases).await,
            Wanted::Change { item, .. } => self.tell_item("ItemChanged", item, aliases).await,
            Wanted::RenameCollection { collection, .. } => {
                self.tell_service("CollectionChanged", collection).await;
            }
            Wanted::CreateCollection { .. } => {
                if let Some(created) = &created {
                    self.tell_service("CollectionCreated", created).await;
                }
            }
            Wanted::Unlock(_) | Wanted::Write(_) => {}
        }
        Ok(created)
    }

    // ---- Prompts ----

    /// A program waits for a prompt as long as it takes, and for the answer to a call only 25 s.
    fn new_prompt(
        self: &Arc<Self>,
        caller: &Arc<Caller>,
        work: Work,
    ) -> Result<OwnedObjectPath, Fault> {
        let patience = self.core.patience.prompt;
        let patience = match &work {
            // It is on the phones already, and an approval does not last longer.
            Work::Store { .. } => patience.min(GRANT),
            Work::Unlock { .. } | Work::CreateCollection { .. } => patience,
        };
        let path = new_path("prompt");
        if !caller.add_prompt(path.clone(), work) {
            return Err(Fault::failed("The program has too many prompts already"));
        }
        let (own, caller, idle) = (self.clone(), caller.clone(), path.clone());
        tokio::spawn(async move {
            tokio::select! {
                () = sleep(patience) => {}
                () = caller.gone.cancelled() => return,
            }
            if caller.is_idle(&idle) {
                if let Some(nothing) = caller.end_prompt(&idle) {
                    own.completed(&caller, &idle, Err(nothing)).await;
                }
            }
        });
        Ok(path)
    }

    async fn prompt(
        self: &Arc<Self>,
        call: &Message,
        caller: &Arc<Caller>,
        path: &OwnedObjectPath,
    ) -> Result<(), Fault> {
        let _: String = parse(&call.body())?;
        let Some((work, dismissed)) = caller.start_prompt(path) else {
            return Err(match caller.has_prompt(path) {
                true => Fault::failed("The prompt was started already"),
                false => Fault::unknown_object(),
            });
        };
        // First, so that `Completed` never overtakes it.
        self.bus.send(&reply(call, &())?).await?;
        let result = tokio::select! {
            result = self.work(caller, work) => result,
            () = dismissed.cancelled() => return Ok(()),
        };
        if let Err(Fault { text, .. }) = &result {
            // The API has no place for the reason.
            info!("What a program asked for was not done: {text}");
        }
        if let Some(nothing) = caller.end_prompt(path) {
            let result = result.map_err(|_| nothing);
            self.completed(caller, path, result).await;
        }
        Ok(())
    }

    /// Returns what the program is told.
    async fn work(
        self: &Arc<Self>,
        caller: &Arc<Caller>,
        work: Work,
    ) -> Result<Value<'static>, Fault> {
        match work {
            Work::Unlock { targets, paths } => {
                let wanted = Wanted::Unlock(targets.clone());
                let outcome = self.core.ask(caller.program(), &wanted).await?;
                let Outcome::Granted(connection) = outcome else {
                    return Err(NoAnswer::NotAnswering.into());
                };
                caller.add_grant(Grant::new(targets, connection));
                Ok(Value::from(paths))
            }
            Work::Store {
                stored,
                asking,
                path,
            } => {
                let answer = match asking.await {
                    Ok(Outcome::Granted(connection)) => Ok(connection),
                    Ok(_) => Err(NoAnswer::NotAnswering),
                    Err(why) => Err(why),
                };
                let refused = answer.as_ref().err().cloned();
                // Before the program hears that the prompt has ended, whatever the answer is: libsecret
                // calls once more even if it was denied.
                self.answer_store(caller, stored, answer);
                refused.map_or_else(|| Ok(Value::from(vec![path])), |why| Err(why.into()))
            }
            Work::CreateCollection { label } => {
                let wanted = Wanted::CreateCollection { label };
                let created = self.other(caller, &wanted, None).await?;
                let created = created.ok_or(NoAnswer::NotAnswering)?;
                Ok(Value::from(collection_path(&created)))
            }
        }
    }

    /// Keeps the answer for the program's second call, for as long as a program may take to start a prompt.
    fn answer_store(
        &self,
        caller: &Arc<Caller>,
        stored: Stored,
        answer: Result<core::Connection, NoAnswer>,
    ) {
        let until = Instant::now() + self.core.patience.prompt;
        caller.with_stores(|stores| stores.answer(stored, answer, until));
        let caller = caller.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = sleep_until(until) => {}
                () = caller.gone.cancelled() => {}
            }
            caller.with_stores(Stores::forget_old);
        });
    }

    // ---- Signals ----

    async fn signal(
        &self,
        to: Option<&str>,
        path: &OwnedObjectPath,
        interface: &str,
        name: &str,
        body: &(impl Serialize + DynamicType),
    ) {
        if let Err(error) = self.bus.emit_signal(to, path, interface, name, body).await {
            warn!("Could not tell programs of {name}: {error}");
        }
    }

    /// `Err` if it was not done.
    async fn completed(
        &self,
        caller: &Caller,
        path: &OwnedObjectPath,
        result: Result<Value<'_>, Value<'_>>,
    ) {
        let is_dismissed = result.is_err();
        let result = result.unwrap_or_else(|nothing| nothing);
        let to = Some(caller.name.as_str());
        self.signal(to, path, PROMPT, "Completed", &(is_dismissed, result))
            .await;
    }

    async fn aliases(&self, collection: &CollectionId) -> Vec<String> {
        let collections = self.collections().await;
        let own = collections.map(|(readable, _)| {
            let mut readable = readable.into_iter();
            readable.find(|one| one.id == *collection)
        });
        own.ok()
            .flatten()
            .map(|own| own.aliases)
            .unwrap_or_default()
    }

    async fn tell_service(&self, name: &str, collection: &CollectionId) {
        let service = OwnedObjectPath::try_from(BASE).expect("it is a path");
        let body = (collection_path(collection),);
        self.signal(None, &service, SERVICE, name, &body).await;
    }

    /// On the collection, under each of its names.
    async fn tell_item(&self, name: &str, item: &Target, aliases: Vec<String>) {
        let own = collection_path(&item.collection);
        let aliased = aliases.iter().filter_map(|alias| alias_path(alias));
        for path in aliased.chain([own]) {
            self.signal(None, &path, COLLECTION, name, &(target_path(item),))
                .await;
        }
        self.tell_service("CollectionChanged", &item.collection)
            .await;
    }

    // ---- Properties and introspection ----

    async fn properties(
        self: &Arc<Self>,
        call: &Message,
        member: &str,
        object: &Object,
    ) -> Answered {
        let body = call.body();
        let unknown = || Fault::unknown_member("org.freedesktop.DBus.Error.UnknownProperty");
        let require = |interface: &str| match object.interface() == Some(interface) {
            true => Ok(()),
            false => Err(Fault::unknown_member(
                "org.freedesktop.DBus.Error.UnknownInterface",
            )),
        };
        match member {
            "Get" => {
                let (interface, name): (String, String) = parse(&body)?;
                require(&interface)?;
                let mut all = self.all_properties(call, object).await?;
                reply(call, &(all.remove(name.as_str()).ok_or_else(unknown)?,))
            }
            "GetAll" => {
                let interface: String = parse(&body)?;
                let all = match interface.as_str() {
                    PEER | PROPERTIES | INTROSPECTABLE => HashMap::new(),
                    interface => {
                        require(interface)?;
                        self.all_properties(call, object).await?
                    }
                };
                reply(call, &(all,))
            }
            "Set" => {
                let called = Instant::now();
                let (interface, name, value): (String, String, Value) = parse(&body)?;
                require(&interface)?;
                let caller = self.caller(call).await?;
                let wanted = self.change(object, &name, value).await?;
                tokio::select! {
                    changed = self.other(&caller, &wanted, Some(called)) => changed?,
                    () = caller.gone.cancelled() => return Err(NoAnswer::NotAnswering.into()),
                };
                reply(call, &())
            }
            _ => Err(unknown_method()),
        }
    }

    /// What setting a property comes to.
    async fn change(&self, object: &Object, name: &str, value: Value<'_>) -> Result<Wanted, Fault> {
        let read_only = Err(Fault::unknown_member(
            "org.freedesktop.DBus.Error.PropertyReadOnly",
        ));
        match (object, name) {
            (Object::Collection(place), "Label") => {
                let label = String::try_from(value)?;
                if label.is_empty() {
                    return Err(Fault::invalid("A collection needs a label"));
                }
                let collection = self.find_collection(place).await?.id;
                Ok(Wanted::RenameCollection { collection, label })
            }
            (Object::Item(place, item), "Label" | "Attributes") => {
                let item = target_of(&self.find_item(place, item).await?);
                let (label, attributes) = match name {
                    "Label" => (Some(String::try_from(value)?), None),
                    _ => (None, Some(attributes_from(&value)?)),
                };
                Ok(Wanted::Change {
                    item,
                    label,
                    attributes,
                })
            }
            _ => read_only,
        }
    }

    async fn all_properties(
        &self,
        call: &Message,
        object: &Object,
    ) -> Result<HashMap<&'static str, Value<'static>>, Fault> {
        let is_locked = |target: &Target| {
            let caller = self.known(call);
            Value::from(!caller.is_some_and(|caller| caller.is_granted(target)))
        };
        let seconds = |milliseconds: u64| Value::from(milliseconds / 1000);
        Ok(match object {
            Object::Service => {
                let (readable, unreadable) = self.collections().await?;
                let ids = readable.iter().map(|one| &one.id).chain(&unreadable);
                let paths: Vec<_> = ids.map(collection_path).collect();
                HashMap::from([("Collections", Value::from(paths))])
            }
            Object::Collection(place) => {
                let Resolved { id, info } = self.find_collection(place).await?;
                let question = Question::Find {
                    attributes: BTreeMap::new(),
                    within: Some(id),
                };
                let items: Vec<_> = self.items(question).await?.iter().map(target_of).collect();
                let target = Target {
                    collection: id,
                    item: None,
                };
                let times = info
                    .as_ref()
                    .map_or((0, 0), |info| (info.created, info.modified));
                let label = info.map_or_else(|| unreadable_label(&id), |info| info.label);
                HashMap::from([
                    ("Items", Value::from(paths(&items))),
                    ("Label", Value::from(label)),
                    ("Locked", is_locked(&target)),
                    ("Created", seconds(times.0)),
                    ("Modified", seconds(times.1)),
                ])
            }
            Object::Item(place, id) => {
                let item = self.find_item(place, id).await?;
                let target = target_of(&item);
                let attributes: HashMap<_, _> = item.attributes.into_iter().collect();
                HashMap::from([
                    ("Locked", is_locked(&target)),
                    ("Attributes", Value::from(attributes)),
                    ("Label", Value::from(item.label.unwrap_or_default())),
                    ("Type", Value::from(item.item_type.unwrap_or_default())),
                    ("Created", seconds(item.created)),
                    ("Modified", seconds(item.modified)),
                ])
            }
            _ => HashMap::new(),
        })
    }

    async fn introspect(&self, call: &Message, object: &Object) -> Answered {
        let children = match object {
            Object::Service => vec!["collection".into(), "aliases".into()],
            Object::Collections => {
                let (readable, unreadable) = self.collections().await?;
                let ids = readable.iter().map(|one| &one.id).chain(&unreadable);
                ids.map(ToString::to_string).collect()
            }
            Object::Aliases => {
                let (readable, _) = self.collections().await?;
                let aliases = readable.into_iter().flat_map(|one| one.aliases);
                aliases
                    .filter(|alias| alias_path(alias).is_some())
                    .collect()
            }
            Object::Collection(place) => {
                let within = Some(self.find_collection(place).await?.id);
                let attributes = BTreeMap::new();
                let items = self.items(Question::Find { attributes, within }).await?;
                items.iter().map(|item| item.id.to_string()).collect()
            }
            Object::Item(place, item) => {
                self.find_item(place, item).await?;
                vec![]
            }
            Object::Session | Object::Prompt => vec![],
            Object::Above => {
                let header = call.header();
                let path = header.path().map_or("/", |path| path.as_str());
                let rest = BASE.strip_prefix(path).unwrap_or_default();
                let next = rest.trim_start_matches('/').split('/').next();
                next.map(str::to_owned).into_iter().collect()
            }
        };
        reply(call, &(object.introspect(&children),))
    }
}

/// The phone cannot display alias changes.
fn alias_cannot_change() -> Fault {
    Fault::not_supported("Alohomora: which collection an alias means cannot be changed")
}

fn unknown_method() -> Fault {
    Fault::unknown_member("org.freedesktop.DBus.Error.UnknownMethod")
}

fn target_of(item: &Item) -> Target {
    Target {
        collection: item.collection,
        item: Some(item.id),
    }
}

fn paths(targets: &[Target]) -> Vec<OwnedObjectPath> {
    targets.iter().map(target_path).collect()
}

// ---- Arguments ----

/// A property of something that is to be made. Its name has the interface in front.
fn property<'a, 'v>(
    properties: &'a HashMap<String, Value<'v>>,
    interface: &str,
    name: &str,
) -> Option<&'a Value<'v>> {
    properties.get(&format!("{interface}.{name}"))
}

fn text(
    properties: &HashMap<String, Value<'_>>,
    interface: &str,
    name: &str,
) -> Result<Option<String>, Fault> {
    let value = property(properties, interface, name);
    Ok(value.map(String::try_from).transpose()?)
}

fn attributes_from(value: &Value<'_>) -> Result<BTreeMap<String, String>, Fault> {
    let attributes: HashMap<String, String> = value.try_clone()?.try_into()?;
    Ok(attributes.into_iter().collect())
}

// ---- Secrets on their way ----

type Transfer = Box<dyn SessionTransfer + Send>;

fn open_session(algorithm: &str, input: &Value<'_>) -> Result<(Transfer, Value<'static>), Fault> {
    match algorithm {
        "plain" => Ok((Box::new(PlainTextTransfer), Value::from(""))),
        "dh-ietf1024-sha256-aes128-cbc-pkcs7" => {
            let wrong = || Fault::invalid("The input has to be a public key");
            let key = input.downcast_ref::<Array>().map_err(|_| wrong())?;
            let key: Vec<u8> = key.try_into().map_err(|_| wrong())?;
            let transfer = DhIetf1024Sha256Aes128CbcPkcs7Transfer::new(&key)?;
            let public = Value::from(transfer.get_pub_key());
            Ok((Box::new(transfer), public))
        }
        _ => Err(Fault::not_supported("The algorithm is not supported")),
    }
}

fn seal(caller: &Caller, session: &OwnedObjectPath, secret: &[u8]) -> Result<Secret, Fault> {
    let sealed = caller.with_session(session, |transfer| {
        transfer.encrypt(secret.to_vec(), session.clone())
    });
    Ok(sealed.ok_or_else(Fault::no_session)??)
}

fn open(caller: &Caller, secret: Secret) -> Result<Zeroizing<Vec<u8>>, Fault> {
    let session = secret.session.clone();
    let value = caller.with_session(&session, |transfer| transfer.decrypt(secret));
    Ok(Zeroizing::new(value.ok_or_else(Fault::no_session)??))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use self::objects::collection_path as path_of;
