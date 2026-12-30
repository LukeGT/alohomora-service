//! What a program of the user gets that takes the go-between's place at the socket.

use std::{
    collections::BTreeMap,
    fs::File,
    os::fd::{AsFd, OwnedFd},
    process::{Child, Command},
};

use alohomora_protocol::Outcome;
use rustix::{
    net::SendFlags,
    process::{geteuid, pidfd_open, Pid, PidfdFlags},
};
use tokio::{io::AsyncBufReadExt, io::BufReader, task::JoinHandle, time::Instant};

use super::*;
use crate::{
    local_socket::{line, send},
    program_socket::{Write, DEFAULT_ALIAS},
    root_core::{
        ids::{CollectionId, ItemId},
        requests::Settings,
        store::{CollectionInfo, ItemMetadata, Label},
        tests::{
            sim_disk::{Fault, SimDisk},
            support::{collection_path, item_path, metadata, passphrase, Sample, PASSPHRASE},
        },
    },
    test_support::TempDir,
};

struct Core {
    directory: TempDir,
    requests: Requests,
    sample: Sample,
    store: Arc<Store<SimDisk>>,
    _work: JoinSet<()>,
}

impl Core {
    fn new() -> Self {
        Self::for_user(Some(geteuid().as_raw()))
    }

    fn for_user(user: Option<u32>) -> Self {
        Self::with(Sample::new(), user)
    }

    /// Another core with the same store, which remembers nothing.
    fn restarted(self) -> Self {
        Self::with(self.sample, Some(geteuid().as_raw()))
    }

    fn with(sample: Sample, user: Option<u32>) -> Self {
        // Another view of the same disk.
        let store = Arc::new(crate::root_core::tests::support::open(&sample.disk).unwrap());
        let settings = Settings {
            requests_per_minute: 1000,
            ..Settings::default()
        };
        let (requests, worker) = Requests::new(store.clone(), settings);
        let directory = TempDir::new();
        let listener = UnixListener::bind(directory.path().join("programs")).unwrap();
        let mut work = JoinSet::new();
        work.spawn(async move { worker.await.unwrap() });
        let (own_requests, own_store) = (requests.clone(), store.clone());
        work.spawn(async move { match serve(&listener, &own_requests, own_store, user).await {} });
        Self {
            directory,
            requests,
            sample,
            store,
            _work: work,
        }
    }

    async fn connect(&self) -> UnixStream {
        let path = self.directory.path().join("programs");
        UnixStream::connect(path).await.unwrap()
    }

    async fn say(&self, question: &Question, descriptors: &[&OwnedFd]) -> Peer {
        self.say_bytes(&line(question).unwrap(), descriptors).await
    }

    async fn say_bytes(&self, bytes: &[u8], descriptors: &[&OwnedFd]) -> Peer {
        let mut stream = self.connect().await;
        let descriptors: Vec<_> = descriptors.iter().map(|one| one.as_fd()).collect();
        stream.writable().await.unwrap();
        let sent = send(&stream, bytes, &descriptors, SendFlags::empty()).unwrap();
        // It may have been refused before the end.
        let _ = stream.write_all(&bytes[sent..]).await;
        Peer(BufReader::new(stream))
    }

    async fn ask(&self, wanted: Wanted) -> Peer {
        self.say(&ask(wanted, None), &[&own_pidfd()]).await
    }

    /// Approves the one request that waits, with the backup password. The task ends with the request, so
    /// for a change only when that is stored.
    async fn approve(&self) -> JoinHandle<requests::Settlement> {
        let end = Instant::now() + Duration::from_secs(20);
        let request = loop {
            if let [request] = &self.requests.list().await.unwrap()[..] {
                break request.number;
            }
            assert!(Instant::now() < end, "nothing waits");
            sleep(Duration::from_millis(10)).await;
        };
        let device = self.sample.emergency;
        let master = self.master();
        let requests = self.requests.clone();
        tokio::spawn(async move {
            let settled = requests.approve_here(request, device, master).await;
            settled.unwrap()
        })
    }

    fn master(&self) -> MasterKey {
        let password = passphrase(PASSPHRASE);
        let device = &self.sample.emergency;
        self.store.open_emergency(device, &password).unwrap()
    }

    /// `one` and `two` are in the first collection, `three` is in the other.
    fn item(&self, at: usize) -> Target {
        let item = self.store.item(&self.sample.items[at]).unwrap();
        Target {
            collection: item.collection,
            item: Some(item.id),
        }
    }

    fn collection(&self, at: usize) -> Target {
        Target {
            collection: self.sample.collections[at],
            item: None,
        }
    }

    /// Asks for a change, approves it, and has it carried out.
    async fn done(&self, wanted: Wanted) -> Option<Answer> {
        let mut peer = self.ask(wanted).await;
        let approval = self.approve().await;
        assert!(matches!(peer.answer().await, Some(Answer::Approved)));
        peer.uses(&Use::CarryOut, b"").await;
        let answer = peer.answer().await;
        assert_eq!(settled(approval).await, Outcome::Approved);
        answer
    }

    async fn granted(&self, targets: Vec<Target>) -> Peer {
        let mut peer = self.ask(Wanted::Unlock(targets)).await;
        self.approve().await;
        assert!(matches!(peer.answer().await, Some(Answer::Approved)));
        peer
    }
}

async fn settled(approval: JoinHandle<requests::Settlement>) -> Outcome {
    match approval.await.unwrap() {
        requests::Settlement::Settled(outcome) => outcome,
        requests::Settlement::NotWaiting => panic!("it did not wait"),
    }
}

struct Peer(BufReader<UnixStream>);

impl Peer {
    /// What it says next, apart from what to keep. `None` once it has closed the connection.
    async fn answer(&mut self) -> Option<Answer> {
        loop {
            match self.next().await {
                Some(Answer::Keep(_)) => {}
                other => return other,
            }
        }
    }

    async fn next(&mut self) -> Option<Answer> {
        let mut line = String::new();
        let read = timeout(Duration::from_secs(20), self.0.read_line(&mut line)).await;
        match read.expect("it says nothing") {
            Ok(1..) => Some(serde_json::from_str(&line).unwrap()),
            _ => None,
        }
    }

    async fn token(&mut self) -> Token {
        match self.next().await {
            Some(Answer::Keep(token)) => token,
            _ => panic!("no token"),
        }
    }

    async fn uses(&mut self, used: &Use, value: &[u8]) {
        let _ = say(&mut self.0, used).await;
        let _ = self.0.write_all(value).await;
    }

    async fn secrets(&mut self) -> Vec<Vec<u8>> {
        let Some(Answer::Secrets(lengths)) = self.answer().await else {
            panic!("no secrets");
        };
        let mut secrets = Vec::new();
        for length in lengths {
            let mut secret = vec![0; length];
            self.0.read_exact(&mut secret).await.unwrap();
            secrets.push(secret);
        }
        secrets
    }

    async fn is_refused(&mut self) {
        let answer = self.answer().await;
        assert!(matches!(answer, Some(Answer::No(Refusal::NotApproved(_)))));
        assert!(self.answer().await.is_none());
    }

    async fn fails(&mut self) {
        let answer = self.answer().await;
        assert!(matches!(answer, Some(Answer::No(Refusal::Failed(_)))));
    }
}

fn ask(wanted: Wanted, token: Option<Token>) -> Question {
    Question::Ask {
        wanted,
        disguises: vec![],
        token,
    }
}

fn pidfd(pid: Pid) -> OwnedFd {
    pidfd_open(pid, PidfdFlags::empty()).unwrap()
}

fn own_pidfd() -> OwnedFd {
    pidfd(rustix::process::getpid())
}

struct Program(Child);

impl Program {
    fn start() -> Self {
        Self(Command::new("sleep").arg("60").spawn().unwrap())
    }

    fn pidfd(&self) -> OwnedFd {
        pidfd(Pid::from_child(&self.0))
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn new_item(collection: Target, label: &str) -> Write {
    Write::Create {
        collection: collection.collection,
        label: Some(label.to_owned()),
        attributes: metadata(label).attributes,
        item_type: None,
        replace: true,
    }
}

fn write(write: &Write, value: &[u8]) -> Use {
    Use::Write {
        write: write.clone(),
        length: value.len(),
    }
}

#[tokio::test]
async fn an_approval_is_for_what_was_shown_and_for_once() {
    let core = Core::new();
    let (one, two, three) = (core.item(0), core.item(1), core.item(2));

    let mut peer = core.granted(vec![one]).await;
    peer.uses(&Use::Read(vec![one]), b"").await;
    assert_eq!(peer.secrets().await, [b"secret value one"]);
    peer.uses(&Use::Read(vec![one]), b"").await;
    assert!(peer.answer().await.is_none());

    // Everything in a collection, and nothing outside it.
    let mut peer = core.granted(vec![core.collection(0)]).await;
    peer.uses(&Use::Read(vec![two, one]), b"").await;
    let secrets = peer.secrets().await;
    assert_eq!(secrets, [b"secret value two", b"secret value one"]);

    let new = new_item(core.collection(0), "new");
    for (approved, used) in [
        (one, Use::Read(vec![two])),
        (one, Use::Read(vec![one, two])),
        (core.collection(0), Use::Read(vec![three])),
        (one, write(&Write::Replace(two), b"changed")),
        // Not even in the same collection.
        (one, write(&new, b"changed")),
        (core.collection(1), write(&new, b"changed")),
    ] {
        let mut peer = core.granted(vec![approved]).await;
        peer.uses(&used, b"changed").await;
        peer.is_refused().await;
    }
    // An item that is said to be in another collection.
    let moved = Target {
        collection: core.sample.collections[1],
        ..one
    };
    let mut peer = core.granted(vec![core.collection(1)]).await;
    peer.uses(&Use::Read(vec![moved]), b"").await;
    let answer = peer.answer().await;
    assert!(matches!(answer, Some(Answer::No(Refusal::NotFound))));

    // A write is exactly the one that was shown.
    let mut peer = core.ask(Wanted::Write(new.clone())).await;
    core.approve().await;
    assert!(matches!(peer.answer().await, Some(Answer::Approved)));
    let other = new_item(core.collection(0), "one");
    peer.uses(&write(&other, b"changed"), b"changed").await;
    peer.is_refused().await;
    let items = core.store.items().unwrap();
    assert_eq!(items.len(), 3);
    for (at, value) in ["one", "two", "three"].iter().enumerate() {
        let secret = core
            .store
            .read_secret(&core.master(), &core.sample.items[at]);
        assert_eq!(
            **secret.unwrap(),
            *format!("secret value {value}").as_bytes()
        );
    }
}

#[tokio::test]
async fn an_approval_that_nobody_uses_ends() {
    let core = Core::new();
    let one = core.item(0);
    let start = Instant::now();
    let mut unused = core.granted(vec![one]).await;
    assert!(unused.answer().await.is_none());
    assert!(start.elapsed() >= GRANT);

    // With the program too, and at once.
    let program = Program::start();
    let question = ask(Wanted::Unlock(vec![one]), None);
    let mut peer = core.say(&question, &[&program.pidfd()]).await;
    core.approve().await;
    assert!(matches!(peer.answer().await, Some(Answer::Approved)));
    let start = Instant::now();
    drop(program);
    assert!(peer.answer().await.is_none());
    assert!(start.elapsed() < GRANT / 2);
}

#[tokio::test]
async fn it_asks_only_for_programs_of_its_own_user() {
    let core = Core::new();
    let question = ask(Wanted::Unlock(vec![core.item(0)]), None);
    // Of root, no process at all, none, and two.
    let foreign = pidfd(Pid::from_raw(1).unwrap());
    let file = OwnedFd::from(File::open("/proc/self/status").unwrap());
    let own = own_pidfd();
    let ended = Program::start().pidfd();
    for descriptors in [&[&foreign][..], &[&file], &[&ended], &[], &[&own, &own]] {
        core.say(&question, descriptors).await.fails().await;
    }
    assert!(core.requests.list().await.unwrap().is_empty());

    // Whoever connects as another user gets nothing, not even labels.
    for user in [None, Some(geteuid().as_raw() + 1)] {
        let core = Core::for_user(user);
        let mut peer = core.say(&Question::Collections, &[]).await;
        assert!(peer.answer().await.is_none());
    }
}

#[tokio::test]
async fn what_changed_meanwhile_was_not_approved() {
    let core = Core::new();
    let one = core.item(0);
    let relabel = |label: &str| {
        let id = one.item.unwrap();
        let changed = ItemMetadata {
            attributes: BTreeMap::new(),
            ..metadata(label)
        };
        core.store
            .update_metadata(&core.master(), &id, &changed)
            .unwrap();
    };
    // While it waits.
    let mut peer = core.ask(Wanted::Unlock(vec![one])).await;
    peer.token().await;
    relabel("harmless");
    assert_eq!(settled(core.approve().await).await, Outcome::Refused);
    peer.is_refused().await;

    // Once it is approved.
    let mut peer = core.granted(vec![one]).await;
    relabel("something else");
    peer.uses(&Use::Read(vec![one]), b"").await;
    peer.is_refused().await;

    // Another program was faster, so this would now replace what the phone did not show.
    let new = new_item(core.collection(0), "new");
    let mut peer = core.ask(Wanted::Write(new)).await;
    peer.token().await;
    let collection = &core.sample.collections[0];
    let created = core
        .store
        .create_item(&core.master(), collection, &metadata("new"), b"first");
    created.unwrap();
    core.approve().await;
    peer.is_refused().await;
}

#[tokio::test]
async fn a_token_is_good_for_one_program_and_one_question() {
    let core = Core::new();
    let items = [core.item(0), core.item(1)];
    let wanted = |at: usize| Wanted::Unlock(vec![items[at]]);
    let program = Program::start();
    let mut peer = core.say(&ask(wanted(0), None), &[&program.pidfd()]).await;
    let token = peer.token().await;
    // While the first still waits, not even its own program can present it.
    let own = ask(wanted(0), Some(token.clone()));
    core.say(&own, &[&program.pidfd()]).await.is_refused().await;
    drop(peer);
    while !core.requests.list().await.unwrap().is_empty() {
        sleep(Duration::from_millis(10)).await;
    }

    let core = core.restarted();
    let other = Program::start();
    let others = [(0, other.pidfd()), (0, own_pidfd()), (1, program.pidfd())];
    for (at, pidfd) in &others {
        let question = ask(wanted(*at), Some(token.clone()));
        core.say(&question, &[pidfd]).await.is_refused().await;
    }
    let mut peer = core.say(&own, &[&program.pidfd()]).await;
    assert_eq!(peer.token().await, token);
    drop(peer);
    while !core.requests.list().await.unwrap().is_empty() {
        sleep(Duration::from_millis(10)).await;
    }
    // Once is enough here too.
    core.say(&own, &[&program.pidfd()]).await.is_refused().await;
}

#[tokio::test]
async fn what_it_does_not_understand_ends_the_connection() {
    let core = Core::new();
    let long = vec![b' '; MOST_QUESTION_BYTES + 10];
    let messages: [&[u8]; 5] = [
        b"\n",
        b"{\"collections\":null,\"more\":1}\n",
        b"\"nothing\"\n",
        b"{\"withdraw\":\"not a claim\"}\n",
        &long,
    ];
    for message in messages {
        let mut peer = core.say_bytes(message, &[]).await;
        assert!(peer.answer().await.is_none());
    }
    // It still serves others.
    let mut peer = core.say(&Question::Collections, &[]).await;
    let answer = peer.answer().await;
    assert!(matches!(answer, Some(Answer::Collections { readable, .. }) if readable.len() == 2));
}

#[tokio::test]
async fn a_label_is_never_part_of_a_path() {
    let core = Core::new();
    let before = core.sample.disk.files();
    for label in crate::test_support::hostile_names() {
        if label.is_empty() {
            continue;
        }
        let wanted = Wanted::CreateCollection {
            label: label.clone(),
        };
        let Some(Answer::Done(Some(collection))) = core.done(wanted).await else {
            panic!("{label:?} was not made");
        };
        let path = format!("store/collections/{collection}");
        assert!(core.sample.disk.files().contains(&path));
        let wanted = Wanted::Delete(Target {
            collection,
            item: None,
        });
        let done = core.done(wanted).await;
        assert!(matches!(done, Some(Answer::Done(None))));
        assert_eq!(core.sample.disk.files(), before);
    }
}

impl Core {
    /// The ids of the collections that can be read, and which of them is the default one.
    async fn seen(&self) -> (Vec<CollectionId>, Option<CollectionId>) {
        let mut peer = self.say(&Question::Collections, &[]).await;
        let Some(Answer::Collections { readable, .. }) = peer.answer().await else {
            panic!("no collections");
        };
        let mut all = readable.iter();
        let default = all.find(|one| one.aliases == [DEFAULT_ALIAS]);
        let default = default.map(|one| one.id);
        (readable.into_iter().map(|one| one.id).collect(), default)
    }

    fn path(&self, at: usize) -> String {
        collection_path(&self.sample.collections[at])
    }

    fn repair(&self, at: usize) -> Wanted {
        Wanted::RenameCollection {
            collection: self.sample.collections[at],
            label: "Repaired".to_owned(),
        }
    }
}

/// A browser looks for its key only in the default collection. If that was another one from now on, it
/// would find none, and make a new key.
#[tokio::test]
async fn a_repaired_default_collection_is_still_the_default() {
    for is_missing in [false, true] {
        let core = Core::new();
        let [default, other] = core.sample.collections;
        match is_missing {
            true => core.sample.disk.take(&core.path(0)),
            false => core.sample.disk.put(&core.path(0), "damaged"),
        }
        assert_eq!(core.seen().await, (vec![other], None));
        let done = core.done(core.repair(0)).await;
        assert!(matches!(done, Some(Answer::Done(None))));
        let (mut readable, now) = core.seen().await;
        assert_eq!(now, Some(default));
        readable.sort_unstable();
        let mut expected = [default, other];
        expected.sort_unstable();
        assert_eq!(readable, expected);
    }

    // Another one does not become it.
    let core = Core::new();
    core.sample.disk.put(&core.path(1), "damaged");
    let done = core.done(core.repair(1)).await;
    assert!(matches!(done, Some(Answer::Done(None))));
    assert_eq!(core.seen().await.1, Some(core.sample.collections[0]));

    // If it could be either, nobody is asked, until one of them is back.
    let core = Core::new();
    let intact = core.sample.disk.contents(&core.path(1));
    for at in [0, 1] {
        core.sample.disk.put(&core.path(at), "damaged");
    }
    for at in [0, 1] {
        core.ask(core.repair(at)).await.fails().await;
    }
    core.sample.disk.put(&core.path(1), intact);
    let done = core.done(core.repair(0)).await;
    assert!(matches!(done, Some(Answer::Done(None))));
    assert_eq!(core.seen().await.1, Some(core.sample.collections[0]));
}

#[tokio::test]
async fn the_default_collection_is_deleted_only_if_it_is_the_last() {
    let core = Core::new();
    let delete = |core: &Core, at| Wanted::Delete(core.collection(at));
    // Also if it cannot be read, and if the other one cannot be. Then either may be it.
    let intact = [0, 1].map(|at| core.sample.disk.contents(&core.path(at)));
    core.ask(delete(&core, 0)).await.fails().await;
    core.sample.disk.put(&core.path(1), "damaged");
    core.ask(delete(&core, 0)).await.fails().await;
    core.sample.disk.put(&core.path(0), "damaged");
    for at in [0, 1] {
        core.ask(delete(&core, at)).await.fails().await;
    }
    let [first, second] = intact;
    core.sample.disk.put(&core.path(1), second);
    core.ask(delete(&core, 0)).await.fails().await;
    core.sample.disk.put(&core.path(0), first);
    // Nobody was asked.
    assert!(core.requests.list().await.unwrap().is_empty());
    assert_eq!(core.store.items().unwrap().len(), 3);

    // The other one can go, and then this one.
    let done = core.done(delete(&core, 1)).await;
    assert!(matches!(done, Some(Answer::Done(None))));
    let mut peer = core.ask(delete(&core, 0)).await;
    peer.token().await;
    // Unless there is another by then.
    let new = wanted::create_collection(&core.store, "New", &[]).unwrap();
    core.approve().await;
    peer.is_refused().await;
    let Target { collection, .. } = core.collection(0);
    let deleted = wanted::delete(&core.store, &core.collection(0));
    assert!(matches!(deleted, Err(StoreError::IsDefault)));
    core.store.item(&core.sample.items[0]).unwrap();
    core.store.delete_collection(&new).unwrap();
    let done = core.done(delete(&core, 0)).await;
    assert!(matches!(done, Some(Answer::Done(None))));
    // An empty store gets a new one.
    let (all, default) = core.seen().await;
    assert!(all.len() == 1 && default == Some(all[0]) && default != Some(collection));
}

#[tokio::test]
async fn a_default_collection_is_made_only_in_an_empty_store() {
    // The file of every collection is missing, and items are left.
    let core = Core::new();
    for at in [0, 1] {
        core.sample.disk.take(&core.path(at));
    }
    assert_eq!(core.seen().await, (vec![], None));
    let mut peer = core.say(&Question::Collections, &[]).await;
    let Some(Answer::Collections { unreadable, .. }) = peer.answer().await else {
        panic!("no collections");
    };
    assert_eq!(unreadable.len(), 2);
    // Nor if nobody can tell where they belong.
    for item in &core.sample.items {
        core.sample.disk.put(&item_path(item), "damaged");
    }
    let core = core.restarted();
    assert_eq!(core.seen().await, (vec![], None));

    // Another collection is there, with items or without.
    let core = Core::new();
    let [default, other] = core.sample.collections;
    core.store.delete_collection(&default).unwrap();
    assert_eq!(core.seen().await, (vec![other], None));
    core.store.delete_item(&core.sample.items[2]).unwrap();
    assert_eq!(core.seen().await, (vec![other], None));

    core.store.delete_collection(&other).unwrap();
    let (readable, default) = core.seen().await;
    assert_eq!(readable.len(), 1);
    assert_eq!(default, Some(readable[0]));
}

#[tokio::test]
async fn an_item_without_a_label_or_attributes() {
    let core = Core::new();
    // It would match every item, and replace one of them.
    let write_empty = Write::Create {
        collection: core.sample.collections[0],
        label: Some(String::new()),
        attributes: BTreeMap::new(),
        item_type: None,
        replace: true,
    };
    let mut peer = core.ask(Wanted::Write(write_empty.clone())).await;
    core.approve().await;
    assert!(matches!(peer.answer().await, Some(Answer::Approved)));
    peer.uses(&write(&write_empty, b"value"), b"value").await;
    let Some(Answer::Written { item, is_new: true }) = peer.answer().await else {
        panic!("it is not new");
    };
    let item: ItemId = item.item.unwrap();
    assert_eq!(core.store.item(&item).unwrap().metadata.label, None);
    assert_eq!(core.store.items().unwrap().len(), 4);
    // A collection gets its label back even if its file is damaged.
    let id = core.sample.collections[0];
    core.sample
        .disk
        .put(&format!("store/collections/{id}"), "damaged");
    let wanted = Wanted::RenameCollection {
        collection: id,
        label: "Repaired".to_owned(),
    };
    let done = core.done(wanted).await;
    assert!(matches!(done, Some(Answer::Done(None))));
    let collections = core.store.collections().unwrap();
    let repaired = collections.iter().find(|one| one.id == id).unwrap();
    let CollectionInfo { label, .. } = &repaired.info;
    assert_eq!(*label, Label::try_from("Repaired".to_owned()).unwrap());
}

/// A program can cancel what it asked, and keep every id for the next core.
#[tokio::test]
async fn hoarded_ids_do_not_flood_the_phone_after_a_restart() {
    let core = Core::new();
    let question = |token| ask(Wanted::Unlock(vec![core.item(0)]), token);
    let (new, mut tokens) = (question(None), Vec::new());
    for _ in 0..12 {
        let mut peer = core.say(&new, &[&own_pidfd()]).await;
        tokens.push(peer.token().await);
        drop(peer);
        while !core.requests.list().await.unwrap().is_empty() {
            sleep(Duration::from_millis(5)).await;
        }
    }
    let questions: Vec<_> = tokens
        .into_iter()
        .map(|token| question(Some(token)))
        .collect();
    let core = core.restarted();
    // One after the other is no way around it either.
    for (at, question) in questions.iter().enumerate() {
        let mut peer = core.say(question, &[&own_pidfd()]).await;
        match at {
            0..10 => drop(peer.token().await),
            _ => peer.is_refused().await,
        }
    }
}

/// Every kind of change that has to be approved.
fn changes(core: &Core) -> [Wanted; 7] {
    let one = core.item(0);
    let label = "New".to_owned();
    [
        Wanted::Change {
            item: one,
            label: Some(label.clone()),
            attributes: None,
        },
        Wanted::Change {
            item: one,
            label: None,
            attributes: Some(BTreeMap::new()),
        },
        Wanted::Delete(one),
        Wanted::Delete(core.collection(1)),
        Wanted::CreateCollection {
            label: label.clone(),
        },
        Wanted::RenameCollection {
            collection: core.sample.collections[0],
            label,
        },
        Wanted::Write(new_item(core.collection(0), "new")),
    ]
}

/// What the go-between does with the approval of a change.
fn use_of(wanted: &Wanted) -> Use {
    match wanted {
        Wanted::Write(new) => write(new, b"value"),
        _ => Use::CarryOut,
    }
}

#[tokio::test]
async fn a_change_is_approved_only_once_it_is_stored() {
    for at in 0..7 {
        for fault in [None, Some(Fault::ReadOnly), Some(Fault::BrokenSync)] {
            let core = Core::new();
            let wanted = changes(&core)[at].clone();
            let mut peer = core.ask(wanted.clone()).await;
            let approval = core.approve().await;
            assert!(matches!(peer.answer().await, Some(Answer::Approved)));
            sleep(Duration::from_millis(50)).await;
            assert!(!approval.is_finished(), "nothing is stored yet");
            // It does not wait any more, so it cannot be approved again.
            assert!(core.requests.list().await.unwrap().is_empty());
            if let Some(fault) = fault {
                core.sample.disk.fail_after(0, fault);
            }
            peer.uses(&use_of(&wanted), b"value").await;
            match fault {
                None => {
                    let answer = peer.answer().await;
                    let is_done = matches!(answer, Some(Answer::Done(_) | Answer::Written { .. }));
                    assert!(is_done, "{wanted:?}");
                    assert_eq!(settled(approval).await, Outcome::Approved);
                }
                Some(_) => {
                    peer.fails().await;
                    assert_eq!(settled(approval).await, Outcome::Failed, "{wanted:?}");
                }
            }
        }
    }
}

/// The phones hear only that it failed, which is all that they can be told.
#[tokio::test]
async fn a_change_that_the_disk_does_not_confirm_may_have_been_done() {
    const DOUBT: &str = "it may have been done";
    for at in 0..7 {
        let core = Core::new();
        let disk = &core.sample.disk;
        let wanted = changes(&core)[at].clone();
        let mut peer = core.ask(wanted.clone()).await;
        let approval = core.approve().await;
        assert!(matches!(peer.answer().await, Some(Answer::Approved)));
        let before = disk.all_contents();
        // The first sync of a directory comes after its files have changed.
        disk.fail_syncs_of(Some("store/items"));
        if matches!(
            wanted,
            Wanted::CreateCollection { .. } | Wanted::RenameCollection { .. }
        ) {
            disk.fail_syncs_of(Some("store/collections"));
        }
        peer.uses(&use_of(&wanted), b"value").await;
        match peer.answer().await {
            Some(Answer::No(Refusal::Failed(why))) => assert!(why.contains(DOUBT), "{why}"),
            _ => panic!("{wanted:?}"),
        }
        assert_eq!(settled(approval).await, Outcome::Failed);
        assert_ne!(disk.all_contents(), before, "{wanted:?}");
    }
    // Before that, nothing has been done, and nothing else is said.
    let core = Core::new();
    let wanted = changes(&core)[0].clone();
    let mut peer = core.ask(wanted.clone()).await;
    let _approval = core.approve().await;
    assert!(matches!(peer.answer().await, Some(Answer::Approved)));
    core.sample.disk.fail_after(0, Fault::ReadOnly);
    peer.uses(&use_of(&wanted), b"value").await;
    match peer.answer().await {
        Some(Answer::No(Refusal::Failed(why))) => assert!(!why.contains(DOUBT), "{why}"),
        _ => panic!("it did not fail"),
    }
}

#[tokio::test]
async fn an_approval_alone_changes_nothing() {
    let core = Core::new();
    let before = core.sample.disk.all_contents();
    let one = core.item(0);
    for wanted in changes(&core) {
        // The go-between lets go of it, or uses it for something else.
        for (is_used, outcome) in [(false, Outcome::Cancelled), (true, Outcome::Refused)] {
            let mut peer = core.ask(wanted.clone()).await;
            let approval = core.approve().await;
            assert!(matches!(peer.answer().await, Some(Answer::Approved)));
            if is_used {
                peer.uses(&Use::Read(vec![one]), b"").await;
                peer.is_refused().await;
            }
            drop(peer);
            assert_eq!(settled(approval).await, outcome);
        }
    }
    let mut peer = core.granted(vec![one]).await;
    peer.uses(&Use::CarryOut, b"").await;
    peer.is_refused().await;
    assert!(core.requests.list().await.unwrap().is_empty());
    assert_eq!(core.sample.disk.all_contents(), before);
}
