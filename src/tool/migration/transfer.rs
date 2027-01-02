//! Every secret from the old store into a new one, with keys that are all new, and the proof that all of it
//! is there.

use std::{collections::BTreeMap, fs::DirBuilder, os::unix::fs::DirBuilderExt, path::Path};

use zeroize::Zeroizing;

use super::{
    super::{failed, show::escape, ToolError},
    changes::{store_failed, Snapshot},
    journal::open_directory,
    old_store::{Gpg, OldCollection, OldItem, OldKeys, OldStore},
    system::Machine,
};
use crate::root_core::{
    disk::PrivateDirectory,
    ids::{CollectionId, ItemId},
    keys::{LocalKeySealer, Passphrase},
    store::{CollectionInfo, ItemMetadata, Label, NewDevice, Store, SEALED_LOCAL_KEY},
    tasks::BACKUP_PASSWORD,
};

/// An old secret as it has to be in the new store.
struct Expected {
    /// For the user.
    name: String,
    collection: CollectionId,
    metadata: ItemMetadata,
    value: Zeroizing<Vec<u8>>,
}

pub struct Transferred {
    pub snapshot: Snapshot,
    /// What the user should know.
    pub notes: Vec<String>,
}

/// Makes the store in `to`, which must not exist. `scratch` must not either.
pub fn transfer<M: Machine>(
    machine: &M,
    old: &OldStore,
    keys: &OldKeys,
    password: &Zeroizing<String>,
    to: &Path,
    scratch: &Path,
) -> Result<Transferred, ToolError> {
    DirBuilder::new().mode(0o700).create(to)?;
    let directory = open_directory(to).map_err(store_failed)?;
    let store =
        Store::create_with_cost(directory, &machine.sealer()?, M::COST).map_err(store_failed)?;
    let device = NewDevice::Emergency {
        name: BACKUP_PASSWORD.to_owned(),
        passphrase: typed(password),
    };
    store.enrol_first_device(device).map_err(store_failed)?;
    let (_, master) = store
        .open_with_password(&typed(password))
        .map_err(store_failed)?;

    let mut notes = Vec::new();
    let mut collections = BTreeMap::new();
    let mut expected = BTreeMap::new();
    let gpg = Gpg::new(scratch.to_owned())?;
    for collection in &old.collections {
        let info = info_of(collection, &mut notes)?;
        let id = store.create_collection(&info).map_err(store_failed)?;
        for item in &collection.items {
            machine.step("an item")?;
            let name = name_of(collection, item);
            let why =
                |why: String| failed(format!("{name} cannot be read from the old store. {why}"));
            let value = gpg.open(keys, item).map_err(why)?;
            let metadata = metadata_of(item)?;
            let item = store.create_item(&master, &id, &metadata, &value);
            let about = Expected {
                name,
                collection: id,
                metadata,
                value,
            };
            expected.insert(item.map_err(store_failed)?, about);
        }
        collections.insert(id, info);
    }
    drop((master, store));
    machine.step("check the new store")?;
    let snapshot = check(machine, to, password, &collections, &expected)?;
    for path in &old.left_out {
        notes.push(format!(
            "Left out, as the old version did: {}",
            escape(path.as_bytes())
        ));
    }
    Ok(Transferred { snapshot, notes })
}

fn typed(password: &Zeroizing<String>) -> Passphrase {
    Passphrase::new(password.clone())
}

fn name_of(collection: &OldCollection, item: &OldItem) -> String {
    let collection = collection.label.as_deref().unwrap_or(&collection.id);
    let label = item.label.as_deref().unwrap_or(&item.id);
    format!(
        "\"{}\" in \"{}\"",
        escape(label.as_bytes()),
        escape(collection.as_bytes())
    )
}

/// A request cannot name a collection that has no label, so it gets one.
fn info_of(
    collection: &OldCollection,
    notes: &mut Vec<String>,
) -> Result<CollectionInfo, ToolError> {
    let label = collection.label.clone().unwrap_or_else(|| {
        let name = format!("Unnamed collection ({})", collection.id);
        notes.push(format!(
            "A collection had no name. It is now called \"{name}\"."
        ));
        name
    });
    Ok(CollectionInfo {
        label: Label::try_from(label).map_err(store_failed)?,
        aliases: collection.aliases.clone(),
        created: collection.times.created,
        modified: collection.times.modified,
    })
}

fn metadata_of(item: &OldItem) -> Result<ItemMetadata, ToolError> {
    let label = item.label.clone().map(Label::try_from);
    Ok(ItemMetadata {
        label: label.transpose().map_err(store_failed)?,
        attributes: item.attributes.clone(),
        item_type: None,
        created: item.times.created,
        modified: item.times.modified,
    })
}

/// Opens what is on the disk as the new daemon would, and compares all of it.
fn check<M: Machine>(
    machine: &M,
    directory: &Path,
    password: &Zeroizing<String>,
    collections: &BTreeMap<CollectionId, CollectionInfo>,
    expected: &BTreeMap<ItemId, Expected>,
) -> Result<Snapshot, ToolError> {
    let store = open(machine, directory)?;
    if let Some(problem) = store.problems().map_err(store_failed)?.first() {
        return Err(failed(format!("The new store is damaged: {problem}")));
    }
    let (_, master) = store
        .open_with_password(&typed(password))
        .map_err(store_failed)?;
    let found = store.collections().map_err(store_failed)?;
    let found: BTreeMap<_, _> = found.into_iter().map(|one| (one.id, one.info)).collect();
    if found != *collections {
        return Err(failed(
            "The collections in the new store are not those of the old one.",
        ));
    }
    let mut items: BTreeMap<_, _> = store
        .items()
        .map_err(store_failed)?
        .into_iter()
        .map(|item| (item.id, item))
        .collect();
    for (id, expected) in expected {
        let name = &expected.name;
        let Some(item) = items.remove(id) else {
            return Err(failed(format!("{name} is missing in the new store.")));
        };
        if item.metadata != expected.metadata || item.collection != expected.collection {
            return Err(failed(format!(
                "{name} has another label or other attributes in the new store."
            )));
        }
        let value = store.read_secret(&master, id);
        let value = value.map_err(|error| failed(format!("{name} in the new store: {error}")))?;
        if value != expected.value {
            return Err(failed(format!(
                "{name} has another value in the new store."
            )));
        }
    }
    match items.is_empty() {
        true => Snapshot::of(&store).map_err(store_failed),
        false => Err(failed(
            "The new store has secrets that the old one does not.",
        )),
    }
}

/// With the local key, and so without the values.
pub fn open<M: Machine>(
    machine: &M,
    directory: &Path,
) -> Result<Store<PrivateDirectory>, ToolError> {
    let sealed = std::fs::read(directory.join(SEALED_LOCAL_KEY))
        .map_err(|error| super::copies::about(&directory.join(SEALED_LOCAL_KEY), &error))?;
    let local_key = machine.sealer()?.unseal(&sealed).map_err(store_failed)?;
    let directory = open_directory(directory).map_err(store_failed)?;
    Store::open_with_cost(directory, local_key, M::COST).map_err(store_failed)
}
