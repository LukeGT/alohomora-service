//! What a program wants: how the phone shows it, and doing it once it is approved. **Labels and attributes
//! come from the store and never from the program**, except for what the program wants to set.

use std::collections::{BTreeMap, BTreeSet};

use alohomora_protocol::{
    Attribute, ChangeMetadata, CreateCollection, DeleteTargets, ReadSecrets, RenameCollection,
    Target as Shown, TargetKind, WriteSecret,
};
use zeroize::Zeroizing;

use crate::{
    program_socket::{Answer, Target, Wanted, Write},
    root_core::{
        disk::Disk,
        ids::CollectionId,
        keys::MasterKey,
        requests::{clock::unix_time, Action},
        store::{Collection, CollectionInfo, Item, ItemMetadata, Label, Store},
        Result, StoreError,
    },
};

/// What programs store in if they name no collection.
pub const DEFAULT_ALIAS: &str = "default";
const DEFAULT_LABEL: &str = "Default";

fn now() -> u64 {
    u64::try_from(unix_time().as_millis()).unwrap_or(u64::MAX)
}

fn label_of(text: &str) -> Option<Label> {
    Label::try_from(text.to_owned()).ok()
}

fn label_text(label: Option<&Label>) -> Option<String> {
    label.map(|label| label.as_str().to_owned())
}

/// The collection that programs expect to be there. Not if there may be one that cannot be read.
pub fn make_default<D: Disk>(store: &Store<D>) -> Result<()> {
    let (collections, unreadable) = store.all_collections()?;
    let is_default = |one: &Collection| one.info.aliases.contains(DEFAULT_ALIAS);
    if !unreadable.is_empty() || collections.iter().any(is_default) {
        return Ok(());
    }
    match create_collection(store, DEFAULT_LABEL, Some(DEFAULT_ALIAS)) {
        // Somebody else was faster.
        Ok(_) | Err(StoreError::AliasInUse) => Ok(()),
        Err(error) => Err(error),
    }
}

/// The label of a collection. If it cannot be read, its items still can (8).
fn collection_label<D: Disk>(store: &Store<D>, id: &CollectionId) -> Result<String> {
    let (collections, unreadable) = store.all_collections()?;
    let readable = collections.iter().find(|collection| collection.id == *id);
    match readable {
        Some(collection) => Ok(collection.info.label.as_str().to_owned()),
        None if unreadable.contains(id) => Ok(format!("Unreadable collection {id}")),
        None => Err(StoreError::NotFound("collection")),
    }
}

/// The item, if it is in that collection.
fn item<D: Disk>(store: &Store<D>, target: &Target) -> Result<Option<Item>> {
    let Some(id) = &target.item else {
        return Ok(None);
    };
    let item = store.item(id)?;
    (item.collection == target.collection)
        .then_some(Some(item))
        .ok_or(StoreError::NotFound("item"))
}

fn shown_item(collection: String, metadata: &ItemMetadata) -> Shown {
    let attributes = metadata.attributes.iter();
    Shown {
        kind: TargetKind::Item.into(),
        collection,
        label: label_text(metadata.label.as_ref()),
        attributes: attributes
            .map(|(key, value)| Attribute {
                key: key.clone(),
                value: value.clone(),
            })
            .collect(),
    }
}

fn shown<D: Disk>(store: &Store<D>, target: &Target) -> Result<Shown> {
    let collection = collection_label(store, &target.collection)?;
    Ok(match item(store, target)? {
        Some(item) => shown_item(collection, &item.metadata),
        None => Shown {
            kind: TargetKind::Collection.into(),
            collection,
            label: None,
            attributes: vec![],
        },
    })
}

/// Another value for an item that is there, or a new item.
fn plan<D: Disk>(store: &Store<D>, write: &Write) -> Result<(Target, ItemMetadata)> {
    let (collection, label, attributes, item_type, replace) = match write {
        Write::Replace(target) => {
            let item = item(store, target)?.ok_or(StoreError::NotFound("item"))?;
            return Ok((*target, item.metadata));
        }
        Write::Create {
            collection,
            label,
            attributes,
            item_type,
            replace,
        } => (*collection, label, attributes, item_type, *replace),
    };
    let label = label.as_deref().and_then(label_of);
    // No attributes would match every item.
    let old = match replace && !attributes.is_empty() {
        true => store
            .find(attributes, Some(&collection))?
            .into_iter()
            .next(),
        false => None,
    };
    let target = |item| Target { collection, item };
    Ok(match old {
        Some(Item { id, metadata, .. }) => (
            target(Some(id)),
            ItemMetadata {
                label: label.or(metadata.label),
                ..metadata
            },
        ),
        None => (
            target(None),
            ItemMetadata {
                label,
                attributes: attributes.clone(),
                item_type: item_type.clone(),
                created: 0,
                modified: 0,
            },
        ),
    })
}

fn changed(
    metadata: &ItemMetadata,
    label: Option<&str>,
    attributes: Option<&BTreeMap<String, String>>,
) -> ItemMetadata {
    ItemMetadata {
        label: label.map_or_else(|| metadata.label.clone(), label_of),
        attributes: attributes.unwrap_or(&metadata.attributes).clone(),
        ..metadata.clone()
    }
}

/// What the phone is asked. **Asked again, it is the same only if nothing of it has changed.**
pub fn action<D: Disk>(store: &Store<D>, wanted: &Wanted) -> Result<Action> {
    Ok(match wanted {
        Wanted::Unlock(targets) => {
            let targets: BTreeSet<_> = targets.iter().collect();
            let targets = targets.into_iter().map(|target| shown(store, target));
            Action::Read(ReadSecrets {
                targets: targets.collect::<Result<_>>()?,
            })
        }
        Wanted::Write(write) => {
            let (target, metadata) = plan(store, write)?;
            let collection = collection_label(store, &target.collection)?;
            Action::Write(WriteSecret {
                target: Some(shown_item(collection, &metadata)),
                replaces: target.item.is_some(),
            })
        }
        Wanted::Change {
            item: target,
            label,
            attributes,
        } => {
            let before = item(store, target)?.ok_or(StoreError::NotFound("item"))?;
            let after = changed(&before.metadata, label.as_deref(), attributes.as_ref());
            let collection = collection_label(store, &target.collection)?;
            Action::ChangeMetadata(ChangeMetadata {
                before: Some(shown_item(collection.clone(), &before.metadata)),
                after: Some(shown_item(collection, &after)),
            })
        }
        Wanted::Delete(target) => Action::Delete(DeleteTargets {
            targets: vec![shown(store, target)?],
        }),
        Wanted::CreateCollection { label, .. } => Action::CreateCollection(CreateCollection {
            label: label.clone(),
        }),
        Wanted::RenameCollection { collection, label } => {
            Action::RenameCollection(RenameCollection {
                old_label: collection_label(store, collection)?,
                new_label: label.clone(),
            })
        }
    })
}

/// Whether it would change nothing, so that nobody need be asked.
pub fn is_nothing(action: &Action) -> bool {
    match action {
        Action::ChangeMetadata(change) => change.before == change.after,
        Action::RenameCollection(rename) => rename.old_label == rename.new_label,
        _ => false,
    }
}

pub fn read<D: Disk>(
    store: &Store<D>,
    master: &MasterKey,
    targets: &[Target],
) -> Result<Vec<Zeroizing<Vec<u8>>>> {
    let secret = |target| {
        let item = item(store, target)?.ok_or(StoreError::NotFound("item"))?;
        store.read_secret(master, &item.id)
    };
    targets.iter().map(secret).collect()
}

pub fn write<D: Disk>(
    store: &Store<D>,
    master: &MasterKey,
    write: &Write,
    value: &[u8],
) -> Result<Answer> {
    let (target, metadata) = plan(store, write)?;
    let modified = now();
    let item = match target.item {
        Some(item) => {
            let metadata = ItemMetadata {
                modified,
                ..metadata
            };
            store.replace_secret(master, &item, &metadata, value)?;
            item
        }
        None => {
            let metadata = ItemMetadata {
                created: modified,
                modified,
                ..metadata
            };
            store.create_item(master, &target.collection, &metadata, value)?
        }
    };
    Ok(Answer::Written {
        item: Target {
            item: Some(item),
            ..target
        },
        is_new: target.item.is_none(),
    })
}

pub fn change<D: Disk>(
    store: &Store<D>,
    master: &MasterKey,
    target: &Target,
    label: Option<&str>,
    attributes: Option<&BTreeMap<String, String>>,
) -> Result<()> {
    let item = item(store, target)?.ok_or(StoreError::NotFound("item"))?;
    let metadata = ItemMetadata {
        modified: now(),
        ..changed(&item.metadata, label, attributes)
    };
    store.update_metadata(master, &item.id, &metadata)
}

pub fn delete<D: Disk>(store: &Store<D>, target: &Target) -> Result<()> {
    match item(store, target)? {
        Some(item) => store.delete_item(&item.id),
        None => store.delete_collection(&target.collection),
    }
}

pub fn create_collection<D: Disk>(
    store: &Store<D>,
    label: &str,
    alias: Option<&str>,
) -> Result<CollectionId> {
    let created = now();
    store.create_collection(&CollectionInfo {
        label: Label::try_from(label.to_owned())?,
        aliases: alias.map(str::to_owned).into_iter().collect(),
        created,
        modified: created,
    })
}

/// This also repairs one that cannot be read. Its aliases are lost then (8).
pub fn rename_collection<D: Disk>(store: &Store<D>, id: &CollectionId, label: &str) -> Result<()> {
    let label = Label::try_from(label.to_owned())?;
    let modified = now();
    let mut collections = store.all_collections()?.0.into_iter();
    let info = match collections.find(|collection| collection.id == *id) {
        Some(Collection { info, .. }) => CollectionInfo {
            label,
            modified,
            ..info
        },
        None => CollectionInfo {
            label,
            aliases: BTreeSet::new(),
            created: modified,
            modified,
        },
    };
    store.update_collection(id, &info)
}
