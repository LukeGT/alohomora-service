//! What a program wants: how the phone shows it, and doing it once it is approved. **Labels and attributes
//! come from the store and never from the program**, except for what the program wants to set.

use std::collections::{BTreeMap, BTreeSet};

use alohomora_protocol::{
    Attribute, ChangeMetadata, CreateCollection, DeleteTargets, ReadSecrets, RenameCollection,
    Target as Shown, TargetKind, WriteSecret,
};
use zeroize::Zeroizing;

use crate::{
    program_socket::{unreadable_label, Answer, Target, Wanted, Write, DEFAULT_ALIAS},
    root_core::{
        disk::Disk,
        ids::CollectionId,
        keys::MasterKey,
        requests::{clock::unix_time, Action},
        store::{AllCollections, Collection, CollectionInfo, Item, ItemMetadata, Label, Store},
        Result, StoreError,
    },
};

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

fn is_default(collection: &Collection) -> bool {
    collection.info.aliases.contains(DEFAULT_ALIAS)
}

/// The collection that programs expect to be there. **Only in an empty store**: a browser looks for its
/// key in this one alone, and would make a new key if that was in another.
pub fn make_default<D: Disk>(store: &Store<D>) -> Result<()> {
    let (collections, unreadable) = store.all_collections()?;
    if !collections.is_empty() || !unreadable.is_empty() {
        return Ok(());
    }
    // An item that cannot be read does not say in which collection it is.
    match store.find(&BTreeMap::new(), None) {
        Ok(items) if items.is_empty() => {}
        Ok(_) | Err(StoreError::MayBeUnreadable) => return Ok(()),
        Err(error) => return Err(error),
    }
    match create_collection(store, DEFAULT_LABEL, &[DEFAULT_ALIAS]) {
        // Somebody else was faster.
        Ok(_) | Err(StoreError::AliasInUse) => Ok(()),
        Err(error) => Err(error),
    }
}

/// Without the default collection, programs would get only errors, and no other can take its place. One
/// that cannot be read may be it, if no other is.
fn require_not_default(
    id: &CollectionId,
    (collections, unreadable): &AllCollections,
) -> Result<()> {
    let may_be_default = match collections.iter().find(|one| is_default(one)) {
        Some(default) => default.id == *id,
        None => unreadable.contains(id),
    };
    let has_others = collections.len() + unreadable.len() > 1;
    match may_be_default && has_others {
        true => Err(StoreError::IsDefault),
        false => Ok(()),
    }
}

/// The label of a collection. If it cannot be read, its items still can (8).
fn collection_label<D: Disk>(store: &Store<D>, id: &CollectionId) -> Result<String> {
    let (collections, unreadable) = store.all_collections()?;
    let readable = collections.iter().find(|collection| collection.id == *id);
    match readable {
        Some(collection) => Ok(collection.info.label.as_str().to_owned()),
        None if unreadable.contains(id) => Ok(unreadable_label(id)),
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
        Wanted::Delete(target) => {
            let targets = vec![shown(store, target)?];
            if target.item.is_none() {
                require_not_default(&target.collection, &store.all_collections()?)?;
            }
            Action::Delete(DeleteTargets { targets })
        }
        Wanted::CreateCollection { label } => Action::CreateCollection(CreateCollection {
            label: label.clone(),
        }),
        Wanted::RenameCollection { collection, label } => {
            // Nobody is asked for what cannot be done.
            relabelled(store, collection, label)?;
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
        None => {
            let id = &target.collection;
            store.delete_collection_if(id, |all| require_not_default(id, all))
        }
    }
}

pub fn create_collection<D: Disk>(
    store: &Store<D>,
    label: &str,
    aliases: &[&str],
) -> Result<CollectionId> {
    let created = now();
    store.create_collection(&CollectionInfo {
        label: Label::try_from(label.to_owned())?,
        aliases: aliases.iter().map(|alias| (*alias).to_owned()).collect(),
        created,
        modified: created,
    })
}

/// What the record of a collection says once it has this label. If it cannot be read now, a new one takes
/// its place. **The default collection stays the default**: without another, it is this one. If more than
/// one cannot be read, nobody can tell, and it is refused.
fn relabelled<D: Disk>(store: &Store<D>, id: &CollectionId, label: &str) -> Result<CollectionInfo> {
    let label = Label::try_from(label.to_owned())?;
    let modified = now();
    let (collections, unreadable) = store.all_collections()?;
    if let Some(Collection { info, .. }) = collections.iter().find(|one| one.id == *id) {
        return Ok(CollectionInfo {
            label,
            modified,
            ..info.clone()
        });
    }
    let has_default = collections.iter().any(is_default);
    if !has_default && unreadable.len() > 1 {
        return Err(StoreError::MayBeDefault);
    }
    let alias = (!has_default).then(|| DEFAULT_ALIAS.to_owned());
    Ok(CollectionInfo {
        label,
        aliases: alias.into_iter().collect(),
        created: modified,
        modified,
    })
}

/// This also repairs one that cannot be read.
pub fn rename_collection<D: Disk>(store: &Store<D>, id: &CollectionId, label: &str) -> Result<()> {
    store.update_collection(id, &relabelled(store, id, label)?)
}
