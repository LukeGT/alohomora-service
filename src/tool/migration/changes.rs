//! What is in a store, and how two of them differ.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

use serde::{Deserialize, Serialize};

use super::{
    super::{failed, show::escape, ToolError},
    old_store::Outline,
};
use crate::root_core::{
    disk::Disk,
    ids::{CollectionId, ItemId},
    store::{CollectionInfo, ItemMetadata, Problem, Store},
    StoreError,
};

/// Everything in a new store that only the local key protects. A change of a value changes the time in the
/// metadata, so nobody has to open the secrets to see what was changed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    collections: BTreeMap<CollectionId, CollectionInfo>,
    items: BTreeMap<ItemId, InCollection>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InCollection {
    collection: CollectionId,
    metadata: ItemMetadata,
}

impl Snapshot {
    pub fn of<D: Disk>(store: &Store<D>) -> Result<Self, StoreError> {
        let collections = store.collections()?.into_iter();
        let items = store.items()?.into_iter().map(|item| {
            let about = InCollection {
                collection: item.collection,
                metadata: item.metadata,
            };
            (item.id, about)
        });
        Ok(Self {
            collections: collections.map(|one| (one.id, one.info)).collect(),
            items: items.collect(),
        })
    }

    fn name(&self, id: &ItemId, other: &Self) -> String {
        let Some(item) = self.items.get(id) else {
            return id.to_string();
        };
        let collection = [self, other]
            .into_iter()
            .find_map(|one| one.collections.get(&item.collection));
        let collection = collection.map_or("?", |one| one.label.as_str());
        let label = item.metadata.label.as_ref().map(|label| label.as_str());
        format!("{} in {}", quoted(label), quoted(Some(collection)))
    }
}

fn quoted(label: Option<&str>) -> String {
    label.map_or("a secret without a name".to_owned(), |label| {
        format!("\"{}\"", escape(label.as_bytes()))
    })
}

/// What happened to some of them, as the user reads it. Each line names one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    pub added: Vec<String>,
    pub changed: Vec<String>,
    pub deleted: Vec<String>,
    /// Nobody can say whether these were changed.
    pub unreadable: Vec<String>,
}

/// Each id that is not the same on both sides, with the name that `name` gives it. `name` gets whether it
/// is there `before` and `after`.
fn compare<Id: Ord, T: PartialEq>(
    before: &BTreeMap<Id, T>,
    after: &BTreeMap<Id, T>,
    changes: &mut Changes,
    name: impl Fn(&Id, bool, bool) -> String,
) {
    let ids: BTreeSet<_> = before.keys().chain(after.keys()).collect();
    for id in ids {
        match (before.get(id), after.get(id)) {
            (None, _) => changes.added.push(name(id, false, true)),
            (_, None) => changes.deleted.push(name(id, true, false)),
            (Some(old), Some(new)) if old != new => changes.changed.push(name(id, true, true)),
            _ => {}
        }
    }
}

/// With the name that it had, if that was another.
fn renamed(old: String, new: String) -> String {
    match old == new {
        true => new,
        false => format!("{new}, before: {old}"),
    }
}

impl Changes {
    /// Of a new store since then.
    pub fn since(before: &Snapshot, after: &Snapshot, problems: &[Problem]) -> Self {
        let mut changes = Self::default();
        let name = |id: &ItemId, was: bool, is: bool| match (was, is) {
            (true, true) => renamed(before.name(id, after), after.name(id, before)),
            (true, false) => before.name(id, after),
            _ => after.name(id, before),
        };
        compare(&before.items, &after.items, &mut changes, name);
        let label = |snapshot: &Snapshot, id: &CollectionId| {
            let info = snapshot.collections.get(id);
            format!(
                "the collection {}",
                quoted(info.map(|info| info.label.as_str()))
            )
        };
        let name = |id: &CollectionId, was: bool, is: bool| match (was, is) {
            (true, true) => renamed(label(before, id), label(after, id)),
            (true, false) => label(before, id),
            _ => label(after, id),
        };
        compare(&before.collections, &after.collections, &mut changes, name);
        for problem in problems {
            let known = match problem {
                // It is no reason to call them deleted.
                Problem::UnreadableItem(id) => before
                    .items
                    .contains_key(id)
                    .then(|| before.name(id, after)),
                Problem::UnreadableCollection(id) | Problem::MissingCollection(id) => before
                    .collections
                    .contains_key(id)
                    .then(|| label(before, id)),
                _ => None,
            };
            if let Some(name) = &known {
                changes.deleted.retain(|deleted| deleted != name);
            }
            let named = known.map_or(String::new(), |name| format!("{name}: "));
            changes.unreadable.push(format!("{named}{problem}"));
        }
        changes
    }

    /// Of an old store since then.
    pub fn of_old(before: &Outline, after: &Outline) -> Self {
        let mut changes = Self::default();
        let name = |outline: &Outline, id: &str| {
            let item = outline.items.get(id);
            let label = item.and_then(|item| item.label.as_deref());
            format!("{} ({id})", quoted(label))
        };
        compare(
            &before.items,
            &after.items,
            &mut changes,
            |id, was, is| match (was, is) {
                (true, true) => renamed(name(before, id), name(after, id)),
                (true, false) => name(before, id),
                _ => name(after, id),
            },
        );
        compare(
            &before.collections,
            &after.collections,
            &mut changes,
            |id, _, _| format!("the collection {id}"),
        );
        changes
    }

    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// One heading for each kind, and the names below it.
    pub fn text(&self, [added, changed, deleted]: [&str; 3]) -> String {
        let kinds = [
            (added, &self.added),
            (changed, &self.changed),
            (deleted, &self.deleted),
            ("Cannot be read, so nobody can say", &self.unreadable),
        ];
        let mut text = String::new();
        for (heading, names) in kinds.into_iter().filter(|(_, names)| !names.is_empty()) {
            let _ = writeln!(text, "{heading}:");
            for name in names {
                let _ = writeln!(text, "  {name}");
            }
        }
        text
    }
}

pub fn store_failed(error: StoreError) -> ToolError {
    failed(format!("The new store: {error}"))
}
