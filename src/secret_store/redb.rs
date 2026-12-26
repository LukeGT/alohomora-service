use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fmt::Debug,
    fs::Metadata,
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

use async_trait::async_trait;
use log::warn;
use nanoid::nanoid;
use redb::{
    Database, MultimapTableDefinition, ReadTransaction, ReadableMultimapTable, ReadableTable,
    TableDefinition,
};
use tokio::{sync::RwLock, task::spawn_blocking};

use crate::{
    error::{raise_nonexistent_table, Error, IntoResult, OptionNoneNotFound, Result},
    key_store::SecureKey,
    pass::PasswordStore,
    secret_store::{
        get_collection_dir, get_secret_path, redb_imps::RedbHashMap, CollectionId, SecretId,
        SecretStore, NANOID_ALPHABET, PASS_SUBDIR,
    },
};

// Collection tables

// (key, value) --> secrets
const ATTRIBUTES_TABLE: MultimapTableDefinition<(&str, &str), &str> =
    MultimapTableDefinition::new("attributes");
const ATTRIBUTES_TABLE_REVERSE: TableDefinition<&str, RedbHashMap<&str, &str>> =
    TableDefinition::new("attributes-reverse");

// collection id --> label
const LABELS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("labels");
// collection alias -> id
const ALIASES_TABLE: TableDefinition<&str, &str> = TableDefinition::new("aliases");
// id -> alises
const ALIASES_TABLE_REVERSE: MultimapTableDefinition<&str, &str> =
    MultimapTableDefinition::new("aliases_reverse");

pub(crate) const ATTRIBUTES_DB: &'static str = "attributes.redb";
pub(crate) const COLLECTIONS_DB: &'static str = "collections.redb";

type RedbResult<T> = std::result::Result<T, redb::Error>;

/// An alias target read from the database. Older versions stored any label
/// here; such a target never became a usable collection, so it counts as absent.
fn parse_alias_target(target: &str) -> Option<CollectionId> {
    CollectionId::parse(target)
        .inspect_err(|_| warn!("Ignoring alias to unusable collection id {target:?}"))
        .ok()
}

/// Convert every row; a table that does not exist yet has none.
fn read_table<T>(
    tx: &ReadTransaction,
    table: TableDefinition<&str, &str>,
    convert: impl Fn(&str, &str) -> T,
) -> Result<Vec<T>> {
    let table = raise_nonexistent_table!(tx.open_table(table), Ok(vec![]));
    Ok(table
        .iter()
        .into_result()?
        .map(|row| {
            let (key, value) = row?;
            Ok(convert(key.value(), value.value()))
        })
        .collect::<RedbResult<_>>()?)
}

/// The collections that have a label or an alias.
pub(crate) fn referenced_collections(db: &Database) -> Result<HashSet<CollectionId>> {
    let tx = db.begin_read().into_result()?;
    let labelled = read_table(&tx, LABELS_TABLE, |id, _label| id.to_owned())?;
    let aliased = read_table(&tx, ALIASES_TABLE, |_alias, id| id.to_owned())?;
    Ok(labelled
        .iter()
        .chain(&aliased)
        .filter_map(|id| CollectionId::parse(id).ok())
        .collect())
}

/// open a db contained within the given PasswordStore
async fn open_db(pass: &PasswordStore, path: impl AsRef<Path>) -> Result<Database> {
    let db_file = pass.open_file(path).await?.into_std().await;
    Ok(redb::Builder::new()
        .create_file(db_file)
        .map_err(|e| Into::<redb::Error>::into(e))?)
}

/// search a collection for the given attributes
/// returns a vec of secret IDs
pub fn search_collection(attrs: &HashMap<String, String>, db: &Database) -> Result<Vec<SecretId>> {
    if attrs.len() == 0 {
        return Ok(vec![]);
    };

    let tx = db.begin_read().into_result()?;
    let attributes = raise_nonexistent_table!(tx.open_multimap_table(ATTRIBUTES_TABLE), Ok(vec![]));
    let attributes_reverse =
        raise_nonexistent_table!(tx.open_table(ATTRIBUTES_TABLE_REVERSE), Ok(vec![]));

    let mut attr_iter = attrs.into_iter();

    // get the secrets which fit the first K/V attr pair
    let initial_matches = attributes
        .get(
            attr_iter
                .next()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .unwrap(),
        )
        .into_result()?;

    // filter the items from there
    let matches = initial_matches
        .map(|r| -> RedbResult<_> {
            let secret_id_guard = r?;
            let secret_id = secret_id_guard.value();
            // get the attributes for this secret
            if let Some(secret_attrs) = attributes_reverse.get(secret_id)? {
                let secret_attrs = secret_attrs.value();
                // make sure it's a subset of the remaining `attrs`
                for (k, v) in attr_iter.clone() {
                    if secret_attrs.get(k.as_str()) != Some(&v.as_str()) {
                        return Ok(None);
                    };
                }
                Ok(Some(secret_id.to_owned()))
            } else {
                Ok(None)
            }
        })
        .filter_map(|item| item.transpose())
        .collect::<RedbResult<Vec<String>>>()?;

    Ok(matches
        .iter()
        .filter_map(|id| {
            SecretId::parse(id)
                .inspect_err(|_| warn!("Ignoring item {id:?}: not a secret id"))
                .ok()
        })
        .collect())
}

#[derive(Debug, Clone)]
pub struct RedbSecretStore<'a> {
    pub pass: &'a PasswordStore,
    collection_dbs: Arc<RwLock<HashMap<CollectionId, Database>>>,
    db: Arc<Database>,
}

/// Collection directories that are being built or deleted. The dot keeps them
/// from being collection ids.
const NEW_DIR_PREFIX: &str = ".new-";
const DELETED_DIR_PREFIX: &str = ".deleted-";

fn temporary_dir(prefix: &str) -> PathBuf {
    Path::new(PASS_SUBDIR).join(format!("{prefix}{}", nanoid!(8, &NANOID_ALPHABET)))
}

/// Points where a crash leaves something behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    DirectoryBuilt,
    DirectoryPublished,
    CreationCommitted,
    RemovalCommitted,
    DirectoryRetired,
}

#[cfg(test)]
tokio::task_local! {
    /// Tests stop the operation at this step, as a crash would.
    pub(crate) static CRASH_AT: Step;
}

fn checkpoint(_step: Step) -> Result {
    #[cfg(test)]
    if CRASH_AT.try_with(|at| *at == _step).unwrap_or(false) {
        return Err(Error::InvalidState(format!("crashed at {_step:?}")));
    }
    Ok(())
}

impl<'a> RedbSecretStore<'a> {
    /// Remove what an interrupted creation or deletion of a collection left.
    async fn remove_leftovers(pass: &PasswordStore) -> Result {
        for (file_type, name) in pass.list_items(PASS_SUBDIR).await? {
            let is_leftover = [NEW_DIR_PREFIX, DELETED_DIR_PREFIX]
                .iter()
                .any(|prefix| name.starts_with(prefix));
            if file_type.is_dir() && is_leftover {
                warn!("Removing {name:?}, left by an interrupted change to a collection");
                pass.remove_dir(Path::new(PASS_SUBDIR).join(name)).await?;
            }
        }
        Ok(())
    }

    /// Create the directory of a collection, which appears only once it is complete.
    async fn build_collection_dir(&self, id: &CollectionId) -> Result<Database> {
        let new_dir = temporary_dir(NEW_DIR_PREFIX);
        self.pass.make_dir(&new_dir).await?;
        let db = open_db(self.pass, new_dir.join(ATTRIBUTES_DB)).await?;
        checkpoint(Step::DirectoryBuilt)?;
        self.pass
            .rename_dir(new_dir, get_collection_dir(id))
            .await?;
        checkpoint(Step::DirectoryPublished)?;
        Ok(db)
    }

    async fn get_current_collections(
        pass: &PasswordStore,
    ) -> Result<HashMap<CollectionId, Database>> {
        let mut collections = HashMap::new();

        for (_, name) in pass
            .list_items(PASS_SUBDIR)
            .await?
            .into_iter()
            .filter(|(file_type, _)| file_type.is_dir())
        {
            let Ok(id) = CollectionId::parse(&name) else {
                warn!("Ignoring directory {name:?}: not a collection id");
                continue;
            };
            // make the DB for this collection
            let db_path = get_collection_dir(&id).join(ATTRIBUTES_DB);
            let db = open_db(&pass, db_path).await?;
            collections.insert(id, db);
        }

        Ok(collections)
    }
}

#[async_trait]
impl<'a> SecretStore<'a> for RedbSecretStore<'a> {
    async fn new(pass: &'a PasswordStore) -> Result<Self> {
        Self::remove_leftovers(pass).await?;
        let collections = Self::get_current_collections(pass).await?;

        let db = open_db(&pass, &format!("{PASS_SUBDIR}/{COLLECTIONS_DB}")).await?;

        let referenced = referenced_collections(&db)?;
        for id in collections.keys().filter(|id| !referenced.contains(id)) {
            warn!("Collection {id} has no label: it was being created or deleted when the service stopped");
        }

        let store = Self {
            pass,
            collection_dbs: Arc::new(RwLock::new(collections)),
            db: Arc::new(db),
        };

        Ok(store)
    }

    fn get_pass(&self) -> &'a PasswordStore {
        self.pass
    }

    async fn get_label(&self, collection_id: CollectionId) -> Result<String> {
        let db = self.db.clone();
        spawn_blocking(move || {
            let tx = db.begin_read().into_result()?;
            let table = raise_nonexistent_table!(tx.open_table(LABELS_TABLE));
            let label = table
                .get(collection_id.as_str())
                .into_result()?
                .into_not_found()?;

            Ok(label.value().to_owned())
        })
        .await
        .unwrap()
    }

    async fn set_label(&self, collection_id: CollectionId, label: String) -> Result {
        // held until the end, so that the collection is not deleted meanwhile
        let collections = self.collection_dbs.read().await;
        collections.get(&collection_id).into_not_found()?;

        let db = self.db.clone();
        Ok(spawn_blocking(move || -> RedbResult<_> {
            let tx = db.begin_write()?;
            let mut table = tx.open_table(LABELS_TABLE)?;
            table.insert(collection_id.as_str(), &*label)?;
            drop(table);
            tx.commit()?;
            Ok(())
        })
        .await
        .unwrap()?)
    }

    /// returns a hashmap of collection id to vec of aliases
    async fn list_all_aliases(&self) -> Result<HashMap<CollectionId, Vec<String>>> {
        let db = self.db.clone();
        Ok(spawn_blocking(move || -> Result<_> {
            // open the aliases table
            let tx = db.begin_read().into_result()?;
            let table = raise_nonexistent_table!(
                tx.open_multimap_table(ALIASES_TABLE_REVERSE),
                Ok(HashMap::new())
            );
            Ok(table
                .iter()
                .into_result()?
                .map(|i| {
                    let (target, aliases) = i?;
                    let Some(target) = parse_alias_target(target.value()) else {
                        return Ok(None);
                    };
                    let aliases = aliases
                        .map(|a| RedbResult::Ok(a?.value().to_owned()))
                        .collect::<RedbResult<Vec<_>>>()?;
                    Ok(Some((target, aliases)))
                })
                .filter_map(|entry| entry.transpose())
                .collect::<RedbResult<_>>()?)
        })
        .await
        .unwrap()?)
    }

    /// list the aliases that point to a collection
    async fn list_aliases_for_collection(
        &self,
        collection_id: CollectionId,
    ) -> Result<Vec<String>> {
        let db = self.db.clone();
        spawn_blocking(move || -> Result<_> {
            let tx = db.begin_read().into_result()?;

            let aliases_reverse =
                raise_nonexistent_table!(tx.open_multimap_table(ALIASES_TABLE_REVERSE));

            // get the aliases for this collection and stringify each one
            Ok(aliases_reverse
                .get(collection_id.as_str())
                .into_result()?
                .map(|el| Ok(el?.value().to_owned()))
                .collect::<RedbResult<Vec<_>>>()?)
        })
        .await
        .unwrap()
    }

    async fn get_alias(&self, alias: Arc<String>) -> Result<CollectionId> {
        let db = self.db.clone();
        spawn_blocking(move || {
            // open the aliases table
            let tx = db.begin_read().into_result()?;
            let table = raise_nonexistent_table!(tx.open_table(ALIASES_TABLE));
            let target = table.get(alias.as_str()).into_result()?.into_not_found()?;
            parse_alias_target(target.value()).into_not_found()
        })
        .await
        .unwrap()
    }

    async fn set_alias(&self, alias: Arc<String>, target: Option<CollectionId>) -> Result {
        // held until the end, so that the target is not deleted meanwhile
        let collections = self.collection_dbs.read().await;
        if let Some(target) = &target {
            collections.get(target).into_not_found()?;
        }

        let db = self.db.clone();
        Ok(spawn_blocking(move || -> RedbResult<_> {
            // open the aliases table
            let tx = db.begin_write()?;
            let mut aliases = tx.open_table(ALIASES_TABLE)?;
            let mut aliases_reverse = tx.open_multimap_table(ALIASES_TABLE_REVERSE)?;

            // remove this alias from its old target's alias list
            if let Some(old_target) = aliases.get(alias.as_str())? {
                aliases_reverse.remove(old_target.value(), alias.as_str())?;
            }

            if let Some(target) = target {
                aliases.insert(alias.as_str(), target.as_str())?;
                aliases_reverse.insert(target.as_str(), alias.as_str())?;
            } else {
                // remove it
                aliases.remove(alias.as_str())?;
            }
            drop(aliases);
            drop(aliases_reverse);
            tx.commit()?;
            Ok(())
        })
        .await
        .unwrap()?)
    }

    async fn collections(&self) -> Vec<CollectionId> {
        self.collection_dbs.read().await.keys().cloned().collect()
    }

    /// create a collection, with an optional label and alias
    /// returns the id of the collection, which is generated: the label is only data
    /// if `label` is `None`, the collection will be called "Untitled Collection"
    async fn create_collection(
        &self,
        label: Option<String>,
        alias: Option<String>,
    ) -> Result<CollectionId> {
        // I assume aliases are case sensitive

        // held until the end, so that collections are created one at a time
        let mut collections = self.collection_dbs.write().await;

        // an existing alias - we return the existing collection it points to and don't create a new one
        let existing_id = match alias.clone() {
            Some(alias) => match self.get_alias(Arc::new(alias)).await {
                Ok(id) => Some(id),
                Err(Error::IoError(err)) if err.kind() == io::ErrorKind::NotFound => None,
                Err(err) => return Err(err),
            },
            None => None,
        };
        let had_provided_label = label.is_some();
        let label = label.unwrap_or_else(|| "Untitled Collection".into());
        let is_new = existing_id.is_none();
        let collection_id = existing_id.unwrap_or_else(|| {
            std::iter::repeat_with(|| CollectionId::generate(&label))
                .find(|id| !collections.contains_key(id))
                .expect("repeat_with never ends")
        });

        // The index must never name a collection that is not completely there.
        let collection_db = if collections.contains_key(&collection_id) {
            None
        } else {
            Some(self.build_collection_dir(&collection_id).await?)
        };

        let db = self.db.clone();
        let id = collection_id.clone();
        spawn_blocking(move || -> RedbResult<_> {
            let tx = db.begin_write()?;
            let mut aliases = tx.open_table(ALIASES_TABLE)?;
            let mut aliases_reverse = tx.open_multimap_table(ALIASES_TABLE_REVERSE)?;
            let mut labels = tx.open_table(LABELS_TABLE)?;

            if is_new {
                if let Some(alias) = alias.as_ref() {
                    // remove this alias from its old target's alias list
                    if let Some(old_target) = aliases.insert(alias.as_str(), id.as_str())? {
                        aliases_reverse.remove(old_target.value(), alias.as_str())?;
                    }
                    aliases_reverse.insert(id.as_str(), alias.as_str())?;
                }
            }
            // update the label if we were given one or there isn't one already
            // in the 2nd case, it just becomes Untitled Collection
            if had_provided_label || labels.get(id.as_str())?.is_none() {
                labels.insert(id.as_str(), label.as_str())?;
            }

            drop(aliases);
            drop(aliases_reverse);
            drop(labels);
            tx.commit()?;
            Ok(())
        })
        .await
        .unwrap()?;
        checkpoint(Step::CreationCommitted)?;

        if let Some(collection_db) = collection_db {
            collections.insert(collection_id.clone(), collection_db);
        }

        Ok(collection_id)
    }

    /// delete a collection and all its secrets
    async fn delete_collection(&self, collection_id: CollectionId) -> Result {
        // held until the end, so that nothing refers to the collection again meanwhile
        let mut collections = self.collection_dbs.write().await;
        let db = self.db.clone();
        let id = collection_id.clone();

        // Remove the entries from our db first: it must never name a collection
        // that is not completely there.
        spawn_blocking(move || -> RedbResult<_> {
            let tx = db.begin_write()?;

            let mut aliases = tx.open_table(ALIASES_TABLE)?;
            let mut aliases_reverse = tx.open_multimap_table(ALIASES_TABLE_REVERSE)?;
            let mut labels = tx.open_table(LABELS_TABLE)?;

            // remove each alias
            for alias in aliases_reverse.remove_all(id.as_str())? {
                aliases.remove(alias?.value())?;
            }

            // remove the label
            labels.remove(id.as_str())?;

            drop(aliases);
            drop(aliases_reverse);
            drop(labels);

            tx.commit()?;

            Ok(())
        })
        .await
        .unwrap()?;
        checkpoint(Step::RemovalCommitted)?;

        // remove it from the collection db map
        collections.remove(&collection_id);
        // remove the dir
        let deleted_dir = temporary_dir(DELETED_DIR_PREFIX);
        self.pass
            .rename_dir(get_collection_dir(&collection_id), &deleted_dir)
            .await?;
        checkpoint(Step::DirectoryRetired)?;
        self.pass.remove_dir(deleted_dir).await
    }

    /// search all collections for secrets matching the given attributes
    /// returns a map of collection id to items
    async fn search_all_collections(
        &self,
        attributes: HashMap<String, String>,
    ) -> Result<HashMap<CollectionId, Vec<SecretId>>> {
        let collections = self.collection_dbs.clone();
        spawn_blocking(move || -> Result<_> {
            let cols = collections.blocking_read();
            cols.iter()
                .map(|(id, db)| {
                    // search each collection
                    Ok((id.to_owned(), search_collection(&attributes, db)?))
                })
                .collect()
        })
        .await
        .unwrap()
    }

    /// search the specific collection for secrets matching the given attributes
    async fn search_collection(
        &self,
        collection_id: CollectionId,
        attributes: Arc<HashMap<String, String>>,
    ) -> Result<Vec<SecretId>> {
        let collections = self.collection_dbs.clone();
        spawn_blocking(move || {
            let cols = collections.blocking_read();
            let db = cols.get(&collection_id).into_not_found()?;
            Ok(search_collection(&attributes, db)?)
        })
        .await
        .unwrap()
    }

    /// get the filesystem metadata for this collection
    async fn stat_collection(&self, collection_id: &CollectionId) -> Result<Metadata> {
        // just use the attributes db file rather than actually calculating the last modified date
        let collection_path = get_collection_dir(collection_id).join(ATTRIBUTES_DB);
        Ok(self.pass.stat_file(collection_path).await?)
    }

    async fn list_secrets(&self, collection_id: &CollectionId) -> Result<Vec<SecretId>> {
        Ok(self
            .pass
            .list_items(get_collection_dir(collection_id))
            .await?
            .into_iter()
            .filter(|(file_type, _)| file_type.is_file())
            .filter_map(|(_, name)| {
                let stem = name.strip_suffix(".gpg")?;
                SecretId::parse(stem)
                    .inspect_err(|_| warn!("Ignoring file {name:?}: not a secret id"))
                    .ok()
            })
            .collect())
    }

    /// decrypt a secret stored in the given collection with the given id
    /// if can_prompt is true, a gpg prompt may show
    async fn read_secret(
        &self,
        collection_id: &CollectionId,
        secret_id: &SecretId,
        can_prompt: bool,
    ) -> Result<Vec<u8>> {
        let secret_path = get_secret_path(collection_id, secret_id);

        Ok(self.pass.read_password(secret_path, can_prompt).await?)
    }

    async fn read_secret_with_key(
        &self,
        collection_id: &CollectionId,
        secret_id: &SecretId,
        key: &SecureKey,
    ) -> Result<Vec<u8>> {
        let secret_path = get_secret_path(collection_id, secret_id);

        Ok(self.pass.read_password_with_key(secret_path, key).await?)
    }

    /// read the attributes for the given secret
    async fn read_secret_attrs(
        &self,
        collection_id: CollectionId,
        secret_id: SecretId,
    ) -> Result<HashMap<String, String>> {
        // delete the attributes
        let collections = self.collection_dbs.clone();
        spawn_blocking(move || {
            let cols = collections.blocking_read();
            let db = cols.get(&collection_id).into_not_found()?;
            let tx = db.begin_read().into_result()?;
            let attributes_table_reverse =
                raise_nonexistent_table!(tx.open_table(ATTRIBUTES_TABLE_REVERSE));

            let secret_id = secret_id.as_str();

            let attrs_guard = attributes_table_reverse
                .get(secret_id)
                .into_result()?
                .into_not_found()?;
            let attrs = attrs_guard.value();
            Ok(attrs
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect())
        })
        .await
        .unwrap()
    }

    /// remove a secret and its attributes
    async fn delete_secret(&self, collection_id: CollectionId, secret_id: SecretId) -> Result {
        let secret_path = get_secret_path(&collection_id, &secret_id);

        // delete the password
        self.pass.delete_password(secret_path).await?;

        // delete the attributes
        let collections = self.collection_dbs.clone();
        spawn_blocking(move || -> Result<()> {
            let cols = collections.blocking_read();
            let db = cols.get(&collection_id).into_not_found()?;

            let tx = db.begin_write().into_result()?;
            let mut attributes_table = tx.open_multimap_table(ATTRIBUTES_TABLE).into_result()?;
            let mut attributes_table_reverse =
                tx.open_table(ATTRIBUTES_TABLE_REVERSE).into_result()?;

            let secret_id = secret_id.as_str();

            // get the attrs for this secret
            let attrs_guard = attributes_table_reverse
                .remove(secret_id)
                .into_result()?
                .into_not_found()?;
            let attrs = attrs_guard.value();
            for (k, v) in attrs {
                attributes_table.remove((k, v), secret_id).into_result()?;
            }

            drop(attributes_table);
            drop(attrs_guard);
            drop(attributes_table_reverse);
            tx.commit().into_result()?;

            Ok(())
        })
        .await
        .unwrap()?;

        Ok(())
    }

    async fn stat_secret(
        &self,
        collection_id: &CollectionId,
        secret_id: &SecretId,
    ) -> Result<Metadata> {
        let secret_path = get_collection_dir(collection_id).join(format!("{secret_id}.gpg"));

        Ok(self.pass.stat_file(secret_path).await?)
    }

    /// creates a new secret in a collection with the given label, attributes, and value
    /// returns the secret ID
    async fn create_secret(
        &self,
        collection_id: CollectionId,
        label: Option<String>,
        secret: Vec<u8>,
        attributes: Arc<HashMap<String, String>>,
        key: &SecureKey,
    ) -> Result<SecretId> {
        let secret_id = match &label {
            Some(label) => SecretId::generate(label),
            None => SecretId::random(),
        };

        let secret_path = get_secret_path(&collection_id, &secret_id);

        // write the password
        self.pass
            .write_password_with_key(secret_path, secret, key)
            .await?;

        // write the attributes
        let collections = self.collection_dbs.clone();
        spawn_blocking(move || {
            let cols = collections.blocking_read();

            // get the db or return an error
            let db = cols.get(&collection_id).into_not_found()?;

            let tx = db.begin_write().into_result()?;
            let mut attributes_table = tx.open_multimap_table(ATTRIBUTES_TABLE).into_result()?;
            let mut attributes_table_reverse =
                tx.open_table(ATTRIBUTES_TABLE_REVERSE).into_result()?;
            let mut labels_table = tx.open_table(LABELS_TABLE).into_result()?;

            let value = secret_id.as_str();

            let label = label
                .map(Cow::Owned)
                .unwrap_or_else(|| "Untitled Secret".into());
            labels_table.insert(value, label.as_ref()).into_result()?;

            let attributes_ref = attributes
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect::<HashMap<_, _>>();

            // insert the new attributes
            for (k, v) in &*attributes {
                attributes_table
                    .insert((k.as_str(), v.as_str()), value)
                    .into_result()?;
            }
            attributes_table_reverse
                .insert(value, attributes_ref)
                .into_result()?;

            drop(attributes_table);
            drop(attributes_table_reverse);
            drop(labels_table);
            tx.commit().into_result()?;

            Ok(secret_id)
        })
        .await
        .unwrap()
    }

    async fn set_secret(
        &self,
        collection_id: &CollectionId,
        secret_id: &SecretId,
        value: Vec<u8>,
        key: &SecureKey,
    ) -> Result {
        let secret_path = get_secret_path(collection_id, secret_id);

        // write the password
        self.pass
            .write_password_with_key(secret_path, value, key)
            .await?;

        Ok(())
    }

    async fn set_secret_label(
        &self,
        collection_id: CollectionId,
        secret_id: SecretId,
        label: String,
    ) -> Result {
        // write the attributes
        let collections = self.collection_dbs.clone();
        spawn_blocking(move || {
            let cols = collections.blocking_read();

            // get the db or return an error
            let db = cols.get(&collection_id).into_not_found()?;

            let tx = db.begin_write().into_result()?;
            let mut labels_table = tx.open_table(LABELS_TABLE).into_result()?;

            labels_table
                .insert(secret_id.as_str(), label.as_str())
                .into_result()?;

            drop(labels_table);
            tx.commit().into_result()?;

            Ok(())
        })
        .await
        .unwrap()
    }

    async fn get_secret_label(
        &self,
        collection_id: CollectionId,
        secret_id: SecretId,
    ) -> Result<String> {
        let collections = self.collection_dbs.clone();
        spawn_blocking(move || {
            let cols = collections.blocking_read();

            // get the db or return an error
            let db = cols.get(&collection_id).into_not_found()?;

            let tx = db.begin_read().into_result()?;
            let labels_table = raise_nonexistent_table!(tx.open_table(LABELS_TABLE));

            let label = labels_table
                .get(secret_id.as_str())
                .into_result()?
                .into_not_found()?
                .value()
                .to_owned();

            Ok(label)
        })
        .await
        .unwrap()
    }

    /// read the attributes for the given secret
    async fn set_secret_attrs(
        &self,
        collection_id: CollectionId,
        secret_id: SecretId,
        attrs: HashMap<String, String>,
    ) -> Result {
        let collections = self.collection_dbs.clone();
        spawn_blocking(move || {
            let cols = collections.blocking_read();
            let db = cols.get(&collection_id).into_not_found()?;
            let tx = db.begin_write().into_result()?;
            let mut attributes_table = tx.open_multimap_table(ATTRIBUTES_TABLE).into_result()?;
            let mut attributes_table_reverse =
                tx.open_table(ATTRIBUTES_TABLE_REVERSE).into_result()?;

            let attrs_ref = attrs
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect::<HashMap<_, _>>();

            if let Some(old_attrs) = attributes_table_reverse
                .insert(secret_id.as_str(), attrs_ref)
                .into_result()?
            {
                // remove the old attributes
                for (k, v) in old_attrs.value() {
                    attributes_table
                        .remove((k, v), secret_id.as_str())
                        .into_result()?;
                }
            }

            // insert the new attributes
            for (k, v) in &attrs {
                attributes_table
                    .insert((k.as_str(), v.as_str()), secret_id.as_str())
                    .into_result()?;
            }

            drop(attributes_table);
            drop(attributes_table_reverse);

            tx.commit().into_result()?;

            Ok(())
        })
        .await
        .unwrap()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::time::Duration;

    use crate::{
        key_store::generate_random_secret_key,
        test_support::{hostile_names, TempDir},
    };

    pub(crate) fn label_collection(db: &Database, id: &str) {
        let tx = db.begin_write().unwrap();
        tx.open_table(LABELS_TABLE)
            .unwrap()
            .insert(id, "label")
            .unwrap();
        tx.commit().unwrap();
    }

    fn password_store(dir: &TempDir) -> PasswordStore {
        PasswordStore::from_env(Some(dir.path().join("store")), "test".into()).unwrap()
    }

    /// Everything the store wrote is `store/secret-service/<entry>`.
    fn entries(dir: &TempDir) -> Vec<String> {
        let names = |path: &Path| -> Vec<String> {
            std::fs::read_dir(path)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        };
        assert_eq!(names(dir.path()), ["store"]);
        assert_eq!(names(&dir.path().join("store")), [PASS_SUBDIR]);
        names(&dir.path().join("store").join(PASS_SUBDIR))
    }

    /// Point an alias at a raw target, as versions without id validation did.
    fn insert_raw_alias(store: &RedbSecretStore, alias: &str, target: &str) {
        let tx = store.db.begin_write().unwrap();
        tx.open_table(ALIASES_TABLE)
            .unwrap()
            .insert(alias, target)
            .unwrap();
        tx.open_multimap_table(ALIASES_TABLE_REVERSE)
            .unwrap()
            .insert(target, alias)
            .unwrap();
        tx.commit().unwrap();
    }

    #[tokio::test]
    async fn collection_labels_never_become_paths() {
        let dir = TempDir::new();
        let pass = password_store(&dir);
        let store = RedbSecretStore::new(&pass).await.unwrap();
        let absolute = dir.path().join("absolute").display().to_string();
        let labels: Vec<_> = hostile_names().into_iter().chain([absolute]).collect();

        for label in &labels {
            let id = store
                .create_collection(Some(label.clone()), None)
                .await
                .unwrap();
            assert_eq!(&store.get_label(id).await.unwrap(), label);
        }

        let entries = entries(&dir);
        assert_eq!(entries.len(), labels.len() + 1);
        for entry in entries.iter().filter(|e| *e != "collections.redb") {
            assert!(CollectionId::parse(entry).is_ok(), "{entry:?}");
        }
    }

    #[tokio::test]
    async fn secret_labels_and_attributes_never_become_paths() {
        let dir = TempDir::new();
        let pass = password_store(&dir);
        let store = RedbSecretStore::new(&pass).await.unwrap();
        let key = generate_random_secret_key().unwrap();
        let collection = store
            .create_collection(Some("Login".into()), None)
            .await
            .unwrap();

        // each secret costs two gpg runs, so only the distinct kinds of input
        for label in ["../../x", "/absolute", "nul\0byte", &"a".repeat(1_000)] {
            let attributes = HashMap::from([(label.to_string(), label.to_string())]);
            let id = store
                .create_secret(
                    collection.clone(),
                    Some(label.into()),
                    b"value".to_vec(),
                    Arc::new(attributes.clone()),
                    &key,
                )
                .await
                .unwrap();
            store
                .set_secret_attrs(collection.clone(), id.clone(), attributes.clone())
                .await
                .unwrap();
            store
                .set_secret_label(collection.clone(), id.clone(), label.into())
                .await
                .unwrap();
            assert!(store.list_secrets(&collection).await.unwrap().contains(&id));
            assert_eq!(
                store
                    .read_secret_with_key(&collection, &id, &key)
                    .await
                    .unwrap(),
                b"value"
            );
            store.delete_secret(collection.clone(), id).await.unwrap();
        }

        assert_eq!(entries(&dir).len(), 2);
        assert!(store.list_secrets(&collection).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn nothing_refers_to_a_collection_being_deleted() {
        let dir = TempDir::new();
        let pass = password_store(&dir);
        let store = RedbSecretStore::new(&pass).await.unwrap();
        let alias = Arc::new("login".to_string());
        let id = store
            .create_collection(Some("Login".into()), Some(alias.to_string()))
            .await
            .unwrap();

        // the deletion changes nothing while another operation uses the collections
        let other_operation = store.collection_dbs.read().await;
        let mut deletion = std::pin::pin!(store.delete_collection(id.clone()));
        let waited = tokio::time::timeout(Duration::from_millis(200), &mut deletion).await;
        assert!(waited.is_err());
        assert_eq!(store.get_alias(alias.clone()).await.unwrap(), id);
        drop(other_operation);
        deletion.await.unwrap();

        // operations that waited for the deletion find the collection gone
        assert!(store.set_label(id.clone(), "x".into()).await.is_err());
        assert!(store.set_alias(alias, Some(id)).await.is_err());
        assert!(referenced_collections(&store.db).unwrap().is_empty());
    }

    #[tokio::test]
    async fn existing_collections_stay_readable() {
        let dir = TempDir::new();
        let pass = password_store(&dir);
        let root = dir.path().join("store").join(PASS_SUBDIR);
        // names as created from plain labels by earlier versions
        for name in ["Default", "login", "my_keyring_aB3_"] {
            std::fs::create_dir_all(root.join(name)).unwrap();
            std::fs::write(root.join(name).join("token_x1Y2.gpg"), "").unwrap();
            std::fs::write(root.join(name).join("not an id.gpg"), "").unwrap();
        }
        std::fs::create_dir(root.join("not an id")).unwrap();

        let store = RedbSecretStore::new(&pass).await.unwrap();
        let mut collections = store.collections().await;
        collections.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        assert_eq!(
            collections.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
            ["Default", "login", "my_keyring_aB3_"]
        );
        for collection in &collections {
            assert_eq!(
                store.list_secrets(collection).await.unwrap(),
                [SecretId::parse("token_x1Y2").unwrap()]
            );
        }
    }

    #[tokio::test]
    async fn search_skips_unusable_item_ids() {
        let dir = TempDir::new();
        let pass = password_store(&dir);
        let store = RedbSecretStore::new(&pass).await.unwrap();
        let collection = store
            .create_collection(Some("Login".into()), None)
            .await
            .unwrap();
        let usable = "token_x1Y2";
        {
            let collections = store.collection_dbs.read().await;
            let tx = collections[&collection].begin_write().unwrap();
            {
                let mut attributes = tx.open_multimap_table(ATTRIBUTES_TABLE).unwrap();
                let mut reverse = tx.open_table(ATTRIBUTES_TABLE_REVERSE).unwrap();
                for id in hostile_names().iter().map(String::as_str).chain([usable]) {
                    attributes.insert(("service", "x"), id).unwrap();
                    reverse
                        .insert(id, HashMap::from([("service", "x")]))
                        .unwrap();
                }
            }
            tx.commit().unwrap();
        }

        let query = HashMap::from([("service".to_string(), "x".to_string())]);
        let expected = vec![SecretId::parse(usable).unwrap()];
        assert_eq!(
            store
                .search_collection(collection.clone(), Arc::new(query.clone()))
                .await
                .unwrap(),
            expected
        );
        assert_eq!(
            store.search_all_collections(query).await.unwrap(),
            HashMap::from([(collection, expected)])
        );
    }

    #[tokio::test]
    async fn stored_aliases_to_unusable_ids_are_replaced() {
        let dir = TempDir::new();
        let pass = password_store(&dir);
        let store = RedbSecretStore::new(&pass).await.unwrap();

        for (i, target) in hostile_names().iter().enumerate() {
            let alias = format!("alias{i}");
            insert_raw_alias(&store, &alias, target);
            assert!(store.list_all_aliases().await.unwrap().is_empty());
            assert!(store.get_alias(Arc::new(alias.clone())).await.is_err());

            let id = store
                .create_collection(None, Some(alias.clone()))
                .await
                .unwrap();
            assert_eq!(store.get_alias(Arc::new(alias)).await.unwrap(), id);
            store.delete_collection(id).await.unwrap();
        }
        assert_eq!(entries(&dir), ["collections.redb"]);
    }
}
