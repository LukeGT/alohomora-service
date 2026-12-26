use std::{fmt::Display, io, time::SystemTime};

use zbus::zvariant::ObjectPath;

use crate::secret_store::{CollectionId, SecretId};

pub const EMPTY_PATH: ObjectPath = ObjectPath::from_static_str_unchecked("/");

pub fn collection_path(collection_id: &CollectionId) -> ObjectPath<'static> {
    ObjectPath::try_from(format!(
        "/org/freedesktop/secrets/collection/{collection_id}"
    ))
    .expect("ids are valid path elements")
}
pub fn secret_path(collection_id: &CollectionId, secret_id: &SecretId) -> ObjectPath<'static> {
    ObjectPath::try_from(format!(
        "/org/freedesktop/secrets/collection/{collection_id}/{secret_id}"
    ))
    .expect("ids are valid path elements")
}
pub fn secret_alias_path(alias: &str, secret_id: &SecretId) -> Option<ObjectPath<'static>> {
    ObjectPath::try_from(format!(
        "/org/freedesktop/secrets/aliases/{alias}/{secret_id}"
    ))
    .ok()
}
pub fn alias_path<T: Display>(alias: T) -> Option<ObjectPath<'static>> {
    ObjectPath::try_from(format!("/org/freedesktop/secrets/aliases/{alias}")).ok()
}
pub fn session_path<T: Display>(session_id: T) -> Option<ObjectPath<'static>> {
    ObjectPath::try_from(format!("/org/freedesktop/secrets/session/{session_id}")).ok()
}
pub fn prompt_path<T: Display>(prompt_id: T) -> Option<ObjectPath<'static>> {
    ObjectPath::try_from(format!("/org/freedesktop/secrets/prompt/{prompt_id}")).ok()
}
pub fn try_interface<T>(result: zbus::Result<T>) -> zbus::Result<Option<T>> {
    match result {
        Ok(v) => Ok(Some(v)),
        Err(zbus::Error::InterfaceNotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn time_to_int(time: io::Result<SystemTime>) -> u64 {
    time.ok()
        // return 0 for times before the epoch or for platforms where this isn't supported
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|t| t.as_secs())
        .unwrap_or_default()
}
