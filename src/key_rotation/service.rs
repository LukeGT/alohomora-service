//! What systemd knows about the daemon: whether it runs, and with which settings.

use std::collections::HashMap;

use zbus::{zvariant::OwnedObjectPath, Connection, Proxy};

use crate::error::{Error, Result};

const UNIT: &str = "alohomora-service.service";
const SYSTEMD: &str = "org.freedesktop.systemd1";

/// The settings that decide which keys and which store are used, and how gpg behaves.
const SHARED_VARIABLES: [&str; 4] = [
    "ALOHOMORA_KEY_DIR",
    "PASSWORD_STORE_DIR",
    "PASSWORD_STORE_GPG_OPTS",
    "GNUPGHOME",
];

#[derive(Debug, Clone)]
pub struct ServiceUnit {
    pub active_state: String,
    pub environment: HashMap<String, String>,
}

impl ServiceUnit {
    pub async fn query() -> Result<Self> {
        let connection = Connection::system().await?;
        let manager = Proxy::new(
            &connection,
            SYSTEMD,
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
        )
        .await?;
        let path: OwnedObjectPath = manager.call("LoadUnit", &(UNIT,)).await?;
        let unit = Proxy::new(&connection, SYSTEMD, &path, "org.freedesktop.systemd1.Unit").await?;
        let load_state: String = unit.get_property("LoadState").await?;
        if load_state != "loaded" {
            return Err(Error::InvalidState(format!(
                "cannot tell which store the service uses: {UNIT} is {load_state}"
            )));
        }
        let service = Proxy::new(
            &connection,
            SYSTEMD,
            &path,
            "org.freedesktop.systemd1.Service",
        )
        .await?;
        let environment: Vec<String> = service.get_property("Environment").await?;
        Ok(Self {
            active_state: unit.get_property("ActiveState").await?,
            environment: environment
                .iter()
                .filter_map(|assignment| assignment.split_once('='))
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect(),
        })
    }

    pub fn require_stopped(&self) -> Result {
        // "activating" includes waiting for an automatic restart.
        if matches!(self.active_state.as_str(), "inactive" | "failed") {
            Ok(())
        } else {
            Err(Error::InvalidState(format!(
                "{UNIT} is {}; stop it first, from a root shell that you keep open, \
                 because sudo cannot ask the phone while it is stopped",
                self.active_state
            )))
        }
    }

    /// Rotating the keys for a store other than the service's would lock the service out of its own.
    pub fn require_same_settings(&self, own: impl Fn(&str) -> Option<String>) -> Result {
        // systemd sets root's home if the unit does not.
        let home = self.environment.get("HOME").map_or("/root", String::as_str);
        let differences: Vec<String> = SHARED_VARIABLES
            .iter()
            .map(|name| (*name, self.environment.get(*name).map(String::as_str)))
            .chain([("HOME", Some(home))])
            .filter(|(name, expected)| own(name).as_deref() != *expected)
            .map(|(name, expected)| match expected {
                Some(value) => format!("set {name}={value}"),
                None => format!("unset {name}"),
            })
            .collect();
        if differences.is_empty() {
            Ok(())
        } else {
            Err(Error::InvalidState(format!(
                "this command must have the same settings as {UNIT}: {}",
                differences.join(", ")
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit(active_state: &str, environment: &[(&str, &str)]) -> ServiceUnit {
        ServiceUnit {
            active_state: active_state.into(),
            environment: environment
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
        }
    }

    #[test]
    fn only_a_stopped_service_is_accepted() {
        for state in ["inactive", "failed"] {
            assert!(unit(state, &[]).require_stopped().is_ok(), "{state}");
        }
        for state in ["active", "activating", "deactivating", "reloading"] {
            assert!(unit(state, &[]).require_stopped().is_err(), "{state}");
        }
    }

    #[test]
    fn settings_must_match_the_service() {
        let unit = unit(
            "inactive",
            &[
                ("PASSWORD_STORE_DIR", "/store"),
                ("GNUPGHOME", "/gnupg"),
                ("ALOHOMORA_AUTH_TIMEOUT_SECS", "3600"),
            ],
        );
        let own = |store: &'static str, extra: Option<&'static str>| {
            move |name: &str| match name {
                "PASSWORD_STORE_DIR" => Some(store.to_string()),
                "GNUPGHOME" => Some("/gnupg".to_string()),
                "HOME" => Some("/root".to_string()),
                "ALOHOMORA_KEY_DIR" => extra.map(String::from),
                _ => None,
            }
        };
        assert!(unit.require_same_settings(own("/store", None)).is_ok());

        let error = unit
            .require_same_settings(own("/other", Some("/keys")))
            .unwrap_err()
            .to_string();
        assert!(error.contains("set PASSWORD_STORE_DIR=/store"), "{error}");
        assert!(error.contains("unset ALOHOMORA_KEY_DIR"), "{error}");
        assert!(!error.contains("GNUPGHOME"), "{error}");
        assert!(unit.require_same_settings(|_| None).is_err());
    }
}
