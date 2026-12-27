//! What the records say, and their one encoding: JSON, in which unknown fields are errors and the
//! fields present tell the shapes apart.

use std::collections::{BTreeMap, BTreeSet};

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use zeroize::Zeroizing;

use super::super::{
    ids::{CollectionId, DeviceId, ItemId},
    keys::{Argon2Cost, EmergencyRecord, FingerprintKey, SealedMaster, TransportKey},
    Result, StoreError,
};

/// A label that is not empty: a request could not name the thing otherwise.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Label(String);

impl Label {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Label {
    type Error = StoreError;

    fn try_from(label: String) -> Result<Self> {
        (!label.is_empty())
            .then_some(Self(label))
            .ok_or(StoreError::EmptyLabel)
    }
}

impl From<Label> for String {
    fn from(label: Label) -> Self {
        label.0
    }
}

/// Times are in milliseconds since 1970. The caller sets them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<Label>,
    pub attributes: BTreeMap<String, String>,
    /// The Secret Service's `Type` property.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub item_type: Option<String>,
    pub created: u64,
    pub modified: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub id: ItemId,
    pub collection: CollectionId,
    pub metadata: ItemMetadata,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectionInfo {
    pub label: Label,
    /// Each alias belongs to at most one collection.
    pub aliases: BTreeSet<String>,
    pub created: u64,
    pub modified: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Collection {
    pub id: CollectionId,
    pub info: CollectionInfo,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityLevel {
    TrustedEnvironment,
    StrongBox,
}

/// What is known about the hardware behind the phone's keys (7.4). It warns and never refuses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Attestation {
    /// The host's verifier accepted both chains.
    Verified { level: SecurityLevel },
    /// It did not, and why. The list of devices keeps showing this.
    Failed { warnings: Vec<String> },
    /// There was no verifier: "reported by the phone".
    Reported { level: SecurityLevel },
}

/// A phone, as pairing found it. The relay token gives access, so this has no `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct Phone {
    pub name: String,
    pub model: String,
    pub transport_key: TransportKey,
    pub fingerprint_key: FingerprintKey,
    pub relay_token: [u8; 16],
    pub push_id: [u8; 16],
    pub attestation: Attestation,
}

/// A device record: the device, and its own double wrap of the master key.
#[derive(Clone, PartialEq, Eq)]
pub enum Device {
    Phone {
        phone: Phone,
        sealed_master: SealedMaster,
    },
    Emergency {
        name: String,
        record: EmergencyRecord,
    },
}

/// What a device's file says.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceRecord {
    pub device: Device,
    /// The device whose place this one took, for as long as that one's file is not known to be
    /// gone. From the moment that this is on the disk, the other can approve nothing.
    ///
    /// Whoever writes the record again has to keep it.
    pub replaces: Option<DeviceId>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum StoredDevice {
    Phone {
        name: String,
        model: String,
        #[serde(with = "base64_bytes")]
        transport_key: Vec<u8>,
        #[serde(with = "base64_bytes")]
        fingerprint_key: Vec<u8>,
        #[serde(with = "base64_bytes")]
        relay_token: [u8; 16],
        #[serde(with = "base64_bytes")]
        push_id: [u8; 16],
        attestation: Attestation,
        #[serde(with = "base64_bytes")]
        sealed_master: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        replaces: Option<StoredDeviceId>,
    },
    Emergency {
        name: String,
        #[serde(with = "base64_bytes")]
        record: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        replaces: Option<StoredDeviceId>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(transparent)]
struct StoredDeviceId(#[serde(with = "base64_bytes")] [u8; 32]);

/// By which ID Firebase finds a phone. The phone says it on every connection (9.3).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushAddress {
    pub firebase_id: String,
}

/// An item's file. The metadata is under the local key and the secret under the master key, and
/// the secret is bound to this collection and to exactly this metadata.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredItem {
    #[serde(with = "base64_bytes")]
    pub collection: [u8; 16],
    #[serde(with = "base64_bytes")]
    pub metadata: Vec<u8>,
    #[serde(with = "base64_bytes")]
    pub secret: Vec<u8>,
}

mod base64_bytes {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        bytes: &impl AsRef<[u8]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>, T: TryFrom<Vec<u8>>>(
        deserializer: D,
    ) -> Result<T, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bytes = STANDARD.decode(text).map_err(D::Error::custom)?;
        T::try_from(bytes).map_err(|_| D::Error::custom("wrong length"))
    }
}

pub fn encode(record: &impl Serialize) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        serde_json::to_vec(record).expect("these types have string keys and cannot fail"),
    )
}

pub fn decode<T: DeserializeOwned>(bytes: &[u8], what: &'static str) -> Result<T> {
    // The cause is dropped on purpose: serde quotes the values it could not use.
    serde_json::from_slice(bytes).map_err(|_| StoreError::Damaged(what))
}

const DEVICE: &str = "a device record";

impl Device {
    pub fn name(&self) -> &str {
        match self {
            Self::Phone { phone, .. } => &phone.name,
            Self::Emergency { name, .. } => name,
        }
    }
}

impl DeviceRecord {
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let replaces = self.replaces.map(|id| StoredDeviceId(*id.as_bytes()));
        encode(&match &self.device {
            Device::Phone {
                phone,
                sealed_master,
            } => StoredDevice::Phone {
                name: phone.name.clone(),
                model: phone.model.clone(),
                transport_key: phone.transport_key.spki().to_vec(),
                fingerprint_key: phone.fingerprint_key.spki().to_vec(),
                relay_token: phone.relay_token,
                push_id: phone.push_id,
                attestation: phone.attestation.clone(),
                sealed_master: sealed_master.as_bytes().to_vec(),
                replaces,
            },
            Device::Emergency { name, record } => StoredDevice::Emergency {
                name: name.clone(),
                record: record.to_bytes(),
                replaces,
            },
        })
    }

    pub(in super::super) fn from_bytes(
        bytes: &[u8],
        id: &DeviceId,
        least: Argon2Cost,
    ) -> Result<Self> {
        let damaged = || StoreError::Damaged(DEVICE);
        let (device, replaces) = match decode(bytes, DEVICE)? {
            StoredDevice::Phone {
                name,
                model,
                transport_key,
                fingerprint_key,
                relay_token,
                push_id,
                attestation,
                sealed_master,
                replaces,
            } => {
                let fingerprint_key = FingerprintKey::from_spki(&fingerprint_key)?;
                if fingerprint_key.device_id() != *id {
                    return Err(damaged());
                }
                let device = Device::Phone {
                    sealed_master: SealedMaster::from_record(sealed_master, &fingerprint_key)
                        .ok_or_else(damaged)?,
                    phone: Phone {
                        name,
                        model,
                        transport_key: TransportKey::from_spki(&transport_key)?,
                        fingerprint_key,
                        relay_token,
                        push_id,
                        attestation,
                    },
                };
                (device, replaces)
            }
            StoredDevice::Emergency {
                name,
                record,
                replaces,
            } => {
                let record = EmergencyRecord::from_bytes(&record, least).ok_or_else(damaged)?;
                (Device::Emergency { name, record }, replaces)
            }
        };
        Ok(Self {
            device,
            replaces: replaces.map(|id| DeviceId::from_bytes(id.0)),
        })
    }
}
