use std::{
    collections::{BTreeMap, HashMap},
    sync::LazyLock,
};

use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rsa::{pkcs8::DecodePrivateKey, Oaep, RsaPrivateKey};
use serde::Deserialize;
use sha1::Sha1;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::sim_disk::SimDisk;
use crate::boundary::FirebaseId;
use crate::root_core::{
    disk::Disk,
    ids::{CollectionId, DeviceId, ItemId},
    keys::{
        Argon2Cost, FingerprintKey, HostKey, InnerBlob, LocalKey, LocalKeySealer, MasterKey,
        Passphrase, TransportKey,
    },
    store::{
        records::{Attestation, SecurityLevel},
        sealing::HostKeys,
        Collection, CollectionInfo, Device, ItemMetadata, Label, NewDevice, Phone,
        RotatedPassphrase, Store, SEALED_LOCAL_KEY, STORE,
    },
    Result, StoreError,
};

/// As little work as Argon2 allows, for the tests that are not about it.
pub const CHEAP: Argon2Cost = Argon2Cost::new(32, 1, 4);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Vectors {
    pub local_key: String,
    pub master_key: String,
    pub host_pin: String,
    pub transport_spki: String,
    pub item_id: String,
    pub collection_id: String,
    pub derived_keys: BTreeMap<String, String>,
    pub phones: BTreeMap<String, PhoneVector>,
    pub emergency: EmergencyVector,
    pub records: BTreeMap<String, RecordVector>,
    pub item_file: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PhoneVector {
    pub private_pkcs8: String,
    pub public_spki: String,
    pub device_id: String,
    pub sealed_master: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EmergencyVector {
    pub device_id: String,
    pub passphrase: String,
    pub params: EmergencyParams,
    pub salt: String,
    pub argon2_output: String,
    pub record: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EmergencyParams {
    pub memory_kib: u32,
    pub passes: u32,
    pub lanes: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordVector {
    pub key: String,
    pub aad: String,
    pub plaintext: String,
    pub record: String,
}

pub static VECTORS: LazyLock<Vectors> =
    LazyLock::new(|| serde_json::from_str(include_str!("storage_vectors.json")).unwrap());

pub fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).unwrap()
}

pub fn array<const N: usize>(text: &str) -> [u8; N] {
    unhex(text).try_into().unwrap()
}

pub fn test_local_key() -> LocalKey {
    LocalKey::from_unsealed(Zeroizing::new(unhex(&VECTORS.local_key))).unwrap()
}

pub fn passphrase(text: &str) -> Passphrase {
    Passphrase::new(Zeroizing::new(text.to_owned()))
}

/// Stands in for `systemd-creds`: it "seals" by inverting every bit.
pub struct TestSealer;

impl LocalKeySealer for TestSealer {
    fn seal(&self, local_key: &LocalKey) -> Result<Vec<u8>> {
        Ok(local_key.expose(|key| key.iter().map(|byte| !byte).collect()))
    }

    fn unseal(&self, sealed: &[u8]) -> Result<LocalKey> {
        LocalKey::from_unsealed(Zeroizing::new(sealed.iter().map(|byte| !byte).collect()))
    }
}

/// The phone's side: it alone has the private key.
pub struct TestPhone {
    key: RsaPrivateKey,
    /// Of the key for TLS.
    pub transport_pkcs8: Vec<u8>,
    pub phone: Phone,
    pub firebase_id: FirebaseId,
}

impl TestPhone {
    pub fn new(vector: &str) -> Self {
        let vector = &VECTORS.phones[vector];
        Self {
            key: RsaPrivateKey::from_pkcs8_der(&unhex(&vector.private_pkcs8)).unwrap(),
            transport_pkcs8: shared_transport_key(),
            firebase_id: "cExampleInstallation01".to_owned().try_into().unwrap(),
            phone: Phone {
                name: "Phone".into(),
                model: "Model".into(),
                transport_key: TransportKey::from_spki(&unhex(&VECTORS.transport_spki)).unwrap(),
                fingerprint_key: FingerprintKey::from_spki(&unhex(&vector.public_spki)).unwrap(),
                relay_token: [1; 16],
                push_id: [2; 16],
                attestation: Attestation::Verified {
                    level: SecurityLevel::StrongBox,
                    patch_level: 202_611,
                },
            },
        }
    }

    pub fn id(&self) -> DeviceId {
        self.phone.fingerprint_key.device_id()
    }

    pub fn new_device(&self) -> NewDevice {
        NewDevice::Phone(self.phone.clone())
    }

    /// `PHONE` and `OTHER_PHONE` have the same one, as the vectors have only one.
    pub fn with_another_transport_key(&self) -> Self {
        let key = p256::SecretKey::random(&mut rand::rngs::OsRng);
        let spki = key.public_key().to_public_key_der().unwrap();
        let transport_key = TransportKey::from_spki(spki.as_bytes()).unwrap();
        Self {
            key: self.key.clone(),
            transport_pkcs8: key.to_pkcs8_der().unwrap().as_bytes().to_vec(),
            phone: Phone {
                transport_key,
                relay_token: rand::random(),
                push_id: rand::random(),
                ..self.phone.clone()
            },
            firebase_id: self.firebase_id.clone(),
        }
    }

    /// A third phone, or more.
    pub fn with_new_keys(&self) -> Self {
        let key = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
        let spki = key.to_public_key().to_public_key_der().unwrap();
        let other = self.with_another_transport_key();
        Self {
            key,
            phone: Phone {
                fingerprint_key: FingerprintKey::from_spki(spki.as_bytes()).unwrap(),
                ..other.phone
            },
            ..other
        }
    }

    pub fn open_any(&self, sealed: &[u8]) -> Vec<u8> {
        self.key
            .decrypt(Oaep::new_with_mgf_hash::<Sha256, Sha1>(), sealed)
            .unwrap()
    }

    pub fn open(&self, sealed_master: &[u8]) -> Zeroizing<Vec<u8>> {
        let opened = self.open_any(sealed_master);
        assert_eq!((opened.len(), opened[0]), (61, 0x01));
        Zeroizing::new(opened[1..].to_vec())
    }

    /// The raw inner blob in a store's record for this phone.
    pub fn raw_blob(&self, store: &Store<impl Disk>) -> Zeroizing<Vec<u8>> {
        let Device::Phone { sealed_master, .. } = store.device(&self.id()).unwrap() else {
            panic!("not a phone");
        };
        self.open(sealed_master.as_bytes())
    }

    pub fn unlock(&self, store: &Store<impl Disk>) -> Result<MasterKey> {
        let blob = InnerBlob::from_answer(self.raw_blob(store))?;
        store.open_inner_blob(&self.id(), &blob)
    }
}

/// The private half of `transport_spki`. Only the vectors of the protocol have it.
fn shared_transport_key() -> Vec<u8> {
    #[derive(Deserialize)]
    struct Keys {
        transport: Transport,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Transport {
        private_pkcs8: String,
    }
    let keys = include_str!("../../../protocol/vectors/keys.json");
    let keys: Keys = serde_json::from_str(keys).unwrap();
    unhex(&keys.transport.private_pkcs8)
}

pub static PHONE: LazyLock<TestPhone> = LazyLock::new(|| TestPhone::new("rsa2048"));
pub static OTHER_PHONE: LazyLock<TestPhone> = LazyLock::new(|| TestPhone::new("rsa3072"));
pub const PASSPHRASE: &str = "test passphrase";
/// One that a phone may choose.
pub const NEW_PASSWORD: &str = "Lamp river cloud basket  window pencil";

pub fn metadata(label: &str) -> ItemMetadata {
    ItemMetadata {
        label: Some(Label::try_from(label.to_owned()).unwrap()),
        attributes: [("service".to_owned(), label.to_owned())].into(),
        item_type: None,
        created: 1,
        modified: 1,
    }
}

pub fn collection(label: &str, aliases: &[&str]) -> CollectionInfo {
    CollectionInfo {
        label: Label::try_from(label.to_owned()).unwrap(),
        aliases: aliases.iter().map(|alias| (*alias).to_owned()).collect(),
        created: 1,
        modified: 1,
    }
}

pub fn emergency(text: &str) -> NewDevice {
    NewDevice::Emergency {
        name: "Emergency".into(),
        passphrase: passphrase(text),
    }
}

pub fn keep(id: DeviceId, text: &str) -> BTreeMap<DeviceId, RotatedPassphrase> {
    [(id, RotatedPassphrase::Keep(passphrase(text)))].into()
}

pub fn create(disk: &SimDisk) -> Result<Store<SimDisk>> {
    Store::create_with_cost(disk.clone(), &TestSealer, CHEAP)
}

pub fn open(disk: &SimDisk) -> Result<Store<SimDisk>> {
    open_with_cost(disk, CHEAP)
}

pub fn open_with_cost(disk: &SimDisk, cost: Argon2Cost) -> Result<Store<SimDisk>> {
    if !disk.files().contains(&SEALED_LOCAL_KEY.to_owned()) {
        return Err(StoreError::Missing);
    }
    let local_key = TestSealer.unseal(&disk.contents(SEALED_LOCAL_KEY))?;
    Store::open_with_cost(disk.clone(), local_key, cost)
}

pub const HOST_KEY: &str = "store/host_key";
pub const MASTER_CHECK: &str = "store/master_check";
pub const MASTER_CHECK_COPY: &str = "store/master_check_copy";

pub fn item_path(id: &ItemId) -> String {
    format!("{STORE}/items/{id}")
}

pub fn collection_path(id: &CollectionId) -> String {
    format!("{STORE}/collections/{id}")
}

pub fn push_address_path(id: &DeviceId) -> String {
    format!("{STORE}/push_addresses/{id}")
}

pub fn device_path(id: &DeviceId) -> String {
    format!("{STORE}/devices/{id}")
}

/// Where a device's file is while it takes another one's place.
pub fn replacement_path(new: &DeviceId, old: &DeviceId) -> String {
    format!("{STORE}/devices/{new}.replaces.{old}")
}

/// The keys that a store's local key gives access to.
pub fn host_keys_of(disk: &SimDisk) -> HostKeys {
    let local_key = TestSealer.unseal(&disk.contents(SEALED_LOCAL_KEY)).unwrap();
    HostKeys {
        host_key: HostKey::from_record(&disk.contents(HOST_KEY), &local_key).unwrap(),
        local_key,
        emergency_cost: CHEAP,
    }
}

/// A store with an emergency device, `PHONE`, two collections and three items.
pub struct Sample {
    pub disk: SimDisk,
    pub store: Store<SimDisk>,
    pub emergency: DeviceId,
    pub collections: [CollectionId; 2],
    pub items: [ItemId; 3],
}

impl Sample {
    pub fn new() -> Self {
        Self::with_cost(CHEAP)
    }

    pub fn with_cost(cost: Argon2Cost) -> Self {
        let disk = SimDisk::default();
        let store = Store::create_with_cost(disk.clone(), &TestSealer, cost).unwrap();
        let emergency = store.enrol_first_device(emergency(PASSPHRASE)).unwrap();
        let master = store
            .open_emergency(&emergency, &passphrase(PASSPHRASE))
            .unwrap();
        store.add_device(&master, PHONE.new_device(), None).unwrap();
        let address = &PHONE.firebase_id;
        store.set_push_address(&PHONE.id(), address).unwrap();
        let collections =
            [("Default", &["default"][..]), ("Other", &[])].map(|(label, aliases)| {
                store
                    .create_collection(&collection(label, aliases))
                    .unwrap()
            });
        let items = [(0, "one"), (0, "two"), (1, "three")].map(|(at, label)| {
            let value = format!("secret value {label}");
            store
                .create_item(
                    &master,
                    &collections[at],
                    &metadata(label),
                    value.as_bytes(),
                )
                .unwrap()
        });
        Self {
            disk,
            store,
            emergency,
            collections,
            items,
        }
    }
}

/// Everything a store holds, apart from what is random in each encryption.
#[derive(Debug, PartialEq, Eq)]
pub struct Contents {
    pub host: String,
    pub collections: Vec<Collection>,
    pub items: HashMap<ItemId, (CollectionId, ItemMetadata, Vec<u8>)>,
    pub devices: Vec<(DeviceId, String)>,
}

pub fn contents(store: &Store<impl Disk>, master: &MasterKey) -> Contents {
    let items = store.items().unwrap().into_iter().map(|item| {
        let value = store.read_secret(master, &item.id).unwrap().to_vec();
        (item.id, (item.collection, item.metadata, value))
    });
    let devices = store.devices().unwrap().into_iter();
    Contents {
        host: store.host_key().pin().to_string(),
        collections: store.collections().unwrap(),
        items: items.collect(),
        devices: devices
            .map(|(id, device)| (id, device.name().to_owned()))
            .collect(),
    }
}
