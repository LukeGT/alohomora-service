//! Known answers, computed by `make_vectors.py` without any of this code.

use super::support::*;
use crate::root_core::{
    crypto::{self, label},
    ids::{CollectionId, DeviceId, HostPin, ItemId},
    keys::{Argon2Cost, EmergencyRecord, FingerprintKey, HostKey, InnerBlob, MasterKey},
    store::{
        records::{
            self, CollectionInfo, Device, DeviceRecord, ItemMetadata, PushAddress, StoredItem,
        },
        sealing::{self, HostKeys, ItemRecord},
    },
    StoreError,
};
use zeroize::Zeroizing;

fn record(name: &str) -> Vec<u8> {
    unhex(&VECTORS.records[name].record)
}

fn plaintext(name: &str) -> Vec<u8> {
    unhex(&VECTORS.records[name].plaintext)
}

fn host_keys() -> HostKeys {
    let local_key = test_local_key();
    HostKeys {
        host_key: HostKey::from_record(&record("hostKey"), &local_key).unwrap(),
        local_key,
        emergency_cost: Argon2Cost::STANDARD,
    }
}

fn master() -> MasterKey {
    MasterKey::from_test_bytes(&unhex(&VECTORS.master_key))
}

fn is_master(key: &MasterKey) -> bool {
    key.expose(|bytes| bytes == unhex(&VECTORS.master_key))
}

fn host_pin() -> HostPin {
    HostPin::from_bytes(array(&VECTORS.host_pin))
}

/// Every single changed bit, and every shorter or longer record.
fn for_each_change(record: &[u8], mut check: impl FnMut(&[u8])) {
    for bit in 0..record.len() * 8 {
        let mut changed = record.to_vec();
        changed[bit / 8] ^= 1 << (bit % 8);
        check(&changed);
    }
    for length in 0..record.len() {
        check(&record[..length]);
    }
    check(&[record, &[0]].concat());
}

#[test]
fn derives_every_key() {
    let from_master = [label::MASTER_CHECK_KEY, label::SECRET_KEY];
    for (info, expected) in &VECTORS.derived_keys {
        let ikm = if info == label::EMERGENCY_KEY {
            [
                unhex(&VECTORS.emergency.argon2_output),
                unhex(&VECTORS.local_key),
            ]
            .concat()
        } else if from_master.contains(&info.as_str()) {
            unhex(&VECTORS.master_key)
        } else {
            unhex(&VECTORS.local_key)
        };
        // A derived key cannot be read, so compare what it encrypts with the expected one.
        let reference = crypto::derive(&ikm, info)
            .unwrap()
            .seal(b"text", &[])
            .unwrap();
        assert!(
            open_with(&unhex(expected), &reference, b"").is_some(),
            "{info}"
        );
    }
    assert_eq!(VECTORS.derived_keys.len(), 8);
}

fn open_with(key: &[u8], record: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    use aes_gcm::{
        aead::{Aead, KeyInit, Payload},
        Aes256Gcm,
    };
    let (nonce, msg) = record.split_at(12);
    Aes256Gcm::new_from_slice(key)
        .unwrap()
        .decrypt(nonce.into(), Payload { msg, aad })
        .ok()
}

#[test]
fn the_records_open_with_a_plain_library() {
    for (name, vector) in &VECTORS.records {
        let opened = open_with(
            &unhex(&vector.key),
            &unhex(&vector.record),
            &unhex(&vector.aad),
        );
        assert_eq!(opened, Some(unhex(&vector.plaintext)), "{name}");
    }
}

#[test]
fn host_key() {
    let keys = host_keys();
    assert_eq!(*keys.pin(), host_pin());
    for_each_change(&record("hostKey"), |changed| {
        assert!(HostKey::from_record(changed, &keys.local_key).is_err());
    });
}

#[test]
fn check_value() {
    let master = master();
    assert!(master
        .opens_check(&record("masterCheck"), &host_pin())
        .unwrap());
    assert!(!master
        .opens_check(&record("masterCheck"), &HostPin::from_bytes([0; 32]))
        .unwrap());
    for_each_change(&record("masterCheck"), |changed| {
        assert!(!master.opens_check(changed, &host_pin()).unwrap());
    });
}

#[test]
fn check_value_record() {
    let keys = host_keys();
    let sealed = record("masterCheckRecord");
    assert_eq!(*keys.open_check(&sealed).unwrap(), record("masterCheck"));
    for_each_change(&sealed, |changed| {
        assert!(keys.open_check(changed).is_err());
    });
    let again = keys.seal_check(&record("masterCheck")).unwrap();
    assert_eq!(*keys.open_check(&again).unwrap(), record("masterCheck"));
    // Not under another host's key.
    let other = HostKeys {
        host_key: HostKey::generate().unwrap(),
        ..host_keys()
    };
    assert!(other.open_check(&sealed).is_err());
}

#[test]
fn item_and_secret() {
    let keys = host_keys();
    let id = ItemId::from_bytes(array(&VECTORS.item_id));
    let collection = CollectionId::from_bytes(array(&VECTORS.collection_id));

    let sealed = record("item");
    let item = keys.open_item(&id, collection, &sealed).unwrap();
    assert_eq!(*item.metadata, plaintext("item"));
    let parsed: ItemMetadata = records::decode(&item.metadata, "an item").unwrap();
    assert_eq!(*records::encode(&parsed), plaintext("item"));
    for_each_change(&sealed, |changed| {
        assert!(keys.open_item(&id, collection, changed).is_err());
    });
    for_each_change(id.as_bytes(), |changed| {
        if let Ok(changed) = changed.try_into() {
            let changed = ItemId::from_bytes(changed);
            assert!(keys.open_item(&changed, collection, &sealed).is_err());
        }
    });
    for_each_change(collection.as_bytes(), |changed| {
        if let Ok(changed) = changed.try_into() {
            let changed = CollectionId::from_bytes(changed);
            assert!(keys.open_item(&id, changed, &sealed).is_err());
        }
    });

    let sealed = record("secret");
    let open = |id: &ItemId, item: &ItemRecord, sealed: &[u8]| {
        sealing::open_secret(&master(), id, item, sealed)
    };
    assert_eq!(*open(&id, &item, &sealed).unwrap(), plaintext("secret"));
    for_each_change(&sealed, |changed| {
        assert!(open(&id, &item, changed).is_err())
    });
    assert!(open(&ItemId::from_bytes([0; 16]), &item, &sealed).is_err());
    let elsewhere = ItemRecord {
        collection: CollectionId::from_bytes([0; 16]),
        metadata: item.metadata.clone(),
    };
    assert!(open(&id, &elsewhere, &sealed).is_err());
    for_each_change(&item.metadata, |changed| {
        let relabelled = ItemRecord {
            collection: item.collection,
            metadata: Zeroizing::new(changed.to_vec()),
        };
        assert!(open(&id, &relabelled, &sealed).is_err());
    });
}

#[test]
fn item_file() {
    let file = VECTORS.item_file.as_bytes();
    let stored: StoredItem = records::decode(file, "an item").unwrap();
    assert_eq!(stored.collection, array(&VECTORS.collection_id));
    assert_eq!(stored.metadata, record("item"));
    assert_eq!(stored.secret, record("secret"));
    assert_eq!(*records::encode(&stored), file);
    let refused = |text: String| records::decode::<StoredItem>(text.as_bytes(), "x").is_err();
    assert!(refused(VECTORS.item_file.replacen(
        '{',
        r#"{"extra":1,"#,
        1
    )));
    assert!(refused(VECTORS.item_file.replacen(
        '{',
        r#"{"secret":"","#,
        1
    )));
}

#[test]
fn collection_record() {
    let keys = host_keys();
    let id = CollectionId::from_bytes(array(&VECTORS.collection_id));
    let sealed = record("collection");
    let opened = keys.open_collection(&id, &sealed).unwrap();
    let info: CollectionInfo = records::decode(&opened, "a collection").unwrap();
    assert_eq!(*records::encode(&info), plaintext("collection"));
    let other = CollectionId::from_bytes([0; 16]);
    assert!(keys.open_collection(&other, &sealed).is_err());
    for_each_change(&sealed, |changed| {
        assert!(keys.open_collection(&id, changed).is_err());
    });
}

#[test]
fn phones() {
    let keys = host_keys();
    for (name, vector) in &VECTORS.phones {
        let id = DeviceId::from_bytes(array(&vector.device_id));
        let sealed = record(&format!("device-{name}"));
        let opened = keys.open_device(&id, &sealed).unwrap();
        assert_eq!(*opened.to_bytes(), plaintext(&format!("device-{name}")));
        assert!(opened.replaces.is_none());
        let device = opened.device;
        for_each_change(&sealed, |changed| {
            assert!(keys.open_device(&id, changed).is_err());
        });
        assert!(keys
            .open_device(&DeviceId::from_bytes([0; 32]), &sealed)
            .is_err());
        let Device::Phone {
            phone,
            sealed_master,
        } = device
        else {
            panic!("not a phone");
        };
        assert_eq!(phone.fingerprint_key.device_id(), id);
        assert_eq!(sealed_master.as_bytes(), unhex(&vector.sealed_master));

        // The phone opens it, and the host opens what the phone returns.
        let raw = TestPhone::new(name).open(sealed_master.as_bytes());
        assert_eq!(*raw, record(&format!("innerBlob-{name}")));
        let open = |raw: &[u8], host: &HostPin, id: &DeviceId| {
            InnerBlob::from_answer(Zeroizing::new(raw.to_vec()))?.unwrap(&keys.local_key, host, id)
        };
        assert!(is_master(&open(&raw, keys.pin(), &id).unwrap()));
        assert!(open(&raw, keys.pin(), &DeviceId::from_bytes([0; 32])).is_err());
        assert!(open(&raw, &HostPin::from_bytes([0; 32]), &id).is_err());
        for_each_change(&raw, |changed| {
            assert!(matches!(
                open(changed, keys.pin(), &id),
                Err(StoreError::Refused)
            ));
        });
    }
}

#[test]
fn a_new_wrap_for_a_phone_opens_with_the_one_allowed_setting() {
    let keys = host_keys();
    for name in VECTORS.phones.keys() {
        let phone = TestPhone::new(name);
        let Device::Phone { sealed_master, .. } =
            keys.wrap_for_phone(&master(), phone.phone.clone()).unwrap()
        else {
            panic!("not a phone");
        };
        // Fails unless it is OAEP with SHA-256, MGF1 with SHA-1 and an empty label.
        let blob = InnerBlob::from_answer(phone.open(sealed_master.as_bytes())).unwrap();
        let opened = blob.unwrap(&keys.local_key, keys.pin(), &phone.id());
        assert!(is_master(&opened.unwrap()));
    }
}

#[test]
fn emergency_device() {
    let keys = host_keys();
    let vector = &VECTORS.emergency;
    let id = DeviceId::from_bytes(array(&vector.device_id));
    let params = &vector.params;
    assert_eq!(
        Argon2Cost::new(params.memory_kib, params.passes, params.lanes),
        Argon2Cost::STANDARD
    );
    assert_eq!(unhex(&vector.record)[12..28], unhex(&vector.salt));

    let opened = keys.open_device(&id, &record("device-emergency")).unwrap();
    assert_eq!(*opened.to_bytes(), plaintext("device-emergency"));
    let Device::Emergency { record, .. } = opened.device else {
        panic!("not an emergency device");
    };
    assert_eq!(record.to_bytes(), unhex(&vector.record));
    let blob = record
        .open(
            &passphrase(&vector.passphrase),
            &keys.local_key,
            keys.pin(),
            &id,
        )
        .unwrap();
    assert!(is_master(
        &blob.unwrap(&keys.local_key, keys.pin(), &id).unwrap()
    ));
}

#[test]
fn every_field_of_an_emergency_record_counts() {
    let keys = host_keys();
    let id = DeviceId::from_bytes([7; 32]);
    let blob = InnerBlob::wrap(&master(), &keys.local_key, keys.pin(), &id).unwrap();
    let right = passphrase("right");
    let sealed =
        EmergencyRecord::seal(CHEAP, &right, &blob, &keys.local_key, keys.pin(), &id).unwrap();
    let (local_key, pin) = (&keys.local_key, keys.pin());
    assert!(sealed.open(&right, local_key, pin, &id).is_ok());
    assert!(sealed
        .open(&passphrase("wrong"), local_key, pin, &id)
        .is_err());
    assert!(sealed
        .open(&right, local_key, pin, &DeviceId::from_bytes([8; 32]))
        .is_err());
    assert!(sealed
        .open(&right, local_key, &HostPin::from_bytes([0; 32]), &id)
        .is_err());
    let other_machine = crate::root_core::keys::LocalKey::generate().unwrap();
    assert!(sealed.open(&right, &other_machine, pin, &id).is_err());

    // Skip what would make Argon2 use a lot of memory: the high bits of the first field.
    let bytes = sealed.to_bytes();
    for_each_change(&bytes, |changed| {
        let memory = u32::from_be_bytes(changed.get(..4).map_or([0; 4], |b| b.try_into().unwrap()));
        if memory > 1024 {
            return;
        }
        if let Some(record) = EmergencyRecord::from_bytes(changed, CHEAP) {
            assert!(record.open(&right, local_key, pin, &id).is_err());
        }
    });
}

#[test]
fn argon2_costs_outside_the_limits_are_refused() {
    let vector = unhex(&VECTORS.emergency.record);
    let accepted = |memory: u32, passes: u32, lanes: u32| {
        let cost = [memory, passes, lanes].map(u32::to_be_bytes).concat();
        let bytes = [&cost, &vector[12..]].concat();
        EmergencyRecord::from_bytes(&bytes, Argon2Cost::STANDARD).is_some()
    };
    const MIB: u32 = 1024;
    assert!(accepted(256 * MIB, 4, 4));
    assert!(accepted(1024 * MIB, 32, 16));
    for (memory, passes, lanes) in [
        (256 * MIB - 1, 4, 4),
        (256 * MIB, 3, 4),
        (256 * MIB, 4, 3),
        (1024 * MIB + 1, 4, 4),
        (256 * MIB, 33, 4),
        (256 * MIB, 4, 17),
        (u32::MAX, u32::MAX, u32::MAX),
    ] {
        assert!(
            !accepted(memory, passes, lanes),
            "{memory} {passes} {lanes}"
        );
    }
}

#[test]
fn unsuitable_phone_keys_are_refused() {
    use rsa::{pkcs8::EncodePublicKey, BigUint, RsaPrivateKey, RsaPublicKey};
    let refused = |key: &RsaPublicKey| {
        let spki = key.to_public_key_der().unwrap();
        assert!(FingerprintKey::from_spki(spki.as_bytes()).is_err());
    };
    let short = RsaPrivateKey::new(&mut rand::rngs::OsRng, 1024).unwrap();
    refused(&short.to_public_key());
    let modulus = {
        use rsa::traits::PublicKeyParts;
        let spki = unhex(&VECTORS.phones["rsa2048"].public_spki);
        <RsaPublicKey as rsa::pkcs8::DecodePublicKey>::from_public_key_der(&spki)
            .unwrap()
            .n()
            .clone()
    };
    refused(&RsaPublicKey::new(modulus, BigUint::from(3_u8)).unwrap());
    // A P-256 key is no fingerprint key, and an RSA key is no transport key.
    assert!(FingerprintKey::from_spki(&unhex(&VECTORS.transport_spki)).is_err());
    let rsa = unhex(&VECTORS.phones["rsa2048"].public_spki);
    assert!(crate::root_core::keys::TransportKey::from_spki(&rsa).is_err());
    assert!(FingerprintKey::from_spki(&[&rsa[..], &[0]].concat()).is_err());
}

#[test]
fn every_emergency_record_has_its_own_salt() {
    let keys = host_keys();
    let id = DeviceId::from_bytes([7; 32]);
    let blob = InnerBlob::wrap(&master(), &keys.local_key, keys.pin(), &id).unwrap();
    let salt = || {
        let same = passphrase("same");
        let record =
            EmergencyRecord::seal(CHEAP, &same, &blob, &keys.local_key, keys.pin(), &id).unwrap();
        record.to_bytes()[12..28].to_vec()
    };
    let (one, other) = (salt(), salt());
    assert_ne!(one, other);
    assert_ne!(one, [0; 16]);
}

/// The computed record of a phone that replaced the emergency device, before that was finished.
#[test]
fn a_replacement_says_whom_it_replaced() {
    let keys = host_keys();
    let vector = &VECTORS.phones["rsa2048"];
    let id = DeviceId::from_bytes(array(&vector.device_id));
    let opened = keys
        .open_device(&id, &record("device-replacement"))
        .unwrap();
    let replaced = DeviceId::from_bytes(array(&VECTORS.emergency.device_id));
    assert_eq!(opened.replaces, Some(replaced));
    assert_eq!(*opened.to_bytes(), plaintext("device-replacement"));
}

#[test]
fn a_push_address() {
    let keys = host_keys();
    let id = DeviceId::from_bytes(array(&VECTORS.phones["rsa2048"].device_id));
    let sealed = record("push-address");
    let opened = keys.open_push_address(&id, &sealed).unwrap();
    assert_eq!(*opened, plaintext("push-address"));
    let address: PushAddress = records::decode(&opened, "a push address").unwrap();
    assert_eq!(address.firebase_id, "cExampleInstallation01");
    assert_eq!(*records::encode(&address), plaintext("push-address"));
    for_each_change(&sealed, |changed| {
        assert!(keys.open_push_address(&id, changed).is_err());
    });
}

/// Correctly encrypted, so that only the check in question can refuse it.
#[test]
fn a_device_record_must_fit_its_own_key() {
    let keys = host_keys();
    let phone = TestPhone::new("rsa2048");
    let device = keys.wrap_for_phone(&master(), phone.phone.clone()).unwrap();
    let device = DeviceRecord {
        device,
        replaces: None,
    };
    let id = phone.id();
    let sealed = keys.seal_device(&id, &device).unwrap();
    assert!(keys.open_device(&id, &sealed).unwrap() == device);

    // Under the id of another device.
    let other = DeviceId::from_bytes([0; 32]);
    let sealed = keys.seal_device(&other, &device).unwrap();
    assert!(matches!(
        keys.open_device(&other, &sealed),
        Err(StoreError::Damaged(_))
    ));

    // With a sealed master key that is not the output of this phone's RSA key.
    let mut json: serde_json::Value = serde_json::from_slice(&device.to_bytes()).unwrap();
    let mut parse = |sealed_master: &[u8]| {
        use base64::{engine::general_purpose::STANDARD, Engine};
        json["phone"]["sealed_master"] = STANDARD.encode(sealed_master).into();
        DeviceRecord::from_bytes(&serde_json::to_vec(&json).unwrap(), &id, CHEAP)
    };
    assert!(parse(&[1; 256]).is_ok());
    // 60 bytes are an inner blob without its outer layer.
    for length in [0, 60, 61, 255, 257, 384] {
        assert!(parse(&vec![1; length]).is_err(), "{length}");
    }
}
