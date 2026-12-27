#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["argon2-cffi==25.1.0", "cryptography==46.0.3"]
# ///
"""Writes storage_vectors.json: known answers for every stored record.

Usage: make_vectors.py <alohomora-protocol>/vectors/keys.json

Everything is computed here, apart from the Rust code that is tested against it. Every key comes
from a public seed and must never be used for anything else.
"""

import base64
import hashlib
import hmac
import json
import sys
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import load_der_private_key


def seeded(label: str, length: int = 32) -> bytes:
    """Bytes that look random and are the same on every run."""
    return hashlib.shake_256(b"alohomora-protocol test data: " + label.encode()).digest(length)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hkdf(ikm: bytes, info: str) -> bytes:
    """HKDF-SHA256 (RFC 5869) with an empty salt and 32 bytes of output."""
    prk = hmac.digest(bytes(32), ikm, "sha256")
    return hmac.digest(prk, info.encode() + b"\x01", "sha256")


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def mgf1_sha1(seed: bytes, length: int) -> bytes:
    blocks = (hashlib.sha1(seed + i.to_bytes(4, "big")).digest() for i in range(length // 20 + 1))
    return b"".join(blocks)[:length]


def oaep(key, plaintext: bytes, seed: bytes) -> bytes:
    """RSAES-OAEP-ENCRYPT (RFC 8017, 7.1.1): SHA-256, MGF1 with SHA-1, an empty label."""
    size = key.key_size // 8
    data = sha256(b"") + bytes(size - len(plaintext) - 66) + b"\x01" + plaintext
    masked_data = xor(data, mgf1_sha1(seed, len(data)))
    masked_seed = xor(seed, mgf1_sha1(masked_data, 32))
    numbers = key.public_key().public_numbers()
    encoded = int.from_bytes(masked_seed + masked_data, "big")
    return pow(encoded, numbers.e, numbers.n).to_bytes(size, "big")


KEYS = json.loads(Path(sys.argv[1]).read_text())
LOCAL_KEY = seeded("local_key")
MASTER_KEY = seeded("master key")
HOST_PIN = bytes.fromhex(KEYS["host"]["pin"])
ITEM_ID = seeded("item id", 16)
COLLECTION_ID = seeded("collection id", 16)
EMERGENCY_ID = seeded("emergency device id")
SALT = seeded("emergency salt", 16)
PASSPHRASE = "example words that are only for tests"
PARAMS = {"memoryKib": 262144, "passes": 4, "lanes": 4}

derived: dict[str, str] = {}
records: dict[str, dict[str, str]] = {}


def derive(ikm: bytes, info: str) -> bytes:
    key = hkdf(ikm, info)
    derived[info] = key.hex()
    return key


def seal(name: str, key: bytes, plaintext: bytes, *aad: bytes) -> bytes:
    nonce = seeded(f"{name} nonce", 12)
    record = nonce + AESGCM(key).encrypt(nonce, plaintext, b"".join(aad))
    records[name] = {
        "key": key.hex(),
        "aad": b"".join(aad).hex(),
        "plaintext": plaintext.hex(),
        "record": record.hex(),
    }
    return record


def compact(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


wrap_key = derive(LOCAL_KEY, "alohomora master wrap key")
metadata_key = derive(LOCAL_KEY, "alohomora metadata key")
device_key = derive(LOCAL_KEY, "alohomora device record key")

seal(
    "hostKey",
    derive(LOCAL_KEY, "alohomora host key"),
    bytes.fromhex(KEYS["host"]["privatePkcs8"]),
    b"alohomora host key record",
)
master_check = seal(
    "masterCheck",
    derive(MASTER_KEY, "alohomora master check key"),
    b"",
    b"alohomora master check",
    HOST_PIN,
)

seal(
    "masterCheckRecord",
    derive(LOCAL_KEY, "alohomora master check record key"),
    master_check,
    b"alohomora master check record",
    HOST_PIN,
)

metadata = compact(
    {
        "label": "Example ✓",
        "attributes": {"service": "example.com", "user": "alice"},
        "type": "org.freedesktop.Secret.Generic",
        "created": 1766700000000,
        "modified": 1766800000000,
    }
)
item = seal("item", metadata_key, metadata, b"alohomora item", ITEM_ID, COLLECTION_ID)
secret = seal(
    "secret",
    derive(MASTER_KEY, "alohomora secret key"),
    b"correct horse battery staple",
    b"alohomora secret",
    ITEM_ID,
    COLLECTION_ID,
    sha256(metadata),
)
seal(
    "collection",
    metadata_key,
    compact(
        {
            "label": "Default keyring",
            "aliases": ["default", "login"],
            "created": 1766700000000,
            "modified": 1766700000000,
        }
    ),
    b"alohomora collection",
    COLLECTION_ID,
)

phones = {}
for name, public in KEYS["fingerprint"].items():
    device_id = bytes.fromhex(public["pin"])
    inner_blob = seal(
        f"innerBlob-{name}", wrap_key, MASTER_KEY, b"alohomora master wrap", HOST_PIN, device_id
    )
    private = load_der_private_key(bytes.fromhex(public["privatePkcs8"]), None)
    sealed_master = oaep(private, b"\x01" + inner_blob, seeded(f"sealed_master seed {name}"))
    phone = {
        "name": "Example phone",
        "model": "Example model",
        "transport_key": b64(bytes.fromhex(KEYS["transport"]["publicSpki"])),
        "fingerprint_key": b64(bytes.fromhex(public["publicSpki"])),
        "relay_token": b64(seeded("relay token", 16)),
        "push_id": b64(seeded("push id", 16)),
        "attestation": {"reported": {"level": "strong_box"}},
        "sealed_master": b64(sealed_master),
    }
    aad = (b"alohomora device record", device_id)
    seal(f"device-{name}", device_key, compact({"phone": phone}), *aad)
    if name == "rsa2048":
        replacement = {"phone": phone | {"replaces": b64(EMERGENCY_ID)}}
        seal("device-replacement", device_key, compact(replacement), *aad)
    if name == "rsa2048":
        address = compact({"firebase_id": "cExampleInstallation01"})
        seal("push-address", metadata_key, address, b"alohomora push address", device_id)
    phones[name] = {
        "privatePkcs8": public["privatePkcs8"],
        "publicSpki": public["publicSpki"],
        "deviceId": device_id.hex(),
        "sealedMaster": sealed_master.hex(),
    }

inner_blob = seal(
    "innerBlob-emergency", wrap_key, MASTER_KEY, b"alohomora master wrap", HOST_PIN, EMERGENCY_ID
)
params = b"".join(value.to_bytes(4, "big") for value in PARAMS.values())
argon2_output = hash_secret_raw(
    PASSPHRASE.encode(),
    SALT,
    time_cost=PARAMS["passes"],
    memory_cost=PARAMS["memoryKib"],
    parallelism=PARAMS["lanes"],
    hash_len=32,
    type=Type.ID,
    version=0x13,
)
emergency_record = (
    params
    + SALT
    + seal(
        "emergency",
        derive(argon2_output + LOCAL_KEY, "alohomora emergency key"),
        inner_blob,
        b"alohomora emergency record",
        HOST_PIN,
        EMERGENCY_ID,
        params,
        SALT,
    )
)
seal(
    "device-emergency",
    device_key,
    compact({"emergency": {"name": "Emergency", "record": b64(emergency_record)}}),
    b"alohomora device record",
    EMERGENCY_ID,
)

item_file = compact(
    {"collection": b64(COLLECTION_ID), "metadata": b64(item), "secret": b64(secret)}
)

vectors = {
    "localKey": LOCAL_KEY.hex(),
    "masterKey": MASTER_KEY.hex(),
    "hostPin": HOST_PIN.hex(),
    "transportSpki": KEYS["transport"]["publicSpki"],
    "itemId": ITEM_ID.hex(),
    "collectionId": COLLECTION_ID.hex(),
    "derivedKeys": derived,
    "phones": phones,
    "emergency": {
        "deviceId": EMERGENCY_ID.hex(),
        "passphrase": PASSPHRASE,
        "params": PARAMS,
        "salt": SALT.hex(),
        "argon2Output": argon2_output.hex(),
        "record": emergency_record.hex(),
    },
    "records": records,
    "itemFile": item_file.decode(),
}
output = Path(__file__).parent / "storage_vectors.json"
output.write_text(json.dumps(vectors, indent=2, ensure_ascii=False) + "\n")
