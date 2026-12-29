use alohomora_protocol::{
    backup_password_bits, canonical_backup_password, MIN_BACKUP_PASSWORD_BITS,
};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use zeroize::Zeroizing;

use super::{
    super::{
        crypto::{self, label, DerivedKey, KEY_LEN, OVERHEAD},
        locked::Locked,
    },
    DeviceId, HostPin, InnerBlob, LocalKey, Result, StoreError,
};

const SALT_LEN: usize = 16;

/// The backup password, in the one form in which it counts (5.6). Wiped when dropped.
pub struct Passphrase(Zeroizing<String>);

impl Passphrase {
    /// One that somebody typed to approve something. **This is the only way in**, so that it is
    /// treated alike wherever it is typed: `canonical_backup_password` of the protocol's repository
    /// makes the form in which it counts.
    #[allow(clippy::needless_pass_by_value)]
    pub fn new(typed: Zeroizing<String>) -> Self {
        Self(canonical_backup_password(&typed))
    }

    /// One that a phone chose. `None` if it is too weak, whatever the phone thought of it.
    pub fn chosen(typed: Zeroizing<String>) -> Option<Self> {
        let is_strong = backup_password_bits(&typed) >= MIN_BACKUP_PASSWORD_BITS;
        is_strong.then(|| Self::new(typed))
    }
}

/// How much work Argon2id does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Cost {
    memory_kib: u32,
    passes: u32,
    lanes: u32,
}

impl Argon2Cost {
    /// Section 4: used for new records, and the least that is accepted.
    pub const STANDARD: Self = Self::new(256 * 1024, 4, 4);
    /// Section 5.6: a record that asks for more is refused.
    const MOST: Self = Self::new(1024 * 1024, 32, 16);
    /// Three 32-bit big-endian integers: KiB, passes, lanes.
    const LEN: usize = 12;

    pub(in super::super) const fn new(memory_kib: u32, passes: u32, lanes: u32) -> Self {
        Self {
            memory_kib,
            passes,
            lanes,
        }
    }

    fn to_bytes(self) -> [u8; Self::LEN] {
        let mut bytes = [0; Self::LEN];
        let values = [self.memory_kib, self.passes, self.lanes];
        for (part, value) in bytes.as_chunks_mut().0.iter_mut().zip(values) {
            *part = value.to_be_bytes();
        }
        bytes
    }

    fn from_bytes(bytes: &[u8; Self::LEN]) -> Self {
        let value = |at: usize| {
            u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        Self::new(value(0), value(4), value(8))
    }

    fn is_within(self, least: Self) -> bool {
        (least.memory_kib..=Self::MOST.memory_kib).contains(&self.memory_kib)
            && (least.passes..=Self::MOST.passes).contains(&self.passes)
            && (least.lanes..=Self::MOST.lanes).contains(&self.lanes)
    }
}

/// `params || salt || AEAD(K, inner_blob)`: the emergency device's double wrap (5.6). Opening it
/// proves the passphrase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmergencyRecord {
    cost: Argon2Cost,
    salt: [u8; SALT_LEN],
    sealed: Vec<u8>,
}

impl EmergencyRecord {
    const HEADER: usize = Argon2Cost::LEN + SALT_LEN;
    const LEN: usize = Self::HEADER + InnerBlob::LEN + OVERHEAD;

    pub(in super::super) fn seal(
        cost: Argon2Cost,
        passphrase: &Passphrase,
        inner: &InnerBlob,
        local_key: &LocalKey,
        host: &HostPin,
        device: &DeviceId,
    ) -> Result<Self> {
        let salt = crypto::random_bytes()?;
        let key = derive_key(cost, &salt, passphrase, local_key)?;
        let sealed =
            inner.expose(|blob| key.seal(blob, &aad(host, device, &cost.to_bytes(), &salt)))?;
        Ok(Self { cost, salt, sealed })
    }

    /// The same error for a wrong passphrase and for a changed record.
    pub(in super::super) fn open(
        &self,
        passphrase: &Passphrase,
        local_key: &LocalKey,
        host: &HostPin,
        device: &DeviceId,
    ) -> Result<InnerBlob> {
        let key = derive_key(self.cost, &self.salt, passphrase, local_key)?;
        let cost = self.cost.to_bytes();
        let aad = aad(host, device, &cost, &self.salt);
        Locked::filled(|blob| {
            key.open_into(&self.sealed, &aad, blob)
                .ok_or(StoreError::Refused)
        })
        .map(InnerBlob)
    }

    pub(in super::super) fn to_bytes(&self) -> Vec<u8> {
        [&self.cost.to_bytes()[..], &self.salt, &self.sealed].concat()
    }

    /// `None` unless the length is right and the cost is between `least` and the maximum.
    pub(in super::super) fn from_bytes(bytes: &[u8], least: Argon2Cost) -> Option<Self> {
        if bytes.len() != Self::LEN {
            return None;
        }
        let (cost, rest) = bytes.split_first_chunk()?;
        let (salt, sealed) = rest.split_first_chunk()?;
        let cost = Argon2Cost::from_bytes(cost);
        cost.is_within(least).then(|| Self {
            cost,
            salt: *salt,
            sealed: sealed.to_vec(),
        })
    }
}

fn aad<'a>(
    host: &'a HostPin,
    device: &'a DeviceId,
    cost: &'a [u8; Argon2Cost::LEN],
    salt: &'a [u8; SALT_LEN],
) -> [&'a [u8]; 5] {
    [
        label::EMERGENCY_RECORD.as_bytes(),
        host.as_bytes(),
        device.as_bytes(),
        cost,
        salt,
    ]
}

/// `K = HKDF("", Argon2id(passphrase, salt, params) || L, "alohomora emergency key")`.
fn derive_key(
    cost: Argon2Cost,
    salt: &[u8; SALT_LEN],
    passphrase: &Passphrase,
    local_key: &LocalKey,
) -> Result<DerivedKey> {
    let params = Params::new(cost.memory_kib, cost.passes, cost.lanes, Some(KEY_LEN))
        .map_err(StoreError::Argon2)?;
    // Our own memory, because the crate does not wipe what it allocates itself.
    let mut memory = Zeroizing::new(vec![Block::default(); params.block_count()]);
    let ikm = Locked::<{ 2 * KEY_LEN }>::filled(|ikm| {
        let (hash, rest) = ikm.split_at_mut(KEY_LEN);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(
                passphrase.0.as_bytes(),
                salt,
                hash,
                memory.as_mut_slice(),
            )
            .map_err(StoreError::Argon2)?;
        local_key.expose(|key| rest.copy_from_slice(key));
        Ok(())
    })?;
    ikm.expose(|ikm| crypto::derive(ikm, label::EMERGENCY_KEY))
}
