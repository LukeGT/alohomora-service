//! Making a request: its text, and what each phone gets of it (6.1, 6.2). All of it is made once and
//! never changes while this core runs, so that a fingerprint that was just given is not wasted. The
//! next core makes a new version, with a new key and so a new hash ([`super::claim`]).

use std::{collections::BTreeMap, io::Write, time::Duration};

use alohomora_protocol::{
    approval_request::Action, host_message::Body, load, pending::Opens as WireOpens,
    ApprovalRequest, ChainEnd, HostMessage, LoadError, Pending, Requester, Text,
};
use flate2::{write::DeflateEncoder, Compression};
use prost::Message;

use super::{approval::AnswerKey, clock::unix_time};
use crate::{
    boundary::{Payload, SignatureBytes},
    root_core::{
        crypto::{self, label},
        ids::{DeviceId, HostPin, RequestHash, RequestId},
        keys::{Challenge, HostKey, SealedMaster},
        store::Device,
        StoreError,
    },
};

/// Above this, the oldest ancestors of the requester are left out.
const MAX_REQUEST_BYTES: usize = 200 * 1024;
/// A text up to this is sent whole.
const WHOLE_TEXT: usize = 16 * 1024;
const TEXT_START: usize = 12 * 1024;
const TEXT_END: usize = 4 * 1024;
/// The limits for names and paths that the schema does not state.
const MAX_NAME_BYTES: usize = 256;
const MAX_PATH_BYTES: usize = 4096;

/// What the phone has to open with a fingerprint, and so what the host gets (4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The master key.
    Release,
    /// A yes.
    Decision,
    /// The master key, and a backup password that the user chose on the phone.
    NewPassword,
}

impl Kind {
    pub fn of(action: &Action) -> Self {
        match action {
            Action::Sudo(_)
            | Action::Delete(_)
            | Action::CreateCollection(_)
            | Action::RenameCollection(_) => Self::Decision,
            Action::Read(_)
            | Action::Write(_)
            | Action::ChangeMetadata(_)
            | Action::PairDevice(_)
            | Action::RotateMaster(_)
            | Action::RekeyHost(_)
            | Action::ConfirmPairing(_) => Self::Release,
            Action::SetBackupPassword(_) => Self::NewPassword,
        }
    }
}

/// Whether an approval has something stored, which the phones hear of when it is done (6.8). The commands
/// of root that change devices or keys answer the phone at once, and say on the computer how it went.
pub fn is_stored(action: &Action) -> bool {
    match action {
        Action::Write(_)
        | Action::ChangeMetadata(_)
        | Action::Delete(_)
        | Action::CreateCollection(_)
        | Action::RenameCollection(_)
        | Action::SetBackupPassword(_) => true,
        Action::Sudo(_)
        | Action::Read(_)
        | Action::PairDevice(_)
        | Action::RotateMaster(_)
        | Action::RekeyHost(_)
        | Action::ConfirmPairing(_) => false,
    }
}

#[derive(Debug, thiserror::Error)]
pub enum MessageError {
    /// Something in it is over a limit, or empty. Nothing is left out silently (6.1).
    #[error("the request cannot be sent: {0}")]
    Unsendable(#[from] LoadError),
    #[error("the request cannot be sent: {0} is too long")]
    TooLong(&'static str),
    #[error("the request cannot be sent: it is too large")]
    TooLarge,
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Exact bytes, shortened only if they are longer than 16 KiB, and then saying so.
pub fn text(bytes: &[u8]) -> Text {
    if bytes.len() <= WHOLE_TEXT {
        return Text {
            start: bytes.to_vec(),
            ..Text::default()
        };
    }
    Text {
        start: bytes[..TEXT_START].to_vec(),
        end: bytes[bytes.len() - TEXT_END..].to_vec(),
        omitted_bytes: u32::try_from(bytes.len() - TEXT_START - TEXT_END).unwrap_or(u32::MAX),
    }
}

/// `request_bytes`: serialised here and never again.
pub struct RequestBytes(Vec<u8>);

/// What stays the same in every version of a request.
pub struct Lasting {
    pub id: RequestId,
    /// When it was first asked, by the clock on the wall.
    pub created_at: Duration,
    pub lifetime: Duration,
}

impl Lasting {
    /// For a request that is made now and never again.
    pub fn once(lifetime: Duration) -> Result<Self, StoreError> {
        Ok(Self {
            id: RequestId::generate()?,
            created_at: unix_time(),
            lifetime,
        })
    }
}

impl RequestBytes {
    pub fn new(
        requester: Requester,
        action: Action,
        lasting: &Lasting,
        answer_key: &AnswerKey,
    ) -> Result<Self, MessageError> {
        check_names(&requester, &action)?;
        let mut request = ApprovalRequest {
            request_id: lasting.id.as_bytes().to_vec(),
            created_at_unix_ms: milliseconds(lasting.created_at),
            lifetime_ms: u32::try_from(lasting.lifetime.as_millis())
                .map_err(|_| MessageError::TooLarge)?,
            requester: Some(requester),
            answer_key: answer_key.public().to_vec(),
            action: Some(action),
        };
        while request.encoded_len() > MAX_REQUEST_BYTES {
            drop_oldest_ancestor(&mut request)?;
        }
        let bytes = request.encode_to_vec();
        // The phone refuses what this refuses, by the same rules.
        load::<ApprovalRequest>(&bytes)?;
        Ok(Self(bytes))
    }

    pub fn hash_for(&self, host: &HostPin, device: &DeviceId) -> RequestHash {
        request_hash(host, device, &self.0)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Alone and with no dictionary, so that its length tells nothing of other requests (6.11).
    pub fn compressed(&self) -> Vec<u8> {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(&self.0)
            .and_then(|()| encoder.finish())
            .expect("a Vec takes everything")
    }

    #[cfg(test)]
    pub fn from_test_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    #[cfg(test)]
    pub fn into_test_bytes(self) -> Vec<u8> {
        self.0
    }
}

fn milliseconds(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

pub fn request_hash(host: &HostPin, device: &DeviceId, request_bytes: &[u8]) -> RequestHash {
    let parts = [
        label::REQUEST.as_bytes(),
        host.as_bytes(),
        device.as_bytes(),
        request_bytes,
    ];
    RequestHash::from_bytes(crypto::hash(&parts.concat()))
}

fn check_names(requester: &Requester, action: &Action) -> Result<(), MessageError> {
    if requester.username.len() > MAX_NAME_BYTES {
        return Err(MessageError::TooLong("the user's name"));
    }
    let writers = match action {
        Action::Sudo(sudo) => &sudo.input_writers[..],
        _ => &[],
    };
    let processes = requester.chain.iter().chain(writers);
    let spoofs = processes.filter_map(|process| process.spoof.as_ref());
    let mut paths = spoofs.filter_map(|spoof| spoof.real_executable.as_ref());
    if paths.any(|path| path.len() > MAX_PATH_BYTES) {
        return Err(MessageError::TooLong("the path of a program"));
    }
    Ok(())
}

/// Never the caller itself, nor anything of the action.
fn drop_oldest_ancestor(request: &mut ApprovalRequest) -> Result<(), MessageError> {
    let requester = request.requester.as_mut();
    let requester = requester.filter(|requester| requester.chain.len() > 1);
    let requester = requester.ok_or(MessageError::TooLarge)?;
    requester.chain.pop();
    requester.set_chain_end(ChainEnd::DepthLimit);
    Ok(())
}

/// What one phone has to open for this request.
pub enum Opens {
    SealedMaster(SealedMaster),
    Challenge(Challenge),
}

/// The part of a request that is one phone's own.
pub struct Copy {
    pub hash: RequestHash,
    pub opens: Opens,
    signature: SignatureBytes,
}

/// Everything that is made for a request.
pub struct Prepared {
    pub kind: Kind,
    pub answer_key: AnswerKey,
    pub copies: BTreeMap<DeviceId, Copy>,
    /// The backup password alone is no approval: a phone that is added takes a code too, and a new
    /// password comes from a phone.
    pub is_for_phones: bool,
    /// As [`is_stored`] says.
    pub is_stored: bool,
    pub request: RequestBytes,
    compressed: Vec<u8>,
}

impl Prepared {
    pub fn new(
        requester: Requester,
        action: Action,
        lasting: &Lasting,
        host_key: &HostKey,
        devices: &[(DeviceId, Device)],
    ) -> Result<Self, MessageError> {
        let kind = Kind::of(&action);
        let is_for_phones = matches!(action, Action::PairDevice(_) | Action::SetBackupPassword(_));
        let is_stored = is_stored(&action);
        let answer_key = AnswerKey::generate()?;
        let request = RequestBytes::new(requester, action, lasting, &answer_key)?;
        let copies = devices.iter().filter_map(|(id, device)| match device {
            Device::Phone {
                phone,
                sealed_master,
            } => {
                let hash = request.hash_for(host_key.pin(), id);
                let opens = match kind {
                    Kind::Release | Kind::NewPassword => {
                        Ok(Opens::SealedMaster(sealed_master.clone()))
                    }
                    Kind::Decision => {
                        Challenge::new(&phone.fingerprint_key, &hash).map(Opens::Challenge)
                    }
                };
                Some(opens.and_then(|opens| Ok((*id, Copy::new(hash, opens, host_key)?))))
            }
            // It is no phone, so there is nothing to send to it.
            Device::Emergency { .. } => None,
        });
        Ok(Self {
            kind,
            answer_key,
            copies: copies.collect::<Result<_, StoreError>>()?,
            is_for_phones,
            is_stored,
            compressed: request.compressed(),
            request,
        })
    }

    /// The same every time, but for the time that is left.
    pub fn pending_for(&self, device: &DeviceId, remaining: Duration) -> Option<Payload> {
        payload(Body::Pending(self.pending(device, remaining)?))
    }

    pub fn pending(&self, device: &DeviceId, remaining: Duration) -> Option<Pending> {
        let copy = self.copies.get(device)?;
        let opens = match &copy.opens {
            Opens::SealedMaster(sealed) => WireOpens::SealedMaster(sealed.as_bytes().to_vec()),
            Opens::Challenge(challenge) => WireOpens::Challenge(challenge.sealed.clone()),
        };
        Some(Pending {
            compressed_request: self.compressed.clone(),
            remaining_ms: u32::try_from(remaining.as_millis()).unwrap_or(u32::MAX),
            opens: Some(opens),
            // One request never alerts twice (9.3).
            remind: false,
            host_signature: copy.signature.to_vec(),
        })
    }
}

impl Copy {
    fn new(hash: RequestHash, opens: Opens, host_key: &HostKey) -> Result<Self, StoreError> {
        let sealed = match &opens {
            Opens::SealedMaster(sealed) => sealed.as_bytes(),
            Opens::Challenge(challenge) => &challenge.sealed,
        };
        Ok(Self {
            signature: host_key.sign_request(&hash, sealed)?,
            hash,
            opens,
        })
    }
}

/// `None` if it is too large, which no request can be that was made here.
pub fn payload(body: Body) -> Option<Payload> {
    let message = HostMessage { body: Some(body) };
    message.encode_to_vec().try_into().ok()
}
