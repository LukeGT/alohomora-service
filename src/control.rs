//! What the root core and the `alohomora` command say to each other, over a Unix socket that only root
//! can reach (7.5).
//!
//! Every frame is a 4-byte big-endian length and JSON. Both come from the same build, so there are no
//! versions. The command asks one thing after the other, and gets one [`Reply`] for each, except
//! where [`Ask`] says otherwise.

use std::{fmt, io};

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::root_core::{
    ids::DeviceId,
    requests::{RequestNumber, Status},
    store::Attestation,
};

/// The socket's name in the core's runtime directory.
pub const SOCKET_NAME: &str = "core.sock";
/// Thirty requests of 256 KiB, in base64.
const MAX_FRAME_BYTES: u32 = 16 * 1024 * 1024;

/// A passphrase on its way. It is wiped when dropped, and never printed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Typed(pub Zeroizing<String>);

impl fmt::Debug for Typed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Typed(…)")
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Ask {
    /// [`Reply::Devices`]
    Devices,
    /// Creates the emergency passphrase, and with it the master key. [`Reply::Done`]
    SetUp { passphrase: Typed },
    /// [`Reply::Link`], and then whatever happens, until [`Reply::Paired`] or [`Reply::Failed`].
    /// Meanwhile only [`Ask::ApprovePairing`] and [`Ask::Stop`] may follow.
    Pair {
        host_name: String,
        replaces: Option<DeviceId>,
    },
    /// The code of the new phone, with the emergency passphrase. It has no reply of its own.
    ApprovePairing { code: String, passphrase: Typed },
    /// [`Reply::Done`]
    Revoke { device: DeviceId },
    /// [`Reply::Done`] or [`Reply::WrongPassphrase`]
    ReplacePassphrase { present: Typed, new: Typed },
    /// [`Reply::Requests`]
    Requests,
    /// [`Reply::Settled`] or [`Reply::WrongPassphrase`]. The number is one of [`Reply::Requests`] on
    /// this same connection.
    Approve {
        request: RequestNumber,
        passphrase: Typed,
    },
    /// Ends what is in progress. First comes the reply that is still missing, which says what became
    /// of it, and then [`Reply::Stopped`].
    Stop,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    Devices(Devices),
    /// `note` is something that is left to do or to know.
    Done {
        note: Option<String>,
    },
    WrongPassphrase,
    /// For the user, as a whole sentence.
    Failed(String),

    /// For the QR code. **It holds the secret of the pairing.**
    Link(String),
    /// A phone connected with the QR code. `asked` are the phones that can approve it. If there is
    /// none, it takes the passphrase.
    Found {
        name: String,
        model: String,
        attestation: Attestation,
        asked: Vec<String>,
    },
    /// What became of the request on the phones that were asked.
    Asked(Status),
    /// By the device of this name. The new phone has to try its key next.
    Approved {
        by: String,
    },
    Paired {
        id: DeviceId,
        note: Option<String>,
    },

    Requests(Vec<Waiting>),
    Settled(Settled),
    /// Nothing more follows.
    Stopped,
}

/// What to do about a store in which something cannot be read that nothing here can make again.
pub const REPAIR: &str =
    "Try again, in case the disk had trouble. If that does not help, restore the \
                          store from a backup.";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassphraseState {
    Set,
    /// There never was one.
    NotSetUp,
    Unreadable,
}

impl PassphraseState {
    /// For the user: why it cannot be used, and the way out.
    pub fn problem(self) -> Option<String> {
        match self {
            Self::Set => None,
            Self::NotSetUp => {
                Some("Alohomora is not set up yet. Run: sudo alohomora setup".to_owned())
            }
            Self::Unreadable => Some(format!(
                "Your emergency passphrase is set up, but it cannot be read. {REPAIR}"
            )),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Devices {
    pub passphrase: PassphraseState,
    pub phones: Vec<PhoneInfo>,
    /// What is wrong with the store.
    pub problems: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhoneInfo {
    pub id: DeviceId,
    pub name: String,
    pub model: String,
    pub attestation: Attestation,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Waiting {
    pub number: RequestNumber,
    /// The serialised `ApprovalRequest`, exactly as the phones get it.
    #[serde(with = "base64_text")]
    pub request: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Settled {
    Approved,
    /// Who asked is gone.
    Cancelled,
    /// Something changed after it was shown.
    Refused,
    /// It ended before the passphrase was there.
    NotWaiting,
}

mod base64_text {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        STANDARD.decode(text).map_err(D::Error::custom)
    }
}

/// `None` once the other side has closed the connection. Dropping this can lose part of a frame.
pub async fn read<M: DeserializeOwned>(
    reader: &mut (impl AsyncRead + Unpin),
) -> io::Result<Option<M>> {
    let mut length = [0; 4];
    match reader.read_exact(&mut length).await {
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        read => read?,
    };
    let length = u32::from_be_bytes(length);
    if length > MAX_FRAME_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut frame = Zeroizing::new(vec![0; length as usize]);
    reader.read_exact(&mut frame).await?;
    // The cause is dropped, because serde quotes what it could not read.
    serde_json::from_slice(&frame)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "a malformed message"))
}

pub async fn write(
    writer: &mut (impl AsyncWrite + Unpin),
    message: &impl Serialize,
) -> io::Result<()> {
    let frame = Zeroizing::new(serde_json::to_vec(message)?);
    let length = u32::try_from(frame.len()).map_err(io::Error::other)?;
    writer.write_all(&length.to_be_bytes()).await?;
    writer.write_all(&frame).await
}
