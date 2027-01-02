//! What the root core and the `alohomora` command say to each other, over a Unix socket that only root
//! can reach (7.5).
//!
//! Every frame is a 4-byte big-endian length and JSON. Both come from the same build, so there are no
//! versions. The command asks one thing after the other, and gets one [`Reply`] for each, or for a backup
//! as many as it has parts. None of them takes longer than some seconds.

use std::{fmt, io};

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::root_core::{
    ids::DeviceId,
    requests::RequestNumber,
    store::Attestation,
    tasks::{CodeAnswer, Step, Task},
};

/// The socket's name in the core's runtime directory.
pub const SOCKET_NAME: &str = "core.sock";
/// Thirty requests of 256 KiB, in base64.
const MAX_FRAME_BYTES: u32 = 16 * 1024 * 1024;

/// A backup password or a recovery code on its way. It is wiped when dropped, and never printed.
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
    /// Starts pairing the first phone. [`Reply::Link`]
    SetUp { host_name: String },
    /// Starts pairing another one, which a phone approves, or the backup password. [`Reply::Link`]
    Pair {
        host_name: String,
        replaces: Option<DeviceId>,
        by_password: bool,
    },
    /// What the new phone shows, and the backup password once it is asked for. [`Reply::Code`]
    Code {
        digits: String,
        password: Option<Typed>,
    },
    /// [`Reply::Status`]
    Status,
    /// Asks the phones for a new backup password. [`Reply::Done`]
    NewPassword,
    /// [`Reply::Done`]
    Revoke { device: DeviceId },
    /// [`Reply::Requests`]
    Requests,
    /// In which sudo this command runs, if a phone approved that one. [`Reply::Approved`]
    Approved,
    /// Which relay it uses. [`Reply::Relay`]
    Relay,
    /// Makes a backup (10). Any number of [`Reply::BackupPart`], and then [`Reply::BackupEnd`].
    Backup,
    /// [`Reply::Settled`] or [`Reply::WrongPassword`]. The number is one of [`Reply::Requests`] on
    /// this same connection.
    Approve {
        request: RequestNumber,
        password: Typed,
    },
}

/// How much of a backup is in one message.
pub const BACKUP_PART_BYTES: usize = 8 * 1024 * 1024;

/// Each of them can also be answered with [`Reply::Failed`].
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    Devices(Devices),
    Done,
    WrongPassword,
    /// For the user, as whole sentences.
    Failed(String),
    /// For the QR code. **It holds the secret of the pairing.**
    Link(String),
    Code(CodeAnswer),
    /// Of what was started last. `None` if that was before the core started.
    Status(Option<Standing>),
    Requests(Vec<Waiting>),
    /// The process of the nearest one.
    Approved(Option<u32>),
    Relay(String),
    Settled(Settled),
    /// The next bytes of the file.
    BackupPart(#[serde(with = "base64_text")] Vec<u8>),
    /// That was all of it.
    BackupEnd {
        /// The recovery code. **Nobody can ask for it again.**
        code: Typed,
        /// What cannot be read, and so is not in it.
        left_out: Vec<String>,
    },
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Standing {
    pub task: Task,
    pub step: Step,
    /// Until it fails by itself.
    pub minutes_left: Option<u64>,
}

/// What to do about the backup password if it cannot be read.
pub const REPAIR: &str =
    "Let a phone choose a new one: sudo alohomora backup-password. If you have \
                          no phone, try again, in case the disk had trouble, or restore the store \
                          from a backup.";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordState {
    Set,
    /// There never was one, nor a phone.
    NotSetUp,
    Unreadable,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Devices {
    pub password: PasswordState,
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
    /// What was approved could not be done.
    Failed,
    /// It ended before the password was there.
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
