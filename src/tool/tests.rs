//! A user at a terminal, for tests of the whole command.

use std::{
    io,
    os::fd::OwnedFd,
    path::Path,
    time::{Duration, Instant},
};

use argh::FromArgs;
use rustix::{
    fs::{fcntl_setfl, Mode, OFlags},
    pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags},
    termios::{tcsetwinsize, Winsize},
};
use tokio::{io::unix::AsyncFd, task::JoinHandle, time::timeout};

use super::*;

/// One run of the command in a terminal of its own.
pub struct User {
    keyboard: AsyncFd<OwnedFd>,
    /// Everything that was shown, and how much of it the test has looked at.
    shown: String,
    seen: usize,
    command: JoinHandle<Result<String, ToolError>>,
}

/// Sends the words to the command as `sudo alohomora …` does.
pub fn args(words: &[&str]) -> Args {
    Args::from_args(&["alohomora"], words).unwrap_or_else(|exit| panic!("{}", exit.output))
}

impl User {
    pub fn runs(words: &[&str], socket: &Path) -> Self {
        let keyboard = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&keyboard).unwrap();
        unlockpt(&keyboard).unwrap();
        let name = ptsname(&keyboard, Vec::new()).unwrap();
        let flags = OFlags::RDWR | OFlags::NOCTTY;
        let screen = rustix::fs::open(name, flags, Mode::empty()).unwrap();
        let size = Winsize {
            ws_row: 60,
            ws_col: 100,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        tcsetwinsize(&screen, size).unwrap();
        fcntl_setfl(&keyboard, OFlags::RDWR | OFlags::NONBLOCK).unwrap();
        let (args, socket) = (args(words), socket.to_owned());
        let command =
            tokio::spawn(
                async move { run(args, &socket, || Terminal::new(&screen, &screen)).await },
            );
        Self {
            keyboard: AsyncFd::new(keyboard).unwrap(),
            shown: String::new(),
            seen: 0,
            command,
        }
    }

    async fn read(&mut self) -> io::Result<usize> {
        let mut bytes = [0; 4096];
        loop {
            let mut ready = self.keyboard.readable().await?;
            let read =
                ready.try_io(|keyboard| Ok(rustix::io::read(keyboard.get_ref(), &mut bytes)?));
            if let Ok(read) = read {
                let length = read?;
                self.shown
                    .push_str(&String::from_utf8_lossy(&bytes[..length]));
                return Ok(length);
            }
        }
    }

    /// Waits until this is on the screen, after what was waited for before. Returns what came until
    /// then.
    pub async fn sees(&mut self, text: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(at) = self.shown[self.seen..].find(text) {
                let end = self.seen + at + text.len();
                let part = self.shown[self.seen..end].to_owned();
                self.seen = end;
                return part;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let read = timeout(left, self.read()).await;
            // The other end of a terminal that is closed gives an error.
            if !matches!(read, Ok(Ok(_))) {
                panic!("no {text:?} after:\n{}", self.shown);
            }
        }
    }

    pub async fn types(&mut self, text: &str) {
        let line = format!("{text}\n");
        rustix::io::write(self.keyboard.get_ref(), line.as_bytes()).unwrap();
    }

    /// The new passphrase, once it is on the screen. It is typed back too.
    pub async fn makes_passphrase(&mut self) -> String {
        self.sees("Press Enter to see it.").await;
        self.types("").await;
        self.sees("Your emergency passphrase:").await;
        let shown = self.sees("Write it down").await;
        let passphrase = shown.trim_end_matches("Write it down").trim().to_owned();
        self.types("").await;
        self.sees("(it stays hidden):").await;
        self.types(&passphrase).await;
        passphrase
    }

    /// The link under the QR code.
    pub async fn scans(&mut self) -> String {
        self.sees("https://").await;
        let link = self.sees("\r\n").await;
        self.sees("Waiting for the phone").await;
        format!("https://{}", link.trim_end())
    }

    /// Everything that was shown, and how it ended.
    pub async fn ends(mut self) -> (String, Result<String, ToolError>) {
        let command = &mut self.command;
        let end = timeout(Duration::from_secs(60), command).await;
        let end = end.expect("it goes on").unwrap();
        while let Ok(Ok(1..)) = timeout(Duration::from_millis(200), self.read()).await {}
        (self.shown, end)
    }

    /// As Ctrl+C does.
    pub fn stops(self) {
        self.command.abort();
    }
}

#[tokio::test]
async fn it_says_what_to_do_without_a_core_or_a_terminal() {
    let nowhere = Path::new("/nonexistent/socket");
    let end = run(args(&["devices"]), nowhere, || {
        Err(io::ErrorKind::Other.into())
    })
    .await;
    assert!(end.unwrap_err().to_string().contains("systemctl status"));
    let file = std::fs::File::open("/dev/null").unwrap();
    assert!(Terminal::new(&file, &file).is_err());
}

#[test]
fn a_phone_is_found_by_name_or_id_if_there_is_just_one() {
    let phone = |id: u8, name: &str| PhoneInfo {
        id: DeviceId::from_bytes([id; 32]),
        name: name.to_owned(),
        model: "Model".to_owned(),
        attestation: Attestation::Failed { warnings: vec![] },
    };
    let phones = [phone(0x11, "One"), phone(0x12, "Two"), phone(0x13, "Two")];
    let id = |wanted: &str| find(&phones, wanted).ok().map(|id| id.as_bytes()[0]);
    assert_eq!(
        (id("One"), id("1212"), id("13")),
        (Some(0x11), Some(0x12), Some(0x13))
    );
    assert_eq!(
        (id("Two"), id("1"), id(""), id("Three")),
        (None, None, None, None)
    );
    // One whose file is damaged is not in the list.
    assert_eq!(id(&"77".repeat(32)), Some(0x77));
}
