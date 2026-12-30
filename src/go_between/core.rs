//! Asking the core for a program. **If the core is restarted, this asks again** with what it was given to
//! keep, and the program notices nothing (6.6).

use std::{
    io,
    os::fd::{AsFd, OwnedFd},
    path::PathBuf,
    time::Duration,
};

use rustix::net::SendFlags;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Interest},
    net::UnixStream,
    time::{sleep, timeout_at, Instant},
};
use zeroize::Zeroizing;

use crate::{
    local_socket::{line, say, send},
    program_socket::{
        Answer, Question, Refusal, Token, Use, Wanted, MOST_ANSWER_BYTES, MOST_QUESTION_BYTES,
        MOST_SECRET_BYTES,
    },
    root_core::processes::disguises,
};

const PAUSE: Duration = Duration::from_millis(200);

/// How long it waits for the core and for programs, not for the phone.
#[derive(Clone, Copy, Debug)]
pub struct Patience {
    /// For what needs no approval. Programs wait 25 s for an answer.
    pub look: Duration,
    /// For its first word on a request, and for it to be back once it has ended.
    pub back: Duration,
    /// For a program to start a prompt. Then the prompt is taken away.
    pub prompt: Duration,
    /// For the approval of a change, from the program's call. Programs wait 25 s for an answer.
    /// **Whoever was told that it failed must not find it done later**, so this is shorter.
    pub change: Duration,
}

impl Default for Patience {
    fn default() -> Self {
        Self {
            look: Duration::from_secs(20),
            back: Duration::from_secs(60),
            prompt: Duration::from_secs(60),
            change: Duration::from_secs(24),
        }
    }
}

/// Why there is no answer. **None of these says that something is not there**, but for
/// [`Refusal::NotFound`].
#[derive(Clone, Debug)]
pub enum NoAnswer {
    Refused(Refusal),
    /// Nothing listens, so it is stopped and not only being restarted.
    NotRunning,
    NotAnswering,
}

impl Work {
    /// Before anybody is asked for it.
    pub fn require_fits(&self) -> Result<(), NoAnswer> {
        let fits = self.value.len() <= MOST_SECRET_BYTES;
        fits.then_some(()).ok_or_else(too_large)
    }
}

impl From<Refusal> for NoAnswer {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

fn too_large() -> NoAnswer {
    Refusal::Failed("this is too large".to_owned()).into()
}

/// The program that a question is for.
#[derive(Clone, Copy)]
pub struct Program<'a> {
    pub number: u32,
    pub pidfd: &'a OwnedFd,
}

/// A connection to the core. Dropping it ends what was asked on it.
pub struct Connection(BufReader<UnixStream>);

/// A use of an approval, with the value for a write.
pub struct Work {
    pub used: Use,
    pub value: Zeroizing<Vec<u8>>,
}

/// What came of a request.
pub enum Outcome {
    /// For [`Core::use_grant`].
    Granted(Connection),
    Secrets(Vec<Zeroizing<Vec<u8>>>),
    /// Any other last answer.
    Done(Answer),
}

pub struct Core {
    pub socket: PathBuf,
    pub patience: Patience,
}

impl Core {
    async fn connect(&self, line: &[u8], pidfd: Option<&OwnedFd>) -> io::Result<Connection> {
        let mut stream = UnixStream::connect(&self.socket).await?;
        let descriptors: Vec<_> = pidfd.iter().map(|pidfd| pidfd.as_fd()).collect();
        // The descriptor goes with the first byte.
        let sent = loop {
            stream.writable().await?;
            let send = || send(&stream, line, &descriptors, SendFlags::DONTWAIT);
            match stream.try_io(Interest::WRITABLE, send) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                sent => break sent?,
            }
        };
        stream.write_all(&line[sent..]).await?;
        Ok(Connection(BufReader::new(stream)))
    }

    /// Asks what needs no approval.
    pub async fn look(&self, question: &Question) -> Result<Answer, NoAnswer> {
        let line = question_line(question)?;
        let deadline = Instant::now() + self.patience.look;
        loop {
            let asked = timeout_at(deadline, self.connect(&line, None)).await;
            let mut connection = match asked {
                Err(_) => return Err(NoAnswer::NotAnswering),
                Ok(Err(error)) if is_gone(&error) => continue,
                Ok(Err(_)) => return Err(NoAnswer::NotRunning),
                Ok(Ok(connection)) => connection,
            };
            match timeout_at(deadline, connection.next()).await {
                Err(_) => return Err(NoAnswer::NotAnswering),
                Ok(Some(Answer::No(refusal))) => return Err(refusal.into()),
                Ok(Some(answer)) => return Ok(answer),
                // It ended just now.
                Ok(None) => sleep(PAUSE).await,
            }
        }
    }

    /// Asks the phones, however long that takes, and does `work` with the approval. Without any, the
    /// approval is for later. **Dropping this cancels the request**, also if there is no core just then.
    pub async fn ask(
        &self,
        program: Program<'_>,
        wanted: &Wanted,
        work: Option<&Work>,
    ) -> Result<Outcome, NoAnswer> {
        let mut asking = Asking {
            core: self,
            token: None,
            connection: None,
        };
        let mut deadline = Instant::now() + self.patience.back;
        loop {
            let question = Question::Ask {
                wanted: wanted.clone(),
                disguises: disguises(program.number),
                token: asking.token.clone(),
            };
            let line = question_line(&question)?;
            match timeout_at(deadline, self.connect(&line, Some(program.pidfd))).await {
                Err(_) => return Err(NoAnswer::NotAnswering),
                Ok(Ok(connection)) => asking.connection = Some(connection),
                Ok(Err(error)) if asking.token.is_none() && !is_gone(&error) => {
                    return Err(NoAnswer::NotRunning);
                }
                Ok(Err(_)) => {
                    sleep(PAUSE).await;
                    continue;
                }
            }
            match asking.converse(deadline, work).await? {
                Some(outcome) => {
                    asking.token = None;
                    return Ok(outcome);
                }
                None => {
                    asking.connection = None;
                    if asking.token.is_some() {
                        deadline = Instant::now() + self.patience.back;
                    }
                    sleep(PAUSE).await;
                }
            }
        }
    }

    /// `None` if the approval is gone, and nothing was done.
    pub async fn use_grant(
        &self,
        mut connection: Connection,
        work: &Work,
    ) -> Option<Result<Outcome, NoAnswer>> {
        if connection.has_ended() || connection.say(work).await.is_err() {
            return None;
        }
        match (connection.finish().await, &work.used) {
            (Some(done), _) => Some(done),
            (None, Use::Read(_)) => None,
            (None, Use::Write { .. } | Use::CarryOut) => Some(Err(Refusal::Failed(
                "Alohomora was restarted meanwhile, and may or may not have done this".to_owned(),
            )
            .into())),
        }
    }
}

/// The core would close the connection if it was longer.
fn question_line(question: &Question) -> Result<Zeroizing<Vec<u8>>, NoAnswer> {
    let line = line(question).map_err(|_| too_large())?;
    (line.len() <= MOST_QUESTION_BYTES)
        .then_some(line)
        .ok_or_else(too_large)
}

/// The core ended with the question in its socket.
fn is_gone(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
    )
}

impl Connection {
    /// `None` if the core has ended, or says what this does not understand.
    async fn next(&mut self) -> Option<Answer> {
        let mut line = Zeroizing::new(Vec::new());
        let mut limited = (&mut self.0).take(MOST_ANSWER_BYTES as u64);
        limited.read_until(b'\n', &mut line).await.ok()?;
        line.ends_with(b"\n")
            .then(|| serde_json::from_slice(&line).ok())?
    }

    async fn say(&mut self, work: &Work) -> io::Result<()> {
        say(&mut self.0, &work.used).await?;
        self.0.write_all(&work.value).await?;
        self.0.flush().await
    }

    /// `None` if the core has ended before it was done.
    async fn finish(&mut self) -> Option<Result<Outcome, NoAnswer>> {
        Some(match self.next().await? {
            Answer::No(refusal) => Err(refusal.into()),
            Answer::Secrets(lengths) => {
                if lengths.iter().sum::<usize>() > MOST_SECRET_BYTES {
                    return None;
                }
                let mut secrets = Vec::with_capacity(lengths.len());
                for length in lengths {
                    let mut secret = Zeroizing::new(vec![0; length]);
                    self.0.read_exact(&mut secret).await.ok()?;
                    secrets.push(secret);
                }
                Ok(Outcome::Secrets(secrets))
            }
            answer => Ok(Outcome::Done(answer)),
        })
    }

    /// Whatever it said before that does not matter any more.
    fn has_ended(&self) -> bool {
        let mut rest = [0; 1024];
        loop {
            match self.0.get_ref().try_read(&mut rest) {
                Ok(1..) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return false,
                Ok(0) | Err(_) => return true,
            }
        }
    }
}

/// A request that waits.
struct Asking<'a> {
    core: &'a Core,
    token: Option<Token>,
    connection: Option<Connection>,
}

impl Asking<'_> {
    /// `None` if the core has ended. `deadline` is for its first word.
    async fn converse(
        &mut self,
        deadline: Instant,
        work: Option<&Work>,
    ) -> Result<Option<Outcome>, NoAnswer> {
        let Some(connection) = &mut self.connection else {
            return Ok(None);
        };
        let first = timeout_at(deadline, connection.next()).await;
        let mut answer = first.map_err(|_| NoAnswer::NotAnswering)?;
        loop {
            match answer {
                None => return Ok(None),
                Some(Answer::Keep(token)) => self.token = Some(token),
                Some(Answer::Approved) => break,
                Some(Answer::No(refusal)) => {
                    self.token = None;
                    return Err(refusal.into());
                }
                Some(answer) => return Ok(Some(Outcome::Done(answer))),
            }
            answer = connection.next().await;
        }
        let Some(work) = work else {
            return Ok(self.connection.take().map(Outcome::Granted));
        };
        if connection.say(work).await.is_err() {
            return Ok(None);
        }
        let done = connection.finish().await;
        if matches!(done, Some(Err(_))) {
            self.token = None;
        }
        done.transpose()
    }
}

/// A core that runs notices that the connection ends. The next one has to be told, so that it takes the
/// notification from the phone. What is said waits in the socket.
impl Drop for Asking<'_> {
    fn drop(&mut self) {
        let Some(token) = self.token.take() else {
            return;
        };
        if self.connection.as_ref().is_some_and(|one| !one.has_ended()) {
            return;
        }
        let socket = self.core.socket.clone();
        tokio::spawn(async move {
            // If nothing listens, the phone's own timer has to do.
            if let Ok(mut stream) = UnixStream::connect(socket).await {
                let _ = say(&mut stream, &Question::Withdraw(token)).await;
            }
        });
    }
}
