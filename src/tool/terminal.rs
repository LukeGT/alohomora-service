//! Where the command is run: what it may assume, and how the backup password gets in.

use std::{
    fs::File,
    io::{self, IsTerminal, Write},
    os::fd::{AsFd, OwnedFd},
    path::PathBuf,
};

use rustix::{
    event::{poll, PollFd, PollFlags, Timespec},
    termios::{tcgetattr, tcgetwinsize, tcsetattr, LocalModes, OptionalActions, Termios},
};
use tokio::io::{unix::AsyncFd, AsyncReadExt, Interest};
use zeroize::Zeroizing;

use super::ToolError;

/// More than a terminal gives in one line, and than a password has.
const MAX_LINE: usize = 4096;

/// What the command knows of its surroundings.
pub struct Console {
    input: OwnedFd,
    /// For questions, and for what has to be read before the answer. It is not what the command prints.
    output: File,
    /// The columns, if what the command prints goes to a terminal.
    pub width: Option<usize>,
    /// Who ran sudo, if sudo ran this.
    pub caller: Option<String>,
    pub sudo: PathBuf,
}

impl Console {
    pub fn new(
        input: &impl AsFd,
        output: &impl AsFd,
        printed: &impl AsFd,
        caller: Option<String>,
        sudo: PathBuf,
    ) -> io::Result<Self> {
        let printed = printed.as_fd();
        let width = if printed.is_terminal() {
            Some(tcgetwinsize(printed)?.ws_col.into())
        } else {
            None
        };
        Ok(Self {
            input: input.as_fd().try_clone_to_owned()?,
            output: output.as_fd().try_clone_to_owned()?.into(),
            width,
            caller,
            sudo,
        })
    }

    /// Whether somebody is there to type it once more.
    pub fn can_ask_again(&self) -> bool {
        self.input.as_fd().is_terminal()
    }

    pub fn say(&self, text: &str) -> io::Result<()> {
        writeln!(&self.output, "{text}")
    }

    /// Asks for the backup password.
    pub async fn password(&self, question: &str) -> Result<Zeroizing<String>, ToolError> {
        let typed = self.hidden(question).await?;
        let typed = typed.filter(|typed| !typed.trim().is_empty());
        typed.ok_or_else(|| super::failed("No backup password was given. Nothing was done."))
    }

    /// Asks a question whose answer is not shown while it is typed. Without a terminal, the answer is the
    /// next line of the input. `None` if there is none.
    pub async fn hidden(&self, question: &str) -> Result<Option<Zeroizing<String>>, ToolError> {
        self.ask(question, true).await
    }

    /// Asks a question that only `y` or `yes` agrees to. Without an answer, nothing may be done.
    pub async fn agrees(&self, question: &str) -> Result<bool, ToolError> {
        if !self.input.as_fd().is_terminal() {
            // Whoever wrote the input ahead has to see what it answered.
            self.say(question)?;
        }
        let answer = self.ask(question, false).await?;
        let answer = answer.ok_or_else(|| {
            super::failed("There was no answer to the last question. Nothing was done.")
        })?;
        let answer = answer.trim();
        Ok(["y", "yes"]
            .iter()
            .any(|yes| answer.eq_ignore_ascii_case(yes)))
    }

    async fn ask(
        &self,
        question: &str,
        is_secret: bool,
    ) -> Result<Option<Zeroizing<String>>, ToolError> {
        let line = if self.input.as_fd().is_terminal() {
            // Before the question, so that nothing typed in between is shown, or lost.
            let hidden = is_secret.then(|| Hidden::new(&self.input)).transpose()?;
            write!(&self.output, "{question} ")?;
            (&self.output).flush()?;
            let line = tokio::select! {
                line = typed_line(&self.input) => line.map_err(ToolError::Io),
                _ = tokio::signal::ctrl_c() => Err(ToolError::Interrupted),
            };
            if hidden.is_some() {
                drop(hidden);
                self.say("")?;
            }
            line?
        } else {
            first_line(self.input.try_clone()?).await?
        };
        let Some(line) = line else {
            return Ok(None);
        };
        let text = std::str::from_utf8(&line).map_err(io::Error::other)?;
        let text = text.trim_end_matches(['\r', '\n']);
        Ok(Some(Zeroizing::new(text.to_owned())))
    }
}

/// `None` at the end of the input. It can be dropped while it waits.
async fn typed_line(terminal: &OwnedFd) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    // The terminal belongs to other programs too, so it is not made non-blocking.
    let input = AsyncFd::with_interest(terminal.as_fd(), Interest::READABLE)?;
    // It is readable once there is a whole line, and then gives just that. Another line may be there
    // already, of which nobody is told again.
    while !is_readable(terminal)? {
        input.readable().await?.clear_ready();
    }
    let mut line = Zeroizing::new(vec![0; MAX_LINE]);
    let length = rustix::io::read(terminal, &mut line[..])?;
    line.truncate(length);
    Ok((length > 0).then_some(line))
}

/// The next line, and nothing of what comes after it. `None` if there is no more.
async fn first_line(input: OwnedFd) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut input = tokio::fs::File::from_std(input.into());
    // Room for all of it, so that no copy is left behind.
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_LINE));
    while line.len() < MAX_LINE {
        match input.read_u8().await {
            Ok(b'\n') => break,
            Ok(byte) => line.push(byte),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                return Ok((!line.is_empty()).then_some(line));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(Some(line))
}

fn is_readable(terminal: &OwnedFd) -> io::Result<bool> {
    let mut input = [PollFd::new(terminal, PollFlags::IN)];
    Ok(poll(&mut input, Some(&Timespec::default()))? > 0)
}

/// For as long as it lives, the terminal does not show what is typed.
struct Hidden<'a> {
    terminal: &'a OwnedFd,
    before: Termios,
}

impl<'a> Hidden<'a> {
    fn new(terminal: &'a OwnedFd) -> io::Result<Self> {
        let before = tcgetattr(terminal)?;
        let mut modes = before.clone();
        modes.local_modes.remove(LocalModes::ECHO);
        // Forgets what was typed before the question was there.
        tcsetattr(terminal, OptionalActions::Flush, &modes)?;
        Ok(Self { terminal, before })
    }
}

impl Drop for Hidden<'_> {
    fn drop(&mut self) {
        let _ = tcsetattr(self.terminal, OptionalActions::Now, &self.before);
    }
}
