//! The user's terminal: what is typed, and what must not stay on the screen.

use std::{
    fs::File,
    io::{self, IsTerminal, Write},
    os::fd::{AsFd, OwnedFd},
};

use rustix::{
    event::{poll, PollFd, PollFlags, Timespec},
    termios::{tcgetattr, tcgetwinsize, tcsetattr, LocalModes, OptionalActions, Termios},
};
use tokio::io::{unix::AsyncFd, Interest};
use zeroize::Zeroizing;

/// More than a terminal gives in one line.
const MAX_LINE: usize = 4096;
/// The second screen that full-screen programs use. What is on it is in no scrollback.
const OTHER_SCREEN: &str = "\x1b[?1049h\x1b[2J\x1b[H";
const BACK: &str = "\x1b[?1049l";

pub struct Terminal {
    input: AsyncFd<OwnedFd>,
    output: File,
}

impl Terminal {
    /// Fails if one of the two is no terminal. Both are kept open.
    pub fn new(input: &impl AsFd, output: &impl AsFd) -> io::Result<Self> {
        let (input, output) = (input.as_fd(), output.as_fd());
        if !input.is_terminal() || !output.is_terminal() {
            return Err(io::Error::other("this command needs a terminal"));
        }
        Ok(Self {
            // The terminal belongs to other programs too, so it is not made non-blocking.
            input: AsyncFd::with_interest(input.try_clone_to_owned()?, Interest::READABLE)?,
            output: output.try_clone_to_owned()?.into(),
        })
    }

    pub fn say(&self, text: &str) -> io::Result<()> {
        writeln!(&self.output, "{text}")
    }

    /// Without the end of the line, so that the answer comes right after it.
    pub fn ask(&self, text: &str) -> io::Result<()> {
        write!(&self.output, "{text} ")?;
        (&self.output).flush()
    }

    /// Columns.
    pub fn width(&self) -> io::Result<usize> {
        Ok(tcgetwinsize(&self.output)?.ws_col.into())
    }

    /// One line, without its end. It can be dropped while it waits. What was typed of the line stays
    /// for the next call.
    pub async fn line(&self) -> io::Result<Zeroizing<String>> {
        let mut line = Zeroizing::new(vec![0; MAX_LINE]);
        // A terminal is readable once there is a whole line, and then gives just that. Another line
        // may be there already, of which nobody is told again.
        while !is_readable(self.input.get_ref())? {
            self.input.readable().await?.clear_ready();
        }
        let length = rustix::io::read(self.input.get_ref(), &mut line[..])?;
        if length == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let text = std::str::from_utf8(&line[..length]).map_err(io::Error::other)?;
        Ok(Zeroizing::new(
            text.trim_end_matches(['\r', '\n']).to_owned(),
        ))
    }

    /// Asks for a line, without showing what is typed.
    pub async fn ask_hidden(&self, text: &str) -> io::Result<Zeroizing<String>> {
        let hidden = self.hide()?;
        self.ask(text)?;
        let line = self.line().await;
        drop(hidden);
        self.say("")?;
        line
    }

    /// Shows nothing of what is typed, for as long as the result lives. Whatever was typed before
    /// is forgotten.
    pub fn hide(&self) -> io::Result<Hidden<'_>> {
        Hidden::new(&self.input)
    }

    /// Shows this where it does not stay, for as long as the result lives.
    pub fn show_apart(&self, text: &str) -> io::Result<Apart<'_>> {
        write!(&self.output, "{OTHER_SCREEN}{text}")?;
        (&self.output).flush()?;
        Ok(Apart(&self.output))
    }
}

fn is_readable(terminal: &OwnedFd) -> io::Result<bool> {
    let mut input = [PollFd::new(terminal, PollFlags::IN)];
    Ok(poll(&mut input, Some(&Timespec::default()))? > 0)
}

pub struct Hidden<'a> {
    terminal: &'a AsyncFd<OwnedFd>,
    before: Termios,
}

impl<'a> Hidden<'a> {
    fn new(terminal: &'a AsyncFd<OwnedFd>) -> io::Result<Self> {
        let before = tcgetattr(terminal.get_ref())?;
        let mut modes = before.clone();
        modes.local_modes.remove(LocalModes::ECHO);
        // Forgets what was typed before the question was there.
        tcsetattr(terminal.get_ref(), OptionalActions::Flush, &modes)?;
        Ok(Self { terminal, before })
    }
}

impl Drop for Hidden<'_> {
    fn drop(&mut self) {
        let _ = tcsetattr(self.terminal.get_ref(), OptionalActions::Now, &self.before);
    }
}

pub struct Apart<'a>(&'a File);

impl Drop for Apart<'_> {
    fn drop(&mut self) {
        let _ = write!(self.0, "{BACK}");
        let _ = self.0.flush();
    }
}
