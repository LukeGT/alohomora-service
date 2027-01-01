//! What sudo's helper reads about its sudo process, and passes to the core.
//!
//! **The core has no capability, so it cannot look for itself.** Another process's environment,
//! directories and open files are closed to it, and so are the files of other users. The helper is root
//! without a sandbox, as sudo is. It is a program of ours that only root can change, and whoever could
//! put another in its place would need no approval.
//!
//! The core still takes from `/proc` itself what is open to everybody: that the helper belongs to this
//! sudo, who called it, its arguments, and the processes that led to it ([`Report::check`]). So a
//! mistake here cannot show the user other arguments than those that sudo has.
//!
//! The report comes as a file in memory. It would not fit into the socket while no core reads it.

use std::{
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixStream,
    },
    time::Duration,
};

use alohomora_protocol::{load, Requester, Sudo};
use prost::Message;
use rustix::{
    event::{poll, PollFd, PollFlags, Timespec},
    fs::{memfd_create, MemfdFlags},
};
use serde::{Deserialize, Serialize};

use super::super::processes::{self, Disguise};
use super::{
    arguments::shorten,
    reading::{list, Reading},
    typed::joined,
};

/// A sudo call with the longest arguments that a request can have is a fifth of this.
const MOST_BYTES: u64 = 4 * 1024 * 1024;
/// How long the second check may take. It takes milliseconds unless the machine is overloaded, and
/// every other request waits for it.
const CHECK_TIMEOUT: Duration = Duration::from_secs(3);
const SEEN: usize = 32;

#[derive(Serialize, Deserialize)]
pub struct Report {
    /// The sudo process that it is about.
    pub sudo: u32,
    /// The serialised `Sudo` message.
    message: Vec<u8>,
    /// What the second check compares (6.6).
    pub seen: [u8; SEEN],
    /// Which of sudo's arguments in `/proc` are pieces of a list ([`super::typed`]).
    pieces: Vec<usize>,
    /// Whether the second check can tell that nothing changed. Otherwise nobody is asked.
    pub can_be_checked: bool,
    /// Among the processes that led to sudo.
    disguises: Vec<Disguise>,
}

impl Report {
    pub fn of(sudo: u32) -> io::Result<Self> {
        let mut reading = Reading::of(sudo)?;
        reading.find_data(sudo)?;
        let writers = match reading.reads_a_pipe() {
            true => processes::writers(sudo),
            false => Vec::new(),
        };
        Ok(Self {
            sudo,
            message: reading.to_request(writers).encode_to_vec(),
            seen: reading.seen(),
            can_be_checked: reading.can_be_checked,
            pieces: reading.pieces,
            disguises: processes::disguises(sudo),
        })
    }

    /// For passing it on.
    pub fn to_file(&self) -> io::Result<OwnedFd> {
        let mut file = File::from(memfd_create("alohomora report", MemfdFlags::CLOEXEC)?);
        serde_json::to_writer(io::BufWriter::new(&file), self)?;
        file.flush()?;
        Ok(file.into())
    }

    pub fn from_file(file: OwnedFd) -> io::Result<Self> {
        use std::io::Seek;
        let mut file = File::from(file);
        file.rewind()?;
        let mut bytes = Vec::new();
        file.take(MOST_BYTES).read_to_end(&mut bytes)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// The parts of a request, after comparing with what the core can see. That includes every argument,
    /// also those that the request leaves out.
    pub fn check(&self) -> io::Result<(Requester, Sudo)> {
        if !self.can_be_checked {
            return Err(io::Error::other("what would run cannot be checked"));
        }
        let sudo: Sudo = load(&self.message).map_err(io::Error::other)?;
        let arguments = std::fs::read(format!("/proc/{}/cmdline", self.sudo))?;
        let arguments = joined(list(&arguments), &self.pieces)
            .ok_or_else(|| io::Error::other("the report joins other arguments"))?;
        let (arguments, omitted) = shorten(&arguments);
        if (&sudo.argv, &sudo.omitted_arguments) != (&arguments, &omitted) {
            return Err(io::Error::other("the report has other arguments"));
        }
        let uid = processes::real_uid(self.sudo)?;
        Ok((processes::requester(self.sudo, uid, &self.disguises), sudo))
    }
}

/// The helper's end of the second check: answers with what is `seen` now.
pub fn answer_check(channel: &mut UnixStream, sudo: u32) -> io::Result<()> {
    channel.read_exact(&mut [0; 1])?;
    // Without an answer, the core refuses.
    let reading = Reading::of(sudo)?;
    if !reading.can_be_checked {
        return Err(io::Error::other("what would run cannot be checked now"));
    }
    channel.write_all(&reading.seen())
}

/// The core's end. What does not come in time counts as changed: the user can stop the helper.
pub fn is_still(channel: &UnixStream, seen: &[u8; SEEN]) -> bool {
    let ask = || -> io::Result<bool> {
        let mut channel = channel;
        channel.write_all(&[1])?;
        let limit = Timespec::try_from(CHECK_TIMEOUT).map_err(io::Error::other)?;
        let mut files = [PollFd::from_borrowed_fd(channel.as_fd(), PollFlags::IN)];
        if poll(&mut files, Some(&limit))? == 0 {
            return Ok(false);
        }
        channel.set_read_timeout(Some(CHECK_TIMEOUT))?;
        let mut now = [0; SEEN];
        channel.read_exact(&mut now)?;
        Ok(now == *seen)
    };
    ask().unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use std::{
        process::{Command, Stdio},
        time::Instant,
    };

    use alohomora_protocol::OmittedArguments;

    use super::*;
    use crate::root_core::requests::text;

    fn own() -> Report {
        Report::of(std::process::id()).unwrap()
    }

    #[test]
    fn a_report_arrives_as_it_was() {
        let report = Report::from_file(own().to_file().unwrap()).unwrap();
        let (requester, sudo) = report.check().unwrap();
        assert_eq!(requester.uid, rustix::process::getuid().as_raw());
        assert_eq!(requester.chain[0].pid, std::process::id());
        assert_eq!(sudo.argv.len(), std::env::args_os().count());
    }

    #[test]
    fn other_arguments_than_the_process_has_are_refused() {
        let report = own();
        let mut sudo: Sudo = load(&report.message).unwrap();
        sudo.argv.push(text(b"more"));
        let message = sudo.encode_to_vec();
        assert!(Report { message, ..report }.check().is_err());
    }

    /// The arguments that are sent are the same in all of these.
    #[test]
    fn another_list_with_the_same_ends_is_refused() {
        let names = (0..20_000).map(|number| format!("file-{number}.log"));
        // It waits for its input, which ends with this test.
        let mut process = Command::new("sh")
            .args(["-c", "read line", "sh"])
            .args(names)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let own = loop {
            // Empty until the program has started.
            let own = list(&std::fs::read(format!("/proc/{}/cmdline", process.id())).unwrap());
            if own.len() > 20_000 {
                break own;
            }
            std::thread::yield_now();
        };
        let (argv, omitted) = shorten(&own);
        let omitted = omitted.unwrap();
        let is_accepted = |omitted_arguments: Option<OmittedArguments>| {
            let sudo = Sudo {
                argv: argv.clone(),
                omitted_arguments,
                ..load(&self::own().message).unwrap()
            };
            let report = Report {
                sudo: process.id(),
                message: sudo.encode_to_vec(),
                seen: [0; SEEN],
                pieces: Vec::new(),
                can_be_checked: true,
                disguises: Vec::new(),
            };
            report.check().is_ok()
        };
        let accepts_list = |change: fn(&mut Vec<Vec<u8>>)| {
            let mut other = own.clone();
            change(&mut other);
            let (sent, omitted) = shorten(&other);
            assert_eq!(sent, argv);
            is_accepted(omitted)
        };
        assert!(accepts_list(|_| ()));
        assert!(!accepts_list(|list| list[10_000][0] = b'x'), "changed");
        assert!(
            !accepts_list(|list| list.insert(10_000, b"x".into())),
            "longer"
        );
        assert!(!accepts_list(|list| drop(list.remove(10_000))), "shorter");
        // The right hash with another count, and nothing about what is missing.
        let count = omitted.count - 1;
        assert!(!is_accepted(Some(OmittedArguments { count, ..omitted })));
        assert!(!is_accepted(None));
        drop(process.stdin.take());
        process.wait().unwrap();
    }

    #[test]
    fn a_second_check_without_the_same_answer_in_time_fails() {
        let seen = own().seen;
        let check = |answer: fn(&mut UnixStream) -> io::Result<()>| {
            let (core, mut helper) = UnixStream::pair().unwrap();
            let answering = std::thread::spawn(move || {
                let _ = answer(&mut helper);
                helper
            });
            let start = Instant::now();
            let is_still = is_still(&core, &seen);
            drop(answering.join());
            (is_still, start.elapsed())
        };
        assert!(check(|helper| answer_check(helper, std::process::id())).0);
        assert!(!check(|helper| helper.write_all(&[0; SEEN])).0);
        assert!(!check(|helper| helper.write_all(&[0; 3])).0);
        // Nobody answers.
        let (is_still, took) = check(|_| Ok(()));
        assert!(!is_still && took >= CHECK_TIMEOUT && took < 2 * CHECK_TIMEOUT);
    }
}
