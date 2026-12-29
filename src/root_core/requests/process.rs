use std::{
    io,
    os::fd::{AsFd, OwnedFd},
};

use rustix::{
    event::{poll, PollFd, PollFlags, Timespec},
    process::{pidfd_open, Pid, PidfdFlags},
};
use tokio::io::{unix::AsyncFd, Interest};

use crate::process_tree::ProcTree;

/// The process that asks. A request ends with it (6.6). A pidfd means this very process for good,
/// also if its number is used again.
pub struct RequesterProcess {
    pid: Pid,
    pidfd: OwnedFd,
}

/// What tells a process from every other that has run since the machine was started: its number, and
/// when it started, in ticks. A new core recognises it by this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub started: u64,
}

impl RequesterProcess {
    /// The caller has to make sure, after this, that the number still means the process that it
    /// looked at.
    pub fn open(pid: Pid) -> io::Result<Self> {
        Ok(Self {
            pid,
            pidfd: pidfd_open(pid, PidfdFlags::NONBLOCK)?,
        })
    }

    pub fn is_running(&self) -> bool {
        let mut ended = [PollFd::new(&self.pidfd, PollFlags::IN)];
        // If it cannot be asked, the safe answer is that it is gone.
        matches!(poll(&mut ended, Some(&Timespec::default())), Ok(0))
    }

    /// Returns when it has ended, or if that cannot be watched.
    pub async fn ended(self) {
        let _ = until_readable(self.pidfd).await;
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            pid: self.pid,
            pidfd: self.pidfd.as_fd().try_clone_to_owned()?,
        })
    }

    pub fn number(&self) -> u32 {
        self.pid.as_raw_nonzero().get().unsigned_abs()
    }

    pub fn identity(&self) -> io::Result<ProcessIdentity> {
        let pid = self.number();
        let started = ProcTree::system().started(pid);
        // Its number was still its own while that was read, or this would say that it has ended.
        let started = started.filter(|_| self.is_running());
        Ok(ProcessIdentity {
            pid,
            started: started.ok_or(io::ErrorKind::NotFound)?,
        })
    }
}

/// For a pidfd, until its process has ended. For a timer, until it is due.
pub async fn until_readable(fd: OwnedFd) -> io::Result<()> {
    AsyncFd::with_interest(fd, Interest::READABLE)?
        .readable()
        .await
        .map(drop)
}

#[cfg(test)]
mod tests {
    use std::process::{Child, Command};

    use super::*;

    fn sleeping() -> (Child, Pid) {
        let child = Command::new("sleep").arg("60").spawn().unwrap();
        let pid = Pid::from_child(&child);
        (child, pid)
    }

    /// Only root can choose the number of the next process. CI does this in a step of its own.
    #[test]
    #[ignore = "needs root"]
    fn another_process_with_the_same_number_is_not_taken_for_it() {
        let (mut child, pid) = sleeping();
        let process = RequesterProcess::open(pid).unwrap();
        assert!(process.is_running());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!process.is_running());

        let before = (pid.as_raw_nonzero().get() - 1).to_string();
        let mut other = (0..1000)
            .find_map(|_| {
                std::fs::write("/proc/sys/kernel/ns_last_pid", &before).unwrap();
                let (mut other, number) = sleeping();
                if number == pid {
                    return Some(other);
                }
                // Something else was faster.
                other.kill().unwrap();
                other.wait().unwrap();
                None
            })
            .expect("the number was never free");
        assert!(RequesterProcess::open(pid).unwrap().is_running());
        assert!(!process.is_running());
        other.kill().unwrap();
        other.wait().unwrap();
    }
}
