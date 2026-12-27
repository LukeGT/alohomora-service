use std::{
    io,
    os::fd::{AsFd, OwnedFd},
};

use rustix::{
    event::{poll, PollFd, PollFlags, Timespec},
    process::{pidfd_open, Pid, PidfdFlags},
};
use tokio::io::{unix::AsyncFd, Interest};

/// The process that asks. A request ends with it (6.6). A pidfd means this very process for good,
/// also if its number is used again.
pub struct RequesterProcess(OwnedFd);

impl RequesterProcess {
    /// The caller has to make sure, after this, that the number still means the process that it
    /// looked at.
    pub fn open(pid: Pid) -> io::Result<Self> {
        Ok(Self(pidfd_open(pid, PidfdFlags::NONBLOCK)?))
    }

    pub fn is_running(&self) -> bool {
        let mut ended = [PollFd::new(&self.0, PollFlags::IN)];
        // If it cannot be asked, the safe answer is that it is gone.
        matches!(poll(&mut ended, Some(&Timespec::default())), Ok(0))
    }

    /// Returns when it has ended, or if that cannot be watched.
    pub async fn ended(self) {
        let _ = until_readable(self.0).await;
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        self.0.as_fd().try_clone_to_owned().map(Self)
    }
}

/// For a pidfd, until its process has ended. For a timer, until it is due.
pub async fn until_readable(fd: OwnedFd) -> io::Result<()> {
    AsyncFd::with_interest(fd, Interest::READABLE)?
        .readable()
        .await
        .map(drop)
}
