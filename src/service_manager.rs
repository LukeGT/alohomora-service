//! What the core and the network process need of systemd: the socket it opened for them, and telling
//! it that they are ready and alive.

use std::{
    convert::Infallible,
    env, io,
    os::{
        fd::{FromRawFd, OwnedFd},
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixDatagram, UnixListener},
    },
    time::Duration,
};

/// The first descriptor that systemd passes, `SD_LISTEN_FDS_START`.
const FIRST_FD: i32 = 3;

/// The listening socket of the socket unit. Call it only once, before anything opens a file.
pub fn listener() -> io::Result<UnixListener> {
    let variable = |name| env::var(name).ok();
    if !passes_one_socket(
        variable("LISTEN_PID").as_deref(),
        variable("LISTEN_FDS").as_deref(),
        std::process::id(),
    ) {
        return Err(io::Error::other(
            "started without the one socket of its socket unit",
        ));
    }
    // SAFETY: systemd passed this descriptor to this very process, and nothing else uses it.
    let socket = unsafe { OwnedFd::from_raw_fd(FIRST_FD) };
    rustix::io::fcntl_setfd(&socket, rustix::io::FdFlags::CLOEXEC)?;
    let listener = UnixListener::from(socket);
    // Fails if it is not a Unix socket.
    listener.local_addr()?;
    Ok(listener)
}

/// Whether systemd passed exactly one descriptor, and to this process: the variables also reach the
/// children of the process that they are meant for.
fn passes_one_socket(listen_pid: Option<&str>, listen_fds: Option<&str>, own_pid: u32) -> bool {
    listen_pid == Some(&own_pid.to_string()) && listen_fds == Some("1")
}

/// Tells systemd something, if it asked to be told (`Type=notify`).
fn notify(state: &str) -> io::Result<()> {
    let Some(path) = env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let address = match path.as_encoded_bytes().strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name)?,
        None => SocketAddr::from_pathname(&path)?,
    };
    UnixDatagram::unbound()?.send_to_addr(state.as_bytes(), &address)?;
    Ok(())
}

/// Says that the service is ready, and from then on that it is alive, as often as `WatchdogSec=`
/// asks for. Run it in the task that does the work, so that it stops when that task hangs.
pub async fn ready_and_alive() -> io::Result<Infallible> {
    notify("READY=1")?;
    let limit = env::var("WATCHDOG_USEC").ok().map(|limit| {
        limit
            .parse()
            .map(Duration::from_micros)
            .map_err(io::Error::other)
    });
    let Some(limit) = limit.transpose()? else {
        return std::future::pending().await;
    };
    loop {
        notify("WATCHDOG=1")?;
        tokio::time::sleep(limit / 3).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_socket_is_only_taken_if_it_was_passed_to_this_process() {
        assert!(passes_one_socket(Some("7"), Some("1"), 7));
        for (pid, fds) in [
            (None, None),
            (None, Some("1")),
            (Some("7"), None),
            (Some("8"), Some("1")),
            (Some("7"), Some("0")),
            (Some("7"), Some("2")),
            (Some(""), Some("1")),
        ] {
            assert!(!passes_one_socket(pid, fds, 7), "{pid:?} {fds:?}");
        }
    }
}
