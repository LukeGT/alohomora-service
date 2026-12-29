//! What the core and the network process need of systemd: the sockets it opened for them, and telling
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

/// The listening sockets of these socket units, in this order. Call it only once, before anything
/// opens a file.
pub fn listeners<const N: usize>(units: [&str; N]) -> io::Result<[UnixListener; N]> {
    let variable = |name| env::var(name).ok();
    let places = places(
        variable("LISTEN_PID").as_deref(),
        variable("LISTEN_FDNAMES").as_deref(),
        units,
        std::process::id(),
    );
    let places = places.ok_or_else(|| {
        let units = units.join(" and ");
        io::Error::other(format!("started without the sockets of {units}"))
    })?;
    let listeners = places.map(|place| {
        // SAFETY: systemd passed this descriptor to this very process, and nothing else uses it.
        let socket = unsafe { OwnedFd::from_raw_fd(FIRST_FD + place) };
        rustix::io::fcntl_setfd(&socket, rustix::io::FdFlags::CLOEXEC)?;
        let listener = UnixListener::from(socket);
        // Fails if it is not a Unix socket.
        listener.local_addr()?;
        Ok(listener)
    });
    let listeners: Vec<_> = listeners.into_iter().collect::<io::Result<_>>()?;
    Ok(listeners.try_into().expect("there are as many as before"))
}

/// Which descriptor is whose. `None` unless systemd passed exactly these, and to this process: the
/// variables also reach the children of the process that they are meant for.
fn places<const N: usize>(
    listen_pid: Option<&str>,
    names: Option<&str>,
    units: [&str; N],
    own_pid: u32,
) -> Option<[i32; N]> {
    let names: Vec<_> = names?.split(':').collect();
    let place = |unit| {
        let place = names.iter().position(|name| *name == unit)?;
        i32::try_from(place).ok()
    };
    let places: Vec<_> = units.into_iter().map(place).collect::<Option<_>>()?;
    let is_ours = listen_pid == Some(&own_pid.to_string()) && names.len() == N;
    places.try_into().ok().filter(|_| is_ours)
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
    fn sockets_are_only_taken_if_exactly_these_were_passed_to_this_process() {
        let places = |pid, names| places(pid, names, ["a", "b"], 7);
        assert_eq!(places(Some("7"), Some("a:b")), Some([0, 1]));
        assert_eq!(places(Some("7"), Some("b:a")), Some([1, 0]));
        for (pid, names) in [
            (None, None),
            (None, Some("a:b")),
            (Some("7"), None),
            (Some("8"), Some("a:b")),
            (Some("7"), Some("a")),
            (Some("7"), Some("a:a")),
            (Some("7"), Some("a:b:c")),
            (Some(""), Some("a:b")),
        ] {
            assert_eq!(places(pid, names), None, "{pid:?} {names:?}");
        }
    }
}
