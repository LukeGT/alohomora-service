//! Watches how a thread changes the disk, and makes single operations fail.
//!
//! A test cannot cut the power, so it checks instead that data is synced before
//! it is relied on. The kernel reports the real system calls (seccomp user
//! notification), so a missing sync cannot go unnoticed.

use std::{
    ffi::{CStr, OsStr},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiskEvent {
    /// The path ends in " (deleted)" if the file was replaced or removed before.
    Sync(PathBuf),
    Rename {
        from: PathBuf,
        to: PathBuf,
    },
    Remove(PathBuf),
}

const RECEIVE: libc::Ioctl = 0xc050_2100u32 as libc::Ioctl;
const SEND: libc::Ioctl = 0xc018_2101u32 as libc::Ioctl;

fn watched_calls() -> Vec<libc::c_long> {
    vec![
        libc::SYS_fsync,
        libc::SYS_fdatasync,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_unlinkat,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_rename,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_unlink,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_rmdir,
    ]
}

/// Have the kernel ask the returned descriptor about this thread's watched
/// calls, and those of the programs it starts.
fn install_filter() -> OwnedFd {
    let statement = |code: u32, k: u32| libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf: 0,
        k,
    };
    let mut program = vec![statement(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0)];
    for call in watched_calls() {
        program.push(libc::sock_filter {
            jf: 1,
            ..statement(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, call as u32)
        });
        program.push(statement(
            libc::BPF_RET | libc::BPF_K,
            libc::SECCOMP_RET_USER_NOTIF,
        ));
    }
    program.push(statement(
        libc::BPF_RET | libc::BPF_K,
        libc::SECCOMP_RET_ALLOW,
    ));
    let filter = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_mut_ptr(),
    };
    unsafe {
        assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
        let fd = libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &filter,
        );
        assert!(fd >= 0, "seccomp: {}", std::io::Error::last_os_error());
        OwnedFd::from_raw_fd(fd as i32)
    }
}

/// The path a call of this process names, without /proc/self/fd and symlinks before its last part.
fn named_path(pointer: u64) -> PathBuf {
    // The thread waits inside the call, so its argument stays valid.
    let path = unsafe { CStr::from_ptr(pointer as *const libc::c_char) };
    let path = Path::new(OsStr::from_bytes(path.to_bytes()));
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => {
            std::fs::canonicalize(parent).map_or(path.into(), |parent| parent.join(name))
        }
        _ => path.into(),
    }
}

fn event(call: libc::c_long, args: &[u64; 6]) -> DiskEvent {
    let rename = |from, to| DiskEvent::Rename {
        from: named_path(from),
        to: named_path(to),
    };
    match call {
        libc::SYS_fsync | libc::SYS_fdatasync => {
            let link = format!("/proc/self/fd/{}", args[0]);
            DiskEvent::Sync(std::fs::read_link(link).unwrap())
        }
        libc::SYS_renameat | libc::SYS_renameat2 => rename(args[1], args[3]),
        libc::SYS_unlinkat => DiskEvent::Remove(named_path(args[1])),
        #[cfg(target_arch = "x86_64")]
        libc::SYS_rename => rename(args[0], args[1]),
        #[cfg(target_arch = "x86_64")]
        libc::SYS_unlink | libc::SYS_rmdir => DiskEvent::Remove(named_path(args[0])),
        _ => unreachable!("not watched"),
    }
}

/// Run `run` in a thread of its own and return the disk events of that thread,
/// in order. An event for which `fail` returns true fails with an I/O error instead.
pub fn observe<T: Send>(
    run: impl FnOnce() -> T + Send,
    mut fail: impl FnMut(&DiskEvent) -> bool,
) -> (T, Vec<DiskEvent>) {
    let done = &AtomicBool::new(false);
    let mut events = vec![];
    let result = std::thread::scope(|scope| {
        let (sender, receiver) = mpsc::channel();
        let worker = scope.spawn(move || {
            /// Also ends the watching if `run` panics.
            struct Done<'a>(&'a AtomicBool);
            impl Drop for Done<'_> {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::SeqCst);
                }
            }
            let _done = Done(done);
            sender.send(install_filter()).unwrap();
            run()
        });
        let listener = receiver.recv().unwrap();
        while !done.load(Ordering::SeqCst) {
            let mut poll = libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            if unsafe { libc::poll(&mut poll, 1, 20) } != 1 {
                continue;
            }
            let mut request: libc::seccomp_notif = unsafe { std::mem::zeroed() };
            if unsafe { libc::ioctl(listener.as_raw_fd(), RECEIVE, &mut request) } != 0 {
                continue; // the caller is gone
            }
            let ours = Path::new("/proc/self/task")
                .join(request.pid.to_string())
                .exists();
            let failed = ours && {
                let event = event(request.data.nr.into(), &request.data.args);
                let failed = fail(&event);
                events.push(event);
                failed
            };
            let mut response: libc::seccomp_notif_resp = unsafe { std::mem::zeroed() };
            response.id = request.id;
            if failed {
                response.error = -libc::EIO;
            } else {
                response.flags = libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32;
            }
            unsafe { libc::ioctl(listener.as_raw_fd(), SEND, &response) };
        }
        worker.join()
    });
    match result {
        Ok(result) => (result, events),
        Err(panic) => std::panic::resume_unwind(panic),
    }
}
