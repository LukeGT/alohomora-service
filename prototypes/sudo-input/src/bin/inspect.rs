//! PROTOTYPE (AGT-362): the pam_exec helper. Reports its parent sudo, waits for a pretend
//! decision, checks again, and exits 0 to approve.
//!
//! Test controls, in the root-only /run/proto: `hold` (wait while it exists), `norecheck`.

use std::{
    fs,
    io::Write,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::Path,
    process::ExitCode,
    time::{Duration, Instant},
};

use sudo_input_prototype::inspect::{differences, report};

fn now_ns() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

/// sudo-rs blocks SIGINT and SIGQUIT while PAM runs, and pam_exec puts this helper in a session of
/// its own, so Ctrl+C reaches neither. It does show as pending on sudo. Once this helper gives up,
/// sudo unblocks the signal and dies of it.
fn interrupted(pid: i32) -> bool {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let pending = status
        .lines()
        .filter_map(|l| l.strip_prefix("SigPnd:").or(l.strip_prefix("ShdPnd:")))
        .filter_map(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .fold(0, |all, mask| all | mask);
    pending & (1 << (libc::SIGINT - 1) | 1 << (libc::SIGQUIT - 1)) != 0
}

fn main() -> ExitCode {
    let start = Instant::now();
    let pid = unsafe { libc::getppid() };
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
    if pidfd < 0 {
        return ExitCode::FAILURE;
    }
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
    // Still our parent after opening the pidfd, so the pidfd cannot name a reused pid.
    if unsafe { libc::getppid() } != pid {
        return ExitCode::FAILURE;
    }
    let before = match report(pid) {
        Ok(before) => before,
        Err(error) => {
            let _ = fs::write("/run/proto/error", error.to_string());
            return ExitCode::FAILURE;
        }
    };
    let micros = start.elapsed().as_micros();
    let pam: std::collections::BTreeMap<String, String> = std::env::vars()
        .filter(|(k, _)| k.starts_with("PAM_"))
        .collect();
    let json = serde_json::json!({ "report": before, "pam": pam, "micros": micros });
    let _ = fs::write("/run/proto/report.json", json.to_string());

    while Path::new("/run/proto/hold").exists() {
        let mut poll = libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut poll, 1, 20) } > 0 {
            let _ = fs::write("/run/proto/requester-gone", "");
            return ExitCode::FAILURE;
        }
        if interrupted(pid) {
            let _ = fs::write("/run/proto/requester-gone", "interrupted");
            return ExitCode::FAILURE;
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    if !Path::new("/run/proto/norecheck").exists() {
        let changed = match report(pid) {
            Ok(after) => differences(&before, &after),
            Err(_) => vec!["process"],
        };
        if !changed.is_empty() {
            let _ = fs::write("/run/proto/changed", changed.join(", "));
            return ExitCode::FAILURE;
        }
    }
    if let Ok(mut f) = fs::File::create("/run/proto/approved_ns") {
        let _ = write!(f, "{}", now_ns());
    }
    ExitCode::SUCCESS
}
