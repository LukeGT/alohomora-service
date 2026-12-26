//! PROTOTYPE (AGT-362): the command that sudo runs in the tests. Records what really happened.

use std::{fs, os::unix::fs::MetadataExt};

use sudo_input_prototype::{
    inspect::{account_by_uid, nul_list},
    show,
};

fn main() {
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let argv = nul_list(&fs::read("/proc/self/cmdline").unwrap_or_default());
    let stdin = fs::metadata("/proc/self/fd/0").ok();
    let env: std::collections::BTreeMap<String, String> = std::env::vars_os()
        .map(|(k, v)| (show(k.as_encoded_bytes()), show(v.as_encoded_bytes())))
        .collect();
    let mut fds: Vec<_> = fs::read_dir("/proc/self/fd")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|f| fs::read_link(f.path()).ok())
        .map(|l| l.to_string_lossy().into_owned())
        .collect();
    fds.sort();
    let mut text = Vec::new();
    if argv.iter().any(|a| a == b"--read-stdin") {
        let _ = std::io::Read::read_to_end(&mut std::io::stdin(), &mut text);
    }
    let json = serde_json::json!({
        "argv": argv.iter().map(|a| show(a)).collect::<Vec<_>>(),
        "exe": fs::read_link("/proc/self/exe").map(|p| p.display().to_string()).ok(),
        "user": account_by_uid(unsafe { libc::geteuid() }).map(|a| a.name),
        "gid": unsafe { libc::getegid() },
        "cwd": std::env::current_dir().map(|p| show(p.as_os_str().as_encoded_bytes())).ok(),
        "stdin": stdin.map(|m| (m.dev(), m.ino())),
        "stdin_text": show(&text),
        "env": env,
        "fds": fds,
        "ns": ns.to_string(),
    });
    let _ = fs::write("/run/probe/ran.json", json.to_string());
}
