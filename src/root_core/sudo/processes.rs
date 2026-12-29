//! Who asks, and who writes to sudo's input. Apart from sudo itself, all of it is what programs claim.

use std::{collections::BTreeMap, io, os::unix::ffi::OsStrExt, path::Path};

use alohomora_protocol::{ChainEnd, Process, Requester, Spoof};

use super::accounts::Account;
use crate::{
    caller_command::other_executable,
    process_tree::{self, ProcTree, MAX_ANCESTOR_DEPTH},
    root_core::requests::text,
};

pub fn real_uid(pid: u32) -> io::Result<u32> {
    let path = ProcTree::system().pid_dir(pid).join("status");
    let status = std::fs::read_to_string(path)?;
    let line = status.lines().find_map(|line| line.strip_prefix("Uid:"));
    let real = line.and_then(|line| line.split_whitespace().next()?.parse().ok());
    real.ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// The process itself first, and then all that led to it.
pub fn requester(pid: u32, uid: u32) -> Requester {
    let tree = ProcTree::system();
    let (chain, end) = tree.walk(pid, MAX_ANCESTOR_DEPTH);
    let end = match end {
        process_tree::ChainEnd::Root => ChainEnd::Root,
        process_tree::ChainEnd::ParentExited => ChainEnd::ParentExited,
        process_tree::ChainEnd::Cycle => ChainEnd::Cycle,
        process_tree::ChainEnd::DepthLimit => ChainEnd::DepthLimit,
    };
    let account = Account::with_uid(uid);
    Requester {
        uid,
        username: account.map_or_else(|| format!("#{uid}"), |account| account.name),
        chain: chain
            .iter()
            .map(|entry| process(&tree, entry.pid, &entry.comm))
            .collect(),
        chain_end: end.into(),
    }
}

fn process(tree: &ProcTree, pid: u32, comm: &str) -> Process {
    // Without it, the process has just ended.
    let arguments = std::fs::read(tree.pid_dir(pid).join("cmdline")).unwrap_or_default();
    let line = arguments.strip_suffix(b"\0").unwrap_or(&arguments);
    let line: Vec<_> = line
        .iter()
        .map(|&byte| if byte == 0 { b' ' } else { byte })
        .collect();
    let spoof = Spoof {
        real_executable: other_executable(tree, pid, &arguments)
            .map(|path| path.as_os_str().as_bytes().to_vec()),
        arguments_moved: tree.arg_area_moved(pid) == Some(true),
    };
    let is_suspicious = spoof.real_executable.is_some() || spoof.arguments_moved;
    Process {
        pid,
        comm: comm.to_owned(),
        command_line: Some(text(&line)),
        spoof: is_suspicious.then_some(spoof),
    }
}

/// The programs that have the pipe open for writing which `pid` reads. Not those that only inherited
/// it from another in the list: of `make | sudo tee log`, this is `make` and none of its compilers.
pub fn writers(pid: u32) -> Vec<Process> {
    let tree = ProcTree::system();
    let Ok(pipe) = std::fs::read_link(tree.pid_dir(pid).join("fd/0")) else {
        return Vec::new();
    };
    let numbers = std::fs::read_dir(tree.root())
        .into_iter()
        .flatten()
        .flatten();
    let numbers = numbers.filter_map(|entry| entry.file_name().to_str()?.parse().ok());
    let writing: BTreeMap<u32, _> = numbers
        .filter(|other| *other != pid && writes_to(&tree.pid_dir(*other), &pipe))
        .filter_map(|other| Some((other, tree.entry(other)?)))
        .collect();
    let first = writing.values().filter(|entry| {
        let mut ancestors = tree.ancestors(entry.pid);
        !ancestors.any(|ancestor| writing.contains_key(&ancestor.pid))
    });
    first
        .map(|entry| process(&tree, entry.pid, &entry.comm))
        .collect()
}

fn writes_to(process: &Path, pipe: &Path) -> bool {
    let files = std::fs::read_dir(process.join("fd"))
        .into_iter()
        .flatten()
        .flatten();
    let mut files = files.map(|file| file.path());
    files.any(|file| {
        // The link itself says how the file was opened.
        let is_writable = || {
            let link = rustix::fs::lstat(&file);
            link.is_ok_and(|link| link.st_mode & 0o200 != 0)
        };
        std::fs::read_link(&file).is_ok_and(|target| target == pipe) && is_writable()
    })
}
