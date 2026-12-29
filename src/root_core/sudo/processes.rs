//! Who asks, and who writes to sudo's input. Apart from sudo itself, all of it is what programs claim.

use std::{collections::BTreeMap, io, os::unix::ffi::OsStrExt, path::Path};

use alohomora_protocol::{ChainEnd, Process, Requester, Spoof};
use serde::{Deserialize, Serialize};

use super::{accounts::Account, files::User};
use crate::{
    caller_command::other_executable,
    process_tree::{self, ProcTree, MAX_ANCESTOR_DEPTH},
    root_core::requests::text,
};

/// Who started the process, whoever it runs as.
pub fn user(pid: u32) -> io::Result<User> {
    let path = ProcTree::system().pid_dir(pid).join("status");
    let status = std::fs::read_to_string(path)?;
    let numbers = |name: &str| -> io::Result<Vec<u32>> {
        let line = status.lines().find_map(|line| line.strip_prefix(name));
        let line = line.ok_or(io::ErrorKind::InvalidData)?;
        let numbers = line.split_whitespace().map(|number| {
            let number = number.parse();
            number.map_err(|_| io::ErrorKind::InvalidData.into())
        });
        numbers.collect()
    };
    // The real one comes first.
    let real = |numbers: Vec<u32>| numbers.first().copied().ok_or(io::ErrorKind::InvalidData);
    let mut groups = numbers("Groups:")?;
    groups.push(real(numbers("Gid:")?)?);
    Ok(User {
        uid: real(numbers("Uid:")?)?,
        groups,
    })
}

/// What gives a process away that pretends to be another. The kernel tells only root without a sandbox.
#[derive(Serialize, Deserialize)]
pub struct Disguise {
    pid: u32,
    real_executable: Option<Vec<u8>>,
    arguments_moved: bool,
}

/// Of the process and all that led to it.
pub fn disguises(pid: u32) -> Vec<Disguise> {
    let tree = ProcTree::system();
    let (chain, _) = tree.walk(pid, MAX_ANCESTOR_DEPTH);
    let disguises = chain.iter().filter_map(|entry| disguise(&tree, entry.pid));
    disguises.collect()
}

fn disguise(tree: &ProcTree, pid: u32) -> Option<Disguise> {
    let disguise = Disguise {
        pid,
        real_executable: other_executable(tree, pid, &command_line(tree, pid))
            .map(|path| path.as_os_str().as_bytes().to_vec()),
        arguments_moved: tree.arg_area_moved(pid) == Some(true),
    };
    let is_one = disguise.real_executable.is_some() || disguise.arguments_moved;
    is_one.then_some(disguise)
}

/// Empty if the process has just ended.
fn command_line(tree: &ProcTree, pid: u32) -> Vec<u8> {
    std::fs::read(tree.pid_dir(pid).join("cmdline")).unwrap_or_default()
}

/// The process itself first, and then all that led to it. For this alone the core reads `/proc`.
pub fn requester(pid: u32, uid: u32, disguises: &[Disguise]) -> Requester {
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
            .map(|entry| {
                let own = disguises.iter().find(|disguise| disguise.pid == entry.pid);
                process(&tree, entry.pid, &entry.comm, own)
            })
            .collect(),
        chain_end: end.into(),
    }
}

fn process(tree: &ProcTree, pid: u32, comm: &str, disguise: Option<&Disguise>) -> Process {
    let arguments = command_line(tree, pid);
    let line = arguments.strip_suffix(b"\0").unwrap_or(&arguments);
    let line: Vec<_> = line
        .iter()
        .map(|&byte| if byte == 0 { b' ' } else { byte })
        .collect();
    Process {
        pid,
        comm: comm.to_owned(),
        command_line: Some(text(&line)),
        spoof: disguise.map(|disguise| Spoof {
            real_executable: disguise.real_executable.clone(),
            arguments_moved: disguise.arguments_moved,
        }),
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
        .map(|entry| {
            process(
                &tree,
                entry.pid,
                &entry.comm,
                disguise(&tree, entry.pid).as_ref(),
            )
        })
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
