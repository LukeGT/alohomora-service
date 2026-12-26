//! Reads one sudo process through /proc. Read-only: never consumes its standard input.

use std::{
    ffi::{CStr, CString, OsStr},
    fs::{self, File},
    io::Read,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt},
        },
    },
    path::{Path, PathBuf},
};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{
    cli::{self, Operation, Options},
    show,
};

/// Largest amount of standard input or script text that is read.
pub const PEEK_BYTES: usize = 64 * 1024;

#[derive(Debug, Serialize, PartialEq, Eq, Clone)]
pub struct FileId {
    pub dev: u64,
    pub ino: u64,
    pub owner: u32,
    /// The requester could change it: owns it or its directory, or either is group/world-writable.
    pub changeable: bool,
    pub sha256: String,
}

#[derive(Debug, Serialize, PartialEq, Eq, Clone, Copy)]
pub enum InputKind {
    Terminal,
    Empty,
    Pipe,
    File,
    Other,
}

#[derive(Debug, Serialize, PartialEq, Eq, Clone)]
pub struct Input {
    pub kind: InputKind,
    pub path: String,
    pub dev: u64,
    pub ino: u64,
    /// Bytes readable now: unread file bytes, or bytes waiting in the pipe.
    pub available: u64,
    /// Every writer has closed the pipe. A process of the same user can still reopen it.
    pub at_end: bool,
    /// Processes that hold the pipe or file open for writing.
    pub writers: Vec<String>,
    pub peek_sha256: String,
    pub peek: String,
}

#[derive(Debug, Serialize, PartialEq, Eq, Clone)]
pub struct Report {
    pub pid: i32,
    pub exe: String,
    pub requester_uid: u32,
    pub argv: Vec<String>,
    pub cwd: String,
    pub cwd_id: (u64, u64),
    pub operation: Option<Operation>,
    pub parse_error: Option<String>,
    pub target_user: Option<String>,
    pub target_group: Option<String>,
    pub shell: Option<String>,
    pub resolved_command: Option<String>,
    /// `resolved_command` with a final symlink followed: the file that really runs.
    pub command_target: Option<String>,
    pub command_file: Option<FileId>,
    /// Arguments that name existing files the requester can change (scripts, config files).
    pub changeable_arguments: Vec<(String, FileId)>,
    /// Environment passed on by name; the values are not in argv.
    pub preserved_env: Vec<(String, String)>,
    pub input: Input,
}

pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub shell: String,
}

/// # Safety
/// `pw` must be null or point to a valid passwd entry.
unsafe fn account(pw: *const libc::passwd) -> Option<Account> {
    let text = |p| CStr::from_ptr(p).to_string_lossy().into_owned();
    pw.as_ref().map(|pw| Account {
        name: text(pw.pw_name),
        uid: pw.pw_uid,
        gid: pw.pw_gid,
        shell: text(pw.pw_shell),
    })
}

pub fn account_by_uid(uid: u32) -> Option<Account> {
    unsafe { account(libc::getpwuid(uid)) }
}

pub fn account_by_name_or_id(name: &str) -> Option<Account> {
    match name.strip_prefix('#') {
        Some(id) => account_by_uid(id.parse().ok()?),
        None => {
            let name = CString::new(name).ok()?;
            unsafe { account(libc::getpwnam(name.as_ptr())) }
        }
    }
}

fn group_name(gid: u32) -> Option<String> {
    let gr = unsafe { libc::getgrgid(gid).as_ref() }?;
    Some(
        unsafe { CStr::from_ptr(gr.gr_name) }
            .to_string_lossy()
            .into_owned(),
    )
}

pub fn nul_list(raw: &[u8]) -> Vec<Vec<u8>> {
    // Every entry ends with NUL, so an empty last argument survives.
    raw.strip_suffix(b"\0")
        .map(|r| r.split(|&b| b == 0).map(<[u8]>::to_vec).collect())
        .unwrap_or_default()
}

/// The first match, as getenv(3) returns it.
fn first_env<'a>(env: &'a [Vec<u8>], name: &str) -> Option<&'a [u8]> {
    env.iter()
        .find_map(|e| e.strip_prefix(name.as_bytes())?.strip_prefix(b"="))
}

fn status_uid(pid: i32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    line.split_whitespace().next()?.parse().ok()
}

fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn writable_by_others(path: &Path, uid: u32) -> bool {
    fs::metadata(path).map_or(true, |m| m.uid() == uid || m.mode() & 0o022 != 0)
}

pub fn file_id(path: &Path, uid: u32) -> Option<FileId> {
    let file = File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut hasher = Sha256::new();
    std::io::copy(&mut &file, &mut hasher).ok()?;
    // Any directory on the way that the requester owns lets them swap the file.
    let changeable =
        path.ancestors().any(|p| writable_by_others(p, uid)) && !sticky_only(path, uid);
    Some(FileId {
        dev: meta.dev(),
        ino: meta.ino(),
        owner: meta.uid(),
        changeable,
        sha256: hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    })
}

/// A root-owned file directly in a sticky directory such as /tmp cannot be replaced.
fn sticky_only(path: &Path, uid: u32) -> bool {
    path.ancestors().all(|p| {
        fs::metadata(p).is_ok_and(|m| {
            m.uid() != uid && (m.mode() & 0o022 == 0 || (m.is_dir() && m.mode() & 0o1000 != 0))
        })
    })
}

fn secure_path() -> Option<String> {
    // Prototype only: the first secure_path in /etc/sudoers, no includes or scoped Defaults.
    let text = fs::read_to_string("/etc/sudoers").ok()?;
    text.lines()
        .filter(|l| l.starts_with("Defaults"))
        .find_map(|l| l.split_once("secure_path="))
        .map(|(_, v)| v.trim().trim_matches('"').to_owned())
}

/// sudo-rs canonicalises the directory but keeps a symlink in the last component.
fn resolve(root: &Path, command: &[u8], path: &str) -> Option<PathBuf> {
    let name = Path::new(OsStr::from_bytes(command));
    let found = if command.contains(&b'/') {
        root.join(name)
    } else {
        path.split(':')
            .filter(|d| d.starts_with('/'))
            .map(|d| Path::new(d).join(name))
            .find(|p| fs::metadata(p).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0))?
    };
    let full = fs::canonicalize(found.parent()?)
        .ok()?
        .join(found.file_name()?);
    full.exists().then_some(full)
}

fn writers(pid: i32, target: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let Ok(procs) = fs::read_dir("/proc") else {
        return found;
    };
    for proc in procs.flatten() {
        let Some(other) = proc
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<i32>().ok())
        else {
            continue;
        };
        if other == pid {
            continue;
        }
        let Ok(fds) = fs::read_dir(proc.path().join("fd")) else {
            continue;
        };
        let writes = fds.flatten().any(|fd| {
            fs::read_link(fd.path()).is_ok_and(|l| l == target)
                && fs::symlink_metadata(fd.path()).is_ok_and(|m| m.mode() & 0o200 != 0)
        });
        if writes {
            let cmdline = fs::read(proc.path().join("cmdline")).unwrap_or_default();
            let args: Vec<_> = nul_list(&cmdline).iter().map(|a| show(a)).collect();
            found.push(format!("{other}: {}", args.join(" ")));
        }
    }
    found
}

/// Copies what waits in a pipe with tee(2), which leaves it there.
fn peek_pipe(pipe: &File) -> (Vec<u8>, bool) {
    let mut poll = libc::pollfd {
        fd: pipe.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let mut ends = [0; 2];
    unsafe {
        libc::poll(&mut poll, 1, 0);
        if libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
            return (Vec::new(), false);
        }
    }
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
    let n = unsafe {
        libc::fcntl(write.as_raw_fd(), libc::F_SETPIPE_SZ, PEEK_BYTES);
        libc::tee(
            pipe.as_raw_fd(),
            write.as_raw_fd(),
            PEEK_BYTES,
            libc::SPLICE_F_NONBLOCK,
        )
    };
    drop(write);
    let mut copy = Vec::new();
    if n > 0 {
        let _ = File::from(read).read_to_end(&mut copy);
    }
    (copy, poll.revents & libc::POLLHUP != 0)
}

fn readable(pid: i32) -> bool {
    let link = fs::symlink_metadata(format!("/proc/{pid}/fd/0"));
    link.is_ok_and(|m| m.mode() & 0o400 != 0)
}

fn position(pid: i32) -> u64 {
    fs::read_to_string(format!("/proc/{pid}/fdinfo/0"))
        .ok()
        .and_then(|t| t.lines().next()?.strip_prefix("pos:")?.trim().parse().ok())
        .unwrap_or(0)
}

pub fn input(pid: i32) -> Input {
    let link = PathBuf::from(format!("/proc/{pid}/fd/0"));
    let target = fs::read_link(&link).unwrap_or_default();
    let mut found = Input {
        kind: InputKind::Other,
        path: show(target.as_os_str().as_bytes()),
        dev: 0,
        ino: 0,
        available: 0,
        at_end: false,
        writers: Vec::new(),
        peek_sha256: String::new(),
        peek: String::new(),
    };
    let Ok(meta) = fs::metadata(&link) else {
        return found;
    };
    (found.dev, found.ino) = (meta.dev(), meta.ino());
    let kind = meta.file_type();
    let mut peek = Vec::new();
    if kind.is_char_device() {
        let major = libc::major(meta.rdev());
        found.kind = match (major, libc::minor(meta.rdev())) {
            (1, 3) => InputKind::Empty,
            // sudo started with descriptor 0 closed: glibc opens /dev/full, write-only.
            (1, 7) if !readable(pid) => InputKind::Empty,
            (4 | 5 | 136..=143, _) => InputKind::Terminal,
            _ => InputKind::Other,
        };
    } else if kind.is_fifo() {
        found.kind = InputKind::Pipe;
        found.writers = writers(pid, &target);
        if let Ok(pipe) = File::open(&link) {
            let mut waiting: libc::c_int = 0;
            unsafe { libc::ioctl(pipe.as_raw_fd(), libc::FIONREAD, &mut waiting) };
            found.available = waiting.try_into().unwrap_or(0);
            (peek, found.at_end) = peek_pipe(&pipe);
        }
    } else if kind.is_file() {
        use std::os::unix::fs::FileExt;
        found.kind = InputKind::File;
        found.writers = writers(pid, &target);
        let at = position(pid);
        found.available = meta.len().saturating_sub(at);
        found.at_end = true;
        // A new open file description: sudo's own position does not move.
        if let Ok(file) = File::open(&link) {
            peek.resize(PEEK_BYTES, 0);
            let n = file.read_at(&mut peek, at).unwrap_or(0);
            peek.truncate(n);
        }
    }
    found.peek_sha256 = hex(&peek);
    found.peek = show(&peek[..peek.len().min(400)]);
    found
}

pub fn report(pid: i32) -> std::io::Result<Report> {
    let proc = PathBuf::from(format!("/proc/{pid}"));
    let argv = nul_list(&fs::read(proc.join("cmdline"))?);
    let env = nul_list(&fs::read(proc.join("environ"))?);
    let uid = status_uid(pid).ok_or_else(|| std::io::Error::other("no uid"))?;
    let cwd_link = proc.join("cwd");
    let cwd = fs::read_link(&cwd_link)?;
    let cwd_meta = fs::metadata(&cwd_link)?;

    let mut report = Report {
        pid,
        exe: show(fs::read_link(proc.join("exe"))?.as_os_str().as_bytes()),
        requester_uid: uid,
        argv: argv.iter().map(|a| show(a)).collect(),
        cwd: show(cwd.as_os_str().as_bytes()),
        cwd_id: (cwd_meta.dev(), cwd_meta.ino()),
        operation: None,
        parse_error: None,
        target_user: None,
        target_group: None,
        shell: None,
        resolved_command: None,
        command_target: None,
        command_file: None,
        changeable_arguments: Vec::new(),
        preserved_env: Vec::new(),
        input: input(pid),
    };
    match cli::parse(&argv) {
        Err(error) => report.parse_error = Some(error),
        Ok(options) => derive(&mut report, &options, &env, &cwd_link),
    }
    Ok(report)
}

/// Everything that repeats sudo's own decisions, and so could differ from them.
fn derive(report: &mut Report, o: &Options, env: &[Vec<u8>], cwd: &Path) {
    let operation = o.operation();
    report.operation = Some(operation);
    let requester = account_by_uid(report.requester_uid);
    let target = match (&o.user, &o.group) {
        (Some(user), _) => account_by_name_or_id(user),
        (None, Some(_)) => account_by_uid(report.requester_uid),
        (None, None) => account_by_uid(0),
    };
    report.target_user = target.as_ref().map(|t| t.name.clone());
    report.target_group = match &o.group {
        Some(group) => match group.strip_prefix('#') {
            Some(id) => id.parse().ok().and_then(group_name),
            None => Some(group.clone()),
        },
        None => target.as_ref().and_then(|t| group_name(t.gid)),
    };
    let path = secure_path().unwrap_or_else(|| {
        String::from_utf8_lossy(first_env(env, "PATH").unwrap_or_default()).into_owned()
    });
    let shell = match operation {
        Operation::Login => target.map(|t| t.shell.into_bytes()),
        // An unset or non-UTF-8 SHELL makes sudo-rs use the requester's own shell.
        Operation::Shell => first_env(env, "SHELL")
            .filter(|s| std::str::from_utf8(s).is_ok())
            .map(<[u8]>::to_vec)
            .or_else(|| requester.map(|r| r.shell.into_bytes())),
        _ => None,
    };
    report.shell = shell.as_deref().map(show);
    let command = match operation {
        Operation::Shell | Operation::Login => shell,
        Operation::Run => o.command.first().cloned(),
        _ => None,
    };
    let resolved = command.and_then(|c| resolve(cwd, &c, &path));
    if let Some(resolved) = resolved {
        report.command_file = file_id(&resolved, report.requester_uid);
        report.command_target = fs::canonicalize(&resolved)
            .ok()
            .map(|t| show(t.as_os_str().as_bytes()));
        // `cwd` is the /proc link, which canonicalize has already followed.
        report.resolved_command = Some(show(resolved.as_os_str().as_bytes()));
    }
    // sudo resolves the command first and only then changes directory.
    let args_base = o.chdir.as_ref().map_or(cwd.to_owned(), |d| cwd.join(d));
    for arg in o.command.iter().skip(1) {
        let path = args_base.join(OsStr::from_bytes(arg));
        if let Some(id) = file_id(
            &fs::canonicalize(&path).unwrap_or(path),
            report.requester_uid,
        ) {
            if id.changeable {
                report.changeable_arguments.push((show(arg), id));
            }
        }
    }
    report.preserved_env = o
        .preserve_env
        .iter()
        .filter_map(|name| Some((name.clone(), show(first_env(env, name)?))))
        .collect();
}

/// What changed between two reports of the same sudo process.
pub fn differences(before: &Report, after: &Report) -> Vec<&'static str> {
    let mut changed = Vec::new();
    let mut check = |same: bool, name| {
        if !same {
            changed.push(name);
        }
    };
    check(before.argv == after.argv, "argv");
    check(
        before.cwd == after.cwd && before.cwd_id == after.cwd_id,
        "cwd",
    );
    check(
        before.command_target == after.command_target && before.command_file == after.command_file,
        "command file",
    );
    check(
        before.changeable_arguments == after.changeable_arguments,
        "argument file",
    );
    let id = |i: &Input| (i.kind, i.dev, i.ino, i.available, i.peek_sha256.clone());
    check(id(&before.input) == id(&after.input), "standard input");
    changed
}
