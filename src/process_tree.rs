//! Generic, read-only inspection of the Linux process tree via `/proc`.
//!
//! This module only knows how to walk parent links; it carries no policy about
//! which ancestors are interesting. Callers supply predicates.

use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};

/// Maximum number of ancestors visited, guarding against pathological trees.
pub const MAX_ANCESTOR_DEPTH: usize = 64;

/// The subset of `/proc/<pid>/stat` we care about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEntry {
    pub pid: u32,
    pub ppid: u32,
    /// Kernel `comm` (executable name, truncated by the kernel to 15 bytes).
    pub comm: String,
}

/// Why a process-chain walk stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainEnd {
    /// Reached pid 1 (or a process whose parent is 0).
    Root,
    /// The parent could not be read (it exited, or is not visible).
    ParentExited,
    /// A parent link pointed back at an already visited process.
    Cycle,
    /// The walk was cut off at the caller's entry limit.
    DepthLimit,
}

/// A view of a procfs mount. `ProcTree::system()` reads the real `/proc`;
/// tests can point it at a synthetic directory.
#[derive(Debug, Clone)]
pub struct ProcTree {
    root: PathBuf,
}

impl ProcTree {
    pub fn system() -> Self {
        Self::with_root("/proc")
    }

    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `<root>/<pid>`: where this process's `/proc` files (and `root`, `cwd`) live.
    pub fn pid_dir(&self, pid: u32) -> PathBuf {
        self.root.join(pid.to_string())
    }

    /// Read and parse `<root>/<pid>/stat`. Returns `None` if the process is
    /// gone or the file cannot be parsed.
    pub fn entry(&self, pid: u32) -> Option<ProcessEntry> {
        let raw = fs::read(self.root.join(pid.to_string()).join("stat")).ok()?;
        parse_stat(pid, &raw)
    }

    /// Target of `<root>/<pid>/exe`; `None` if unreadable (kernel thread, no permission, gone).
    pub fn exe(&self, pid: u32) -> Option<PathBuf> {
        fs::read_link(self.root.join(pid.to_string()).join("exe")).ok()
    }

    /// Whether the argument area of `pid` was remapped: the kernel keeps the
    /// environment directly after the arguments, so `arg_end != env_start`
    /// (stat fields 49 and 50) means `prctl(PR_SET_MM_*)` or similar moved it.
    /// `None` if the fields are missing or zero.
    pub fn arg_area_moved(&self, pid: u32) -> Option<bool> {
        let raw = fs::read(self.root.join(pid.to_string()).join("stat")).ok()?;
        parse_arg_area_moved(&raw)
    }

    /// When it started, in clock ticks since the machine did.
    pub fn started(&self, pid: u32) -> Option<u64> {
        self.stat_field(pid, 22)?.parse().ok()
    }

    /// A field of `stat` by its number in proc(5), from the third on.
    pub fn stat_field(&self, pid: u32, number: usize) -> Option<String> {
        let raw = fs::read(self.pid_dir(pid).join("stat")).ok()?;
        let close = raw.iter().rposition(|&b| b == b')')?;
        let rest = std::str::from_utf8(&raw[close + 1..]).ok()?;
        let field = rest.split_whitespace().nth(number.checked_sub(3)?)?;
        Some(field.to_owned())
    }

    pub fn parent_pid(&self, pid: u32) -> Option<u32> {
        self.entry(pid).map(|e| e.ppid)
    }

    /// Iterate over the ancestors of `pid` (parent first), excluding `pid`
    /// itself. Stops at the root of the tree (ppid 0), at an unreadable
    /// process, on a cycle, or after [`MAX_ANCESTOR_DEPTH`] ancestors.
    pub fn ancestors(&self, pid: u32) -> Ancestors<'_> {
        Ancestors {
            tree: self,
            next: self.parent_pid(pid),
            seen: HashSet::from([pid]),
            remaining: MAX_ANCESTOR_DEPTH,
        }
    }

    /// Walk from `pid` up through its ancestors, returning the readable
    /// processes (starting process first) and why the walk stopped. At most
    /// `max_entries` entries are returned. If `pid` itself is unreadable the
    /// result is empty with [`ChainEnd::ParentExited`].
    pub fn walk(&self, pid: u32, max_entries: usize) -> (Vec<ProcessEntry>, ChainEnd) {
        let mut chain: Vec<ProcessEntry> = Vec::new();
        let mut seen = HashSet::new();
        let mut next = pid;
        loop {
            let Some(entry) = self.entry(next) else {
                return (chain, ChainEnd::ParentExited);
            };
            seen.insert(entry.pid);
            let ppid = entry.ppid;
            let is_root = entry.pid == 1 || ppid == 0;
            chain.push(entry);
            if is_root {
                return (chain, ChainEnd::Root);
            }
            if seen.contains(&ppid) {
                return (chain, ChainEnd::Cycle);
            }
            if chain.len() >= max_entries {
                return (chain, ChainEnd::DepthLimit);
            }
            next = ppid;
        }
    }

    /// First ancestor (nearest first) for which `pred` returns true.
    pub fn find_ancestor(
        &self,
        pid: u32,
        mut pred: impl FnMut(&ProcessEntry) -> bool,
    ) -> Option<ProcessEntry> {
        self.ancestors(pid).find(|e| pred(e))
    }
}

pub struct Ancestors<'a> {
    tree: &'a ProcTree,
    next: Option<u32>,
    seen: HashSet<u32>,
    remaining: usize,
}

impl Iterator for Ancestors<'_> {
    type Item = ProcessEntry;

    fn next(&mut self) -> Option<ProcessEntry> {
        let pid = self.next.take()?;
        if pid == 0 || self.remaining == 0 || !self.seen.insert(pid) {
            return None;
        }
        self.remaining -= 1;
        let entry = self.tree.entry(pid)?;
        self.next = Some(entry.ppid);
        Some(entry)
    }
}

/// Fields 48-51 of stat are arg_start, arg_end, env_start, env_end. Parsed
/// after the last `)` (index 0 there is field 3).
fn parse_arg_area_moved(raw: &[u8]) -> Option<bool> {
    let close = raw.iter().rposition(|&b| b == b')')?;
    let rest = std::str::from_utf8(&raw[close + 1..]).ok()?;
    let f: Vec<u64> = rest
        .split_whitespace()
        .skip(45)
        .take(4)
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    let [arg_start, arg_end, env_start, env_end] = f[..] else {
        return None;
    };
    if [arg_start, arg_end, env_start, env_end].contains(&0) {
        return None;
    }
    Some(arg_end != env_start)
}

/// Parse the contents of a `/proc/<pid>/stat` file.
///
/// Format: `pid (comm) state ppid ...`. `comm` may itself contain spaces and
/// parentheses, so it is delimited by the first `(` and the *last* `)`.
fn parse_stat(pid: u32, raw: &[u8]) -> Option<ProcessEntry> {
    let open = raw.iter().position(|&b| b == b'(')?;
    let close = raw.iter().rposition(|&b| b == b')')?;
    if close < open {
        return None;
    }
    let comm = String::from_utf8_lossy(&raw[open + 1..close]).into_owned();
    let rest = std::str::from_utf8(&raw[close + 1..]).ok()?;
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    let ppid = fields.next()?.parse().ok()?;
    Some(ProcessEntry { pid, ppid, comm })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    fn fake_proc(entries: &[(u32, &str, u32)]) -> (TempDir, ProcTree) {
        let dir = TempDir::new();
        for (pid, comm, ppid) in entries {
            let p = dir.path().join(pid.to_string());
            fs::create_dir_all(&p).unwrap();
            fs::write(
                p.join("stat"),
                format!("{pid} ({comm}) S {ppid} {pid} {pid} 0 -1 4194560 100 0 0 0\n"),
            )
            .unwrap();
        }
        let tree = ProcTree::with_root(dir.path());
        (dir, tree)
    }

    #[test]
    fn parses_simple_stat() {
        let e = parse_stat(42, b"42 (bash) S 7 42 42 0").unwrap();
        assert_eq!(
            e,
            ProcessEntry {
                pid: 42,
                ppid: 7,
                comm: "bash".into()
            }
        );
    }

    #[test]
    fn parses_comm_with_spaces_and_parens() {
        let e = parse_stat(5, b"5 (my (weird) prog) R 99 5 5 0").unwrap();
        assert_eq!(e.comm, "my (weird) prog");
        assert_eq!(e.ppid, 99);
    }

    #[test]
    fn rejects_malformed_stat() {
        assert!(parse_stat(1, b"").is_none());
        assert!(parse_stat(1, b"1 bash S 0").is_none());
        assert!(parse_stat(1, b"1 (bash)").is_none());
        assert!(parse_stat(1, b"1 (bash) S notanumber").is_none());
        assert!(parse_stat(1, b") (").is_none());
    }

    #[test]
    fn parent_pid_and_missing_process() {
        let (_d, tree) = fake_proc(&[(10, "child", 5), (5, "parent", 1)]);
        assert_eq!(tree.parent_pid(10), Some(5));
        assert_eq!(tree.parent_pid(999), None);
    }

    #[test]
    fn ancestors_walk_up_nearest_first_and_stop_at_root() {
        let (_d, tree) = fake_proc(&[(30, "leaf", 20), (20, "mid", 10), (10, "top", 0)]);
        let comms: Vec<_> = tree.ancestors(30).map(|e| e.comm).collect();
        assert_eq!(comms, ["mid", "top"]);
    }

    #[test]
    fn ancestors_stop_at_missing_parent() {
        let (_d, tree) = fake_proc(&[(30, "leaf", 20)]);
        assert_eq!(tree.ancestors(30).count(), 0);
        assert_eq!(tree.ancestors(12345).count(), 0);
    }

    #[test]
    fn ancestors_survive_cycles() {
        let (_d, tree) = fake_proc(&[(1, "a", 2), (2, "b", 3), (3, "c", 1)]);
        let pids: Vec<_> = tree.ancestors(1).map(|e| e.pid).collect();
        assert_eq!(pids, [2, 3]);
    }

    #[test]
    fn ancestors_respect_depth_limit() {
        let n = (MAX_ANCESTOR_DEPTH as u32) + 20;
        let entries: Vec<(u32, &str, u32)> = (1..=n).map(|p| (p, "p", p + 1)).collect();
        let (_d, tree) = fake_proc(&entries);
        assert_eq!(tree.ancestors(1).count(), MAX_ANCESTOR_DEPTH);
    }

    #[test]
    fn walk_reaches_root() {
        let (_d, tree) = fake_proc(&[(30, "leaf", 20), (20, "mid", 1), (1, "init", 0)]);
        let (chain, end) = tree.walk(30, 16);
        assert_eq!(chain.iter().map(|e| e.pid).collect::<Vec<_>>(), [30, 20, 1]);
        assert_eq!(end, ChainEnd::Root);
    }

    #[test]
    fn walk_parent_exited_and_missing_start() {
        let (_d, tree) = fake_proc(&[(30, "leaf", 20)]);
        let (chain, end) = tree.walk(30, 16);
        assert_eq!(chain.len(), 1);
        assert_eq!(end, ChainEnd::ParentExited);
        let (chain, end) = tree.walk(999, 16);
        assert!(chain.is_empty());
        assert_eq!(end, ChainEnd::ParentExited);
    }

    #[test]
    fn walk_detects_cycle_and_depth_limit() {
        let (_d, tree) = fake_proc(&[(1, "a", 2), (2, "b", 3), (3, "c", 2)]);
        // pid 1 is treated as root, so start from 2 for the cycle
        let (chain, end) = tree.walk(2, 16);
        assert_eq!(chain.len(), 2);
        assert_eq!(end, ChainEnd::Cycle);
        let entries: Vec<(u32, &str, u32)> = (2..=40).map(|p| (p, "p", p + 1)).collect();
        let (_d, tree) = fake_proc(&entries);
        let (chain, end) = tree.walk(2, 16);
        assert_eq!(chain.len(), 16);
        assert_eq!(end, ChainEnd::DepthLimit);
    }

    #[test]
    fn find_ancestor_returns_nearest_match() {
        let (_d, tree) = fake_proc(&[
            (40, "secret-tool", 30),
            (30, "wrapper", 20),
            (20, "sudo", 15),
            (15, "sudo", 10),
            (10, "bash", 0),
        ]);
        let found = tree.find_ancestor(40, |e| e.comm == "sudo").unwrap();
        assert_eq!(found.pid, 20);
        assert!(tree.find_ancestor(40, |e| e.comm == "nope").is_none());
        // the starting process itself is never considered
        assert!(tree
            .find_ancestor(40, |e| e.comm == "secret-tool")
            .is_none());
    }

    #[test]
    fn system_tree_sees_current_process() {
        let tree = ProcTree::system();
        let me = tree.entry(std::process::id()).unwrap();
        assert_eq!(tree.parent_pid(me.pid), Some(me.ppid));
        assert!(!me.comm.is_empty());
    }
}

#[cfg(test)]
mod arg_area_tests {
    use super::*;

    fn stat(comm: &str, tail: &str) -> Vec<u8> {
        // fields 3..=47 filler (45 values), then fields 48..=51
        let filler = vec!["0"; 45].join(" ");
        format!("7 ({comm}) S {} {tail}\n", &filler[2..]).into_bytes()
    }

    #[test]
    fn contiguous_area_is_not_moved() {
        assert_eq!(
            parse_arg_area_moved(&stat("sh", "100 200 200 300")),
            Some(false)
        );
    }

    #[test]
    fn gap_between_args_and_env_is_moved() {
        assert_eq!(
            parse_arg_area_moved(&stat("sh", "100 200 900 1000")),
            Some(true)
        );
    }

    #[test]
    fn comm_with_parens_and_spaces_is_handled() {
        assert_eq!(
            parse_arg_area_moved(&stat("a) (b c", "1 2 3 4")),
            Some(true)
        );
    }

    #[test]
    fn missing_or_zero_fields_give_none() {
        assert_eq!(parse_arg_area_moved(b"7 (sh) S 1 0 0\n"), None);
        assert_eq!(parse_arg_area_moved(&stat("sh", "0 0 0 0")), None);
        assert_eq!(parse_arg_area_moved(&stat("sh", "1 2 3")), None);
    }
}
