//! Which sudo is asking. The two kinds do not read everything alike, and do not run everything alike.

use std::path::Path;

use crate::process_tree::ProcTree;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// sudo-rs. Only if that is proven.
    Rs,
    /// sudo 1.9, or anything else. Less is taken for certain here.
    Other,
}

/// What only sudo 1.9 loads: its rules, and a library of its own.
const LIBRARIES: [&str; 2] = ["sudoers.so", "libsudo_util"];

impl Kind {
    pub fn of(pid: u32) -> Self {
        let directory = ProcTree::system().pid_dir(pid);
        let program = std::fs::read_link(directory.join("exe"));
        let maps = std::fs::read(directory.join("maps"));
        match (program, maps) {
            (Ok(program), Ok(maps)) => Self::from(&program, &String::from_utf8_lossy(&maps)),
            _ => Self::Other,
        }
    }

    fn from(program: &Path, maps: &str) -> Self {
        let is_rs = program.ends_with("sudo-rs") || program == Path::new("/usr/lib/cargo/bin/sudo");
        match is_rs && !LIBRARIES.iter().any(|library| maps.contains(library)) {
            true => Self::Rs,
            false => Self::Other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_is_proven_to_be_sudo_rs_is() {
        let kind = |program: &str, maps: &str| Kind::from(Path::new(program), maps);
        let own = "7f00-7f01 r--p 0 08:01 1 /usr/lib/x86_64-linux-gnu/libpam.so.0";
        assert_eq!(kind("/usr/lib/cargo/bin/sudo", own), Kind::Rs);
        assert_eq!(kind("/usr/bin/sudo-rs", own), Kind::Rs);
        for program in [
            "/usr/bin/sudo",
            "/usr/bin/sudo.ws",
            "/home/a/cargo/bin/sudo",
            "/usr/lib/cargo/bin/sudo (deleted)",
        ] {
            assert_eq!(kind(program, own), Kind::Other, "{program}");
        }
        for library in [
            "/usr/libexec/sudo/sudoers.so",
            "/usr/libexec/sudo/libsudo_util.so.0.0.0",
        ] {
            assert_eq!(kind("/usr/bin/sudo-rs", library), Kind::Other);
        }
        assert_eq!(Kind::of(std::process::id()), Kind::Other);
    }
}
