//! Reading a real process that calls itself sudo. What the real sudo makes of the same arguments is
//! compared in a virtual machine (`pam/protocol-v2/test_sudo.py`).

use std::{
    fs::{self, File},
    io::Write,
    os::unix::process::CommandExt,
    path::Path,
    process::{Child, Command, Stdio},
};

use alohomora_protocol::{load, ApprovalRequest, Input, Operation, Sudo};
use prost::Message;

use super::{processes::*, reading::Reading};
use crate::{root_core::requests::text, test_support::TempDir};

/// It waits, and is ended when dropped.
struct Waiting(Child);

impl Drop for Waiting {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Waiting {
    /// A shell under the name of sudo, which ignores these arguments.
    fn start(directory: &Path, input: Stdio, arguments: &[&str]) -> Self {
        let script = directory.join("wait");
        fs::write(&script, "sleep 60 &\nwait\n").unwrap();
        let mut command = Command::new("bash");
        command.arg0("sudo").arg(&script).args(arguments);
        command.current_dir(directory).stdin(input);
        command.env("KEPT", "a value").env("PATH", "/usr/bin:/bin");
        Self(command.spawn().unwrap())
    }

    fn pid(&self) -> u32 {
        self.0.id()
    }

    /// Once it is the shell, and not still this program.
    fn read(&self) -> Reading {
        loop {
            let reading = Reading::of(self.pid());
            let name = fs::read(format!("/proc/{}/comm", self.pid())).unwrap();
            if name == b"bash\n" {
                return reading.unwrap();
            }
        }
    }

    fn request(&self) -> Sudo {
        let reading = self.read();
        let writers = match reading.reads_a_pipe() {
            true => writers(self.pid()),
            false => vec![],
        };
        reading.to_request(writers)
    }
}

fn waiting(directory: &TempDir, input: Stdio) -> Waiting {
    Waiting::start(directory.path(), input, &["x", ""])
}

#[test]
fn it_reads_who_asks_for_what() {
    let directory = TempDir::new();
    let sudo = waiting(&directory, Stdio::null());
    let request = sudo.request();
    let place = directory.path().canonicalize().unwrap();
    let script = place.join("wait");
    let script = script.to_str().unwrap();
    let arguments = ["sudo", script, "x", ""];
    assert_eq!(
        request.argv,
        arguments.map(|argument| text(argument.as_bytes()))
    );
    assert_eq!(
        request.working_directory,
        place.as_os_str().as_encoded_bytes()
    );
    assert_eq!(request.operation(), Operation::Run);
    assert_eq!(request.target_user.as_deref(), Some("root"));
    assert_eq!(request.target_group.as_deref(), Some("root"));
    assert_eq!(request.resolved_command.as_deref(), Some(script.as_bytes()));
    assert_eq!(request.command_target, None);
    assert_eq!(request.changeable_files, [script.as_bytes()]);
    assert!(!request.non_interactive);

    let uid = rustix::process::getuid().as_raw();
    let requester = requester(sudo.pid(), uid);
    assert_eq!(real_uid(sudo.pid()).unwrap(), uid);
    assert_eq!(requester.uid, uid);
    assert_eq!(requester.chain[0].pid, sudo.pid());
    // It is no sudo, and that shows.
    let spoof = requester.chain[0].spoof.as_ref().unwrap();
    assert!(spoof.real_executable.as_ref().unwrap().ends_with(b"/bash"));
    assert_eq!(requester.chain[1].pid, std::process::id());
    assert_eq!(requester.chain.last().unwrap().pid, 1);

    // The phone takes it.
    let request = ApprovalRequest {
        request_id: vec![1; 32],
        lifetime_ms: 1,
        requester: Some(requester),
        answer_key: vec![1; 32],
        action: Some(super::Action::Sudo(request)),
        ..ApprovalRequest::default()
    };
    load::<ApprovalRequest>(&request.encode_to_vec()).unwrap();
}

#[test]
fn every_kind_of_input_is_told_apart() {
    let directory = TempDir::new();
    let file = directory.path().join("input");
    fs::write(&file, "text").unwrap();
    let kind = |input| waiting(&directory, input).request();

    let empty = kind(Stdio::null());
    assert_eq!(
        (empty.standard_input(), &empty.input_path),
        (Input::Empty, &None)
    );
    let from_file = kind(File::open(&file).unwrap().into());
    assert_eq!(from_file.standard_input(), Input::File);
    let path = file
        .canonicalize()
        .unwrap()
        .into_os_string()
        .into_encoded_bytes();
    assert_eq!(from_file.input_path.as_ref(), Some(&path));

    // As the C library leaves a closed input.
    let closed = fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    assert_eq!(kind(closed.into()).standard_input(), Input::Empty);
    let endless = File::open("/dev/zero").unwrap();
    assert_eq!(kind(endless.into()).standard_input(), Input::Other);

    // What a large heredoc is.
    let deleted = File::open(&file).unwrap();
    fs::remove_file(&file).unwrap();
    let deleted = kind(deleted.into());
    assert_eq!(deleted.standard_input(), Input::File);
    assert!(deleted.input_path.unwrap().ends_with(b" (deleted)"));

    let mut sudo = waiting(&directory, Stdio::piped());
    let before = sudo.read().seen();
    let request = sudo.request();
    assert_eq!(request.standard_input(), Input::Pipe);
    let own = std::process::id();
    let writers: Vec<_> = request
        .input_writers
        .iter()
        .map(|writer| writer.pid)
        .collect();
    assert_eq!(writers, [own]);
    // A slow writer is no change.
    sudo.0.stdin.as_mut().unwrap().write_all(b"more").unwrap();
    assert_eq!(sudo.read().seen(), before);
}

#[test]
fn what_changes_is_seen() {
    let directory = TempDir::new();
    let place = directory.path().canonicalize().unwrap();
    let write = |name: &str, contents: &str| fs::write(place.join(name), contents).unwrap();
    write("argument", "one");
    write("input", "one");
    let input = File::open(place.join("input")).unwrap();
    let sudo = Waiting::start(&place, input.into(), &["argument", "missing"]);
    let mut before = sudo.read().seen();
    assert_eq!(sudo.read().seen(), before);
    let mut changes = |what: &str| {
        let now = sudo.read().seen();
        assert_ne!(now, before, "{what}");
        before = now;
    };
    write("argument", "two");
    changes("an argument's file");
    write("input", "two");
    changes("the input");
    write("missing", "");
    changes("a file that was not there");
    write("wait", "sleep 60 &\nwait\n# \n");
    changes("the command");
    fs::rename(place.join("argument"), place.join("other")).unwrap();
    changes("a file that is gone");
    fs::rename(&place, place.with_extension("moved")).unwrap();
    changes("the directory");
    fs::rename(place.with_extension("moved"), &place).unwrap();

    // Nothing that has nothing to do with it.
    let before = sudo.read().seen();
    write("unrelated", "");
    assert_eq!(sudo.read().seen(), before);
}

#[test]
fn a_process_that_has_ended_cannot_be_read() {
    let directory = TempDir::new();
    let sudo = waiting(&directory, Stdio::null());
    let (pid, seen) = (sudo.pid(), sudo.read().seen());
    assert!(super::is_still(pid, seen));
    drop(sudo);
    assert!(!super::is_still(pid, seen));
}
