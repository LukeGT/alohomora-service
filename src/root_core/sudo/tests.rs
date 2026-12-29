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
    /// A shell under the name of sudo. It runs a script with the name of the command, and ignores the
    /// arguments.
    fn start(directory: &Path, input: Stdio, name: &str, arguments: &[&str]) -> Self {
        let script = directory.join(name);
        fs::write(&script, "sleep 60 &\nwait\n").unwrap();
        let mut command = Command::new("bash");
        command.arg0("sudo").arg(name).args(arguments);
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
    let script = directory.path().join("wait");
    Waiting::start(
        directory.path(),
        input,
        script.to_str().unwrap(),
        &["x", ""],
    )
}

#[test]
fn it_reads_who_asks_for_what() {
    let directory = TempDir::new();
    let sudo = waiting(&directory, Stdio::null());
    let request = sudo.request();
    let place = directory.path().canonicalize().unwrap();
    let script = directory.path().join("wait");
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

/// Whether an approval would still count after each change.
fn still(sudo: &Waiting, changes: &[(&str, &dyn Fn(), bool)]) {
    let mut before = sudo.read().seen();
    for (what, change, expected) in changes {
        change();
        let now = sudo.read().seen();
        assert_eq!(now == before, *expected, "{what}");
        before = now;
    }
}

fn append(path: &Path) {
    let file = fs::OpenOptions::new().append(true).create(true).open(path);
    file.unwrap().write_all(b"\n").unwrap();
}

#[test]
fn data_may_change_and_the_program_may_not() {
    let directory = TempDir::new();
    let place = directory.path().canonicalize().unwrap();
    let [log, input, missing, program] =
        ["live.log", "input", "missing", "tool"].map(|name| place.join(name));
    append(&log);
    append(&input);
    let command = program.to_str().unwrap();
    let from = File::open(&input).unwrap().into();
    let sudo = Waiting::start(&place, from, command, &["live.log", "missing"]);
    assert!(sudo
        .request()
        .changeable_files
        .contains(&log.into_os_string().into_encoded_bytes()));
    let log = place.join("live.log");
    still(
        &sudo,
        &[
            ("a log", &|| append(&log), true),
            ("the input", &|| append(&input), true),
            ("a new file", &|| append(&missing), true),
            (
                "a file that is gone",
                &|| fs::remove_file(&log).unwrap(),
                true,
            ),
            ("the program", &|| append(&program), false),
        ],
    );
}

#[test]
fn a_script_may_not_change() {
    let directory = TempDir::new();
    let place = directory.path().canonicalize().unwrap();
    let [script, data, input] = ["script", "data", "input"].map(|name| place.join(name));
    for path in [&script, &data, &input] {
        append(path);
    }
    let null = Stdio::null();
    let sudo = Waiting::start(&place, null, "sh", &["-e", "script", "data"]);
    still(
        &sudo,
        &[
            ("its data", &|| append(&data), true),
            ("the script", &|| append(&script), false),
        ],
    );
    let from = || File::open(&input).unwrap().into();
    let sudo = Waiting::start(&place, from(), "sh", &["script"]);
    still(&sudo, &[("the script's input", &|| append(&input), true)]);
    let sudo = Waiting::start(&place, from(), "sh", &[]);
    still(
        &sudo,
        &[("the script at the input", &|| append(&input), false)],
    );

    // The file that BASH_ENV names is listed too.
    let sudo = Waiting::start(&place, Stdio::null(), "BASH_ENV=data", &["true"]);
    let listed = data.clone().into_os_string().into_encoded_bytes();
    assert_eq!(sudo.request().changeable_files, [listed]);
    still(&sudo, &[("a file in BASH_ENV", &|| append(&data), false)]);
}

#[test]
fn two_hundred_files_are_counted() {
    let directory = TempDir::new();
    let place = directory.path().canonicalize().unwrap();
    let names: Vec<_> = (0..200).map(|number| format!("{number}.log")).collect();
    names.iter().for_each(|name| append(&place.join(name)));
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    let sudo = Waiting::start(&place, Stdio::null(), "rm", &names);
    let request = sudo.request();
    assert_eq!(request.argv.len(), 202);
    assert_eq!(request.changeable_files.len(), 32);
    assert_eq!(request.omitted_changeable_files, 168);
    assert!(request.changeable_files[0].ends_with(b"/0.log"));

    // Long paths leave room for the rest of the request.
    let deep = place.join("d".repeat(250)).join("d".repeat(250));
    fs::create_dir_all(&deep).unwrap();
    let paths: Vec<_> = (0..200)
        .map(|number| deep.join(format!("{number}")))
        .collect();
    paths.iter().for_each(|path| append(path));
    let paths: Vec<_> = paths.iter().map(|path| path.to_str().unwrap()).collect();
    let request = Waiting::start(&place, Stdio::null(), "rm", &paths).request();
    let listed = request.changeable_files.len();
    assert!((20..32).contains(&listed), "{listed}");
    assert_eq!(request.omitted_changeable_files as usize, 200 - listed);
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
