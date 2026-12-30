//! Reading a real process that calls itself sudo. What the real sudo makes of the same arguments is
//! compared in a virtual machine (`tests/vm/test_sudo.py`).

use std::{
    fs::{self, File},
    io::Write,
    os::unix::process::CommandExt,
    path::Path,
    process::{Child, Command, Stdio},
};

use alohomora_protocol::{load, ApprovalRequest, Input, Operation, Sudo};
use prost::Message;

use std::{io::Read, os::fd::AsFd, os::unix::net::UnixStream, sync::Arc};

use rustix::process::{geteuid, Pid, Uid};
use tokio::net::UnixListener;

use super::{
    reading::Reading,
    report::Report,
    serve,
    sudoers::{SecurePath, Sudoers},
    ApprovedSudos,
};
use crate::{
    root_core::{
        processes::*,
        requests::{text, RequesterProcess, Requests, Settings},
        tests::support::Sample,
    },
    sudo_socket::{send, End, FromHelper, ToHelper},
    test_support::TempDir,
};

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

    /// Once it is the shell, and not still this program. Linux sets the name first and the environment
    /// last, and shows neither arguments nor environment in between.
    fn read(&self) -> Reading {
        let shown = |file| fs::read(format!("/proc/{}/{file}", self.pid())).unwrap();
        while shown("comm") != b"bash\n" || shown("environ").is_empty() {
            std::thread::yield_now();
        }
        // As it is on most machines. Only root can read what it is here.
        let sudoers = Sudoers {
            secure_path: SecurePath::Set("/usr/local/sbin:/usr/sbin:/usr/bin".into()),
            grace_seconds: 0,
        };
        Reading::with(self.pid(), &sudoers).unwrap()
    }

    fn request(&self) -> Sudo {
        let mut reading = self.read();
        reading.find_data(self.pid()).unwrap();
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
    let requester = requester(sudo.pid(), uid, &disguises(sudo.pid()));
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

/// As many as a command line can have. All of them exist, and the user can change them.
#[test]
fn fifty_thousand_files_are_read_in_time() {
    let directory = TempDir::new();
    let place = directory.path().canonicalize().unwrap();
    let names: Vec<_> = (0..50_000).map(|number| format!("{number}.log")).collect();
    for name in &names {
        File::create(place.join(name)).unwrap();
    }
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    let sudo = Waiting::start(&place, Stdio::null(), "rm", &names);
    sudo.read();
    let start = std::time::Instant::now();
    let report = Report::of(sudo.pid()).unwrap();
    println!("the report took {:?}", start.elapsed());
    let start = std::time::Instant::now();
    assert_eq!(Reading::of(sudo.pid()).unwrap().seen(), report.seen);
    println!("the second check took {:?}", start.elapsed());

    let (_, request) = report.check().unwrap();
    let omitted = request.omitted_arguments.as_ref().unwrap();
    assert_eq!(request.argv.len() + omitted.count as usize, 50_002);
    // Without root, it is not known where sudo looks for `rm`, which then is listed too.
    let command = usize::from(request.changeable_files[0] == b"rm");
    assert_eq!(request.changeable_files.len(), 32);
    let omitted = request.omitted_changeable_files as usize;
    assert_eq!(omitted, 50_000 - 32 + command);
    assert!(request.encoded_len() < 180 * 1024);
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
    let pid = sudo.pid();
    sudo.read();
    drop(sudo);
    assert!(Reading::of(pid).is_err());
}

#[test]
fn other_arguments_and_another_directory_are_something_else() {
    let directory = TempDir::new();
    let place = directory.path().canonicalize().unwrap();
    let seen = |arguments: &[&str]| {
        let sudo = Waiting::start(&place, Stdio::null(), "true", arguments);
        let seen = sudo.read().seen();
        seen
    };
    assert_eq!(seen(&["a", "b"]), seen(&["a", "b"]));
    assert_ne!(seen(&["a", "b"]), seen(&["a", "c"]));
    assert_ne!(seen(&["a", "b"]), seen(&["ab"]));

    // The directory of `-D` may not become another one.
    let [chosen, away] = ["chosen", "away"].map(|name| place.join(name));
    fs::create_dir(&chosen).unwrap();
    let sudo = Waiting::start(&place, Stdio::null(), "A=b", &["--chdir=chosen", "true"]);
    let replace = || {
        fs::rename(&chosen, &away).unwrap();
        fs::create_dir(&chosen).unwrap();
    };
    still(
        &sudo,
        &[
            ("nothing", &|| (), true),
            ("the directory", &replace, false),
        ],
    );
}

/// What is not there now may have been there when sudo looked, or may be when the command runs.
#[test]
fn what_is_not_there_is_listed() {
    let directory = TempDir::new();
    let place = directory.path().canonicalize().unwrap();
    let listed = |name: &str, arguments: &[&str]| {
        let sudo = Waiting::start(&place, Stdio::null(), name, arguments);
        let request = sudo.request();
        let own = |path: Vec<u8>| {
            let path = String::from_utf8(path).unwrap();
            path.replace(place.to_str().unwrap(), "~")
        };
        let files = request.changeable_files.into_iter().map(own);
        (
            request.resolved_command.map(own).unwrap(),
            files.collect::<Vec<_>>(),
        )
    };
    let own = |names: &[&str]| -> Vec<String> { names.iter().map(|&name| name.into()).collect() };
    let script = place.join("gone.sh");
    let script = script.to_str().unwrap();
    let (command, files) = listed("bash", &[script]);
    assert!(command.ends_with("/bash"), "{command}");
    assert_eq!(files, own(&["~/gone.sh"]));

    let gone = place.join("gone");
    let gone = gone.to_str().unwrap();
    assert_eq!(
        listed("A=b", &[gone, "x"]),
        ("~/gone".into(), own(&["~/gone"]))
    );
    // sudo looks for it, and does not find it.
    assert_eq!(
        listed("A=b", &["no-such-tool"]),
        ("no-such-tool".into(), own(&["no-such-tool"]))
    );
}

/// The way to the command as the user can bend it: sudo may have found another program than is there
/// now.
#[test]
fn a_command_that_can_come_to_mean_another_is_shown_as_typed() {
    let directory = TempDir::new();
    let place = directory.path().canonicalize().unwrap();
    std::os::unix::fs::symlink("/usr/bin", place.join("l")).unwrap();
    let words = [
        place.join("l/env").to_str().unwrap().to_owned(),
        "true".into(),
    ];
    let sudo = Waiting::start(&place, Stdio::null(), "A=b", &[&words[0], &words[1]]);
    let request = sudo.request();
    let typed = words[0].as_bytes();
    assert_eq!(request.resolved_command.as_deref(), Some(typed));
    assert_eq!(request.changeable_files, [typed]);
    // What it leads to now is there too, and is not the command.
    let real = Path::new("/usr/bin/env").canonicalize().unwrap();
    let real = real.into_os_string().into_encoded_bytes();
    assert_eq!(request.command_target, Some(real));
}

/// What the core says first to a helper of ours, whose report is about the process `sudo`. The core
/// takes helpers of `user`. Empty if it hangs up.
async fn first_answer(user: Uid, sudo: u32) -> String {
    let directory = TempDir::new();
    let socket = directory.path().join("socket");
    let listener = UnixListener::bind(&socket).unwrap();
    let store = Arc::new(Sample::new().store);
    let (requests, worker) = Requests::new(store.clone(), Settings::default());
    tokio::spawn(worker);
    tokio::spawn(async move {
        match serve(&listener, &requests, store, user, &ApprovedSudos::default()).await {}
    });
    let asking = tokio::task::spawn_blocking(move || {
        let mut stream = UnixStream::connect(socket).unwrap();
        let report = Report::of(sudo).unwrap().to_file().unwrap();
        let (_own, cores) = UnixStream::pair().unwrap();
        let descriptors = [report.as_fd(), cores.as_fd()];
        // It may have hung up already.
        let _ = send(&stream, &FromHelper::Ask, &descriptors);
        let mut answer = Vec::new();
        let mut byte = [0; 1];
        while matches!(stream.read(&mut byte), Ok(1)) && byte != *b"\n" {
            answer.push(byte[0]);
        }
        String::from_utf8(answer).unwrap()
    });
    asking.await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_helper_asks_only_for_its_own_sudo_and_as_root() {
    let own = geteuid();
    let parent = std::os::unix::process::parent_id();
    let answer = first_answer(own, parent).await;
    let answer = serde_json::from_str(&answer).unwrap();
    assert!(matches!(answer, ToHelper::Keep(_)), "{answer:?}");

    // Itself, and a child: processes that run, but did not start it.
    let directory = TempDir::new();
    let child = waiting(&directory, Stdio::null());
    child.read();
    for other in [std::process::id(), child.pid()] {
        let answer = first_answer(own, other).await;
        let answer: ToHelper = serde_json::from_str(&answer).unwrap();
        assert_eq!(answer, ToHelper::Ended(End::Failed));
    }

    let somebody_else = Uid::from_raw(own.as_raw() + 1);
    assert_eq!(first_answer(somebody_else, parent).await, "");
}

#[test]
fn a_command_belongs_to_the_sudo_that_started_it() {
    let approved = ApprovedSudos::default();
    let mut child = Command::new("sleep").arg("60").spawn().unwrap();
    let command = Pid::from_child(&child);
    assert_eq!(approved.above(command), None);
    let own = RequesterProcess::open(rustix::process::getpid()).unwrap();
    approved.running().push(own);
    assert_eq!(approved.above(command), Some(std::process::id()));
    // Not of what is beside it.
    assert_eq!(approved.above(Pid::INIT), None);

    // It is forgotten when it ends.
    let mut other = Command::new("true").spawn().unwrap();
    let ended = RequesterProcess::open(Pid::from_child(&other)).unwrap();
    approved.running().push(ended);
    other.wait().unwrap();
    assert_eq!(approved.running().len(), 1);
    child.kill().unwrap();
    child.wait().unwrap();
}
