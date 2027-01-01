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
    kind::Kind,
    reading::Reading,
    report::Report,
    scope::Scope,
    serve,
    sudoers::{Meaning, SecurePath, Sudoers},
    typed::Typed,
    ApprovedSudos,
};
use crate::{
    root_core::{
        accounts::Account,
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
            meanings: Vec::new(),
            preferred: Vec::new(),
        };
        Reading::with(self.pid(), Kind::Other, &sudoers).unwrap()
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
    let request = sudo.request();
    let seen = sudo.read().seen();
    println!("the report took {:?}", start.elapsed());
    let start = std::time::Instant::now();
    assert_eq!(sudo.read().seen(), seen);
    println!("the second check took {:?}", start.elapsed());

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

/// A sudo in `place`, of which only its directory is real. `line` has its variables, and then its arguments.
struct Call {
    waiting: Waiting,
    line: String,
    environment: Vec<Vec<u8>>,
    /// Whether the memory of the process can be read.
    has_memory: bool,
}

fn typed(arguments: Vec<Vec<u8>>) -> Typed {
    Typed {
        arguments,
        pieces: Vec::new(),
    }
}

impl Call {
    fn new(place: &Path, line: &str) -> Self {
        let at = line.find(" sudo").map_or(0, |at| at + 1);
        let (variables, line) = line.split_at(at);
        let variables = ["PATH=/usr/bin:/bin"]
            .into_iter()
            .chain(variables.split_whitespace());
        let waiting = Waiting::start(place, Stdio::null(), "waiting", &[]);
        waiting.read();
        Self {
            waiting,
            line: line.to_owned(),
            has_memory: true,
            environment: variables
                .map(|variable| variable.as_bytes().to_vec())
                .collect(),
        }
    }

    fn read(&self, kind: Kind, meaning: Meaning) -> Reading {
        self.read_with(kind, vec![(Scope::default(), meaning)])
    }

    fn read_with(&self, kind: Kind, meanings: Vec<(Scope, Meaning)>) -> Reading {
        let sudoers = Sudoers {
            secure_path: SecurePath::Set("/usr/sbin:/usr/bin".into()),
            grace_seconds: 0,
            meanings,
            preferred: vec![("PROXY".into(), "system".into())],
        };
        let words = self.line.split(' ').map(|word| word.as_bytes().to_vec());
        let arguments = match self.has_memory {
            true => Ok(typed(words.collect())),
            false => Err(words.collect()),
        };
        let environment = self.environment.clone();
        Reading::called_with(self.waiting.pid(), kind, &sudoers, arguments, environment).unwrap()
    }

    /// The operation, and what the phone shows as the command, and whether that may be another.
    fn shown(&self, kind: Kind) -> (Operation, Option<Vec<u8>>, bool) {
        let request = self.read(kind, Meaning::default()).to_request(Vec::new());
        let may_differ = request.changeable_files.first() == request.resolved_command.as_ref();
        (
            request.operation(),
            request.resolved_command.clone(),
            request.resolved_command.is_some() && may_differ,
        )
    }

    /// Whether an approval would still count after something was written to this file.
    fn is_still_after(&self, file: &Path) -> bool {
        let seen =
            || [Kind::Rs, Kind::Other].map(|kind| self.read(kind, Meaning::default()).seen());
        let before = seen();
        append(file);
        let same = [before[0] == seen()[0], before[1] == seen()[1]];
        assert_eq!(same[0], same[1], "{}", self.line);
        same[0]
    }
}

/// What only the older sudo does in another way is certain for sudo-rs alone.
#[test]
fn each_sudo_gets_its_own_reading() {
    let directory = TempDir::new();
    let place = directory.path().canonicalize().unwrap();
    let unknown = (Operation::Unknown, None, false);
    let run = |command: &str| (Operation::Run, Some(command.as_bytes().to_vec()), false);
    for line in [
        "sudo -E env",
        "sudo --preserve-env env",
        "sudo -kE -u root env",
    ] {
        let call = Call::new(&place, line);
        assert_eq!(call.shown(Kind::Rs), run("/usr/bin/env"), "{line}");
        assert_eq!(call.shown(Kind::Other), unknown, "{line}");
    }
    // Nobody needs these.
    for line in ["sudo", "sudo -n", "sudo A=b", "sudo -p -- A=b/evil env"] {
        let call = Call::new(&place, line);
        assert_eq!(call.shown(Kind::Rs), unknown, "{line}");
        assert_eq!(call.shown(Kind::Other), unknown, "{line}");
    }
    let editor = Call::new(&place, "SHELL=/x/sudoedit sudo -s /etc/motd");
    assert_eq!(editor.shown(Kind::Rs).0, Operation::Shell);
    assert_eq!(editor.shown(Kind::Other), unknown);

    // Where a relative command is, and that it is not certain.
    for (line, kind, expected) in [
        ("sudo -D /usr bin/env", Kind::Other, "/usr/bin/env"),
        ("sudo -D new ./tool", Kind::Other, "~/new/tool"),
        ("sudo -D new ./tool", Kind::Rs, "~/tool"),
    ] {
        let expected = expected.replace('~', place.to_str().unwrap());
        let (operation, command, may_differ) = Call::new(&place, line).shown(kind);
        assert_eq!(operation, Operation::Run);
        assert_eq!(command, Some(expected.into_bytes()), "{line}");
        assert!(may_differ, "{line}");
    }
    for (directory, expected) in [("~root", "/root/x"), ("~", "/root/x"), ("~/a", "/root/a/x")] {
        let (_, command, _) =
            Call::new(&place, &format!("sudo -D {directory} ./x")).shown(Kind::Other);
        assert_eq!(command, Some(expected.as_bytes().to_vec()), "{directory}");
    }
    let call = Call::new(&place, "sudo -D /usr env");
    assert_eq!(call.shown(Kind::Other), run("/usr/bin/env"));
}

#[test]
fn the_shell_is_the_one_that_this_sudo_takes() {
    let directory = TempDir::new();
    let place = directory.path().canonicalize().unwrap();
    let mut call = Call::new(&place, "sudo -s");
    let own = Account::with_uid(geteuid().as_raw()).unwrap().shell;
    let mut shell = |value: Option<&[u8]>, kind| {
        call.environment = value
            .iter()
            .map(|value| [b"SHELL=", *value].concat())
            .collect();
        call.read(kind, Meaning::default())
            .to_request(Vec::new())
            .shell
            .unwrap()
    };
    let odd = b"/home/a/\xff";
    assert_eq!(shell(Some(odd), Kind::Other), odd);
    assert_eq!(shell(Some(odd), Kind::Rs), own);
    assert_eq!(shell(Some(b""), Kind::Other), own);
    for kind in [Kind::Rs, Kind::Other] {
        assert_eq!(shell(Some(b"/bin/dash"), kind), b"/bin/dash");
        assert_eq!(shell(None, kind), own);
    }
}

/// One sudo takes the first `PATH`, and another the last. Not every one takes what is no text.
#[test]
fn a_path_that_is_not_plain_finds_no_command() {
    let directory = TempDir::new();
    let place = directory.path().canonicalize().unwrap();
    let mut call = Call::new(&place, "sudo env");
    let sudoers = Sudoers {
        secure_path: SecurePath::Unset,
        grace_seconds: 0,
        meanings: Vec::new(),
        preferred: Vec::new(),
    };
    let mut command = |environment: &[&[u8]]| {
        call.environment = environment.iter().map(|entry| entry.to_vec()).collect();
        let words = vec![b"sudo".to_vec(), b"env".to_vec()];
        let environment = call.environment.clone();
        let pid = call.waiting.pid();
        let read = Reading::called_with(pid, Kind::Other, &sudoers, Ok(typed(words)), environment);
        read.unwrap()
            .to_request(Vec::new())
            .resolved_command
            .map(|command| String::from_utf8(command).unwrap())
    };
    let some = |command: &str| Some(command.to_owned());
    assert_eq!(command(&[b"PATH=/usr/bin"]), some("/usr/bin/env"));
    assert_eq!(command(&[b"PATH=/usr/bin", b"PATH=/home/a"]), None);
    assert_eq!(command(&[b"PATH=/home/\xff:/usr/bin"]), some("env"));
    assert_eq!(command(&[]), some("env"));
}

/// The administrator can let commands start elsewhere.
#[test]
fn settings_that_change_the_command_make_it_unknown() {
    let directory = TempDir::new();
    let place = directory.path().canonicalize().unwrap();
    fs::create_dir(place.join("other")).unwrap();
    let call = Call::new(&place, "sudo sh script");
    let changed = || Meaning {
        is_changed: true,
        directories: vec![place.join("other").to_str().unwrap().into()],
        ..Meaning::default()
    };
    for kind in [Kind::Rs, Kind::Other] {
        let request = call.read(kind, changed()).to_request(Vec::new());
        assert_eq!(request.operation(), Operation::Unknown);
        assert_eq!(request.resolved_command, None);
        // Both could be the script.
        for script in ["script", "other/script"] {
            let before = call.read(kind, changed()).seen();
            append(&place.join(script));
            assert_ne!(call.read(kind, changed()).seen(), before, "{script}");
        }
    }
}

#[test]
fn what_could_run_may_not_change_whatever_the_options_mean() {
    let directory = TempDir::new();
    let place = directory.path().canonicalize().unwrap();
    fs::create_dir(place.join("dir")).unwrap();
    for name in ["script", "data", "dir/script"] {
        append(&place.join(name));
    }
    let interpreted = place.join("interpreted");
    fs::write(&interpreted, format!("#!{}/script\n", place.display())).unwrap();
    for (line, file) in [
        ("sudo -P sh script data", "script"),
        ("sudo -P ./script data", "script"),
        ("sudo -P ./interpreted", "script"),
        ("sudo -P --chd dir sh script", "dir/script"),
        ("sudo -PD dir sh script", "dir/script"),
        ("sudo -PDdir sh script", "dir/script"),
        ("sudo -P env -S sh script", "script"),
        ("sudo -P -s sh script", "script"),
        ("sudo -P BASH_ENV=script bash -c true", "script"),
        ("BASH_ENV=script sudo -E bash -c true", "script"),
        ("SHELL=./script sudo -P -s", "script"),
        ("sudo -p -- A=b/evil sh script", "script"),
        ("sudo - sh script", "script"),
        ("sudo.evil sh script", "script"),
    ] {
        let call = Call::new(&place, line);
        if line.contains("-E") {
            // sudo-rs drops it.
            let seen = || call.read(Kind::Other, Meaning::default()).seen();
            let before = seen();
            append(&place.join(file));
            assert_ne!(seen(), before, "{line}");
            continue;
        }
        assert!(!call.is_still_after(&place.join(file)), "{line}");
    }
    // What is only data may change.
    for line in [
        "sudo -P sh script data",
        "sudo -P rm -f ./data",
        "sudo -E sh script data",
    ] {
        assert!(
            Call::new(&place, line).is_still_after(&place.join("data")),
            "{line}"
        );
    }
    // A directory that is made, or becomes another.
    let call = Call::new(&place, "sudo -P --chd later sh script");
    let seen = || call.read(Kind::Other, Meaning::default()).seen();
    let before = seen();
    fs::create_dir(place.join("later")).unwrap();
    let made = seen();
    assert_ne!(made, before);
    fs::rename(place.join("later"), place.join("away")).unwrap();
    fs::create_dir(place.join("later")).unwrap();
    assert_ne!(seen(), made);

    let many = format!("sudo {}-P sh script", "-n ".repeat(40));
    let call = Call::new(&place, &many);
    assert!(!call.read(Kind::Other, Meaning::default()).can_be_checked);
}

/// What the user's environment does to a command because of a setting, the phone has to show.
#[test]
fn what_settings_keep_is_shown_and_checked() {
    let directory = TempDir::new();
    let place = directory.path().canonicalize().unwrap();
    append(&place.join("file"));
    let meaning = |kept: &[&str]| Meaning {
        kept: kept.iter().map(|&name| name.into()).collect(),
        ..Meaning::default()
    };
    let unknown = (Operation::Unknown, vec![]);
    let shown = |line: &str, kind, kept: &[&str]| {
        let request = Call::new(&place, line)
            .read(kind, meaning(kept))
            .to_request(Vec::new());
        let variables = request.preserved_environment.iter().map(|variable| {
            let value = String::from_utf8(variable.value.clone().unwrap().start).unwrap();
            format!("{}={value}", variable.name)
        });
        (request.operation(), variables.collect::<Vec<_>>())
    };
    let run = |variables: &[&str]| {
        (
            Operation::Run,
            variables
                .iter()
                .map(|&variable| variable.into())
                .collect::<Vec<String>>(),
        )
    };
    for kind in [Kind::Rs, Kind::Other] {
        assert_eq!(shown("A=1 B=2 sudo env", kind, &["A", "C"]), run(&["A=1"]));
        let both = shown("A=1 B=2 sudo --preserve-env=A,B env", kind, &["A"]);
        assert_eq!(both, run(&["A=1", "B=2"]));
        assert_eq!(
            shown("SUDO_PS1=x sudo env", kind, &[]),
            run(&["SUDO_PS1=x"])
        );
        assert_eq!(
            shown("PS1=x PS2=y sudo sh", kind, &[]),
            run(&["PS1=x", "PS2=y"])
        );
        // That one replaces the other.
        let both = shown("PS1=x SUDO_PS1=y sudo -s", kind, &["PS1"]);
        assert_eq!(both, (Operation::Shell, vec!["SUDO_PS1=y".into()]));
        // Unless the command line names it.
        let named = "PS1=x SUDO_PS1=y sudo --preserve-env=PS1 env";
        assert_eq!(shown(named, kind, &[]), run(&["PS1=x"]));
        let not_set = "SUDO_PS1=y sudo --preserve-env=PS1 env";
        assert_eq!(shown(not_set, kind, &[]), run(&["SUDO_PS1=y"]));
        // Then the command gets that one too, by its own name.
        let named = "PS1=x SUDO_PS1=y sudo --preserve-env=PS1,SUDO_PS1 env";
        assert_eq!(shown(named, kind, &[]), run(&["PS1=x", "SUDO_PS1=y"]));
        // sudo's own path is stricter.
        assert_eq!(shown("sudo env", kind, &["PATH"]), run(&[]));
        assert_eq!(
            shown("HOME=/a sudo -i env", kind, &["HOME"]),
            (Operation::Login, vec![])
        );
        // Not every sudo takes the same one.
        for twice in [
            "A=1 A=2 sudo env",
            "A=1 A=2 sudo --preserve-env=A env",
            "SUDO_PS1=1 SUDO_PS1=2 sudo env",
            "PS1=1 PS1=2 sudo env",
            "SHELL=/bin/sh SHELL=/bin/bash sudo -s",
        ] {
            assert_eq!(shown(twice, kind, &["A"]), unknown, "{twice}");
        }
        assert_eq!(shown("B=1 B=2 sudo env", kind, &["A"]), run(&[]));

        let call = Call::new(&place, "BASH_ENV=file sudo bash -c true");
        let seen = |kept: &[&str]| call.read(kind, meaning(kept)).seen();
        for (kept, is_still) in [(&[][..], true), (&["BASH_ENV"], false)] {
            let before = seen(kept);
            append(&place.join("file"));
            assert_eq!(seen(kept) == before, is_still, "{kept:?}");
        }
    }
    // The older sudo treats these two as one, and prefers what the system sets.
    let names = "USER=a LOGNAME=b sudo env";
    assert_eq!(
        shown(names, Kind::Other, &["USER"]),
        run(&["USER=a", "LOGNAME=b"])
    );
    assert_eq!(shown(names, Kind::Rs, &["USER"]), run(&["USER=a"]));
    let named = "PROXY=own sudo --preserve-env=PROXY env";
    assert_eq!(shown(named, Kind::Other, &[]), unknown);
    assert_eq!(shown(named, Kind::Other, &["PROXY"]), run(&["PROXY=own"]));
    let same = "PROXY=system sudo --preserve-env=PROXY env";
    assert_eq!(shown(same, Kind::Other, &[]), run(&["PROXY=system"]));
}

/// Without `secure_path`, sudo keeps the user's `PATH`.
#[test]
fn the_users_path_is_shown_if_the_command_gets_it() {
    let directory = TempDir::new();
    let place = directory.path().canonicalize().unwrap();
    let call = Call::new(&place, "sudo sh script");
    let listed = |secure_path, kind| {
        let sudoers = Sudoers {
            secure_path,
            grace_seconds: 0,
            meanings: Vec::new(),
            preferred: Vec::new(),
        };
        let words = ["sudo", "sh", "script"].map(|word| word.as_bytes().to_vec());
        let (pid, environment) = (call.waiting.pid(), call.environment.clone());
        let arguments = Ok(typed(words.to_vec()));
        let read = Reading::called_with(pid, kind, &sudoers, arguments, environment).unwrap();
        let kept = read.to_request(Vec::new()).preserved_environment;
        kept.into_iter()
            .map(|variable| variable.name)
            .collect::<Vec<_>>()
    };
    for kind in [Kind::Rs, Kind::Other] {
        assert_eq!(listed(SecurePath::Unset, kind), ["PATH"]);
        assert_eq!(listed(SecurePath::Unknown, kind), ["PATH"]);
        assert!(listed(SecurePath::Set("/usr/bin".into()), kind).is_empty());
    }
}

/// A line for another user or command changes nothing for this one.
#[test]
fn settings_count_only_for_whom_they_are() {
    let directory = TempDir::new();
    let place = directory.path().canonicalize().unwrap();
    let own = Account::with_uid(geteuid().as_raw()).unwrap().name;
    let read = |line: &str, user: Option<&str>, command: Option<&str>| {
        let list = |item: Option<&str>| item.map(|item| vec![item.to_owned()]);
        let scope = Scope {
            users: list(user),
            commands: list(command),
        };
        let jail = Meaning {
            is_changed: true,
            has_root: true,
            ..Meaning::default()
        };
        let call = Call::new(&place, line);
        call.read_with(Kind::Other, vec![(scope, jail)])
            .can_be_checked
    };
    for (line, user, command, expected) in [
        ("sudo env", Some("nobody-else"), None, true),
        ("sudo env", Some(own.as_str()), None, false),
        ("sudo env", None, Some("/usr/bin/id"), true),
        ("sudo env", None, Some("/bin/env"), false),
        ("sudo ./env", None, Some("/usr/bin/env"), false),
        (
            "SHELL=/bin/sh sudo -s env",
            None,
            Some("/usr/bin/env"),
            true,
        ),
        (
            "SHELL=/bin/sh sudo -s env",
            None,
            Some("/usr/bin/sh"),
            false,
        ),
        // Nobody knows what runs.
        ("sudo -P id", None, Some("/usr/bin/env"), false),
        ("sudo /usr/bin/..", None, Some("/usr/bin/env"), false),
    ] {
        assert_eq!(
            read(line, user, command),
            expected,
            "{line} {user:?} {command:?}"
        );
    }
}

/// If a change could not be noticed, nobody is asked.
#[test]
fn what_cannot_be_checked_is_known_before() {
    let directory = TempDir::new();
    let place = directory.path().canonicalize().unwrap();
    for number in 0..40 {
        fs::create_dir(place.join(format!("d{number}"))).unwrap();
    }
    let can_be_checked =
        |line: &str, kind, meaning| Call::new(&place, line).read(kind, meaning).can_be_checked;
    for line in [
        "sudo -R /jail env",
        "sudo -nR/jail env",
        "sudo --chroot=/jail env",
        "sudo --chro /jail env",
    ] {
        assert!(
            !can_be_checked(line, Kind::Other, Meaning::default()),
            "{line}"
        );
    }
    let jail = || Meaning {
        is_changed: true,
        has_root: true,
        ..Meaning::default()
    };
    assert!(!can_be_checked("sudo env", Kind::Other, jail()));
    assert!(can_be_checked(
        "sudo env -R /jail",
        Kind::Other,
        Meaning::default()
    ));

    // Each of these is looked at in each of the directories.
    let directories: String = (0..14).map(|number| format!("-D./d{number} ")).collect();
    let many = format!("sudo -P {directories}sh -Z {}", "a ".repeat(10_000));
    let start = std::time::Instant::now();
    assert!(!can_be_checked(&many, Kind::Other, Meaning::default()));
    println!("many ways took {:?}", start.elapsed());
    // A single way may have many.
    let many = format!("sudo sh -Z {}", "a ".repeat(50_000));
    assert!(can_be_checked(&many, Kind::Other, Meaning::default()));
    // An argument that names itself again and again.
    let again = Call {
        line: format!("sudo env -S {}", "-S\t".repeat(30_000)),
        ..Call::new(&place, "sudo")
    };
    again.read(Kind::Other, Meaning::default());
}

/// Then a list may have been cut. Its pieces could be the command, or not.
#[test]
fn without_the_memory_of_the_process_a_list_is_not_certain() {
    let directory = TempDir::new();
    let place = directory.path().canonicalize().unwrap();
    append(&place.join("script"));
    let read = |line: &str, kind| {
        let call = Call {
            has_memory: false,
            ..Call::new(&place, line)
        };
        let reading = call.read(kind, Meaning::default());
        assert!(reading.can_be_checked, "{line}");
        (reading.to_request(Vec::new()).operation(), reading.seen())
    };
    for line in [
        "sudo --preserve-env=A sh script",
        "sudo --preserve-en=A B C D sh script",
    ] {
        let (operation, before) = read(line, Kind::Other);
        assert_eq!(operation, Operation::Unknown, "{line}");
        append(&place.join("script"));
        assert_ne!(read(line, Kind::Other).1, before, "{line}");
    }
    for line in ["sudo --preserve-env=A V=x sh script", "sudo sh script"] {
        assert_eq!(read(line, Kind::Other).0, Operation::Run, "{line}");
    }
    let certain = read("sudo --preserve-env=A sh script", Kind::Rs);
    assert_eq!(certain.0, Operation::Run);
}

/// For `tests/vm/calls.py`, which compares it with what the real sudo then runs. PAM starts this.
#[test]
#[ignore = "reads the sudo that started it"]
fn what_the_phone_would_get() {
    let sudo = std::os::unix::process::parent_id();
    let reading = Reading::of(sudo).unwrap();
    let request = reading.to_request(Vec::new());
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() };
    let (kind, directory) = reading.kind_and_directory();
    let kept = request.preserved_environment.iter();
    let reading = serde_json::json!({
        "kind": format!("{kind:?}"),
        "operation": request.operation().as_str_name(),
        "command": request.resolved_command.as_deref().map(hex),
        "shell": request.shell.as_deref().map(hex),
        "user": request.target_user,
        "group": request.target_group,
        "directory": hex(directory.as_os_str().as_encoded_bytes()),
        "kept": kept
            .map(|variable| (&variable.name, hex(&variable.value.as_ref().unwrap().start)))
            .collect::<std::collections::BTreeMap<_, _>>(),
        "arguments": request.argv.iter().map(|argument| hex(&argument.start)).collect::<Vec<_>>(),
        "can_be_checked": reading.can_be_checked,
    });
    println!("READING {reading}");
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
