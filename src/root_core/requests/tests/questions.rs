use alohomora_protocol::{
    ChainEnd, Input, Operation, Process, ReadSecrets, Requester, Sudo, Target, TargetKind,
};
use rustix::process::{getpid, Pid};

use super::super::{text, Action, Question, RequesterProcess};

pub fn process(pid: u32) -> RequesterProcess {
    let pid = i32::try_from(pid).ok().and_then(Pid::from_raw).unwrap();
    RequesterProcess::open(pid).unwrap()
}

pub fn own_process() -> RequesterProcess {
    process(getpid().as_raw_nonzero().get().unsigned_abs())
}

fn question(action: Action) -> Question {
    let pid = getpid().as_raw_nonzero().get().unsigned_abs();
    Question {
        requester: Requester {
            uid: 1000,
            username: "alice".into(),
            chain: vec![Process {
                pid,
                comm: "example".into(),
                command_line: Some(text(b"example")),
                spoof: None,
            }],
            chain_end: ChainEnd::Root.into(),
        },
        action,
        process: process(pid),
        is_unchanged: Box::new(|| true),
        seen: None,
        except: None,
    }
}

pub fn true_as_root() -> Sudo {
    Sudo {
        argv: vec![text(b"sudo"), text(b"true")],
        working_directory: b"/home/alice".to_vec(),
        standard_input: Input::Empty.into(),
        operation: Operation::Run.into(),
        ..Sudo::default()
    }
}

pub fn sudo() -> Question {
    question(Action::Sudo(true_as_root()))
}

/// One that can be asked again after a restart.
pub fn lasting_sudo() -> Question {
    Question {
        seen: Some([7; 32]),
        ..sudo()
    }
}

/// Asks for the item "one" of [`crate::root_core::tests::support::Sample`].
pub fn read_one() -> Question {
    question(Action::Read(ReadSecrets {
        targets: vec![Target {
            kind: TargetKind::Item.into(),
            collection: "Default".into(),
            label: Some("one".into()),
            attributes: vec![],
        }],
    }))
}
