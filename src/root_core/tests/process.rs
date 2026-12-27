//! These settings cannot be undone, so they are made in a process of their own.

use std::process::Command;

use rustix::process::{dumpable_behavior, getrlimit, DumpableBehavior, Resource};

use crate::root_core::{process::protect_memory, StoreError};

const CHILD: &str = "root_core::tests::process::in_a_process_of_its_own";

#[test]
fn memory_is_kept_off_the_disk() {
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            CHILD,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("1 passed"), "{text}");
}

#[test]
#[ignore = "run by the test above"]
fn in_a_process_of_its_own() {
    let result = protect_memory();
    assert_eq!(getrlimit(Resource::Core).current, Some(0));
    assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let locked = status
        .lines()
        .find_map(|line| line.strip_prefix("VmLck:"))
        .unwrap();
    match result {
        Ok(()) => assert_ne!(locked.trim(), "0 kB"),
        // Without the capability it depends on the user's limit. It must be an error then.
        Err(StoreError::Io(_)) => assert!(getrlimit(Resource::Memlock).current.is_some()),
        Err(error) => panic!("{error}"),
    }
}
