//! The gpg passphrases are the encryption keys themselves, so they must not appear anywhere other
//! processes can look: gpg's argv (world-readable in /proc) or its environment.
//!
//! This file holds a single test because it changes process-wide environment variables.

use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use pass_secret_service::{
    key_store::{generate_random_secret_key, key_to_passphrase},
    pass::PasswordStore,
};

/// Temporary gpg home, removed (with its agent) on drop.
struct TestRoot(PathBuf);

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = Command::new("gpgconf")
            .args(["--kill", "gpg-agent"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn find_on_path(tool: &str) -> PathBuf {
    let paths = std::env::var_os("PATH").expect("PATH is set");
    std::env::split_paths(&paths)
        .map(|dir| dir.join(tool))
        .find(|path| path.is_file())
        .unwrap_or_else(|| panic!("{tool} is required"))
}

/// Write a `gpg` to `bin_dir` that logs its argv and environment, then runs the real one.
fn write_recording_gpg(bin_dir: &Path, log: &Path) {
    let script = format!(
        "#!/bin/sh\n{{ echo INVOCATION; printf '%s\\n' \"$@\"; env; }} >> '{}'\nexec '{}' \"$@\"\n",
        log.display(),
        find_on_path("gpg").display(),
    );
    std::fs::create_dir(bin_dir).unwrap();
    let gpg = bin_dir.join("gpg");
    std::fs::write(&gpg, script).unwrap();
    std::fs::set_permissions(&gpg, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[tokio::test]
async fn passphrases_never_reach_gpg_argv_or_environment() {
    let root =
        TestRoot(std::env::temp_dir().join(format!("alohomora-gpg-test-{}", std::process::id())));
    let gpg_home = root.0.join("gnupg");
    std::fs::create_dir_all(&gpg_home).unwrap();
    std::fs::set_permissions(&gpg_home, std::fs::Permissions::from_mode(0o700)).unwrap();

    let log = root.0.join("gpg.log");
    let bin_dir = root.0.join("bin");
    write_recording_gpg(&bin_dir, &log);
    let old_path = std::env::var_os("PATH").unwrap();
    let paths = std::iter::once(bin_dir).chain(std::env::split_paths(&old_path));
    std::env::set_var("PATH", std::env::join_paths(paths).unwrap());
    std::env::set_var("GNUPGHOME", &gpg_home);

    let local_key = generate_random_secret_key().unwrap();
    let secret_key = generate_random_secret_key().unwrap();
    let store =
        PasswordStore::from_env(Some(root.0.join("store")), key_to_passphrase(&local_key)).unwrap();

    // Larger than a pipe buffer, and with newlines, which end the passphrase but not the value.
    let value = b"\nline one\nline two\n".repeat(20_000);
    store
        .write_password_with_key("test/secret", value.clone(), &secret_key)
        .await
        .unwrap();
    let decrypted = store
        .read_password_with_key("test/secret", &secret_key)
        .await
        .unwrap();
    assert!(decrypted == value, "round trip changed the value");

    // Two layers each way; a wrong key must still fail.
    let wrong_key = generate_random_secret_key().unwrap();
    assert!(store
        .read_password_with_key("test/secret", &wrong_key)
        .await
        .is_err());

    let log = std::fs::read_to_string(&log).unwrap();
    assert_eq!(log.lines().filter(|line| *line == "INVOCATION").count(), 6);
    for key in [&local_key, &secret_key, &wrong_key] {
        key_to_passphrase(key).unlock_str(|passphrase| {
            assert!(!log.contains(passphrase), "gpg was shown a passphrase");
        });
    }
}
