//! sudo's helper: asks the phones, and ends successfully only if one approved. `pam_exec` starts it as
//! root (`pam/protocol-v2`); see `pass_secret_service::sudo_helper`.
//!
//! With `--password` it asks nobody, and checks instead whether what `pam_exec` passes on standard input
//! is the backup password.
//!
//! The only thing that it takes from the environment is `PAM_TTY`, which sudo sets.

use std::{env, path::PathBuf, process::ExitCode};

use pass_secret_service::{
    sudo_helper::{check_password, guarded, run, Patience},
    sudo_socket::PATH,
};

fn main() -> ExitCode {
    let terminal = env::var_os("PAM_TTY").map(PathBuf::from);
    let terminal = terminal.filter(|path| path.starts_with("/dev"));
    // Before anything else, while there is one thread.
    let life = guarded(terminal.clone());
    let is_approved = match env::args().nth(1).as_deref() {
        None => run(PATH.into(), terminal, Patience::default(), &life),
        Some("--password") => check_password(PATH.as_ref(), terminal, &life),
        Some(_) => false,
    };
    ExitCode::from(u8::from(!is_approved))
}
