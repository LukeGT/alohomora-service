//! sudo's helper: asks the phones, and ends successfully only if one approved. `pam_exec` starts it as
//! root (`pam/protocol-v2`); see `pass_secret_service::sudo_helper`.
//!
//! The only thing that it takes from the environment is `PAM_TTY`, which sudo sets.

use std::{env, path::PathBuf, process::ExitCode};

use pass_secret_service::{
    sudo_helper::{run, Patience},
    sudo_socket::PATH,
};

fn main() -> ExitCode {
    let terminal = env::var_os("PAM_TTY").map(PathBuf::from);
    let terminal = terminal.filter(|path| path.starts_with("/dev"));
    match run(PATH.into(), terminal, Patience::default()) {
        true => ExitCode::SUCCESS,
        false => ExitCode::FAILURE,
    }
}
