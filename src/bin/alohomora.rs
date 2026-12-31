//! The command that root uses; see `pass_secret_service::tool`.

use std::{
    io::{stderr, stdin, stdout, Write},
    path::PathBuf,
    process::ExitCode,
};

use pass_secret_service::{
    control::SOCKET_NAME,
    root_core::process::protect_memory,
    tool::{self, Args, Console, Exit, Said, ToolError},
};

/// `RuntimeDirectory=` of the core's unit.
const DIRECTORY: &str = "/run/alohomora";
const SUDO: &str = "/usr/bin/sudo";
/// As a shell reports a program that Ctrl+C ended.
const INTERRUPTED: u8 = 130;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Args = argh::from_env();
    match run(args).await {
        Ok(Said { text, exit }) => {
            // Whoever reads it may have gone, which is no reason to say that it failed.
            let _ = writeln!(stdout(), "{text}");
            ExitCode::from(exit as u8)
        }
        Err(error) => {
            let _ = writeln!(stderr(), "{error}");
            match error {
                ToolError::Interrupted => ExitCode::from(INTERRUPTED),
                ToolError::NotSetUp => ExitCode::from(Exit::Nothing as u8),
                _ => ExitCode::FAILURE,
            }
        }
    }
}

async fn run(args: Args) -> Result<Said, ToolError> {
    if !rustix::process::geteuid().is_root() {
        return Err(ToolError::NotRoot);
    }
    // The backup password passes through here.
    protect_memory().map_err(|_| ToolError::NoLockedMemory)?;
    let caller = std::env::var("SUDO_USER").ok();
    let caller = caller.filter(|user| user != "root");
    let note = args.prepare(caller.as_deref())?;
    print!("{note}");
    let console = Console::new(&stdin(), &stderr(), &stdout(), caller, SUDO.into())?;
    let end = tool::run(args, &PathBuf::from(DIRECTORY).join(SOCKET_NAME), &console).await;
    end.map_err(ToolError::or_not_set_up)
}
