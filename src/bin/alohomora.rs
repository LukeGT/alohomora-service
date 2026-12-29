//! The command that root uses; see `pass_secret_service::tool`.

use std::{
    io::{stdin, stdout},
    path::PathBuf,
    process::ExitCode,
};

use pass_secret_service::{
    control::SOCKET_NAME,
    root_core::process::protect_memory,
    tool::{self, Args, Terminal},
};

/// `RuntimeDirectory=` of the core's unit.
const DIRECTORY: &str = "/run/alohomora";
/// As a shell reports a program that Ctrl+C ended.
const INTERRUPTED: u8 = 130;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Args = argh::from_env();
    if !rustix::process::geteuid().is_root() {
        eprintln!("{}", tool::ToolError::NotRoot);
        return ExitCode::FAILURE;
    }
    // The passphrase passes through here.
    if let Err(error) = protect_memory() {
        eprintln!("Cannot keep memory off the disk: {error}");
        return ExitCode::FAILURE;
    }
    let socket = PathBuf::from(DIRECTORY).join(SOCKET_NAME);
    let run = tool::run(args, &socket, || Terminal::new(&stdin(), &stdout()));
    tokio::select! {
        result = run => match result {
            Ok(text) => {
                if !text.is_empty() {
                    println!("{text}");
                }
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        },
        // Dropping the rest restores the terminal, and the core closes a pairing window.
        _ = tokio::signal::ctrl_c() => {
            eprintln!();
            ExitCode::from(INTERRUPTED)
        }
    }
}
