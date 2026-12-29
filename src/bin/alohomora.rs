//! The command that root uses; see `pass_secret_service::tool`.

use std::{
    io::{stdin, stdout},
    path::PathBuf,
    process::ExitCode,
};

use pass_secret_service::{
    control::SOCKET_NAME,
    root_core::process::protect_memory,
    tool::{self, Args, Terminal, ToolError},
};

/// `RuntimeDirectory=` of the core's unit.
const DIRECTORY: &str = "/run/alohomora";
/// As a shell reports a program that Ctrl+C ended.
const INTERRUPTED: u8 = 130;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Args = argh::from_env();
    if !rustix::process::geteuid().is_root() {
        eprintln!("{}", ToolError::NotRoot);
        return ExitCode::FAILURE;
    }
    // The passphrase passes through here.
    if let Err(error) = protect_memory() {
        eprintln!("Cannot keep memory off the disk: {error}");
        return ExitCode::FAILURE;
    }
    let socket = PathBuf::from(DIRECTORY).join(SOCKET_NAME);
    let terminal = || Terminal::new(&stdin(), &stdout());
    let interrupted = async {
        if tokio::signal::ctrl_c().await.is_err() {
            // Then Ctrl+C ends the program by itself.
            std::future::pending::<()>().await;
        }
    };
    match tool::run(args, &socket, terminal, interrupted).await {
        Ok(text) => {
            if !text.is_empty() {
                println!("{text}");
            }
            ExitCode::SUCCESS
        }
        Err(ToolError::Interrupted(text)) => {
            eprintln!("\n{text}");
            ExitCode::from(INTERRUPTED)
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
