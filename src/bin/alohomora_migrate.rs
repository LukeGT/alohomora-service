//! The one-off move from the old daemon; see `pass_secret_service::tool::migration`.

use std::{
    io::{stderr, stdin, stdout, Write},
    process::ExitCode,
};

use pass_secret_service::{
    root_core::process::protect_memory,
    tool::{
        migration::{self, Args},
        Console, Said, ToolError,
    },
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Args = argh::from_env();
    match run(args).await {
        Ok(Said { text, exit }) => {
            let _ = writeln!(stdout(), "{text}");
            ExitCode::from(exit as u8)
        }
        Err(error) => {
            let _ = writeln!(stderr(), "{error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<Said, ToolError> {
    if !rustix::process::geteuid().is_root() {
        return Err(ToolError::NotRoot);
    }
    // Every secret passes through here.
    protect_memory().map_err(|_| ToolError::NoLockedMemory)?;
    let sudo = "/usr/bin/sudo".into();
    let console = Console::new(&stdin(), &stderr(), &stdout(), None, sudo)?;
    migration::run(args, &console).await
}
