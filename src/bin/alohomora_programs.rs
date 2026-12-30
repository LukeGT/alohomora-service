//! The go-between of Protocol v2: programs ask it for secrets on the session bus, and it asks the root
//! core. It runs as the user of those programs; see `pass_secret_service::go_between` and
//! `systemd/protocol-v2/`.

use std::{convert::Infallible, error::Error, path::PathBuf, process::ExitCode};

use argh::FromArgs;
use pass_secret_service::{
    go_between::{run, wiping::Wiping, Patience},
    program_socket::PATH,
    root_core::process::protect_memory,
    service_manager,
};

#[global_allocator]
static MEMORY: Wiping = Wiping;

/// Passes on what programs on the session bus ask of Alohomora.
#[derive(FromArgs)]
struct Args {
    /// the core's socket for programs
    #[argh(option, default = "PATH.into()")]
    core_socket: PathBuf,
}

fn main() -> ExitCode {
    // Before there is any secret.
    if let Err(error) = protect_memory() {
        eprintln!("Cannot keep memory off the disk, so the go-between does not start: {error}");
        return ExitCode::FAILURE;
    }
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    match serve(argh::from_env()) {
        Ok(never) => match never {},
        Err(error) => {
            log::error!("{error}");
            ExitCode::FAILURE
        }
    }
}

/// Everything in one thread, which keeps the memory small.
#[tokio::main(flavor = "current_thread")]
async fn serve(args: Args) -> Result<Infallible, Box<dyn Error>> {
    let bus = zbus::Connection::session().await?;
    let ready = service_manager::ready_and_alive();
    Ok(run(bus, args.core_socket, Patience::default(), ready).await?)
}
