//! The network process of Protocol v2. It takes no secrets and needs no privileges; see
//! `pass_secret_service::network` and `systemd/protocol-v2/`.

use std::{path::PathBuf, process::ExitCode};

use argh::FromArgs;
use pass_secret_service::{
    network::{self, NoTransport},
    service_manager,
};

/// Carries messages between the Alohomora core and the phones.
#[derive(FromArgs)]
struct Args {
    /// the core's socket
    #[argh(option)]
    core_socket: PathBuf,
    /// the user that opened the core's socket (default: 0, root)
    #[argh(option, default = "0")]
    core_user: u32,
}

#[tokio::main(worker_threads = 2)]
async fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args: Args = argh::from_env();
    log::warn!("This build has no transport: it reaches no phone");
    let Err(error) = network::run(
        &args.core_socket,
        args.core_user,
        NoTransport,
        service_manager::ready_and_alive(),
    )
    .await;
    log::error!("{error}");
    ExitCode::FAILURE
}
