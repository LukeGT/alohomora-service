//! The network process of Protocol v2. It takes no secrets and needs no privileges; see
//! `pass_secret_service::network` and `systemd/protocol-v2/`.

use std::{path::PathBuf, process::ExitCode};

use argh::FromArgs;
use pass_secret_service::{
    boundary::RelayName,
    network::{self, RelayTransport},
    service_manager,
};

/// Carries messages between the Alohomora core and the phones.
#[derive(FromArgs)]
struct Args {
    /// the core's socket
    #[argh(option, default = "PathBuf::from(\"/run/alohomora-network.sock\")")]
    core_socket: PathBuf,
    /// the user that opened the core's socket (default: 0, root)
    #[argh(option, default = "0")]
    core_user: u32,
    /// only say whether the relay with this name answers, for `alohomora doctor`
    #[argh(option)]
    check_relay: Option<String>,
}

#[tokio::main(worker_threads = 2)]
async fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args: Args = argh::from_env();
    if let Some(relay) = args.check_relay {
        let answer = match RelayName::try_from(relay) {
            Ok(relay) => network::check_relay(relay).await,
            Err(error) => Err(error.to_string()),
        };
        return match answer {
            Ok(()) => ExitCode::SUCCESS,
            Err(why) => {
                println!("{why}");
                ExitCode::FAILURE
            }
        };
    }
    let Err(error) = network::run(
        &args.core_socket,
        args.core_user,
        RelayTransport::https(),
        service_manager::ready_and_alive(),
    )
    .await;
    log::error!("{error}");
    ExitCode::FAILURE
}
