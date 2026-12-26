use pass_secret_service::{config, http_server, key_store};
use std::io::{self, Write};
use std::process::ExitCode;

use pass_secret_service::key_rotation::{self, service::ServiceUnit, Outcome, Rotation};

#[derive(argh::FromArgs)]
/// Setup tool for alohomora-service
struct SetupArgs {
    /// clear existing setup state and secret store files
    #[argh(switch, long = "clear")]
    clear: bool,

    /// replace the encryption keys and re-encrypt everything with new ones; stop alohomora-service first
    #[argh(switch, long = "rotate-keys")]
    rotate_keys: bool,

    /// with --rotate-keys: only check that everything can be decrypted, and list it
    #[argh(switch, long = "dry-run")]
    dry_run: bool,

    /// friendly name for this Alohomora service
    #[argh(option, long = "name")]
    pub name: Option<String>,
}

fn confirm_clear() -> bool {
    let expected = "I want to clear my secret store";
    println!("WARNING: This will permanently delete your local setup keys, device pairing state, and stored secrets!");
    print!(
        "Please type the following sentence to confirm:\n  \"{}\"\n> ",
        expected
    );
    let _ = io::stdout().flush();

    let mut input = String::new();
    if io::stdin().read_line(&mut input).is_ok() && input.trim() == expected {
        return true;
    }
    false
}

async fn rotate_keys(dry_run: bool) -> pass_secret_service::error::Result {
    let invalid = |message: &str| pass_secret_service::error::Error::InvalidRequest(message.into());
    if unsafe { libc::geteuid() } != 0 {
        return Err(invalid("--rotate-keys must be run as root"));
    }
    let unit = ServiceUnit::query().await?;
    unit.require_same_settings(|name| std::env::var(name).ok())?;

    let config = config::AppConfig::from_env()?;
    let approve = |local_key| async move {
        println!("Please approve the request on an existing device to unlock the master key...");
        http_server::request_secret_key_once(&config, &local_key).await
    };
    let rotation = Rotation {
        key_dir: key_store::get_key_dir(),
        checkpoint: &|_| {},
    };
    if dry_run {
        let files = rotation.check(approve).await?;
        println!("All {} files can be decrypted and rotated:", files.len());
        for file in files {
            println!("  {}", file.display());
        }
        return Ok(());
    }

    unit.require_stopped()?;
    match rotation.rotate(approve).await? {
        Outcome::Rotated(files) => println!("Rotated the keys of {} files.", files.len()),
        Outcome::Erased => {
            println!("The previous rotation was complete; erased the old copies it left.")
        }
    }
    println!(
        "Now start alohomora-service.\n\n{}",
        key_rotation::StaleCopies
    );
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let args: SetupArgs = argh::from_env();

    if (args.dry_run && !args.rotate_keys) || (args.clear && args.rotate_keys) {
        eprintln!("--dry-run needs --rotate-keys, which cannot be combined with --clear.");
        return ExitCode::FAILURE;
    }

    if args.clear {
        if !confirm_clear() {
            eprintln!("Confirmation failed. Action aborted.");
            return ExitCode::FAILURE;
        }

        match key_store::clear_secret_store().await {
            Ok(_) => {
                println!("Secret store cleared successfully.");
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("Error clearing secret store: {}", e);
                return ExitCode::FAILURE;
            }
        }
    }

    if args.rotate_keys {
        return match rotate_keys(args.dry_run).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("Key rotation: {e}");
                ExitCode::FAILURE
            }
        };
    }

    // Held until setup ends, so that the keys are not rotated during a pairing.
    let _keys_in_use = match key_rotation::use_keys(&key_store::get_key_dir()) {
        Ok(lock) => lock,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };

    let config = match config::AppConfig::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Configuration error: {}", e);
            return ExitCode::FAILURE;
        }
    };

    let (key_dir, local_key, service_identity) =
        match key_store::prepare_setup_keys(args.name).await {
            Ok(keys) => keys,
            Err(e) => {
                eprintln!("Setup preparation error: {}", e);
                return ExitCode::FAILURE;
            }
        };

    let has_devices = match key_store::has_registered_devices().await {
        Ok(has) => has,
        Err(e) => {
            eprintln!("Error checking existing devices: {}", e);
            return ExitCode::FAILURE;
        }
    };

    let secret_key = if !has_devices {
        match key_store::generate_random_secret_key() {
            Ok(k) => k,
            Err(e) => {
                eprintln!("Error generating secret key: {}", e);
                return ExitCode::FAILURE;
            }
        }
    } else {
        println!("Existing paired device(s) found. Please approve the authentication request on an existing device to unlock the secret key for pairing...");
        match http_server::request_secret_key_once(&config, &local_key).await {
            Ok(k) => k,
            Err(e) => {
                eprintln!("Failed to authenticate with existing device ({e}). Aborting setup so existing secret key is not lost.");
                return ExitCode::FAILURE;
            }
        }
    };

    if let Err(e) = key_store::clear_temp_pairing_keys(&key_dir).await {
        eprintln!("Error clearing temp pairing keys: {}", e);
        return ExitCode::FAILURE;
    }

    let pairing_token = match key_store::create_temp_pairing_key(
        &key_dir,
        &local_key,
        &secret_key,
        &config,
        &service_identity,
    )
    .await
    {
        Ok(token) => token,
        Err(e) => {
            eprintln!("Setup error creating pairing token: {}", e);
            return ExitCode::FAILURE;
        }
    };

    // Printed to the terminal only (never logged): the URL embeds the pairing token.
    let setup_url = key_store::build_setup_url(&pairing_token.value, &config, &service_identity);
    let (tx, rx) = tokio::sync::oneshot::channel();
    let done_tx = std::sync::Arc::new(tokio::sync::Mutex::new(Some(tx)));
    let (_server_handle, setup_addr) = match pass_secret_service::http_server::spawn_setup_server(
        config.clone(),
        local_key.clone(),
        done_tx.clone(),
    )
    .await
    {
        Ok(bound) => bound,
        Err(e) => {
            eprintln!("Error starting registration server: {}", e);
            return ExitCode::FAILURE;
        }
    };

    println!(
        "To register a local (password) emergency device instead of / in addition to a phone, run:"
    );
    println!(
        "  {}",
        pass_secret_service::local_device::register_command(&setup_url, setup_addr.port())
    );

    if config.use_relay {
        let done_tx = done_tx.clone();
        let local_key = local_key.clone();
        let web_service_url = config.web_service_url.clone();
        let session_id = pairing_token.id.clone();
        tokio::spawn(async move {
            let client = reqwest::Client::new();
            let res = pass_secret_service::http_server::poll_relay_once(
                &client,
                &web_service_url,
                "register",
                &session_id,
                std::time::Duration::from_secs(300),
                |req: pass_secret_service::http_server::RegisterRequest| async move {
                    pass_secret_service::http_server::process_register_request(&local_key, req)
                        .await
                },
            )
            .await;

            if let Ok(()) = res {
                if let Some(tx) = done_tx.lock().await.take() {
                    let _ = tx.send(());
                }
            }
        });
    }

    println!("Waiting for Android device registration...");
    let _ = rx.await;
    println!("Registration successful! Setup completed successfully.");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use argh::FromArgs;

    #[test]
    fn rotation_flags_are_off_unless_given() {
        let parse = |args: &[&str]| SetupArgs::from_args(&["alohomora-setup"], args).unwrap();
        let none = parse(&[]);
        assert!(!none.rotate_keys && !none.dry_run);
        let dry_run = parse(&["--rotate-keys", "--dry-run"]);
        assert!(dry_run.rotate_keys && dry_run.dry_run);
    }
}
