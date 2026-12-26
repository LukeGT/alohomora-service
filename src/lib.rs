use cli::CliArgs;
use dbus_server::service::Service;
use jiff::{
    fmt::{friendly::SpanPrinter, rfc2822},
    tz::TimeZone,
    SignedDuration, Timestamp, Zoned,
};
use log::{debug, error, info};
use pass::PasswordStore;
use zbus::{zvariant::Optional, Connection};

use crate::{
    auth_gate::AuthGate,
    cli::{CliSubcommand, LastAccessorSubcommand},
    dbus_server::{service::DEFAULT_COLLECTION_NAME, SecretAccessor},
    error::{Error, Result},
};

pub mod auth_gate;
pub mod caller_command;
pub mod cli;
pub mod config;
pub mod dbus_server;
pub mod error;
pub mod http_server;
pub mod key_store;
pub mod local_device;
pub mod pass;
pub mod process_cmdline;
pub mod process_tree;
pub mod secret_store;
pub mod store_location;
pub mod sudo_auth;
#[cfg(test)]
pub(crate) mod test_support;

// Constants from the spec
const WELL_KNOWN_NAME: &'static str = "org.freedesktop.secrets";
const BASE_PATH: &'static str = "/org/freedesktop/secrets";

/// Prepare the store and serve it on the session bus, for as long as the
/// returned connection is kept.
async fn serve_secret_service(
    pass: &'static PasswordStore,
    auth_gate: AuthGate,
    forget_password_on_lock: bool,
    notify_on_access: bool,
) -> Result<Connection> {
    let directory = pass.directory.clone();
    let migrate_from = store_location::migration_source();
    tokio::task::spawn_blocking(move || {
        store_location::prepare(&directory, migrate_from.as_deref())
    })
    .await
    .map_err(std::io::Error::from)??;

    let connection = Connection::session().await?;

    info!(
        "D-Bus session connection established. Unique name: {}",
        connection.unique_name().map(|s| s.as_str()).unwrap_or("?")
    );

    let service = Service::init(
        connection.clone(),
        pass,
        auth_gate,
        forget_password_on_lock,
        notify_on_access,
    )
    .await?;

    connection.object_server().at(BASE_PATH, service).await?;

    connection.request_name(WELL_KNOWN_NAME).await?;

    info!("Acquired well-known name: `{}`", WELL_KNOWN_NAME);
    Ok(connection)
}

pub async fn run(args: CliArgs) -> Result {
    match args.subcommand {
        None | Some(CliSubcommand::RunService(_)) => {
            // None = no subcommand given. Default is to run service

            let config = config::AppConfig::from_env()?;
            let startup_keys = key_store::initialize(&config).await?;
            let symmetric_gpg_passphrase = key_store::key_to_passphrase(&startup_keys.local_key);
            info!(
                "Authorization timeout: {}s",
                config.authorization_timeout.as_secs()
            );
            let auth_gate = AuthGate::new(&config, startup_keys.local_key);
            let pass = Box::leak(Box::new(PasswordStore::from_env(
                args.password_store_dir.map(|d| d.into()),
                symmetric_gpg_passphrase,
            )?));
            let (_http_server, _addr) = http_server::spawn(config, auth_gate.clone()).await?;
            // Before the session bus: sudo approval must not depend on it.
            let _sudo_auth = sudo_auth::spawn(
                auth_gate.clone(),
                std::path::Path::new(sudo_auth::SOCKET_PATH),
            )?;

            let _connection = match serve_secret_service(
                pass,
                auth_gate,
                args.forget_password_on_lock,
                args.notify_on_access,
            )
            .await
            {
                // Exit, so that systemd retries until the session bus is there.
                Err(err @ Error::DbusError(_)) => return Err(err),
                // Retrying does not repair the store, but would keep interrupting sudo approval.
                Err(err) => {
                    error!(
                        "The secret store is unavailable; only sudo approval is running. \
                     Fix the problem and restart the service. {err}"
                    );
                    None
                }
                Ok(connection) => Some(connection),
            };

            loop {
                std::future::pending::<()>().await;
            }
        }
        Some(CliSubcommand::LastAccessor(LastAccessorSubcommand {
            collection,
            id,
            alias,
        })) => {
            let connection = Connection::session().await?;

            // debug because this isn't really relevant for just fetching info
            debug!(
                "D-Bus session connection established. Unique name: {}",
                connection.unique_name().map(|s| s.as_str()).unwrap_or("?")
            );

            // collection takes precedence, default _alias_ used if neither provided
            let collection_specifier_type = if collection.is_some() {
                "collection"
            } else {
                "aliases"
            };

            // collection takes precendence over alias
            let collection_alias_name = collection
                .or(alias)
                .unwrap_or_else(|| DEFAULT_COLLECTION_NAME.into());

            let secret_path = format!("{collection_specifier_type}/{collection_alias_name}/{id}");
            // call last_access
            let call_result = connection
                .call_method(
                    Some(WELL_KNOWN_NAME),
                    format!("{BASE_PATH}/{secret_path}"),
                    Some("org.freedesktop.Secret.Item"),
                    "LastAccess",
                    &(),
                )
                .await;
            let method_body = match call_result {
                Ok(m) => m,
                // print friendly error mesasage for unknown objecdt
                Err(zbus::Error::MethodError(e, _, _))
                    if e == "org.freedesktop.DBus.Error.UnknownObject" =>
                {
                    error!("No secret found at {secret_path}");
                    return Ok(());
                }
                Err(e) => {
                    return Err(dbg!(e).into());
                }
            };
            let body = method_body.body();
            let accessor: Option<SecretAccessor> =
                body.deserialize::<Optional<SecretAccessor>>()?.into();

            match accessor {
                None => {
                    info!("No programs have accessed {secret_path} since the service started.")
                }
                Some(SecretAccessor {
                    uid,
                    username,
                    pid,
                    process_name,
                    timestamp,
                    ..
                }) => {
                    // create a zoned struct for formatting
                    let orig = Zoned::new(
                        Timestamp::from_millisecond(timestamp).unwrap(),
                        TimeZone::system(),
                    );
                    let diff =
                        SignedDuration::from_millis(timestamp - Timestamp::now().as_millisecond());
                    info!(
                        "The last access of {secret_path} was {}:",
                        SpanPrinter::new().duration_to_string(&diff)
                    );
                    info!(
                        "  User: {} (UID {uid})",
                        username
                            .as_ref()
                            .map(|s| &s[..])
                            .unwrap_or_else(|| "<unknown>")
                    );
                    info!(
                        "  Program: {} (PID {pid})",
                        process_name
                            .as_ref()
                            .map(|s| &s[..])
                            .unwrap_or_else(|| "<unknown>")
                    );
                    info!("  Timestamp: {}", rfc2822::to_string(&orig).unwrap());
                }
            };

            Ok(())
        }
    }
}
