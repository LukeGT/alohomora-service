//! `alohomora-migrate`: once from the old daemon to this one, and back while the rollback window is open (11).
//!
//! **This is meant to be deleted**, with `src/bin/alohomora_migrate.rs`, once nobody
//! needs it any more. It is the only code that knows the old format. It is no part of the package, and neither
//! the daemon nor the `alohomora` command uses it.
//!
//! | Module | What it does |
//! | --- | --- |
//! | [`old_store`] | Reads the old store and its keys |
//! | [`old_system`] | Knows the old daemon's files and its lines in sudo's |
//! | [`transfer`] | Makes the new store, and compares it with the old one |
//! | [`copies`] | Copies the old system, and puts it back |
//! | [`changes`] | Says what was changed since the cut-over |
//! | [`journal`] | How far it is |
//! | [`switch`] | The steps, forward and back |
//! | [`system`] | The machine |
//!
//! Nothing old is ever deleted or changed, but for the old daemon's lines in sudo's PAM file, which are copied
//! first. A rollback deletes nothing of the new store either.

mod changes;
mod copies;
mod journal;
mod old_store;
mod old_system;
mod switch;
mod system;
#[cfg(test)]
mod tests;
mod transfer;

use std::path::Path;

use argh::FromArgs;
use zeroize::Zeroizing;

use self::{
    journal::Phase,
    switch::{Migration, Source},
    system::{Machine, ThisMachine},
};
use super::{failed, Console, ToolError};
use crate::root_core::keys::Passphrase;

/// What this tool keeps: the copy of the old system, and stores that a rollback set aside.
const DIRECTORY: &str = "/var/lib/alohomora-migration";
const NEW_STATE: &str = super::store::STATE;
const CURRENT: &str = super::store::DIRECTORY;
/// Where it has to be: nobody but root can change it there.
const PROGRAM: &str = "/usr/local/sbin/alohomora-migrate";

/// Move from the old Alohomora to the new one, or back.
#[derive(FromArgs)]
pub struct Args {
    #[argh(subcommand)]
    command: Command,
}

#[derive(FromArgs)]
#[argh(subcommand)]
enum Command {
    Migrate(Migrate),
    Rollback(Rollback),
    Status(Status),
}

/// Move every secret into a new store with new keys, and start the new Alohomora. It asks for a new backup
/// password. The old store is not changed. After a power cut, the same command goes on.
#[derive(FromArgs)]
#[argh(subcommand, name = "migrate")]
struct Migrate {
    /// how many days you want to be able to go back (default: 7)
    #[argh(option, default = "7")]
    days: u32,
    /// after a rollback: move everything from the old store again
    #[argh(switch)]
    from_old_store: bool,
    /// after a rollback: go on with the store that was set aside
    #[argh(switch)]
    use_set_aside: bool,
}

/// Go back to the old Alohomora. It first lists what was changed since the cut-over, and asks.
#[derive(FromArgs)]
#[argh(subcommand, name = "rollback")]
struct Rollback {
    /// do not ask
    #[argh(switch)]
    yes: bool,
}

/// Say until when you can go back. Exit code 0: you can, 2: a migration or rollback was cut short, 3: nothing
/// is under way.
#[derive(FromArgs)]
#[argh(subcommand, name = "status")]
struct Status {}

/// What `status` says.
#[derive(Debug, PartialEq, Eq)]
enum Standing {
    Open(String),
    Unfinished(String),
    None(String),
}

/// Runs one command.
pub async fn run(args: Args, console: &Console) -> Result<super::Said, ToolError> {
    use super::{Exit, Said};
    let machine = ThisMachine;
    let text = match args.command {
        Command::Status(Status {}) => {
            let (text, exit) = match switch::status(&machine)? {
                Standing::Open(text) => (text, Exit::Done),
                Standing::Unfinished(text) => (text, Exit::Waiting),
                Standing::None(text) => (text, Exit::Nothing),
            };
            return Ok(Said { text, exit });
        }
        Command::Migrate(options) => {
            only_from_its_place()?;
            migrate(&machine, &options, || new_password(console)).await?
        }
        Command::Rollback(Rollback { yes }) => {
            only_from_its_place()?;
            rollback(&machine, yes)?
        }
    };
    Ok(text.into())
}

/// It runs as root for a while, and again days later. Whoever can change the program could become root.
fn only_from_its_place() -> Result<(), ToolError> {
    match std::env::current_exe()? == Path::new(PROGRAM) {
        true => Ok(()),
        false => Err(failed(format!(
            "Install it first: sudo install -o root -g root -m 0755 <this file> {PROGRAM}"
        ))),
    }
}

async fn migrate<
    M: Machine,
    Typed: std::future::Future<Output = Result<Zeroizing<String>, ToolError>>,
>(
    machine: &M,
    options: &Migrate,
    password: impl FnOnce() -> Typed,
) -> Result<String, ToolError> {
    if options.from_old_store && options.use_set_aside {
        return Err(failed(
            "Choose one of --from-old-store and --use-set-aside. Nothing was changed.",
        ));
    }
    let migration = Migration::new(machine)?;
    if let Some(cut_over) = migration.under_way()? {
        match cut_over.phase {
            Phase::Forward { .. } => {
                machine.say("Going on with a migration that was cut short.");
                return migration.go_forward(&cut_over, Vec::new());
            }
            Phase::Preparing => {
                machine.say("A migration was cut short before it moved anything. Starting over.");
                migration.abandon(&cut_over)?;
            }
            Phase::Open { .. } => {
                return Err(failed(
                    "The new Alohomora is in use already. Nothing was changed.",
                ))
            }
            Phase::Back => {
                return Err(failed(
                    "A rollback was cut short. Finish it first: sudo alohomora-migrate rollback",
                ))
            }
        }
    }
    old_system::check(machine)?;
    let source = if options.use_set_aside {
        Source::SetAside
    } else {
        if let Some(choice) = migration.choice()?.filter(|_| !options.from_old_store) {
            return Err(failed(choice));
        }
        Source::OldStore(password().await?)
    };
    migration.migrate(&source, options.days)
}

/// Asked for before anything is stopped. **Without a phone it is the only way to the secrets**, so it is typed
/// twice, and a weak one is refused.
async fn new_password(console: &Console) -> Result<Zeroizing<String>, ToolError> {
    let password = console
        .password("New backup password, at least 5 random words or 11 random characters:")
        .await?;
    if Passphrase::chosen(password.clone()).is_none() {
        return Err(failed("That password is too weak. Nothing was changed."));
    }
    if console.can_ask_again() && console.password("Once more:").await? != password {
        return Err(failed("The two are not the same. Nothing was changed."));
    }
    Ok(password)
}

fn rollback(machine: &impl Machine, yes: bool) -> Result<String, ToolError> {
    let migration = Migration::new(machine)?;
    let Some(cut_over) = migration.under_way()? else {
        return Err(failed(
            "Nothing can be rolled back: no migration is under way.",
        ));
    };
    match cut_over.phase {
        Phase::Preparing => {
            migration.abandon(&cut_over)?;
            Ok("Nothing had been moved. The old Alohomora runs as before.".to_owned())
        }
        // It was agreed to, and cannot be stopped half-way.
        Phase::Back => migration.go_back(&cut_over),
        Phase::Forward { .. } | Phase::Open { .. } => migration.roll_back(&cut_over, yes),
    }
}
