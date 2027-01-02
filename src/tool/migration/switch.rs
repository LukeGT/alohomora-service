//! From the old daemon to the new one, and back. **There is never a moment in which both could run**: the new
//! one's units need its store at [`CURRENT`], which is there only while the old one's unit is disabled.

use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
};

use jiff::{tz::TimeZone, Timestamp};
use zeroize::Zeroizing;

use super::{
    super::{failed, ToolError},
    changes::{Changes, Snapshot},
    copies::{self, Tree},
    journal::{last_set_aside, read_json, write_json, CutOver, Journal, Phase, Place},
    old_store::{OldKeys, OldStore, LOCAL_KEY},
    old_system::{self, FILES, PAM, PASSWORD_STORE, SOCKET, STATE, UNIT},
    system::Machine,
    transfer, CURRENT, DIRECTORY, NEW_STATE,
};

const ALOHOMORA: &str = "/usr/bin/alohomora";
const CORE: &str = "alohomora-core.service";
const NETWORK: &str = "alohomora-network.service";
/// All of the new daemon, in the order in which it stops.
const NEW_UNITS: [&str; 7] = [
    "alohomora-programs@*.service",
    NETWORK,
    CORE,
    "alohomora-core.socket",
    "alohomora-sudo.socket",
    "alohomora-programs.socket",
    "alohomora-undo.timer",
];
/// What `alohomora sudo on` makes, besides its lines in the PAM files.
const SUDO_FILES: [&str; 3] = [
    "/etc/sudoers.d/zz-alohomora",
    "/var/lib/alohomora/sudo-trial",
    "/var/lib/alohomora/sudo-why-off",
];
const A_DAY: u64 = 24 * 60 * 60 * 1000;

type Manifest = BTreeMap<String, Tree>;

/// Where the new daemon's store comes from.
pub enum Source {
    /// A new one, with this backup password.
    OldStore(Zeroizing<String>),
    SetAside,
}

pub struct Migration<'a, M> {
    machine: &'a M,
    journal: Journal,
}

/// As the user reads it, in the time zone of this machine.
pub fn day(milliseconds: u64) -> String {
    let time = i64::try_from(milliseconds).ok();
    let time = time.and_then(|time| Timestamp::from_millisecond(time).ok());
    time.map_or("?".to_owned(), |time| {
        let time = time.to_zoned(TimeZone::system());
        time.strftime("%-d %B %Y, %H:%M").to_string()
    })
}

impl<'a, M: Machine> Migration<'a, M> {
    pub fn new(machine: &'a M) -> Result<Self, ToolError> {
        let journal = Journal::open(machine.at(DIRECTORY))?;
        Ok(Self { machine, journal })
    }

    pub fn under_way(&self) -> Result<Option<CutOver>, ToolError> {
        self.journal.read()
    }

    fn systemctl(&self, arguments: &[&str]) -> Result<(), ToolError> {
        self.machine.run("systemctl", arguments).map(drop)
    }

    // ---- Forward ----

    /// What was cut short before anything was switched. Afterwards nothing is under way.
    pub fn abandon(&self, cut_over: &CutOver) -> Result<(), ToolError> {
        self.machine.finish_what_follows();
        self.journal.clear()?;
        copies::remove(&self.journal.of(&cut_over.id).0)?;
        self.start_old()
    }

    /// What `migrate` has to know first, if a rollback set a store aside. `None` if there is none.
    pub fn choice(&self) -> Result<Option<String>, ToolError> {
        let Some(place) = last_set_aside(&self.journal.directory)? else {
            return Ok(None);
        };
        let new = self.changes_in(&place, &place.set_aside());
        let then = OldStore::read(&place.old(PASSWORD_STORE))?.outline();
        let now = OldStore::read(&self.machine.at(PASSWORD_STORE))?.outline();
        let old = Changes::of_old(&then, &now);
        let mut text =
            "A rollback set a store aside. Nothing is merged, so choose one of the two.\n\n"
                .to_owned();
        for (store, changes) in [
            ("The store that was set aside", new),
            ("The old store", old),
        ] {
            text += &match changes.is_empty() {
                true => format!("{store} is as it was at the cut-over.\n\n"),
                false => format!(
                    "{store}, since the cut-over:\n{}\n",
                    changes.text(["Added", "Changed", "Deleted"])
                ),
            };
        }
        text +=
            "Go on with the store that was set aside, with its phones and its backup password:\n  \
                 sudo alohomora-migrate migrate --use-set-aside\n\
                 Move everything from the old store again, and pair again:\n  \
                 sudo alohomora-migrate migrate --from-old-store\n\
                 Nothing was changed.";
        Ok(Some(text))
    }

    /// From the old daemon to the new one. If it fails, the old one is in use again.
    pub fn migrate(&self, source: &Source, days: u32) -> Result<String, ToolError> {
        self.machine.finish_what_follows();
        let now = self.machine.now();
        let cut_over = CutOver {
            id: self.new_id(now)?,
            days,
            phase: Phase::Preparing,
        };
        self.journal.write(&cut_over)?;
        let (cut_over, notes) = match self.prepare(cut_over.clone(), source) {
            Ok(prepared) => prepared,
            Err(error) => {
                let end = match self.abandon(&cut_over) {
                    Ok(()) => "Nothing was moved. The old Alohomora runs as before.".to_owned(),
                    Err(another) => format!(
                        "Nothing was moved, but the old Alohomora does not run: {another}\n\
                         Once that is solved: sudo alohomora-migrate rollback"
                    ),
                };
                return Err(failed(format!("{error}\n{end}")));
            }
        };
        self.go_forward(&cut_over, notes)
    }

    fn new_id(&self, now: u64) -> Result<String, ToolError> {
        let time = i64::try_from(now).ok();
        let time = time.and_then(|time| Timestamp::from_millisecond(time).ok());
        let time = time.ok_or_else(|| failed("The clock of this machine is wrong."))?;
        let id = time.strftime("%Y-%m-%dT%H-%M-%S.%3fZ").to_string();
        match self.journal.of(&id).0.exists() {
            true => Err(failed("The clock of this machine is wrong.")),
            false => Ok(id),
        }
    }

    /// Everything that changes nothing of what is in use, but that the old daemon is stopped for it.
    fn prepare(
        &self,
        cut_over: CutOver,
        source: &Source,
    ) -> Result<(CutOver, Vec<String>), ToolError> {
        let machine = self.machine;
        let place = self.journal.of(&cut_over.id);
        machine.step("stop the old daemon")?;
        // Disabled, so that after a power cut it does not change a store that was copied already.
        self.systemctl(&["disable", UNIT])?;
        self.systemctl(&["stop", UNIT])?;

        machine.step("copy the old system")?;
        DirBuilder::new().mode(0o700).create(&place.0)?;
        let mut manifest = Manifest::new();
        for path in FILES.into_iter().chain([STATE]) {
            let tree = copies::copy(&machine.at(path), &place.old(path))?;
            manifest.insert(path.to_owned(), tree);
        }
        write_json(&place.manifest(), &manifest)?;

        let (store, baseline, notes) = match source {
            Source::OldStore(password) => {
                machine.step("make the new store")?;
                // Not the copy: when a secret was made is not in it.
                let keys = machine.at(STATE);
                let local = machine.unseal_old(&keys.join(LOCAL_KEY))?;
                let keys = OldKeys::open(&keys, &local)?;
                let old = OldStore::read(&machine.at(PASSWORD_STORE))?;
                let to = place.new_store();
                let made =
                    transfer::transfer(machine, &old, &keys, password, &to, &place.scratch())?;
                let notes = made.notes.into_iter();
                let count = format!("{} secrets were moved and compared.", old.items().count());
                (
                    to,
                    made.snapshot,
                    [count].into_iter().chain(notes).collect(),
                )
            }
            Source::SetAside => {
                let from = last_set_aside(&self.journal.directory)?;
                let from = from.ok_or_else(|| failed("No rollback set a store aside."))?;
                // It has to open. What is damaged in it is no news, and no reason to refuse it.
                drop(transfer::open(machine, &from.set_aside())?);
                // What the old store lacks is still what was changed since that first cut-over.
                (from.set_aside(), baseline_of(&from)?, Vec::new())
            }
        };
        write_json(&place.baseline(), &baseline)?;

        machine.step("compare the old system")?;
        if let Some(path) = self.changed_since(&manifest)? {
            return Err(failed(format!("{path} was changed meanwhile.")));
        }
        copies::sync(&place.0)?;
        machine.step("commit")?;
        let cut_over = CutOver {
            phase: Phase::Forward { store },
            ..cut_over
        };
        self.journal.write(&cut_over)?;
        Ok((cut_over, notes))
    }

    /// The first old file that is not what was copied.
    fn changed_since(&self, manifest: &Manifest) -> Result<Option<String>, ToolError> {
        for (path, tree) in manifest {
            if Tree::of(&self.machine.at(path))? != *tree {
                return Ok(Some(path.clone()));
            }
        }
        Ok(None)
    }

    /// Goes on from [`Phase::Forward`], also after a power cut. If that fails, it goes back.
    pub fn go_forward(&self, cut_over: &CutOver, notes: Vec<String>) -> Result<String, ToolError> {
        self.machine.finish_what_follows();
        match self.put_in_place(cut_over) {
            Ok(more) => {
                let Phase::Open { until } = self.phase_now()? else {
                    return Err(ToolError::OutOfPlace);
                };
                let notes: String = notes
                    .iter()
                    .chain(&more)
                    .map(|note| format!("{note}\n"))
                    .collect();
                Ok(format!(
                    "{notes}The new Alohomora is in use.\n\
                     sudo asks for the Linux password until you run: sudo alohomora sudo on\n\
                     You can go back until {}: sudo alohomora-migrate rollback",
                    day(until)
                ))
            }
            Err(error) => {
                let end = match self.go_back(cut_over) {
                    Ok(_) => "The old Alohomora is in use again.".to_owned(),
                    Err(another) => format!(
                        "Going back failed too: {another}\nTry again: sudo alohomora-migrate rollback"
                    ),
                };
                Err(failed(format!("{error}\n{end}")))
            }
        }
    }

    fn phase_now(&self) -> Result<Phase, ToolError> {
        let now = self.journal.read()?.ok_or(ToolError::OutOfPlace)?;
        Ok(now.phase)
    }

    fn put_in_place(&self, cut_over: &CutOver) -> Result<Vec<String>, ToolError> {
        let Phase::Forward { store } = &cut_over.phase else {
            return Err(ToolError::OutOfPlace);
        };
        let machine = self.machine;
        machine.step("take the old lines out of sudo")?;
        let manifest = self.manifest(cut_over)?;
        // After a power cut, somebody may have started the old daemon by hand.
        if Tree::of(&machine.at(STATE))? != manifest[STATE] {
            return Err(failed("The old store was changed after it was copied."));
        }
        let pam = machine.at(PAM);
        let text = old_system::read(&pam)?;
        let without = old_system::without_pam_lines(&text)?;
        if without != text {
            copies::write(
                &pam,
                without.as_bytes(),
                fs::metadata(&pam)?.mode() & 0o7777,
            )?;
        }

        machine.step("put the new store in place")?;
        let state = machine.at(NEW_STATE);
        if !state.exists() {
            DirBuilder::new().mode(0o700).create(&state)?;
        }
        copies::rename(store, &machine.at(CURRENT))?;

        machine.step("start the new daemon")?;
        self.systemctl(&["daemon-reload"])?;
        self.systemctl(&["start", CORE])?;
        let user = old_system::served_user(machine)?.to_string();
        let mut notes = Vec::new();
        let mut note = |what: &str, done: Result<(), ToolError>| {
            if let Err(why) = done {
                notes.push(format!("Note: {what}: {why}"));
            }
        };
        note(
            "no phone can be reached yet",
            self.systemctl(&["start", NETWORK]),
        );
        machine.step("let programs ask")?;
        let asked = machine.run(ALOHOMORA, &["programs", "on", "--user", &user]);
        note("programs cannot ask for their secrets yet", asked.map(drop));

        machine.step("open the window")?;
        let until = machine.now() + u64::from(cut_over.days) * A_DAY;
        self.journal.write(&CutOver {
            phase: Phase::Open { until },
            ..cut_over.clone()
        })?;
        Ok(notes)
    }

    // ---- Back ----

    fn manifest(&self, cut_over: &CutOver) -> Result<Manifest, ToolError> {
        let path = self.journal.of(&cut_over.id).manifest();
        let manifest: Option<Manifest> = read_json(&path)?;
        manifest
            .filter(|manifest| {
                FILES
                    .iter()
                    .chain([&STATE])
                    .all(|path| manifest.contains_key(*path))
            })
            .ok_or_else(|| failed(format!("{} is missing or damaged.", path.display())))
    }

    /// What was changed in a store that came from this cut-over. **It always says something**: a store that
    /// cannot be read must not keep anybody from going back.
    fn changes_in(&self, place: &Place, store: &Path) -> Changes {
        let changes = || {
            let before = baseline_of(place)?;
            let copy = place.scratch();
            copies::remove(&copy)?;
            // The daemon has the store locked, and can change it while it is copied.
            let looked = (0..3).map(|_| {
                copies::remove(&copy)?;
                copies::copy(store, &copy)
            });
            let mut looked = looked.skip_while(Result::is_err);
            let copied = looked
                .next()
                .ok_or_else(|| failed("It could not be copied."));
            let changes = copied.and_then(|_| {
                let store = transfer::open(self.machine, &copy)?;
                let after = Snapshot::of(&store).map_err(super::changes::store_failed)?;
                let problems = store.problems().map_err(super::changes::store_failed)?;
                Ok(Changes::since(&before, &after, &problems))
            });
            copies::remove(&copy)?;
            changes
        };
        changes().unwrap_or_else(|error: ToolError| Changes {
            unreadable: vec![format!("the whole store: {error}")],
            ..Changes::default()
        })
    }

    /// Back to the old daemon, after it was said what that costs.
    pub fn roll_back(&self, cut_over: &CutOver, is_agreed: bool) -> Result<String, ToolError> {
        let machine = self.machine;
        let place = self.journal.of(&cut_over.id);
        let manifest = self.manifest(cut_over)?;
        for (path, tree) in &manifest {
            if Tree::of(&place.old(path))? != *tree {
                let copy = place.old(path);
                return Err(failed(format!(
                    "{} is not as it was when it was copied. Nothing was changed.",
                    copy.display()
                )));
            }
        }
        let current = machine.at(CURRENT);
        let changes = || match current.exists() {
            true => self.changes_in(&place, &current),
            // It was never in use.
            false => Changes::default(),
        };
        let listed = changes();
        machine.say(&about_rollback(&listed));
        if !is_agreed && !machine.agrees("Go back to the old Alohomora?")? {
            return Err(failed("Nothing was changed."));
        }
        machine.finish_what_follows();
        machine.step("stop the new daemon")?;
        self.stop_new()?;
        if changes() != listed {
            if let Err(error) = self.systemctl(&["start", CORE]) {
                machine.say(&error.to_string());
            }
            return Err(failed(
                "Something was changed in the new store meanwhile, so the list was not complete. Nothing was \
                 rolled back. Run the command again.",
            ));
        }
        self.go_back(cut_over)
    }

    /// Puts everything back, from any phase but [`Phase::Preparing`]. It can be repeated after a power cut.
    pub fn go_back(&self, cut_over: &CutOver) -> Result<String, ToolError> {
        let machine = self.machine;
        let place = self.journal.of(&cut_over.id);
        let manifest = self.manifest(cut_over)?;
        machine.finish_what_follows();
        machine.step("begin to go back")?;
        self.journal.write(&CutOver {
            phase: Phase::Back,
            ..cut_over.clone()
        })?;
        self.stop_new()?;
        machine.step("take the new lines out of sudo")?;
        if let Err(error) = machine.run(ALOHOMORA, &["sudo", "off"]) {
            // The PAM files are put back below.
            machine.say(&format!("Note: {error}"));
        }
        for path in SUDO_FILES {
            copies::remove(&machine.at(path))?;
        }
        if let Err(error) = machine.run(ALOHOMORA, &["programs", "off"]) {
            machine.say(&format!("Note: {error}"));
        }
        machine.step("put the old files back")?;
        for path in FILES {
            copies::restore(&machine.at(path), &place.old(path), &manifest[path])?;
        }
        machine.run("visudo", &["-c"])?;
        self.systemctl(&["daemon-reload"])?;

        machine.step("set the new store aside")?;
        let (current, unused) = (machine.at(CURRENT), place.new_store());
        for store in [current, unused] {
            if store.exists() {
                copies::rename(&store, &place.set_aside())?;
            }
        }
        // Nothing here ever changes it. If it was changed, that is somebody's work.
        if !machine.at(STATE).exists() {
            copies::restore(&machine.at(STATE), &place.old(STATE), &manifest[STATE])?;
        }
        machine.step("start the old daemon")?;
        self.start_old()?;
        machine.step("end the migration")?;
        self.journal.clear()?;
        Ok(format!(
            "The old Alohomora is in use again. The new store was set aside in {}.\n\
             Now try sudo in a new terminal, and keep this one open:\n  \
             sudo -k; sudo true    approve it in the old app\n  \
             sudo -k; sudo true    deny it there, and type the Linux password\n\
             To go forward again: sudo alohomora-migrate migrate",
            place.set_aside().display()
        ))
    }

    fn stop_new(&self) -> Result<(), ToolError> {
        self.systemctl(&[&["stop"], &NEW_UNITS[..]].concat())
    }

    fn start_old(&self) -> Result<(), ToolError> {
        self.systemctl(&["enable", UNIT])?;
        self.systemctl(&["start", UNIT])?;
        let machine = self.machine;
        let answers = || {
            let is_active = self.systemctl(&["is-active", "--quiet", UNIT]).is_ok();
            is_active && machine.at(SOCKET).exists()
        };
        match machine.wait_until(answers) {
            true => Ok(()),
            false => Err(failed(format!(
                "The old daemon does not start. See: sudo journalctl -u {UNIT} -n 20"
            ))),
        }
    }
}

fn baseline_of(place: &Place) -> Result<Snapshot, ToolError> {
    let path = place.baseline();
    read_json(&path)?.ok_or_else(|| failed(format!("{} is missing.", path.display())))
}

fn about_rollback(changes: &Changes) -> String {
    if changes.is_empty() {
        return "No secret was added, changed or deleted since the cut-over.".to_owned();
    }
    let text = changes.text([
        "Added since the cut-over. They will be out of sight",
        "Changed since the cut-over. They will have their old value again",
        "Deleted since the cut-over. They will be back",
    ]);
    format!("{text}All of it stays in the new store, which is set aside and not deleted.")
}

/// How far it is, and how the command ends.
pub fn status(machine: &impl Machine) -> Result<super::Standing, ToolError> {
    use super::Standing;
    let directory = machine.at(DIRECTORY);
    let Some(cut_over) = Journal::read_in(&directory)? else {
        return Ok(Standing::None(match last_set_aside(&directory)? {
            None => "No migration is under way.".to_owned(),
            Some(place) => format!(
                "The old Alohomora is in use. A rollback set a store aside: {}\n\
                 To go forward again: sudo alohomora-migrate migrate",
                place.set_aside().display()
            ),
        }));
    };
    const BACK: &str = "To go back: sudo alohomora-migrate rollback";
    const ON: &str = "To go on: sudo alohomora-migrate migrate";
    Ok(match cut_over.phase {
        Phase::Open { until } if machine.now() < until => {
            Standing::Open(format!("The rollback window is open until {}.\n{BACK}", day(until)))
        }
        Phase::Open { until } => Standing::Open(format!(
            "The rollback window was meant to end on {}. It stays open until you delete the old files.\n{BACK}",
            day(until)
        )),
        Phase::Preparing | Phase::Forward { .. } => Standing::Unfinished(format!(
            "The migration was cut short, or runs now.\n{ON}\n{BACK}"
        )),
        Phase::Back => Standing::Unfinished(
            "A rollback was cut short, or runs now.\nTo finish it: sudo alohomora-migrate rollback".to_owned(),
        ),
    })
}
