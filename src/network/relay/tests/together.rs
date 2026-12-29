//! sudo and the `alohomora` command at the same time, also while the core is restarted: a waiting sudo
//! comes back (6.6), and what a command started does not (7.5).

use std::time::Duration;

use alohomora_protocol::{approval_request::Action, host_message::Body, Outcome};
use tokio::time::sleep;

use super::{
    pairing::{approve_on, new_phone},
    phone::Session,
    restarts::{approve, connect, first_version, is_next_version, slow_to_gather, Sudo},
    scenarios::within_time,
    with_each_relay, Kind, World,
};
use crate::{
    root_core::{
        requests::{tests::phone::Shows, Settings, Stopping},
        tests::support::*,
    },
    tool::{
        tests::{runs, runs_with},
        Exit,
    },
};

with_each_relay!(
    only_sudo_comes_back,
    nothing_waits_for_the_list_to_be_complete,
    the_backup_password_approves_what_came_back,
    a_new_backup_password_counts_for_sudo_at_once,
    a_core_that_stops_does_not_say_that_nothing_waits,
);

async fn world(kind: Kind) -> World {
    let settings = Settings {
        requests_per_minute: 20,
        ..slow_to_gather()
    };
    World::with(kind, Sample::new().store, settings, None).await
}

fn is_sudo(shows: &Shows) -> bool {
    matches!(shows.request.action, Some(Action::Sudo(_)))
}

/// Everything that waits, sudo's request and the other one.
async fn both(session: &mut Session<'_>) -> (Shows, Shows) {
    let (sudo, others): (Vec<_>, Vec<_>) = session.list().await.into_iter().partition(is_sudo);
    let ([sudo], [other]) = (&sudo[..], &others[..]) else {
        panic!("{sudo:?} {others:?}");
    };
    (sudo.clone(), other.clone())
}

async fn only_sudo_comes_back(kind: Kind) {
    let mut world = world(kind).await;
    let mut sudo = Sudo::start(&world);
    let mut before = first_version(&world, &mut sudo).await;
    let phone = new_phone("Tablet");
    for (command, is_planned) in [
        ("pair", true),
        ("pair", false),
        ("backup-password", true),
        ("backup-password", false),
    ] {
        let mut joined = None;
        if command == "pair" {
            let link = world.link(&["pair"]).await;
            joined = Some(world.joins(&phone, &link).await);
            world.stands(Exit::Waiting, "paired already").await;
        } else {
            world.says(&[command]).await;
        }
        let mut session = connect(&world).await;
        let (_, other) = both(&mut session).await;
        if is_planned {
            world.stop_core().await;
            // Only that one is over.
            let settled = session.settled().await;
            assert_eq!(settled.request_hash, other.hash.as_bytes());
            assert_eq!(settled.outcome(), Outcome::Cancelled);
        } else {
            world.kill_core().await;
        }
        assert!(session.next().await.is_none());
        if let Some(joined) = &mut joined {
            assert!(joined.session.next().await.is_none());
        }
        sudo.shows("Alohomora: restarting. ").await;
        world.start_core();
        sudo.shows("Alohomora: reached your phone. ").await;

        let mut session = connect(&world).await;
        let list = session.list().await;
        let [after] = &list[..] else {
            panic!("{list:?}");
        };
        is_next_version(&before, after);
        before = after.clone();
        session.leave().await;
        world.stands(Exit::Nothing, "Nothing is in progress").await;
        world.fails(&["code", "123456"], "Nothing waits").await;
        assert!(world.opens(PASSPHRASE));
    }

    // It can be started again, while sudo still waits.
    let link = world.link(&["pair"]).await;
    let mut joined = world.joins(&phone, &link).await;
    world.stands(Exit::Waiting, "paired already").await;
    let mut session = connect(&world).await;
    let (last, _) = both(&mut session).await;
    approve(&mut session, &last).await;
    assert!(sudo.ends().await);
    session.leave().await;
    assert_eq!(approve_on(&world, &joined.code).await, Outcome::Approved);
    joined.confirms(&world).await;
    world.stands(Exit::Done, "Done").await;
}

/// The core has just started, and holds back only the end of the list.
async fn nothing_waits_for_the_list_to_be_complete(kind: Kind) {
    let mut settings = slow_to_gather();
    settings.times.gather = Duration::from_secs(60);
    let mut world = World::with(kind, Sample::new().store, settings, None).await;
    let mut sudo = Sudo::start(&world);
    sudo.shows("sent to your phone").await;
    world.kill_core().await;
    sudo.shows("restarting").await;
    world.start_core();
    sudo.shows("sent to your phone").await;
    world.says(&["backup-password"]).await;

    let mut session = connect(&world).await;
    let mut list = Vec::new();
    for _ in 0..2 {
        match session.next().await {
            Some(Body::Pending(pending)) => list.push(session.check(pending)),
            other => panic!("{other:?}"),
        }
    }
    let (sudos, others): (Vec<_>, Vec<_>) = list.into_iter().partition(is_sudo);
    let answer = others[0].approve_with(&PHONE, NEW_PASSWORD);
    assert_eq!(session.answer(answer).await, Outcome::Approved);
    world.stands(Exit::Done, "Done").await;
    assert!(world.opens(NEW_PASSWORD));
    approve(&mut session, &sudos[0]).await;
    assert!(sudo.ends().await);
}

/// By the id that it had before.
async fn the_backup_password_approves_what_came_back(kind: Kind) {
    let mut world = world(kind).await;
    let mut sudo = Sudo::start(&world);
    first_version(&world, &mut sudo).await;
    let list = world.says(&["approve"]).await;
    let line = list.lines().nth(1).unwrap();
    let id = line.split_whitespace().next().unwrap();
    world.kill_core().await;
    sudo.shows("restarting").await;
    world.start_core();
    sudo.shows("reached your phone").await;
    assert_eq!(world.says(&["approve"]).await, list);
    let said = runs_with(PASSPHRASE, &["approve", id], &world.commands).await;
    assert_eq!(said.unwrap().text, "Approved.");
    assert!(sudo.ends().await);
}

async fn a_new_backup_password_counts_for_sudo_at_once(kind: Kind) {
    let world = world(kind).await;
    world.says(&["backup-password"]).await;
    let mut session = connect(&world).await;
    let shows = session.fetch().await;
    // The words of `status` are those of sudo.
    world
        .stands(Exit::Waiting, "Request: reached your phone.")
        .await;
    assert!(Sudo::password(&world, PASSPHRASE.as_bytes()).await);
    let answer = shows.approve_with(&PHONE, NEW_PASSWORD);
    assert_eq!(session.answer(answer).await, Outcome::Approved);
    world.stands(Exit::Done, "Done").await;
    assert!(!Sudo::password(&world, PASSPHRASE.as_bytes()).await);
    let typed = format!(" {} ", NEW_PASSWORD.to_uppercase().replace(' ', "  "));
    assert!(Sudo::password(&world, typed.as_bytes()).await);
}

/// Its sudo goes on, although this core has let go of it.
async fn a_core_that_stops_does_not_say_that_nothing_waits(kind: Kind) {
    let mut world = world(kind).await;
    let mut sudo = Sudo::start(&world);
    first_version(&world, &mut sudo).await;
    world.requests.stop().await;
    assert_eq!(world.requests.list().await, Err(Stopping));
    let error = runs(&["approve"], &world.commands).await.unwrap_err();
    assert!(error.to_string().contains("stopping"), "{error}");
    sleep(Duration::from_millis(100)).await;
    world.kill_core().await;
    world.start_core();
    sudo.shows("restarting").await;
    sudo.shows("reached your phone").await;
}
