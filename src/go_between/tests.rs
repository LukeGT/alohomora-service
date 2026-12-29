//! What no program can bring about for certain. The rest is in `src/network/relay/tests/programs.rs`.

use std::{io::ErrorKind, time::Duration};

use rustix::process::{getpid, pidfd_open, PidfdFlags};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::{UnixListener, UnixStream},
    time::timeout,
};

use super::{core::Program, *};
use crate::{
    local_socket::{first_byte, say},
    program_socket::Token,
    test_support::{PrivateBus, TempDir},
};

/// It leaves after the bus has said which program it is, and before it is in the list.
#[tokio::test]
async fn a_program_that_has_left_already_is_not_kept() {
    if !PrivateBus::is_installed() {
        assert!(std::env::var_os("CI").is_none(), "CI has to install it");
        return eprintln!("SKIPPED: dbus-daemon is missing");
    }
    let directory = TempDir::new();
    let bus = PrivateBus::start(directory.path());
    let connect = || async {
        let builder = zbus::connection::Builder::address(bus.address.as_str());
        builder.unwrap().build().await.unwrap()
    };
    let own = connect().await;
    let go_between = GoBetween {
        core: Core {
            socket: directory.path().join("nobody"),
            patience: Patience::default(),
        },
        callers: Mutex::default(),
        proxy: DBusProxy::new(&own).await.unwrap(),
        bus: own,
    };
    let proxy = &go_between.proxy;
    let name_of = |bus: &Connection| bus.unique_name().unwrap().to_string();

    let [stays, leaves] = [connect().await, connect().await];
    let (here, left) = (name_of(&stays), name_of(&leaves));
    let found = Caller::find(proxy, &left).await.unwrap();
    leaves.close().await.unwrap();
    let has_owner = || async {
        let name = BusName::try_from(left.clone()).unwrap();
        go_between.proxy.name_has_owner(name).await.unwrap()
    };
    while has_owner().await {
        sleep(Duration::from_millis(5)).await;
    }
    let caller = go_between.keep(found).await.unwrap();
    // So whatever it asked is dropped.
    assert!(caller.gone.is_cancelled());
    assert!(go_between.callers().is_empty());

    let caller = go_between
        .keep(Caller::find(proxy, &here).await.unwrap())
        .await;
    assert!(!caller.unwrap().gone.is_cancelled());
    assert!(go_between.callers().contains_key(&here));
}

/// What the core hears first, on the next connection.
async fn hears(listener: &UnixListener) -> (Question, BufReader<UnixStream>) {
    let accepted = timeout(Duration::from_secs(10), listener.accept()).await;
    let (stream, _) = accepted.expect("nobody connects").unwrap();
    let (first, _) = first_byte(&stream).await.unwrap();
    let mut line = vec![first];
    let mut stream = BufReader::new(stream);
    stream.read_until(b'\n', &mut line).await.unwrap();
    (serde_json::from_slice(&line).unwrap(), stream)
}

#[tokio::test]
async fn a_core_hears_that_a_program_went_away_while_there_was_none() {
    let directory = TempDir::new();
    let socket = directory.path().join("core");
    let listener = UnixListener::bind(&socket).unwrap();
    let core = Arc::new(Core {
        socket,
        patience: Patience::default(),
    });
    let token = Token("the token".to_owned());
    let ask = || {
        let core = core.clone();
        tokio::spawn(async move {
            let pidfd = pidfd_open(getpid(), PidfdFlags::empty()).unwrap();
            let program = Program {
                number: std::process::id(),
                pidfd: &pidfd,
            };
            let wanted = Wanted::CreateCollection {
                label: "New".to_owned(),
            };
            core.ask(program, &wanted, None).await.map(|_| ())
        })
    };

    // The core ends, and the program leaves before the next one has taken the question.
    let asking = ask();
    let (_, mut connection) = hears(&listener).await;
    say(&mut connection, &Answer::Keep(token.clone()))
        .await
        .unwrap();
    drop(connection);
    let (question, _connection) = hears(&listener).await;
    assert!(matches!(question, Question::Ask { token: Some(own), .. } if own == token));
    drop(_connection);
    sleep(Duration::from_millis(50)).await;
    asking.abort();
    let (question, _) = hears(&listener).await;
    assert!(matches!(question, Question::Withdraw(own) if own == token));

    // A core that is there only sees that the connection ends.
    let asking = ask();
    let (_, mut connection) = hears(&listener).await;
    say(&mut connection, &Answer::Keep(token)).await.unwrap();
    sleep(Duration::from_millis(100)).await;
    asking.abort();
    let mut rest = String::new();
    let end = timeout(Duration::from_secs(10), connection.read_line(&mut rest)).await;
    match end.expect("the connection stays") {
        Ok(read) => assert_eq!(read, 0),
        Err(error) => assert_eq!(error.kind(), ErrorKind::ConnectionReset),
    }
    let more = timeout(Duration::from_millis(500), listener.accept()).await;
    assert!(more.is_err());
}
