use super::*;
use crate::{
    root_core::{
        backup::tests::{exchange_secrets, two_phones, BackedUp},
        keys::InnerBlob,
        tests::{
            sim_disk::SimDisk,
            support::{
                contents as all, open, TestPhone, TestSealer, OTHER_PHONE, PASSPHRASE, PHONE,
            },
        },
    },
    tool::tests::{answering, runs_with, Keyboard},
};

type NoNetwork = fn() -> Result<network::Network, ToolError>;

/// What the command says meanwhile, and how it ends.
async fn restores(
    backup: backup::Backup,
    input: &str,
    disk: &SimDisk,
) -> (String, Result<Restored, ToolError>) {
    let (console, heard) = answering(input);
    let approver = Approver::<NoNetwork>::Password;
    let end = restore_to(disk.clone(), &TestSealer, backup, approver, &console).await;
    (heard.text(), end)
}

/// An answer for each phone, in the order of the questions.
fn keeping(kept: &[&TestPhone]) -> String {
    let mut phones = [PHONE.id(), OTHER_PHONE.id()];
    phones.sort();
    let answers = phones.map(|id| match kept.iter().any(|phone| phone.id() == id) {
        true => "y\n",
        false => "n\n",
    });
    answers.concat()
}

fn print(command: &str, heard: &str, text: &str) {
    println!("$ {command}\n{heard}{text}\n");
}

#[tokio::test]
async fn a_phone_that_the_user_does_not_keep_can_approve_nothing() {
    let backed_up = BackedUp::new();
    let old = backed_up.read().open().unwrap();
    let blob = InnerBlob::from_answer(OTHER_PHONE.raw_blob(&old)).unwrap();
    let disk = SimDisk::default();
    let input = format!("{}{PASSPHRASE}\n", keeping(&[&PHONE]));
    let (heard, end) = restores(backed_up.read(), &input, &disk).await;
    let lines = end.unwrap().lines.join("\n");
    print("sudo alohomora restore <file>", &heard, &lines);
    assert!(heard
        .starts_with("Backup of old-machine, made on 2027-01-15 08:00 UTC: 3 secrets, 2 phones."));
    for phone in [&PHONE, &OTHER_PHONE] {
        let id = &phone.id().to_string()[..8];
        assert!(
            heard.contains(&format!("id {id}? Not if you lost")),
            "{heard}"
        );
    }
    assert!(lines.contains("Restored: 3 secrets, 1 phone."));
    assert!(lines.contains("Removed: ") && lines.contains("It can approve nothing any more."));
    assert!(!heard.contains(PASSPHRASE) && !lines.contains(PASSPHRASE));

    let store = open(&disk.below("current")).unwrap();
    assert_eq!(store.problems().unwrap(), []);
    assert!(store.device(&OTHER_PHONE.id()).is_err());
    for (id, _) in store.devices().unwrap() {
        assert!(store.open_inner_blob(&id, &blob).is_err());
    }
    let master = PHONE.unlock(&store).unwrap();
    assert_eq!(all(&store, &master).items.len(), 3);
    let password = Passphrase::new(PASSPHRASE.to_owned().into());
    assert!(store.open_with_password(&password).is_ok());
}

#[tokio::test]
async fn a_wrong_or_missing_answer_changes_nothing() {
    let backed_up = BackedUp::new();
    let both = keeping(&[&PHONE, &OTHER_PHONE]);
    for (input, why) in [
        (
            String::new(),
            "no answer to the last question. Nothing was done",
        ),
        (
            "y\n".to_owned(),
            "no answer to the last question. Nothing was done",
        ),
        (
            both.clone(),
            "No backup password was given. Nothing was changed",
        ),
        (
            format!("{both}\n"),
            "No backup password was given. Nothing was changed",
        ),
        (
            format!("{both}wrong\n{PASSPHRASE}\n"),
            "not the backup password of this backup. Nothing was changed",
        ),
    ] {
        let disk = SimDisk::default();
        let (_, end) = restores(backed_up.read(), &input, &disk).await;
        let error = end.err().unwrap().to_string();
        assert!(error.contains(why), "{input:?}: {error}");
        assert_eq!(disk.everything_written(), [[0; 0]; 0]);
    }
}

#[tokio::test]
async fn damaged_secrets_are_dropped_only_if_the_user_says_so() {
    let sample = two_phones();
    let [a, b, _] = sample.items;
    exchange_secrets(&sample, &a, &b);
    let backed_up = BackedUp::of(sample);
    let input = format!("{}{PASSPHRASE}\n", keeping(&[&PHONE, &OTHER_PHONE]));
    for answer in ["", "n\n", "\n"] {
        let disk = SimDisk::default();
        let (heard, end) = restores(backed_up.read(), &format!("{input}{answer}"), &disk).await;
        assert!(end.is_err());
        assert_eq!(disk.everything_written(), [[0; 0]; 0]);
        assert!(heard.contains(&format!("one, id {a}")) && heard.contains(&b.to_string()));
    }
    let disk = SimDisk::default();
    let (heard, end) = restores(backed_up.read(), &format!("{input}y\n"), &disk).await;
    let lines = end.unwrap().lines.join("\n");
    print("sudo alohomora restore <file>", &heard, &lines);
    assert!(lines.contains("Restored: 1 secret, 2 phones."));

    let (console, _) = answering(&format!("{PASSPHRASE}\n"));
    let error = check_backup(&backed_up.read(), &console).await;
    let error = error.unwrap_err().to_string();
    print("sudo alohomora restore --check <file>", "", &error);
    assert!(error.contains(&a.to_string()) && error.contains("Nothing was changed."));
}

#[tokio::test]
async fn a_check_says_how_much_it_tried() {
    let backed_up = BackedUp::new();
    for (input, text) in [
        (
            "",
            Ok("Whether each secret opens was not tried. Nothing was changed."),
        ),
        (
            "\n",
            Ok("Whether each secret opens was not tried. Nothing was changed."),
        ),
        (
            "test passphrase\n",
            Ok("every secret opens with the backup password. Nothing was changed."),
        ),
        (
            "wrong\n",
            Err("not the backup password of this backup. Nothing was changed."),
        ),
    ] {
        let (console, heard) = answering(input);
        let end = check_backup(&backed_up.read(), &console).await;
        let end = end.map_err(|error| error.to_string());
        let said = end.as_ref().unwrap_or_else(|error| error);
        print("sudo alohomora restore --check <file>", &heard.text(), said);
        match text {
            Ok(text) => assert!(end.unwrap().contains(text)),
            Err(text) => assert!(end.unwrap_err().contains(text)),
        }
    }
}

#[tokio::test]
async fn neither_code_nor_password_is_shown_and_a_wrong_password_can_be_typed_again() {
    let mut user = Keyboard::new();
    let console = Console::new(&user.screen, &user.screen, &user.screen, None, "".into()).unwrap();
    let typed = async {
        let code = console.hidden("Recovery code:").await?.unwrap();
        let store = BackedUp::new().read().open().map_err(store_failed)?;
        let opened = type_password(&store, &console, true).await?;
        Ok::<_, ToolError>((code, opened.is_some()))
    };
    let (typed, ()) = tokio::join!(typed, async {
        user.sees("Recovery code: ").await;
        assert!(!user.is_shown());
        user.types("0123-abcd\n");
        user.sees("The backup password that you had then: ").await;
        user.types("wrong\n");
        user.sees("Try again: ").await;
        assert!(!user.is_shown());
        user.types(&format!("{PASSPHRASE}\n"));
    });
    let (code, opened) = typed.unwrap();
    assert_eq!(code.as_str(), "0123-abcd");
    assert!(opened && user.is_shown());
    user.types("the end\n");
    user.sees("the end").await;
    for hidden in ["0123", "wrong", PASSPHRASE] {
        assert!(!user.shown.contains(hidden));
    }
}

#[tokio::test]
async fn a_file_that_is_no_backup_says_so() {
    let nowhere = Path::new("/nonexistent/socket");
    let words = ["restore", "--check", env!("CARGO_MANIFEST_PATH")];
    let code = "0123-4567-89ab-cdef-0123-4567-89ab-cdef\n";
    for (input, why) in [
        ("", "No recovery code was given. Nothing was changed."),
        ("0123\n", "A recovery code has 32 letters and digits"),
        (
            code,
            "This file is not a backup of Alohomora. Nothing was changed.",
        ),
    ] {
        let error = runs_with(input, &words, nowhere).await.unwrap_err();
        assert!(error.to_string().contains(why), "{error}");
    }
    let words = ["restore", "--check", "/nonexistent/file"];
    let error = runs_with(code, &words, nowhere).await.unwrap_err();
    assert!(
        error.to_string().starts_with("/nonexistent/file: "),
        "{error}"
    );
}
