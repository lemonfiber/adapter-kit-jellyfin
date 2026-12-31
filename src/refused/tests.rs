use lemonfiber_contract::adapter::KEY_FILE;
use lemonfiber_fixtures::scratch::Scratch;

use super::{now, Noted, Refused, HELD_BACK, NOTE_FILE};
use crate::credential::Credential;

fn credential(password: &str) -> Credential {
    Credential {
        username: "admin".to_owned(),
        password: password.to_owned(),
    }
}

fn refused(name: &str) -> (Scratch, Refused) {
    let dir = Scratch::new(name);
    let _ = std::fs::write(dir.path().join(KEY_FILE), "a-key");
    let refused = Refused::in_directory(dir.path());
    (dir, refused)
}

fn noted_at(refused: &Refused, at: u64) {
    if let Ok(Some(noted)) = refused.kept.read() {
        let _ = refused.kept.write(&Noted { at, ..noted });
    }
}

#[test]
fn a_refused_credential_is_held_back_over_a_restart_and_its_password_is_not_written() {
    let (dir, refused) = refused("refused-noted");
    assert!(!refused.lately(&credential("first-choice")));

    refused.note(&credential("first-choice"));

    assert!(Refused::in_directory(dir.path()).lately(&credential("first-choice")));
    let written = std::fs::read_to_string(dir.path().join(NOTE_FILE)).unwrap_or_default();
    assert!(written.contains("mark"), "{written}");
    assert!(!written.contains("first-choice"), "{written}");
}

#[test]
fn another_credential_or_another_key_lets_the_note_go() {
    let (dir, refused) = refused("refused-another");
    refused.note(&credential("first-choice"));
    assert!(!refused.lately(&credential("second-choice")));
    assert!(!refused.lately(&credential("first-choice")));

    refused.note(&credential("first-choice"));
    let _ = std::fs::write(dir.path().join(KEY_FILE), "another-key");
    assert!(!refused.lately(&credential("first-choice")));
    assert!(!dir.path().join(NOTE_FILE).exists());
}

#[test]
fn a_refusal_is_over_after_a_while_and_one_from_the_future_counts_as_none() {
    let (_dir, refused) = refused("refused-over");
    refused.note(&credential("first-choice"));
    noted_at(&refused, now() - HELD_BACK);
    assert!(!refused.lately(&credential("first-choice")));
    noted_at(&refused, now() + HELD_BACK);
    assert!(!refused.lately(&credential("first-choice")));
}

#[test]
fn nothing_is_noted_without_a_key() {
    let (dir, refused) = refused("refused-keyless");
    for key in [Some(""), None] {
        match key {
            Some(key) => drop(std::fs::write(dir.path().join(KEY_FILE), key)),
            None => drop(std::fs::remove_file(dir.path().join(KEY_FILE))),
        }
        refused.note(&credential("first-choice"));
        assert!(!dir.path().join(NOTE_FILE).exists());
    }
}

#[test]
fn a_note_that_cannot_be_opened_counts_as_none() {
    let (dir, refused) = refused("refused-unopened");
    let _ = std::fs::create_dir(dir.path().join(NOTE_FILE));
    assert!(refused.kept.read().is_err());
    assert!(!refused.lately(&credential("first-choice")));
}
