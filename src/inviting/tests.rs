use std::sync::{LazyLock, Mutex as Held};

use async_trait::async_trait;
use lemonfiber_fixtures::heard::Heard;
use lemonfiber_fixtures::passwords::a_password;
use lemonfiber_fixtures::scratch::Scratch;
use lemonfiber_ports::service::{Access, Failure, Member};
use lemonfiber_ports::Instant;

use super::{Inviting, Making, NOTE_FILE};

static PASSWORD: LazyLock<String> = LazyLock::new(a_password);

/// Where a server here stops answering.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cut {
    Nowhere,
    /// The account is made and the answer is lost.
    Making,
    /// As at making, and nothing answers after it.
    MakingForGood,
    /// The account is made and answered, and its password is refused.
    Finishing,
    /// As at finishing, and nothing answers after it.
    FinishingForGood,
}

/// A server keeping its accounts in memory.
struct Kept {
    accounts: Held<Vec<Member>>,
    passwords: Held<Vec<(String, String)>>,
    cut: Held<Cut>,
    dark: Held<bool>,
    /// The id it answers for itself.
    id: &'static str,
    /// What time it says it is, and when it says it made any account.
    says: (Option<Instant>, Option<Instant>),
}

/// When the servers here are asked.
const NOW: Instant = Instant::from_seconds(1_800_000_000);

fn member(id: &str, name: &str) -> Member {
    Member {
        id: id.to_owned(),
        name: name.to_owned(),
        ..Member::default()
    }
}

impl Kept {
    fn cut(at: Cut) -> Self {
        Self {
            accounts: Held::new(vec![member("owner-id", "Owner")]),
            passwords: Held::default(),
            cut: Held::new(at),
            dark: Held::new(false),
            id: "4815162342",
            says: (Some(NOW), Some(NOW)),
        }
    }

    fn held(&self) -> Vec<Member> {
        self.accounts
            .lock()
            .map(|held| held.clone())
            .unwrap_or_default()
    }

    fn named(&self, name: &str) -> Option<Member> {
        self.held().into_iter().find(|one| one.name == name)
    }

    fn changed(&self, id: &str, change: impl Fn(&mut Member)) {
        if let Ok(mut held) = self.accounts.lock() {
            held.iter_mut().filter(|one| one.id == id).for_each(change);
        }
    }

    fn cuts(&self, at: Cut) -> bool {
        self.cut.lock().is_ok_and(|cut| *cut == at)
    }

    fn set(&self, at: Cut, dark: bool) {
        if let (Ok(mut cut), Ok(mut darkened)) = (self.cut.lock(), self.dark.lock()) {
            *cut = at;
            *darkened = dark;
        }
    }

    fn answering(&self) -> Result<(), Failure> {
        if self.dark.lock().is_ok_and(|dark| *dark) {
            return Err(gone());
        }
        Ok(())
    }
}

fn gone() -> Failure {
    Failure::Unavailable {
        service: "kept".to_owned(),
    }
}

#[async_trait]
impl Making for Kept {
    fn service(&self) -> &'static str {
        "kept"
    }

    async fn server(&self) -> Result<String, Failure> {
        self.answering()?;
        Ok(self.id.to_owned())
    }

    async fn accounts(&self) -> Result<Vec<Member>, Failure> {
        self.answering()?;
        Ok(self.held())
    }

    async fn clock(&self) -> Result<Option<Instant>, Failure> {
        self.answering()?;
        Ok(self.says.0)
    }

    async fn made_at(&self, _id: &str, _since: Instant) -> Result<Option<Instant>, Failure> {
        self.answering()?;
        Ok(self.says.1)
    }

    async fn taken_up(&self, id: &str, password: &str) -> Result<(), Failure> {
        self.finished(id, password).await?;
        self.changed(id, |one| one.access.disabled = false);
        Ok(())
    }

    async fn made(&self, name: &str, _password: &str) -> Result<Member, Failure> {
        self.answering()?;
        let made = member(&format!("{name}-id"), name);
        if let Ok(mut held) = self.accounts.lock() {
            held.push(made.clone());
        }
        if self.cuts(Cut::MakingForGood) {
            self.set(Cut::MakingForGood, true);
        }
        if self.cuts(Cut::Making) || self.cuts(Cut::MakingForGood) {
            return Err(gone());
        }
        Ok(made)
    }

    async fn finished(&self, id: &str, password: &str) -> Result<(), Failure> {
        if self.cuts(Cut::FinishingForGood) {
            self.set(Cut::FinishingForGood, true);
        }
        if self.cuts(Cut::Finishing) || self.cuts(Cut::FinishingForGood) {
            return Err(gone());
        }
        if let Ok(mut passwords) = self.passwords.lock() {
            passwords.push((id.to_owned(), password.to_owned()));
        }
        Ok(())
    }

    async fn taken_away(&self, id: &str) -> Result<(), Failure> {
        self.answering()?;
        if let Ok(mut held) = self.accounts.lock() {
            held.retain(|one| one.id != id);
        }
        Ok(())
    }

    async fn switched_off(&self, id: &str) -> Result<(), Failure> {
        self.answering()?;
        self.changed(id, |one| one.access.disabled = true);
        Ok(())
    }
}

fn inviting(name: &str) -> (Scratch, Inviting) {
    let dir = Scratch::new(name);
    let inviting = Inviting::in_directory(dir.path());
    (dir, inviting)
}

fn detail(outcome: Result<Member, Failure>) -> String {
    match outcome {
        Err(Failure::Refused { detail, .. }) => detail,
        other => format!("not refused: {other:?}"),
    }
}

/// Let what puts a cut-off making right run for a minute.
async fn put_right(inviting: &Inviting, server: &Kept, said: &Heard) {
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        inviting.put_right(server, said),
    )
    .await;
}

#[tokio::test]
async fn an_account_made_holds_its_password_and_leaves_no_note() {
    let (dir, inviting) = inviting("inviting-made");
    let server = Kept::cut(Cut::Nowhere);

    let made = inviting.invited(&server, "Ana", &PASSWORD).await.ok();

    assert_eq!(made.as_ref().map(|one| one.id.as_str()), Some("Ana-id"));
    assert!(made.is_some_and(|one| one.claimed));
    assert_eq!(
        server.passwords.lock().map(|held| held.clone()).ok(),
        Some(vec![("Ana-id".to_owned(), PASSWORD.to_owned())])
    );
    assert!(!dir.path().join(NOTE_FILE).exists());
}

#[tokio::test]
async fn an_account_whose_password_is_refused_is_taken_away_at_once() {
    let (dir, inviting) = inviting("inviting-finishing");
    let server = Kept::cut(Cut::Finishing);

    assert!(inviting.invited(&server, "Ana", &PASSWORD).await.is_err());

    assert_eq!(server.named("Ana"), None);
    assert!(server.named("Owner").is_some());
    assert!(!dir.path().join(NOTE_FILE).exists());
}

#[tokio::test(start_paused = true)]
async fn an_account_left_without_its_password_is_taken_away_once_the_server_answers_again() {
    let (dir, cut) = inviting("inviting-dark");
    let server = Kept::cut(Cut::FinishingForGood);
    let told = detail(cut.invited(&server, "Ana", &PASSWORD).await);
    assert!(told.contains("may be there without its password"), "{told}");
    assert!(server.named("Ana").is_some());
    let note = std::fs::read_to_string(dir.path().join(NOTE_FILE)).unwrap_or_default();
    assert!(
        note.contains("Ana-id") && !note.contains(PASSWORD.as_str()),
        "{note}"
    );

    let again = Inviting::in_directory(dir.path());
    let said = Heard::default();
    put_right(&again, &server, &said).await;
    assert_eq!(said.said().len(), 1, "{:?}", said.said());
    assert!(server.named("Ana").is_some());

    server.set(Cut::Nowhere, false);
    put_right(&again, &server, &said).await;
    assert_eq!(server.named("Ana"), None);
    assert!(!dir.path().join(NOTE_FILE).exists());
    assert!(again.invited(&server, "Ana", &PASSWORD).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn an_account_somebody_signed_in_to_meanwhile_is_switched_off_and_named_once() {
    let (dir, inviting) = inviting("inviting-used");
    let server = Kept::cut(Cut::FinishingForGood);
    assert!(inviting.invited(&server, "Ana", &PASSWORD).await.is_err());
    server.set(Cut::Nowhere, false);
    server.changed("Ana-id", |one| {
        one.last_seen = Some(NOW);
    });

    let said = Heard::default();
    put_right(&inviting, &server, &said).await;

    assert!(server.named("Ana").is_some_and(|one| one.access.disabled));
    let lines = said.said();
    assert!(
        matches!(lines.as_slice(), [one] if one.contains("Ana") && one.contains("switched off")),
        "{lines:?}"
    );

    let told = detail(inviting.invited(&server, "Bea", &PASSWORD).await);
    assert!(told.contains("Ana") && told.contains("ask again"), "{told}");
    assert_eq!(server.named("Bea"), None);
    assert!(!dir.path().join(NOTE_FILE).exists());
    assert!(inviting.invited(&server, "Bea", &PASSWORD).await.is_ok());
}

/// Two attempts for one name, the first cut off before its answer, and what is told of it.
async fn unanswered(server: &Kept, inviting: &Inviting) -> String {
    server.set(Cut::Making, false);
    let told = detail(inviting.invited(server, "Ana", &PASSWORD).await);
    server.set(Cut::Nowhere, false);
    told
}

#[tokio::test]
async fn an_account_whose_id_was_never_answered_waits_switched_off_for_the_same_invitation() {
    let (dir, inviting) = inviting("inviting-unanswered");
    let server = Kept::cut(Cut::Nowhere);

    let told = unanswered(&server, &inviting).await;

    assert!(
        told.contains("switched off") && told.contains("invited again"),
        "{told}"
    );
    assert!(server.named("Ana").is_some_and(|one| one.access.disabled));
    assert!(server
        .named("Owner")
        .is_some_and(|one| !one.access.disabled));

    assert!(inviting.invited(&server, "Bea", &PASSWORD).await.is_ok());
    assert!(server.named("Ana").is_some_and(|one| one.access.disabled));

    let taken = Inviting::in_directory(dir.path())
        .invited(&server, "ANA", &PASSWORD)
        .await
        .ok();
    assert!(taken.is_some_and(|one| one.id == "Ana-id" && one.claimed && !one.access.disabled));
    assert_eq!(server.held().len(), 3);
    assert!(server.named("Ana").is_some_and(|one| !one.access.disabled));
    assert!(server
        .passwords
        .lock()
        .is_ok_and(|held| held.contains(&("Ana-id".to_owned(), PASSWORD.to_owned()))));
    assert!(!dir.path().join(NOTE_FILE).exists());
}

/// The account there may be somebody's who was there before, whatever its name.
#[tokio::test(start_paused = true)]
async fn a_note_of_one_server_changes_nothing_at_another_and_is_let_go() {
    for (name, cut) in [
        ("inviting-elsewhere-begun", Cut::MakingForGood),
        ("inviting-elsewhere-made", Cut::FinishingForGood),
        ("inviting-elsewhere-kept", Cut::Making),
    ] {
        let (dir, inviting) = inviting(name);
        let first = Kept::cut(cut);
        assert!(inviting.invited(&first, "Ana", &PASSWORD).await.is_err());
        assert!(dir.path().join(NOTE_FILE).exists(), "{name}");

        let theirs = Kept {
            id: "another",
            ..Kept::cut(Cut::Nowhere)
        };
        assert!(theirs.made("Ana", &PASSWORD).await.is_ok());
        let there = theirs.held();
        let said = Heard::default();
        put_right(&inviting, &theirs, &said).await;

        assert_eq!(theirs.held(), there, "{name}");
        assert!(said.said().is_empty(), "{name}: {:?}", said.said());
        assert!(!dir.path().join(NOTE_FILE).exists(), "{name}");
    }
}

#[tokio::test]
async fn an_account_taken_up_and_cut_off_is_taken_up_by_the_same_again() {
    let (_dir, inviting) = inviting("inviting-taken-up-cut");
    let server = Kept::cut(Cut::Nowhere);
    let _ = unanswered(&server, &inviting).await;

    server.set(Cut::Finishing, false);
    assert!(inviting.invited(&server, "Ana", &PASSWORD).await.is_err());
    server.set(Cut::Nowhere, false);
    server.changed("Ana-id", |one| one.access.disabled = false);

    assert!(inviting.invited(&server, "Ana", &PASSWORD).await.is_ok());
    assert_eq!(server.held().len(), 2);
}

#[tokio::test]
async fn an_account_kept_and_changed_by_hand_is_not_taken_up() {
    let changes: [fn(&mut Member); 4] = [
        |one| one.access.disabled = false,
        |one| one.last_seen = Some(NOW),
        |one| one.access.administrator = true,
        |one| "Somebody else".clone_into(&mut one.name),
    ];
    for (nth, change) in changes.into_iter().enumerate() {
        let (dir, inviting) = inviting(&format!("inviting-by-hand-{nth}"));
        let server = Kept::cut(Cut::Nowhere);
        let _ = unanswered(&server, &inviting).await;
        server.changed("Ana-id", change);
        let before = server.held();

        let again = inviting.invited(&server, "Ana", &PASSWORD).await;

        assert!(!dir.path().join(NOTE_FILE).exists());
        if server.named("Somebody else").is_some() {
            assert!(again.is_ok());
        } else {
            assert!(detail(again).contains("already"), "{nth}");
            assert_eq!(server.held(), before, "{nth}");
        }
    }
}

#[tokio::test]
async fn an_account_that_cannot_be_told_to_be_the_one_made_is_named_and_not_touched() {
    let earlier = Some(Instant::from_seconds(1_799_999_999));
    for says in [(None, Some(NOW)), (Some(NOW), None), (Some(NOW), earlier)] {
        let (dir, inviting) = inviting("inviting-untold");
        let mut server = Kept::cut(Cut::Nowhere);
        server.says = says;

        let told = unanswered(&server, &inviting).await;

        assert!(
            told.contains("cannot be told") && told.contains("remove it"),
            "{told}"
        );
        assert!(server.named("Ana").is_some_and(|one| !one.access.disabled));
        assert!(!dir.path().join(NOTE_FILE).exists());
    }
}

#[tokio::test]
async fn an_account_unanswered_and_signed_in_to_is_named_and_not_touched() {
    let (_dir, inviting) = inviting("inviting-unanswered-used");
    let server = Kept::cut(Cut::MakingForGood);
    assert!(inviting.invited(&server, "Ana", &PASSWORD).await.is_err());
    server.set(Cut::Nowhere, false);
    server.changed("Ana-id", |one| one.last_seen = Some(NOW));

    let told = detail(inviting.invited(&server, "Ana", &PASSWORD).await);

    assert!(
        told.contains("was signed in to") && told.contains("nothing of it"),
        "{told}"
    );
    assert!(server.named("Ana").is_some_and(|one| !one.access.disabled));
}

#[tokio::test]
async fn an_account_unanswered_is_used_at_once_by_the_same_invitation_after_a_restart() {
    let (dir, cut) = inviting("inviting-unanswered-dark");
    let server = Kept::cut(Cut::MakingForGood);
    assert!(cut.invited(&server, "Ana", &PASSWORD).await.is_err());
    server.set(Cut::Nowhere, false);

    let again = Inviting::in_directory(dir.path());
    assert!(again.invited(&server, "Ana", &PASSWORD).await.is_ok());
    assert_eq!(server.held().len(), 2);
}

#[tokio::test]
async fn an_account_that_administers_the_server_by_then_is_named_and_not_touched() {
    let (_dir, inviting) = inviting("inviting-administrator");
    let server = Kept::cut(Cut::FinishingForGood);
    assert!(inviting.invited(&server, "Ana", &PASSWORD).await.is_err());
    server.set(Cut::Nowhere, false);
    server.changed("Ana-id", |one| {
        one.access = Access {
            administrator: true,
            ..Access::default()
        };
    });

    let told = detail(inviting.invited(&server, "Bea", &PASSWORD).await);

    assert!(told.contains("administers"), "{told}");
    assert!(server
        .named("Ana")
        .is_some_and(|one| one.access.administrator && !one.access.disabled));
}

#[tokio::test]
async fn a_name_that_is_taken_is_refused_and_its_account_left_alone() {
    let (dir, inviting) = inviting("inviting-taken");
    let server = Kept::cut(Cut::Nowhere);

    let told = detail(inviting.invited(&server, "OWNER", &PASSWORD).await);

    assert!(told.contains("already"), "{told}");
    assert_eq!(server.held(), [member("owner-id", "Owner")]);
    assert!(!dir.path().join(NOTE_FILE).exists());
}

#[tokio::test]
async fn nobody_is_invited_where_the_making_cannot_be_noted_or_a_note_cannot_be_read() {
    let server = Kept::cut(Cut::Nowhere);
    let nowhere = Inviting::in_directory(std::path::Path::new("/lemonfiber-not-a-directory"));
    let told = detail(nowhere.invited(&server, "Ana", &PASSWORD).await);
    assert!(told.contains(NOTE_FILE), "{told}");

    let (dir, inviting) = inviting("inviting-unreadable");
    let _ = std::fs::write(dir.path().join(NOTE_FILE), "not a note");
    assert!(detail(inviting.invited(&server, "Ana", &PASSWORD).await).contains(NOTE_FILE));
    let _ = std::fs::remove_file(dir.path().join(NOTE_FILE));
    let _ = std::fs::create_dir(dir.path().join(NOTE_FILE));
    assert!(detail(inviting.invited(&server, "Ana", &PASSWORD).await).contains(NOTE_FILE));

    assert_eq!(server.held(), [member("owner-id", "Owner")]);
}

#[tokio::test]
async fn a_note_of_an_account_the_server_does_not_hold_is_let_go() {
    let (dir, inviting) = inviting("inviting-gone");
    let server = Kept::cut(Cut::FinishingForGood);
    assert!(inviting.invited(&server, "Ana", &PASSWORD).await.is_err());
    server.set(Cut::Nowhere, false);
    assert!(server.taken_away("Ana-id").await.is_ok());
    assert!(inviting.invited(&server, "Bea", &PASSWORD).await.is_ok());
    assert!(!dir.path().join(NOTE_FILE).exists());
}

#[cfg(unix)]
#[tokio::test]
async fn the_note_is_its_owners_alone() {
    use std::os::unix::fs::PermissionsExt as _;

    let (dir, inviting) = inviting("inviting-mode");
    let server = Kept::cut(Cut::FinishingForGood);
    assert!(inviting.invited(&server, "Ana", &PASSWORD).await.is_err());
    let mode = std::fs::metadata(dir.path().join(NOTE_FILE))
        .map(|held| held.permissions().mode() & 0o777)
        .ok();
    assert_eq!(mode, Some(0o600));
}
