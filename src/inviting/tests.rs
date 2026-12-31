use std::sync::{LazyLock, Mutex as Held};

use async_trait::async_trait;
use lemonfiber_adapter_kit::endpoint::Endpoint;
use lemonfiber_fixtures::heard::Heard;
use lemonfiber_fixtures::http::Fake;
use lemonfiber_fixtures::passwords::a_password;
use lemonfiber_fixtures::scratch::Scratch;
use lemonfiber_ports::service::{Failure, Member};
use lemonfiber_ports::Instant;

use super::{Inviting, Making, NOTE_FILE};

static PASSWORD: LazyLock<String> = LazyLock::new(a_password);

/// When somebody signs in at the servers here.
const NOW: Instant = Instant::from_seconds(1_800_000_000);

/// Each change an account goes through as it is made, in turn.
const STEPS: [&str; 5] = ["made", "closed", "worded", "called", "opened"];

/// What a server here does, and does not.
#[derive(Clone, Default)]
struct Doing {
    /// The change it makes and does not answer.
    loses: Option<&'static str>,
    /// The change it refuses.
    refuses: Option<&'static str>,
    /// Whether it answers nothing from the change it loses or refuses on.
    goes_dark: bool,
    dark: bool,
    /// The change right before which somebody signs in to the account.
    entered_before: Option<&'static str>,
    /// The change right before which an account called Ana is made by hand.
    by_hand_before: Option<&'static str>,
    /// Whether it does not say who was signed in to once the account has its name.
    silent_once_called: bool,
}

/// A server keeping its accounts in memory.
struct Server {
    accounts: Held<Vec<Member>>,
    changes: Held<Vec<String>>,
    doing: Held<Doing>,
    /// The id it answers for itself.
    id: &'static str,
    /// The id it gives an account it makes.
    gives: &'static str,
    endpoint: Endpoint,
}

fn member(id: &str, name: &str) -> Member {
    Member {
        id: id.to_owned(),
        name: name.to_owned(),
        ..Member::default()
    }
}

/// An account called Ana that somebody made at the server itself.
fn by_hand() -> Member {
    let mut ana = member("by-hand", "Ana");
    ana.access.age_limit = Some(12);
    ana.access.libraries = vec!["films".to_owned()];
    ana
}

fn gone() -> Failure {
    Failure::Unavailable {
        service: "kept".to_owned(),
    }
}

impl Server {
    fn doing(doing: Doing) -> Self {
        Self {
            accounts: Held::new(vec![member("owner-id", "Owner")]),
            changes: Held::default(),
            doing: Held::new(doing),
            id: "4815162342",
            gives: "made-id",
            endpoint: Endpoint::new(Fake::silent(), "http://kept", "kept"),
        }
    }

    fn does(&self, change: impl FnOnce(&mut Doing)) -> Doing {
        self.doing.lock().map_or_else(
            |_| Doing::default(),
            |mut doing| {
                change(&mut doing);
                doing.clone()
            },
        )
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

    /// Every account but the owner's.
    fn others(&self) -> Vec<Member> {
        self.held()
            .into_iter()
            .filter(|one| one.id != "owner-id")
            .collect()
    }

    fn changed(&self, id: &str, change: impl Fn(&mut Member)) {
        if let Ok(mut held) = self.accounts.lock() {
            held.iter_mut().filter(|one| one.id == id).for_each(change);
        }
    }

    fn changes(&self) -> Vec<String> {
        self.changes
            .lock()
            .map(|changes| changes.clone())
            .unwrap_or_default()
    }

    fn answering(&self) -> Result<(), Failure> {
        if self.does(|_| ()).dark {
            Err(gone())
        } else {
            Ok(())
        }
    }

    /// `step` taken for the account `id` by `change`, as this server does it.
    fn step(
        &self,
        step: &'static str,
        id: &str,
        change: impl FnOnce(&mut Vec<Member>) -> bool,
    ) -> Result<(), Failure> {
        self.answering()?;
        let doing = self.does(|_| ());
        if doing.entered_before == Some(step) {
            self.changed(id, |one| one.last_seen = Some(NOW));
        }
        if doing.by_hand_before == Some(step) {
            if let Ok(mut held) = self.accounts.lock() {
                held.push(by_hand());
            }
        }
        let stops = doing.loses == Some(step) || doing.refuses == Some(step);
        if stops && doing.goes_dark {
            self.does(|doing| doing.dark = true);
        }
        if doing.refuses == Some(step) {
            return Err(gone());
        }
        if let Ok(mut changes) = self.changes.lock() {
            changes.push(format!("{step} {id}"));
        }
        let done = self
            .accounts
            .lock()
            .is_ok_and(|mut accounts| change(&mut accounts));
        if doing.loses == Some(step) || !done {
            return Err(gone());
        }
        Ok(())
    }
}

/// `change` made to the account `id`.
fn set(id: &str, change: impl Fn(&mut Member)) -> impl FnOnce(&mut Vec<Member>) -> bool {
    let id = id.to_owned();
    move |accounts| {
        accounts
            .iter_mut()
            .filter(|one| one.id == id)
            .for_each(change);
        true
    }
}

#[async_trait]
impl Making for Server {
    fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    async fn server(&self) -> Result<String, Failure> {
        self.answering()?;
        Ok(self.id.to_owned())
    }

    async fn accounts(&self) -> Result<Vec<Member>, Failure> {
        self.answering()?;
        let called = self
            .changes()
            .last()
            .is_some_and(|last| last == "called made-id");
        if called && self.does(|_| ()).silent_once_called {
            return Err(gone());
        }
        Ok(self.held())
    }

    async fn made(&self, drawn: &str) -> Result<Member, Failure> {
        let made = member(self.gives, drawn);
        let kept = made.clone();
        self.step("made", self.gives, |accounts| {
            accounts.push(kept);
            true
        })?;
        Ok(made)
    }

    async fn closed(&self, id: &str) -> Result<(), Failure> {
        self.step("closed", id, set(id, |one| one.access.disabled = true))
    }

    async fn worded(&self, id: &str, _password: &str) -> Result<(), Failure> {
        self.step("worded", id, |_| true)
    }

    async fn called(&self, id: &str, name: &str) -> Result<(), Failure> {
        self.step("called", id, |accounts| {
            let free = !accounts
                .iter()
                .any(|one| one.name.eq_ignore_ascii_case(name));
            for one in accounts.iter_mut().filter(|one| free && one.id == id) {
                name.clone_into(&mut one.name);
            }
            free
        })
    }

    async fn opened(&self, id: &str) -> Result<(), Failure> {
        self.step("opened", id, set(id, |one| one.access.disabled = false))
    }

    async fn reset(&self, id: &str, _password: &str) -> Result<(), Failure> {
        self.step("reset", id, set(id, |one| one.access.disabled = false))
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
async fn put_right(inviting: &Inviting, server: &Server, said: &Heard) {
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        inviting.put_right(server, said),
    )
    .await;
}

fn note(dir: &Scratch) -> String {
    std::fs::read_to_string(dir.path().join(NOTE_FILE)).unwrap_or_default()
}

#[tokio::test]
async fn an_account_has_the_name_of_whoever_is_invited_only_once_it_holds_its_password() {
    let (dir, inviting) = inviting("inviting-made");
    let server = Server::doing(Doing::default());

    let made = inviting.invited(&server, "Ana", &PASSWORD).await.ok();

    assert!(made.is_some_and(|one| one.name == "Ana" && one.claimed && !one.access.disabled));
    assert_eq!(
        server.changes(),
        STEPS.map(|step| format!("{step} made-id"))
    );
    assert!(!dir.path().join(NOTE_FILE).exists());
}

#[tokio::test]
async fn the_name_an_account_is_made_under_is_drawn_anew_each_time_and_noted_first() {
    let mut drawn = Vec::new();
    for _ in 0..2 {
        let (dir, inviting) = inviting("inviting-drawn");
        let server = Server::doing(Doing {
            loses: Some("made"),
            goes_dark: true,
            ..Doing::default()
        });
        assert!(inviting.invited(&server, "Ana", &PASSWORD).await.is_err());
        let name = server.others().pop().map(|one| one.name);
        let name = name.unwrap_or_default();
        assert!(name.len() == 32 && name.bytes().all(|digit| digit.is_ascii_hexdigit()));
        let noted = note(&dir);
        assert!(noted.contains(&name) && !noted.contains(PASSWORD.as_str()));
        drawn.push(name);
    }
    assert_ne!(drawn.first(), drawn.last());
}

/// Whether the server refuses a change or makes it and loses its answer.
#[tokio::test]
async fn an_account_whose_making_stops_at_any_change_is_taken_away_at_once() {
    for step in STEPS {
        for loses in [false, true] {
            let (dir, inviting) = inviting("inviting-stopped");
            let server = Server::doing(Doing {
                loses: loses.then_some(step),
                refuses: (!loses).then_some(step),
                ..Doing::default()
            });

            assert!(inviting.invited(&server, "Ana", &PASSWORD).await.is_err());

            assert_eq!(server.others(), [], "{step}");
            assert!(!dir.path().join(NOTE_FILE).exists());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_account_whose_making_was_cut_off_is_taken_away_after_a_restart() {
    for step in STEPS {
        let (dir, cut) = inviting("inviting-dark");
        let server = Server::doing(Doing {
            loses: Some(step),
            goes_dark: true,
            ..Doing::default()
        });
        let told = detail(cut.invited(&server, "Ana", &PASSWORD).await);
        assert!(told.contains("may still be there"), "{told}");
        assert_eq!(server.others().len(), 1);

        let again = Inviting::in_directory(dir.path());
        let said = Heard::default();
        put_right(&again, &server, &said).await;
        assert_eq!(said.said().len(), 1, "{:?}", said.said());

        server.does(|doing| *doing = Doing::default());
        put_right(&again, &server, &said).await;
        assert_eq!(server.others(), [], "{step}");
        assert!(!dir.path().join(NOTE_FILE).exists());
        assert!(again.invited(&server, "Ana", &PASSWORD).await.is_ok());
    }
}

/// The answer to the making is lost, and somebody makes an account of that name by hand
/// before it is asked for again.
#[tokio::test]
async fn an_account_of_the_name_made_by_hand_is_never_taken_for_the_one_made() {
    for (loses, refuses) in [(Some("made"), None), (None, Some("made"))] {
        let (dir, inviting) = inviting("inviting-by-hand");
        let server = Server::doing(Doing {
            loses,
            refuses,
            goes_dark: true,
            by_hand_before: Some("made"),
            ..Doing::default()
        });
        assert!(inviting.invited(&server, "Ana", &PASSWORD).await.is_err());
        server.does(|doing| *doing = Doing::default());

        let told = detail(inviting.invited(&server, "Ana", &PASSWORD).await);

        assert!(told.contains("has an account already"), "{told}");
        assert_eq!(server.others(), [by_hand()]);
        assert!(!dir.path().join(NOTE_FILE).exists());
    }
}

#[tokio::test]
async fn a_name_taken_while_the_account_is_made_is_said_and_only_that_account_is_left() {
    for step in STEPS.into_iter().take(4) {
        let (_dir, inviting) = inviting("inviting-taken");
        let server = Server::doing(Doing {
            by_hand_before: Some(step),
            ..Doing::default()
        });

        let told = detail(inviting.invited(&server, "Ana", &PASSWORD).await);

        assert!(told.contains("has an account already"), "{told}");
        assert_eq!(server.others(), [by_hand()], "{step}");
    }
}

#[tokio::test]
async fn an_account_somebody_got_in_to_is_reset_and_not_refused() {
    for step in STEPS.into_iter().skip(1).take(3) {
        let (dir, inviting) = inviting("inviting-entered");
        let server = Server::doing(Doing {
            entered_before: Some(step),
            ..Doing::default()
        });

        let made = inviting.invited(&server, "Ana", &PASSWORD).await.ok();

        assert!(made.is_some_and(|one| one.claimed && !one.access.disabled));
        let changes = server.changes();
        assert_eq!(changes.last().map(String::as_str), Some("reset made-id"));
        assert!(!changes.contains(&"opened made-id".to_owned()));
        assert!(!dir.path().join(NOTE_FILE).exists());
    }
}

#[tokio::test]
async fn an_account_nobody_can_tell_whether_somebody_got_in_to_is_reset() {
    let (_dir, inviting) = inviting("inviting-silent");
    let server = Server::doing(Doing {
        silent_once_called: true,
        ..Doing::default()
    });

    assert!(inviting.invited(&server, "Ana", &PASSWORD).await.is_ok());

    let changes = server.changes();
    assert_eq!(changes.last().map(String::as_str), Some("reset made-id"));
}

#[tokio::test(start_paused = true)]
async fn an_account_somebody_got_in_to_that_cannot_be_reset_is_switched_off_and_named_once() {
    let (dir, inviting) = inviting("inviting-entered-stopped");
    let server = Server::doing(Doing {
        entered_before: Some("closed"),
        refuses: Some("reset"),
        ..Doing::default()
    });

    let told = detail(inviting.invited(&server, "Ana", &PASSWORD).await);

    assert!(told.contains("switched off and kept"), "{told}");
    assert!(server.named("Ana").is_some_and(|ana| ana.access.disabled));
    assert!(!dir.path().join(NOTE_FILE).exists());

    let said = Heard::default();
    put_right(&inviting, &server, &said).await;
    put_right(&inviting, &server, &said).await;
    let lines = said.said();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines.iter().all(|line| line.contains("Ana")), "{lines:?}");
}

#[tokio::test(start_paused = true)]
async fn an_account_signed_in_to_or_administering_by_then_is_named_once_and_kept() {
    for administers in [false, true] {
        let (dir, inviting) = inviting("inviting-used");
        let server = Server::doing(Doing {
            refuses: Some("worded"),
            goes_dark: true,
            ..Doing::default()
        });
        assert!(inviting.invited(&server, "Ana", &PASSWORD).await.is_err());
        server.changed("made-id", |one| {
            one.last_seen = Some(NOW);
            one.access.administrator = administers;
            one.access.disabled = false;
        });
        let before = server.others();
        server.does(|doing| *doing = Doing::default());

        let said = Heard::default();
        put_right(&inviting, &server, &said).await;

        assert_eq!(said.said().len(), 1, "{:?}", said.said());
        let left = server.others();
        if administers {
            assert_eq!(left, before);
        } else {
            assert!(left.iter().all(|one| one.access.disabled) && left.len() == 1);
        }
        let told = detail(inviting.invited(&server, "Bea", &PASSWORD).await);
        assert!(told.contains("ask again"), "{told}");
        assert!(!dir.path().join(NOTE_FILE).exists());
        assert!(inviting.invited(&server, "Bea", &PASSWORD).await.is_ok());
    }
}

#[tokio::test]
async fn an_account_gone_while_it_is_made_is_no_account_made() {
    let attempt = super::Attempt {
        name: "Ana".to_owned(),
        drawn: "drawn".to_owned(),
        id: Some("made-id".to_owned()),
        left: None,
    };
    let told = detail(super::made(&Server::doing(Doing::default()), &attempt).await);
    assert!(told.contains("not there any more"), "{told}");
}

#[tokio::test]
async fn a_name_given_whose_answer_is_lost_is_not_said_to_be_somebody_elses() {
    let (_dir, inviting) = inviting("inviting-called");
    let server = Server::doing(Doing {
        loses: Some("called"),
        ..Doing::default()
    });
    let told = inviting.invited(&server, "Ana", &PASSWORD).await.err();
    assert!(
        matches!(told, Some(Failure::Unavailable { .. })),
        "{told:?}"
    );
}

/// The account there may be somebody's who was there before, whatever its name.
#[tokio::test]
async fn a_note_of_one_server_changes_nothing_at_another_and_is_let_go() {
    let (dir, inviting) = inviting("inviting-elsewhere");
    let server = Server::doing(Doing {
        refuses: Some("worded"),
        goes_dark: true,
        ..Doing::default()
    });
    assert!(inviting.invited(&server, "Ana", &PASSWORD).await.is_err());
    let mut other = Server::doing(Doing::default());
    other.id = "2342161508";
    other.gives = "another-id";
    if let Ok(mut held) = other.accounts.lock() {
        held.push(member("made-id", "Bo"));
    }

    assert!(inviting.invited(&other, "Ana", &PASSWORD).await.is_ok());

    assert!(other
        .named("Bo")
        .is_some_and(|bo| bo.id == "made-id" && !bo.access.disabled));
    assert!(!dir.path().join(NOTE_FILE).exists());
}

#[tokio::test]
async fn a_name_that_is_taken_is_refused_and_its_account_left_alone() {
    let (dir, inviting) = inviting("inviting-taken-before");
    let server = Server::doing(Doing::default());

    let told = detail(inviting.invited(&server, "oWNER", &PASSWORD).await);

    assert!(told.contains("has an account already"), "{told}");
    assert!(server.changes().is_empty());
    assert!(!dir.path().join(NOTE_FILE).exists());
}

#[tokio::test]
async fn nobody_is_invited_where_the_making_cannot_be_noted() {
    let server = Server::doing(Doing::default());
    let nowhere = Inviting::in_directory(std::path::Path::new("/nowhere/at/all"));
    let told = detail(nowhere.invited(&server, "Ana", &PASSWORD).await);
    assert!(told.contains("could not be kept"), "{told}");
}

/// A note as the kit wrote it before accounts were made under a drawn name.
const BEFORE: &str = r#"{"server":"4815162342","making":{"name":"Bo","before":["owner-id"],"begun":null,"id":null,"left":null},"kept":[]}"#;

const UNREAD_FILE: &str = "inviting.json.unread";

#[tokio::test(start_paused = true)]
async fn a_note_that_cannot_be_read_is_set_aside_and_said_once_and_somebody_is_invited() {
    for unreadable in [BEFORE, "{"] {
        for invited_first in [true, false] {
            let (dir, inviting) = inviting("inviting-unread");
            let server = Server::doing(Doing::default());
            assert!(std::fs::write(dir.path().join(NOTE_FILE), unreadable).is_ok());
            let said = Heard::default();

            if !invited_first {
                put_right(&inviting, &server, &said).await;
            }
            assert!(inviting.invited(&server, "Ana", &PASSWORD).await.is_ok());
            put_right(&inviting, &server, &said).await;

            let lines = said.said();
            assert_eq!(lines.len(), 1, "{lines:?}");
            let named = |line: &String| {
                line.contains(UNREAD_FILE)
                    && line.contains("No account under a name drawn at random is there")
            };
            assert!(lines.iter().all(named), "{lines:?}");
            assert_eq!(
                std::fs::read_to_string(dir.path().join(UNREAD_FILE)).ok(),
                Some(unreadable.to_owned())
            );
            assert!(!dir.path().join(NOTE_FILE).exists());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn every_account_that_looks_never_finished_is_named_and_left_as_it_is() {
    let (dir, inviting) = inviting("inviting-unfinished");
    let server = Server::doing(Doing::default());
    let drawn = |digit: &str| digit.repeat(super::DRAWN_FROM * 2);
    let mut signed_in_to = member("2", &drawn("b"));
    signed_in_to.last_seen = Some(NOW);
    let mut administers = member("3", &drawn("c"));
    administers.access.administrator = true;
    if let Ok(mut held) = server.accounts.lock() {
        held.extend([
            member("1", &drawn("a")),
            signed_in_to,
            administers,
            member("4", &drawn("g")),
            member("5", "abc"),
        ]);
    }
    let before = server.held();
    assert!(std::fs::write(dir.path().join(NOTE_FILE), BEFORE).is_ok());
    let said = Heard::default();

    server.does(|doing| doing.dark = true);
    put_right(&inviting, &server, &said).await;
    assert!(said.said().iter().all(|line| !line.contains(UNREAD_FILE)));
    server.does(|doing| doing.dark = false);
    put_right(&inviting, &server, &said).await;

    let told: Vec<String> = said
        .said()
        .into_iter()
        .filter(|line| line.contains(UNREAD_FILE))
        .collect();
    assert_eq!(told.len(), 1, "{told:?}");
    let named = format!("nothing of them was changed: {}. Remove", drawn("a"));
    assert!(told.iter().all(|line| line.contains(&named)), "{told:?}");
    assert_eq!(server.held(), before);
    assert!(server.changes().is_empty());
}

#[tokio::test]
async fn a_note_that_can_neither_be_read_nor_set_aside_is_named() {
    let (dir, inviting) = inviting("inviting-stuck");
    let server = Server::doing(Doing::default());
    assert!(std::fs::write(dir.path().join(NOTE_FILE), "{").is_ok());
    assert!(std::fs::create_dir(dir.path().join(UNREAD_FILE)).is_ok());

    let told = detail(inviting.invited(&server, "Ana", &PASSWORD).await);

    assert!(told.contains("could not be kept"), "{told}");
    assert!(server.changes().is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn the_note_is_its_owners_alone() {
    use std::os::unix::fs::PermissionsExt as _;

    let (dir, inviting) = inviting("inviting-mode");
    let server = Server::doing(Doing {
        refuses: Some("worded"),
        goes_dark: true,
        ..Doing::default()
    });
    assert!(inviting.invited(&server, "Ana", &PASSWORD).await.is_err());
    let mode = std::fs::metadata(dir.path().join(NOTE_FILE))
        .map(|held| held.permissions().mode() & 0o777)
        .ok();
    assert_eq!(mode, Some(0o600));
}

#[test]
fn nobody_is_invited_where_no_name_can_be_drawn() {
    let begun = super::Attempt::begun(&Server::doing(Doing::default()), "Ana", None);
    assert!(matches!(
        begun,
        Err(Failure::Refused { detail, .. }) if detail == "no name could be drawn at random"
    ));
}
