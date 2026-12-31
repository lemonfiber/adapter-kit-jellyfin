use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use lemonfiber_fixtures::heard::Heard;
use lemonfiber_fixtures::http::Fake;
use lemonfiber_fixtures::passwords::{a_password, another_password};
use lemonfiber_fixtures::scratch::Scratch;
use lemonfiber_ports::http::{Method, Request, Response};
use lemonfiber_ports::service::Failure;
use serde_json::json;

use super::{Rights, NOTE_FILE};
use crate::testing::{administrator, server, BASE};

const ANA: &str = "admin-2";

/// How many changes a reset of an administrator takes.
const CHANGES: usize = 6;

/// A server and the one administrator on it that is reset.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Room {
    id: &'static str,
    administers: bool,
    off: bool,
    remote: bool,
    password: String,
    sessions: usize,
}

struct Kept {
    room: Room,
    changes: usize,
    /// The first change it answers with a failure and does not make, and how many it does so.
    breaks: (usize, usize),
    /// Whether it holds the account no more.
    gone: bool,
    /// Whether it lets the right be taken.
    keeps_the_right: bool,
    /// Whether it lets nobody sign in as the account.
    outside_its_hours: bool,
}

type Shared = Arc<Mutex<Kept>>;

fn before() -> Room {
    Room {
        id: "here",
        administers: true,
        off: false,
        remote: false,
        password: a_password(),
        sessions: 2,
    }
}

fn after() -> Room {
    Room {
        password: another_password(),
        sessions: 0,
        ..before()
    }
}

fn house(room: Room) -> Shared {
    Arc::new(Mutex::new(Kept {
        room,
        changes: 0,
        breaks: (0, 0),
        gone: false,
        keeps_the_right: false,
        outside_its_hours: false,
    }))
}

fn seen<T>(house: &Shared, look: impl FnOnce(&mut Kept) -> T) -> T {
    look(&mut house.lock().unwrap_or_else(PoisonError::into_inner))
}

fn room(house: &Shared) -> Room {
    seen(house, |kept| kept.room.clone())
}

impl Kept {
    fn answer(&mut self, request: &Request) -> (u16, String) {
        let path = request.url.trim_start_matches(BASE);
        let body: serde_json::Value =
            serde_json::from_str(request.body.as_deref().unwrap_or("null")).unwrap_or_default();
        let is = |key: &str| body.get(key) == Some(&true.into());
        let text = |key: &str| {
            let held = body.get(key).and_then(serde_json::Value::as_str);
            held.unwrap_or_default().to_owned()
        };
        let room = &mut self.room;
        match (request.method, path) {
            (Method::Get, "/System/Info/Public") => (200, json!({ "Id": room.id }).to_string()),
            (Method::Post, "/Users/AuthenticateByName") => {
                let ours = text("Username") == "admin" && text("Pw") == administrator().password;
                let theirs = text("Username") == "ana" && text("Pw") == room.password;
                if theirs && (room.off || self.outside_its_hours) || !(ours || theirs) {
                    return (401, String::new());
                }
                let user = if ours { "admin-1" } else { ANA };
                let session = json!({ "AccessToken": "token", "User": { "Id": user } });
                (200, session.to_string())
            }
            (Method::Post, "/Sessions/Logout") => (204, String::new()),
            _ if self.gone => (404, String::new()),
            (Method::Get, _) => {
                let policy = json!({
                    "IsAdministrator": room.administers, "IsDisabled": room.off,
                    "AuthenticationProviderId": "own", "InvalidLoginAttemptCount": 0,
                    "EnableRemoteAccess": room.remote,
                });
                (200, json!({ "Name": "ana", "Policy": policy }).to_string())
            }
            (_, path) => {
                self.changes += 1;
                let (first, many) = self.breaks;
                if self.changes > first && self.changes - first <= many {
                    return (500, String::new());
                }
                if path.ends_with("/Password") {
                    assert!(room.off && !room.administers, "{room:?}");
                    room.password = text("NewPw");
                    room.sessions = 0;
                    return (204, String::new());
                }
                let shuts = room.administers && is("IsDisabled");
                if shuts || (self.keeps_the_right && !is("IsAdministrator")) {
                    return (403, String::new());
                }
                room.administers = is("IsAdministrator");
                room.off = is("IsDisabled");
                room.remote = is("EnableRemoteAccess");
                (204, String::new())
            }
        }
    }
}

/// One adapter: its notes in `dir`, asking `house`.
struct Adapter {
    rights: Rights,
    fake: Arc<Fake>,
}

fn adapter(dir: &Scratch, house: &Shared) -> Adapter {
    let house = Arc::clone(house);
    let fake = Fake::handing(move |request| {
        let (status, body) = seen(&house, |kept| kept.answer(&request));
        Box::pin(async move {
            Ok(Response {
                status,
                headers: Vec::new(),
                body,
            })
        })
    });
    Adapter {
        rights: Rights::in_directory(dir.path()),
        fake,
    }
}

impl Adapter {
    async fn reset(&self) -> Result<(), String> {
        let client = server(&self.fake);
        let reset = self
            .rights
            .reset(&client, ANA, "ana", &another_password())
            .await;
        reset.map_err(|why| match why {
            Failure::Refused { detail, .. } => detail,
            other => format!("not refused: {other:?}"),
        })
    }

    /// Let the adapter's own round run a while, and what it said.
    async fn passing(&self) -> Vec<String> {
        let (client, heard) = (server(&self.fake), Heard::default());
        let round = self.rights.put_right(&client, &heard);
        let _ = tokio::time::timeout(Duration::from_secs(35), round).await;
        heard.said()
    }
}

#[tokio::test(start_paused = true)]
async fn an_administrator_opens_with_the_new_password_alone_and_keeps_the_right() {
    let dir = Scratch::new("rights-reset");
    let house = house(before());
    let ours = adapter(&dir, &house);

    assert_eq!(ours.reset().await, Ok(()));

    assert_eq!(room(&house), after());
    assert_eq!(seen(&house, |kept| kept.changes), CHANGES);
    assert!(!ours.rights.owes(ANA) && !dir.path().join(NOTE_FILE).exists());
    assert!(ours.passing().await.is_empty());
    assert_eq!(room(&house), after());
}

#[tokio::test(start_paused = true)]
async fn one_failure_at_any_step_is_tried_again() {
    for cut in 0..CHANGES {
        let dir = Scratch::new("rights-once");
        let house = house(before());
        seen(&house, |kept| kept.breaks = (cut, 1));
        assert_eq!(adapter(&dir, &house).reset().await, Ok(()), "at {cut}");
        assert_eq!(room(&house), after(), "at {cut}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_reset_stopped_at_any_step_is_as_before_or_off_and_the_same_reset_finishes_it() {
    for cut in 0..CHANGES {
        let dir = Scratch::new("rights-stopped");
        let house = house(before());
        seen(&house, |kept| kept.breaks = (cut, usize::MAX));
        let told = adapter(&dir, &house).reset().await;
        assert!(
            told.as_ref().is_err_and(
                |told| !told.contains(&a_password()) && !told.contains(&another_password())
            ),
            "at {cut}: {told:?}"
        );
        let note = std::fs::read_to_string(dir.path().join(NOTE_FILE)).unwrap_or_default();
        assert!(!note.is_empty(), "at {cut}");
        assert!(!note.contains(&a_password()) && !note.contains(&another_password()));

        seen(&house, |kept| kept.breaks = (0, 0));
        let restarted = adapter(&dir, &house);
        let said = restarted.passing().await;
        let now = room(&house);
        if cut < 2 {
            let sessions = now.sessions;
            assert_eq!(
                now,
                Room {
                    sessions,
                    ..before()
                },
                "at {cut}"
            );
            assert!(said.is_empty(), "at {cut}: {said:?}");
            assert!(!restarted.rights.owes(ANA));
        } else {
            assert!(now.off && !now.administers, "at {cut}: {now:?}");
            assert!(restarted.rights.owes(ANA));
            assert!(
                matches!(said.as_slice(), [one] if one.contains("Running the reset again")),
                "at {cut}: {said:?}"
            );
        }

        assert_eq!(restarted.reset().await, Ok(()), "at {cut}");
        assert_eq!(room(&house), after(), "at {cut}");
        assert!(!restarted.rights.owes(ANA));
    }
}

#[tokio::test(start_paused = true)]
async fn a_right_that_is_not_let_go_leaves_the_account_as_it_was() {
    let dir = Scratch::new("rights-kept");
    let house = house(before());
    seen(&house, |kept| kept.keeps_the_right = true);
    let ours = adapter(&dir, &house);
    let told = ours.reset().await.err().unwrap_or_default();
    assert!(told.contains("nothing was changed"), "{told}");
    assert_eq!(room(&house), before());
    assert!(!ours.rights.owes(ANA));
    let said = ours.passing().await;
    assert!(
        matches!(said.as_slice(), [one] if one.contains("failed at switching the account off")),
        "{said:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn an_account_the_new_password_does_not_open_stays_off_without_the_right() {
    let dir = Scratch::new("rights-hours");
    let house = house(before());
    seen(&house, |kept| kept.outside_its_hours = true);
    let ours = adapter(&dir, &house);
    let told = ours.reset().await.err().unwrap_or_default();
    assert!(
        told.contains("signing in with the new password") && told.contains("is switched off"),
        "{told}"
    );
    let left = room(&house);
    assert!(left.off && !left.administers, "{left:?}");

    seen(&house, |kept| {
        kept.outside_its_hours = false;
        kept.room.off = false;
    });
    assert_eq!(ours.passing().await.len(), 2);
    assert!(room(&house).off);
    assert_eq!(ours.reset().await, Ok(()));
    assert_eq!(room(&house), after());
}

/// Leave the reset of `ANA` cut off once the account is off.
async fn cut_off(dir: &Scratch, house: &Shared) {
    seen(house, |kept| kept.breaks = (2, usize::MAX));
    assert!(adapter(dir, house).reset().await.is_err());
    seen(house, |kept| kept.breaks = (0, 0));
}

#[tokio::test(start_paused = true)]
async fn another_administrator_waits_for_the_one_cut_off() {
    let dir = Scratch::new("rights-another");
    let house = house(before());
    cut_off(&dir, &house).await;
    let ours = adapter(&dir, &house);
    let changes = seen(&house, |kept| kept.changes);
    let told = ours
        .rights
        .reset(&server(&ours.fake), "admin-3", "bo", &another_password())
        .await;
    assert!(told.is_err_and(|why| why.to_string().contains("nothing was changed")));
    assert_eq!(seen(&house, |kept| kept.changes), changes);
}

/// What changes at the server while no reset runs.
type Change = fn(&mut Kept);

#[tokio::test(start_paused = true)]
async fn a_note_that_is_over_is_let_go() {
    let ways: [(&str, Change); 3] = [
        ("another server", |kept| kept.room.id = "there"),
        ("the account is gone", |kept| kept.gone = true),
        ("the right was given back", |kept| {
            kept.room.administers = true;
            kept.room.off = false;
        }),
    ];
    for (over, change) in ways {
        let dir = Scratch::new("rights-over");
        let house = house(before());
        cut_off(&dir, &house).await;
        seen(&house, change);
        let left = room(&house);
        let ours = adapter(&dir, &house);
        assert!(ours.passing().await.is_empty(), "{over}");
        assert!(!ours.rights.owes(ANA), "{over}");
        assert_eq!(room(&house), left, "{over}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_note_that_cannot_be_read_is_set_aside_and_said() {
    let dir = Scratch::new("rights-unread");
    let _ = std::fs::write(dir.path().join(NOTE_FILE), "{");
    let house = house(before());
    let ours = adapter(&dir, &house);
    assert!(!ours.rights.owes(ANA));
    let said = ours.passing().await;
    assert!(
        matches!(said.as_slice(), [one] if one.contains("set aside")),
        "{said:?}"
    );
    assert_eq!(ours.reset().await, Ok(()));
}

#[tokio::test(start_paused = true)]
async fn nothing_is_changed_where_nothing_can_be_noted() {
    let dir = Scratch::new("rights-nowhere");
    let house = house(before());
    let ours = adapter(&dir, &house);
    drop(dir);
    let told = ours.reset().await.err().unwrap_or_default();
    assert!(told.contains("could not be noted"), "{told}");
    assert_eq!(room(&house), before());
}
