use std::os::unix::fs::PermissionsExt as _;
use std::sync::{Arc, Mutex, PoisonError};

use lemonfiber_adapter_kit::signing::Limits;
use lemonfiber_fixtures::http::Fake;
use lemonfiber_fixtures::scratch::Scratch;
use lemonfiber_ports::http::{Method, Request, Response, Unreachable};
use lemonfiber_ports::service::{ClosedBy, Opening, Untried};
use serde_json::{json, Map, Value};

use super::{limit_named, off_at_its_limit, Locking, Noted, Notes, TRIED_FILE};
use crate::client::{Dialect, Server};
use crate::testing::{administrator, header, Spoken, BASE, SIGNED_IN};

/// The status standing for no answer at all.
const UNANSWERED: u16 = 0;

impl Locking for Spoken {
    const OWN_PROVIDER: &str = "own";
    const CLOSED_PROVIDER: Option<&str> = Some("closed");

    fn locked(policy: &Map<String, Value>) -> bool {
        off_at_its_limit(policy)
    }

    fn limit(policy: &Map<String, Value>) -> Option<i64> {
        limit_named(policy)
    }
}

/// [`Spoken`], but for a count that stands when a sign-in opens.
struct Remembering;

impl Dialect for Remembering {
    const SERVICE: &str = Spoken::SERVICE;
    const NAME: &str = Spoken::NAME;
    const LIMITS: Limits = Limits {
        forgets_once_taken: false,
        ..Spoken::LIMITS
    };
    const SIGNING_IN_HEADER: &str = Spoken::SIGNING_IN_HEADER;
    const TOKEN_HEADER: &str = Spoken::TOKEN_HEADER;

    fn signing_in(device: &str) -> String {
        Spoken::signing_in(device)
    }

    fn carrying(token: &str) -> String {
        Spoken::carrying(token)
    }

    fn an_account(id: &str) -> bool {
        Spoken::an_account(id)
    }

    fn answering(body: &str) -> bool {
        Spoken::answering(body)
    }

    fn closed_by(said: &str) -> ClosedBy {
        Spoken::closed_by(said)
    }

    fn opens(by: ClosedBy) -> &'static str {
        Spoken::opens(by)
    }
}

impl Locking for Remembering {
    const OWN_PROVIDER: &str = Spoken::OWN_PROVIDER;
    const CLOSED_PROVIDER: Option<&str> = Spoken::CLOSED_PROVIDER;

    fn locked(policy: &Map<String, Value>) -> bool {
        Spoken::locked(policy)
    }

    fn limit(policy: &Map<String, Value>) -> Option<i64> {
        Spoken::limit(policy)
    }
}

/// A server that counts wrong passwords, locks at the limit, and holds one account, Bea's.
struct Counting {
    /// Her policy as it stands.
    policy: Map<String, Value>,
    /// Whether her account opens without a password.
    is_open: bool,
    /// Whether a sign-in that opens puts the count at none.
    resets: bool,
    /// What a sign-in answers in place of either.
    answers: Option<u16>,
    /// How many wrong passwords somebody else types right after the policy is first written.
    meanwhile: i64,
    /// How many policies are taken before the server stops answering.
    writes: usize,
    /// Every sign-out asked.
    left: usize,
    /// How often she was signed in as.
    tried: usize,
    /// How many wrong passwords somebody else types just before which reading of her account.
    before: (usize, i64),
    /// How many wrong passwords somebody else types right after a sign-in that opens.
    after: i64,
    /// How many sign-outs fail before one is taken.
    stuck: usize,
    /// Whether one that fails is not answered at all.
    silent: bool,
    /// What each sign-in as her called its device.
    devices: Vec<String>,
}

impl Counting {
    /// Bea's account with `count` of `limit` wrong passwords counted.
    fn at(count: i64, limit: i64) -> Self {
        let policy = json!({
            "IsDisabled": false,
            "InvalidLoginAttemptCount": count,
            "LoginAttemptsBeforeLockout": limit,
            "AuthenticationProviderId": "own",
            "EnabledFolders": ["films"],
        });
        Self {
            policy: policy.as_object().cloned().unwrap_or_default(),
            is_open: false,
            resets: true,
            answers: None,
            meanwhile: 0,
            writes: usize::MAX,
            left: 0,
            tried: 0,
            before: (0, 0),
            after: 0,
            stuck: 0,
            silent: false,
            devices: Vec::new(),
        }
    }

    /// The wrong passwords counted.
    fn count(&self) -> i64 {
        self.policy
            .get("InvalidLoginAttemptCount")
            .and_then(Value::as_i64)
            .unwrap_or(i64::MIN)
    }

    /// Count `more` wrong passwords, locking at the limit.
    fn wrong(&mut self, more: i64) {
        let count = self.count() + more;
        self.policy
            .insert("InvalidLoginAttemptCount".to_owned(), count.into());
        let limit = self.policy.get("LoginAttemptsBeforeLockout");
        let limit = limit.and_then(Value::as_i64).unwrap_or(-1);
        if limit > 0 && count >= limit {
            self.policy.insert("IsDisabled".to_owned(), true.into());
        }
    }

    /// What it answers `request`.
    fn answered(&mut self, request: &Request) -> (u16, String) {
        let body = request.body.as_deref().unwrap_or_default();
        if request.url.ends_with("/Users/AuthenticateByName") {
            if !body.contains("Bea") {
                return (200, SIGNED_IN.to_owned());
            }
            self.tried += 1;
            let device = header(request, "X-Signing-In").unwrap_or_default();
            self.devices.push(device.to_owned());
            return self.signed_in();
        }
        if request.url.ends_with("/Sessions/Logout") {
            if self.stuck > 0 {
                self.stuck -= 1;
                return (if self.silent { UNANSWERED } else { 503 }, String::new());
            }
            self.left += 1;
            return (204, String::new());
        }
        if !request.url.contains("/Users/bea") {
            return (404, String::new());
        }
        if request.method == Method::Get {
            let (reading, more) = self.before;
            self.before.0 = reading.saturating_sub(1);
            if reading == 1 {
                self.wrong(more);
            }
            let account = json!({ "Name": "Bea", "Policy": self.policy });
            return (200, account.to_string());
        }
        if self.writes == 0 {
            return (503, String::new());
        }
        self.writes -= 1;
        self.policy = serde_json::from_str(body).unwrap_or_default();
        let more = std::mem::take(&mut self.meanwhile);
        self.wrong(more);
        (204, String::new())
    }

    /// What a sign-in as Bea without a password answers.
    fn signed_in(&mut self) -> (u16, String) {
        if let Some(status) = self.answers {
            return (status, String::new());
        }
        if self.is_open {
            if self.resets {
                self.policy
                    .insert("InvalidLoginAttemptCount".to_owned(), 0.into());
            }
            let more = std::mem::take(&mut self.after);
            self.wrong(more);
            return (200, r#"{"AccessToken":"hers"}"#.to_owned());
        }
        self.wrong(1);
        (401, String::new())
    }
}

/// A client of `counting`, the server itself, and where its tries are noted.
fn house(name: &str, counting: Counting) -> (Server<Spoken>, Arc<Mutex<Counting>>, Notes, Scratch) {
    house_of(name, counting)
}

/// [`house`], for a server of any kind.
fn house_of<D: Dialect>(
    name: &str,
    counting: Counting,
) -> (Server<D>, Arc<Mutex<Counting>>, Notes, Scratch) {
    let held = Arc::new(Mutex::new(counting));
    let answering = Arc::clone(&held);
    let fake = Fake::handing(move |request| {
        let mut held = answering.lock().unwrap_or_else(PoisonError::into_inner);
        let (status, body) = held.answered(&request);
        Box::pin(async move {
            if status == UNANSWERED {
                return Err(Unreachable::once(&request.url, "nothing answers"));
            }
            Ok(Response {
                status,
                headers: Vec::new(),
                body,
            })
        })
    });
    let kept = Scratch::named(name);
    assert!(std::fs::create_dir_all(&*kept).is_ok());
    let notes = Notes::beneath(&kept);
    let client = Server::new(fake as _, format!("{BASE}/"), administrator());
    (client, held, notes, kept)
}

/// What `held` says of Bea now: the count, and whether she is switched off.
fn now(held: &Mutex<Counting>) -> (i64, bool) {
    let held = held.lock().unwrap_or_else(PoisonError::into_inner);
    let is_off = held.policy.get("IsDisabled") == Some(&Value::Bool(true));
    (held.count(), is_off)
}

/// However many wrong passwords stand against an account, a try leaves as many and locks
/// nobody, whether it opens or not.
#[tokio::test]
async fn a_try_leaves_the_count_as_it_was_and_locks_nobody() {
    for (count, limit) in [(0, 5), (1, 5), (4, 5), (1, 2), (0, -1), (7, -1)] {
        for is_open in [false, true] {
            let counting = Counting {
                is_open,
                ..Counting::at(count, limit)
            };
            let (client, held, notes, kept) = house("opening-count", counting);

            let told = client.opens_without_password("bea", &notes).await;

            let expected = if is_open {
                Opening::Opens
            } else {
                Opening::Asks
            };
            let case = format!("{count} of {limit}, {is_open}");
            assert_eq!(told.ok(), Some(expected), "{case}");
            assert_eq!(now(&held), (count, false), "{case}");
            assert!(!kept.join(TRIED_FILE).exists(), "{case}");
            let held = held.lock().unwrap_or_else(PoisonError::into_inner);
            assert_eq!(held.left, usize::from(is_open), "{case}");
            assert_eq!(held.policy.get("EnabledFolders"), Some(&json!(["films"])));
        }
    }
}

/// A wrong password somebody else types meanwhile stays counted.
#[tokio::test]
async fn what_somebody_else_types_meanwhile_stays_counted() {
    let counting = Counting {
        meanwhile: 1,
        ..Counting::at(2, 5)
    };
    let (client, held, notes, _kept) = house("opening-meanwhile", counting);

    let told = client.opens_without_password("bea", &notes).await;

    assert_eq!(told.ok(), Some(Opening::Asks));
    assert_eq!(now(&held), (3, false));

    let between = |is_open: bool, answers: Option<u16>| Counting {
        is_open,
        answers,
        ..Counting::at(3, 9)
    };
    for (counting, count) in [
        (
            Counting {
                after: 2,
                ..between(true, None)
            },
            5,
        ),
        (
            Counting {
                after: 5,
                ..between(true, None)
            },
            8,
        ),
        (
            Counting {
                meanwhile: 2,
                ..between(false, Some(403))
            },
            4,
        ),
        (
            Counting {
                before: (2, 1),
                ..between(false, None)
            },
            4,
        ),
    ] {
        let (client, held, notes, _kept) = house("opening-between", counting);
        assert!(client.opens_without_password("bea", &notes).await.is_ok());
        assert_eq!(now(&held), (count, false));
        assert_eq!(notes.read().ok(), Some(None));
    }
}

/// A server that keeps its count when a sign-in opens gets back what the try took off it.
#[tokio::test]
async fn a_count_that_stands_when_a_sign_in_opens_gets_back_what_was_taken_off() {
    for (count, after, stands) in [(0, 0, 0), (0, 2, 2), (3, 0, 3), (3, 2, 5)] {
        let counting = Counting {
            is_open: true,
            resets: false,
            after,
            ..Counting::at(count, 9)
        };
        let (client, held, notes, _kept) = house_of::<Remembering>("opening-stands", counting);

        let told = client.opens_without_password("bea", &notes).await;

        assert_eq!(told.ok(), Some(Opening::Opens));
        assert_eq!(now(&held), (stands, false));
    }
}

/// An account locked after it was read is neither changed nor tried, and one whose count is
/// gone by then is tried from none.
#[tokio::test]
async fn an_account_is_read_again_before_its_count_is_lowered() {
    let counting = Counting {
        before: (2, 1),
        ..Counting::at(4, 5)
    };
    let (client, held, notes, _kept) = house("opening-shut-by-then", counting);

    let told = client.opens_without_password("bea", &notes).await;

    let because = Untried::Locked;
    assert_eq!(told.ok(), Some(Opening::Untried { because }));
    assert_eq!(now(&held), (5, true));
    assert_eq!(held.lock().unwrap_or_else(PoisonError::into_inner).tried, 0);
    assert_eq!(notes.read().ok(), Some(None));

    let counting = Counting {
        before: (2, -2),
        ..Counting::at(2, 5)
    };
    let (client, held, notes, _kept) = house("opening-none-by-then", counting);
    let told = client.opens_without_password("bea", &notes).await;
    assert_eq!(told.ok(), Some(Opening::Asks));
    assert_eq!(now(&held), (0, false));
}

/// Every try is made as one device, and the session it opens is signed out, again where that
/// fails: one that stays open is said, without its token and with the count put back.
#[tokio::test]
async fn a_session_a_try_opens_is_ended_or_said_to_stay_open() {
    for (stuck, silent, ends) in [
        (2, false, true),
        (2, true, true),
        (usize::MAX, false, false),
        (usize::MAX, true, false),
    ] {
        let counting = Counting {
            is_open: true,
            stuck,
            silent,
            ..Counting::at(2, 5)
        };
        let (client, held, notes, _kept) = house("opening-left", counting);

        for _ in 0..2 {
            let told = client.opens_without_password("bea", &notes).await;
            let said = told.as_ref().err().map(ToString::to_string);
            assert_eq!(told.is_ok(), ends, "{told:?}");
            assert!(!said.unwrap_or_default().contains("hers"));
            assert_eq!(now(&held), (2, false));
            assert_eq!(notes.read().ok(), Some(None));
        }

        let held = held.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(held.left, if ends { 2 } else { 0 });
        assert_eq!(held.devices, ["device=lemonfiber-try"; 2]);
    }
}

/// An account that is off, locked, closed, answered elsewhere, or whose count or limit does
/// not serve is never signed in to, and is said as what it is.
#[tokio::test]
async fn an_account_not_to_be_tried_is_said_as_what_it_is() {
    let with = |count: i64, limit: i64, name: &str, value: Value| {
        let mut counting = Counting::at(count, limit);
        counting.policy.insert(name.to_owned(), value);
        counting
    };
    let provider = "AuthenticationProviderId";
    for (counting, because) in [
        (with(0, 5, "IsDisabled", json!(true)), Some(Untried::Off)),
        (with(5, 5, "IsDisabled", json!(true)), Some(Untried::Locked)),
        (with(0, 5, provider, json!("closed")), Some(Untried::Closed)),
        (
            with(0, 5, provider, json!("ldap")),
            Some(Untried::Outside {
                by: "ldap".to_owned(),
            }),
        ),
        (Counting::at(0, 1), None),
        (Counting::at(0, 0), None),
        (Counting::at(-1, 5), None),
        (with(0, 5, "InvalidLoginAttemptCount", Value::Null), None),
    ] {
        let was = counting.policy.clone();
        let (client, held, notes, _kept) = house("opening-shut", counting);

        let told = client.opens_without_password("bea", &notes).await;

        let Ok(Opening::Untried { because: said }) = told else {
            unreachable!("{was:?} was tried")
        };
        match because {
            Some(because) => assert_eq!(said, because),
            None => assert!(matches!(said, Untried::Unclear { .. })),
        }
        let held = held.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!((held.tried, &held.policy), (0, &was));
    }

    let (client, held, notes, _kept) = house("opening-gone", Counting::at(0, 5));
    let told = client.opens_without_password("nobody", &notes).await;
    assert!(matches!(told, Ok(Opening::Untried { .. })));
    assert_eq!(now(&held), (0, false));
}

/// A sign-in that answers neither tells nothing, and leaves the count as it was.
#[tokio::test]
async fn a_sign_in_that_answers_neither_tells_nothing() {
    for (answers, count) in [(403, 2), (200, 0)] {
        let counting = Counting {
            answers: Some(answers),
            ..Counting::at(count, 5)
        };
        let (client, held, notes, _kept) = house("opening-neither", counting);

        let told = client.opens_without_password("bea", &notes).await;

        assert!(matches!(
            told,
            Ok(Opening::Untried {
                because: Untried::Unclear { .. }
            })
        ));
        assert_eq!(now(&held), (count, false));
    }
}

/// An account somebody switched off or locked while it was tried from no count is left so.
#[tokio::test]
async fn an_account_shut_meanwhile_is_left_as_it_is() {
    let (client, held, notes, _kept) = house("opening-shut-meanwhile", Counting::at(0, 5));
    let stood = Noted {
        id: "bea".to_owned(),
        count: 0,
    };
    held.lock().unwrap_or_else(PoisonError::into_inner).wrong(5);

    let back = client.counted_back(&stood, &super::Answered::Refused).await;

    assert!(back.is_ok());
    assert_eq!(now(&held), (5, true));

    assert_eq!(notes.write(&stood).ok(), Some(()));
    assert_eq!(client.settled(&notes).await, Ok(()));
    assert_eq!(now(&held), (5, true));
    assert_eq!(notes.read().ok(), Some(None));
}

/// A note that cannot be let go is not settled, so its count is put back once more later.
#[tokio::test]
async fn a_note_that_cannot_be_let_go_is_not_settled() {
    let (client, held, notes, kept) = house("opening-held-on-to", Counting::at(3, 5));
    let stood = Noted {
        id: "bea".to_owned(),
        count: 2,
    };
    assert!(notes.write(&stood).is_ok());
    let allow = |mode| std::fs::set_permissions(kept.path(), std::fs::Permissions::from_mode(mode));
    assert!(allow(0o500).is_ok());

    let settled = client.settled(&notes).await;

    assert!(allow(0o700).is_ok());
    assert!(settled.is_err());
    assert_eq!(now(&held), (2, false));
    assert_eq!(notes.read().ok(), Some(Some(stood)));
    assert_eq!(client.settled(&notes).await, Ok(()));
    assert_eq!(notes.read().ok(), Some(None));
}

/// An account that is gone by the time its count is put back is left at that.
#[tokio::test]
async fn an_account_gone_meanwhile_has_no_count_to_put_back() {
    let (client, held, _, _kept) = house("opening-gone-meanwhile", Counting::at(2, 5));
    let stood = Noted {
        id: "nobody".to_owned(),
        count: 2,
    };
    let unclear = super::Answered::Unclear("its sign-in answered 500".to_owned());

    let back = client.counted_back(&stood, &unclear).await;

    assert!(back.is_ok());
    assert_eq!(now(&held), (2, false));
}

/// A try that was cut off is settled before the next one and at the start, where it is
/// asked again until it is; while it cannot be, nobody is tried.
#[tokio::test]
async fn a_try_that_was_cut_off_is_settled_before_anything_else() {
    let counting = Counting {
        writes: 1,
        is_open: true,
        ..Counting::at(3, 5)
    };
    let (client, held, notes, kept) = house("opening-cut-off", counting);

    assert!(client.opens_without_password("bea", &notes).await.is_err());
    assert_eq!(now(&held), (0, false));
    let mode = std::fs::metadata(kept.join(TRIED_FILE)).map(|at| at.permissions().mode() & 0o777);
    assert_eq!(mode.ok(), Some(0o600));

    let told = client.opens_without_password("bea", &notes).await;
    assert!(
        matches!(&told, Ok(Opening::Untried { because: Untried::Unclear { why } })
            if why.contains("still has to get its count"))
    );
    let writes = |more: usize| {
        let mut held = held.lock().unwrap_or_else(PoisonError::into_inner);
        held.writes = more;
        held.tried
    };

    let moment = std::time::Duration::from_millis;
    let (tried, ()) = tokio::join!(
        async {
            tokio::time::sleep(moment(20)).await;
            writes(usize::MAX)
        },
        client.settling(&notes, moment(1)),
    );

    assert_eq!(tried, 1);
    assert_eq!(now(&held), (3, false));
    assert_eq!(client.settled(&notes).await, Ok(()));
}

#[tokio::test]
async fn a_note_that_cannot_be_read_is_set_aside_and_keeps_nobody_from_being_tried() {
    let (client, held, notes, kept) = house("opening-unread", Counting::at(0, 5));
    assert!(std::fs::write(kept.join(TRIED_FILE), "{").is_ok());

    let told = client.opens_without_password("bea", &notes).await;

    assert!(!matches!(told, Ok(Opening::Untried { .. }) | Err(_)));
    assert_eq!(held.lock().unwrap_or_else(PoisonError::into_inner).tried, 1);
    assert!(!kept.join(TRIED_FILE).exists());
    assert!(kept.join(format!("{TRIED_FILE}.unread")).exists());
}

/// A note that can neither be written nor set aside keeps an account from being tried, and one
/// of another account is not let go.
#[tokio::test]
async fn nobody_is_tried_without_a_note() {
    let (client, held, _, kept) = house("opening-unnoted", Counting::at(0, 5));
    let nowhere = Notes::beneath(&kept.join("gone"));
    let told = client.opens_without_password("bea", &nowhere).await;
    assert!(
        matches!(&told, Ok(Opening::Untried { because: Untried::Unclear { why } })
            if why.contains("could not be noted"))
    );

    let notes = Notes::beneath(&kept);
    let stood = Noted {
        id: "ada".to_owned(),
        count: 2,
    };
    assert_eq!(notes.write(&stood).ok(), Some(()));
    assert_eq!(notes.forget("bea").ok(), Some(()));
    assert_eq!(notes.read().ok(), Some(Some(stood)));
    assert_eq!(client.settled(&notes).await, Ok(()));
    assert_eq!(notes.read().ok(), Some(None));

    let aside = kept.join(format!("{TRIED_FILE}.unread"));
    assert!(std::fs::create_dir(&aside).is_ok());
    assert!(std::fs::write(kept.join(TRIED_FILE), "{").is_ok());
    assert!(client.settled(&notes).await.is_err());
    assert_eq!(held.lock().unwrap_or_else(PoisonError::into_inner).tried, 0);
}
