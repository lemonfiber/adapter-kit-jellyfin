use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use lemonfiber_contract::adapter::UPSTREAM_FILE;
use lemonfiber_fixtures::http::{Answer, Fake};
use lemonfiber_fixtures::passwords::{a_password, another_password};
use lemonfiber_fixtures::scratch::Scratch;
use lemonfiber_ports::http::{Http, Method, Request, Response, Unreachable};
use lemonfiber_ports::media::Kind;
use lemonfiber_ports::service::{ClosedBy, Failure};

use super::{item_type, moment, Dialect as _, Server, ADAPTER_DEVICE, PUBLIC_INFO, SIGN_IN};
use crate::credential::{Credential, Holding, Upstream};
use crate::testing::{administrator, header, server, Spoken, BASE, SIGNED_IN, SIGNED_IN_AGAIN};

struct Nothing;

impl Holding for Nothing {
    fn credential(&self) -> Result<Credential, &'static str> {
        Err("nothing written")
    }
}

#[tokio::test]
async fn the_server_answers_where_its_public_information_says_so_in_its_dialect() {
    let up = Fake::in_turn(vec![Answer::reply(200, "up")]);
    assert!(server(&up).answers().await);
    assert_eq!(
        up.requests()
            .iter()
            .map(|asked| asked.url.clone())
            .collect::<Vec<_>>(),
        [format!("{BASE}{PUBLIC_INFO}")]
    );
    for answer in [
        Answer::reply(200, "starting"),
        Answer::reply(503, "up"),
        Answer::unreached("refused"),
    ] {
        assert!(!server(&Fake::in_turn(vec![answer])).answers().await);
    }
}

#[test]
fn a_request_declares_its_body_as_json_and_a_bodiless_one_declares_nothing() {
    let fake = Fake::silent();
    let with = server(&fake).request(Method::Post, "/Items", Some("{}".to_owned()));
    assert_eq!(with.url, format!("{BASE}/Items"));
    assert_eq!(header(&with, "Content-Type"), Some("application/json"));
    assert_eq!(with.body.as_deref(), Some("{}"));
    let without = server(&fake).request(Method::Get, "/Items", None);
    assert!(without.headers.is_empty());
    assert!(without.pinned.is_none() && without.deadline.is_none());
    let carried = Server::<Spoken>::carried(&without, "abc");
    assert_eq!(header(&carried, "X-Token"), Some("token=abc"));
    assert_eq!(server(&fake).endpoint().url("/x"), format!("{BASE}/x"));
}

#[tokio::test]
async fn a_fetch_nothing_answers_is_the_server_unavailable() {
    let fake = Fake::in_turn(vec![Answer::reply(200, "bytes")]);
    let client = server(&fake);
    let request = client.request(Method::Get, "/Items/1/Images/Primary", None);
    assert_eq!(
        client
            .fetch(&request, 64)
            .await
            .ok()
            .map(|fetched| fetched.status),
        Some(200)
    );
    assert!(matches!(
        client.fetch(&request, 64).await,
        Err(Failure::Unavailable { service }) if service == "spoken"
    ));
}

#[tokio::test]
async fn the_administrator_signs_in_once_and_the_session_is_carried_after() {
    let fake = Fake::in_turn(vec![
        Answer::reply(200, SIGNED_IN),
        Answer::reply(200, "[]"),
        Answer::reply(200, "[]"),
    ]);
    let client = server(&fake);
    for _ in 0..2 {
        let answered = client
            .as_admin_naming(Method::Get, |admin| format!("/Users/{admin}/Items"), None)
            .await;
        assert_eq!(answered.ok().map(|response| response.status), Some(200));
    }
    let asked = fake.requests();
    assert_eq!(
        asked
            .iter()
            .map(|request| request.url.clone())
            .collect::<Vec<_>>(),
        [
            format!("{BASE}{SIGN_IN}"),
            format!("{BASE}/Users/admin-1/Items"),
            format!("{BASE}/Users/admin-1/Items"),
        ]
    );
    let signing_in = asked.first();
    assert_eq!(
        signing_in.and_then(|request| header(request, "X-Signing-In")),
        Some(format!("device={ADAPTER_DEVICE}").as_str())
    );
    assert!(signing_in
        .and_then(|request| request.body.as_deref())
        .is_some_and(|body| body.contains(r#""Username":"admin""#)));
    assert!(asked
        .iter()
        .skip(1)
        .all(|request| header(request, "X-Token") == Some("token=token-1")));
}

#[tokio::test]
async fn a_session_the_server_no_longer_takes_is_opened_again_once() {
    let fake = Fake::in_turn(vec![
        Answer::reply(200, SIGNED_IN),
        Answer::reply(200, "[]"),
        Answer::reply(401, ""),
        Answer::reply(200, SIGNED_IN_AGAIN),
        Answer::reply(204, ""),
    ]);
    let client = server(&fake);
    assert!(client.as_admin(Method::Get, "/Items", None).await.is_ok());
    let again = client
        .as_admin(Method::Post, "/Items", Some("{}".to_owned()))
        .await;
    assert_eq!(again.ok().map(|response| response.status), Some(204));
    let last = fake.requests().pop();
    assert_eq!(
        last.as_ref().and_then(|request| header(request, "X-Token")),
        Some("token=token-2")
    );
    assert_eq!(last.and_then(|request| request.body).as_deref(), Some("{}"));
}

/// A server that logs an account's earlier session out when it signs in again from the
/// same device, answering each request only after every other one had a turn.
#[derive(Default)]
struct OneSession(Mutex<usize>);

#[async_trait]
impl Http for OneSession {
    async fn send(&self, request: &Request) -> Result<Response, Unreachable> {
        tokio::task::yield_now().await;
        let mut opened = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (status, body) = if request.url.ends_with(SIGN_IN) {
            *opened += 1;
            let session = format!(r#"{{"AccessToken":"{opened}","User":{{"Id":"admin-1"}}}}"#);
            (200, session)
        } else if header(request, "X-Token") == Some(format!("token={opened}").as_str()) {
            (200, "[]".to_owned())
        } else {
            (401, String::new())
        };
        Ok(Response {
            status,
            headers: Vec::new(),
            body,
        })
    }
}

#[tokio::test]
async fn two_callers_at_once_share_one_sign_in() {
    let http = Arc::new(OneSession::default());
    let client = Server::<Spoken>::new(Arc::clone(&http) as _, BASE, administrator());
    let (one, other) = tokio::join!(
        client.as_admin(Method::Get, "/Library", None),
        client.as_admin(Method::Get, "/Sessions", None),
    );
    assert_eq!(one.ok().map(|response| response.status), Some(200));
    assert_eq!(other.ok().map(|response| response.status), Some(200));
    assert_eq!(*http.0.lock().unwrap_or_else(PoisonError::into_inner), 1);
}

#[tokio::test]
async fn a_session_refused_straight_after_its_sign_in_is_opened_again_once() {
    let fake = Fake::in_turn(vec![
        Answer::reply(200, SIGNED_IN),
        Answer::reply(401, ""),
        Answer::reply(200, SIGNED_IN_AGAIN),
        Answer::reply(200, "[]"),
    ]);
    let answered = server(&fake).as_admin(Method::Get, "/Library", None).await;
    assert_eq!(answered.ok().map(|response| response.status), Some(200));
    assert_eq!(fake.requests().len(), 4);

    let shut = Fake::in_turn(vec![
        Answer::reply(200, SIGNED_IN),
        Answer::reply(401, ""),
        Answer::reply(200, SIGNED_IN_AGAIN),
        Answer::reply(401, ""),
    ]);
    let refused = server(&shut).as_admin(Method::Get, "/Library", None).await;
    assert_eq!(refused.ok().map(|response| response.status), Some(401));
    assert_eq!(shut.requests().len(), 4);
}

#[tokio::test]
async fn a_sign_in_refused_opening_nothing_or_naming_no_account_is_refused() {
    for (answer, said) in [
        (Answer::reply(400, "bad"), "HTTP 400: bad"),
        (
            Answer::reply(200, "not json"),
            "the sign-in was not accepted",
        ),
        (
            Answer::reply(200, r#"{"AccessToken":"","User":{"Id":"admin-1"}}"#),
            "the sign-in opened no session",
        ),
        (
            Answer::reply(200, r#"{"AccessToken":"t","User":{"Id":"guest"}}"#),
            "the sign-in named no account Spoken could hold",
        ),
    ] {
        let fake = Fake::in_turn(vec![answer]);
        let refused = server(&fake).as_admin(Method::Get, "/Items", None).await;
        assert!(
            matches!(&refused, Err(Failure::Refused { detail, .. }) if detail.contains(said)),
            "{refused:?}"
        );
    }
    let unauthorised = Fake::in_turn(vec![Answer::reply(401, "")]);
    assert!(matches!(
        server(&unauthorised)
            .as_admin(Method::Get, "/Items", None)
            .await,
        Err(Failure::Unauthorised { .. })
    ));
}

/// A credential for the one server that tells itself apart by `the-one`.
struct ForOne(Result<&'static str, &'static str>);

impl Holding for ForOne {
    fn credential(&self) -> Result<Credential, &'static str> {
        administrator().credential()
    }

    fn server(&self) -> Result<Option<String>, &'static str> {
        self.0.map(|id| Some(id.to_owned()))
    }
}

/// The urls asked of `fake` by a sign-in with a credential for the server `held` names, and
/// what it was refused with.
async fn signing_in_to(fake: &Arc<Fake>, held: ForOne) -> (Vec<String>, Option<Failure>) {
    let client = Server::<Spoken>::new(Arc::clone(fake) as Arc<dyn Http>, BASE, Arc::new(held));
    let refused = client.as_admin(Method::Get, "/Users", None).await.err();
    let asked = fake.requests().into_iter().map(|one| one.url).collect();
    (asked, refused)
}

#[tokio::test]
async fn a_credential_for_one_server_is_sent_once_that_server_answers() {
    let fake = Fake::in_turn(vec![
        Answer::reply(200, r#"{"Id":"the-one"}"#),
        Answer::reply(200, SIGNED_IN),
        Answer::reply(200, "[]"),
    ]);
    let (asked, refused) = signing_in_to(&fake, ForOne(Ok("the-one"))).await;
    assert!(refused.is_none());
    assert_eq!(
        asked,
        [
            format!("{BASE}{PUBLIC_INFO}"),
            format!("{BASE}{SIGN_IN}"),
            format!("{BASE}/Users")
        ]
    );
    assert!(fake
        .requests()
        .first()
        .is_some_and(|one| one.headers.is_empty() && one.body.is_none()));
}

#[tokio::test]
async fn another_server_or_one_that_does_not_say_is_signed_in_to_by_nothing() {
    for answer in [
        Answer::reply(200, r#"{"Id":"another"}"#),
        Answer::reply(200, "{}"),
        Answer::reply(503, "starting"),
        Answer::unreached("refused"),
    ] {
        let fake = Fake::in_turn(vec![answer]);
        let (asked, refused) = signing_in_to(&fake, ForOne(Ok("the-one"))).await;
        assert!(refused.is_some());
        assert_eq!(asked, [format!("{BASE}{PUBLIC_INFO}")]);
    }
    let fake = Fake::silent();
    let held = |held| {
        Server::<Spoken>::new(
            Arc::clone(&fake) as Arc<dyn Http>,
            BASE,
            Arc::new(ForOne(held)),
        )
        .held_for()
    };
    assert_eq!(held(Ok("the-one")).ok(), Some(Some("the-one".to_owned())));
    assert_eq!(server(&fake).held_for().ok(), Some(None));
    assert!(held(Err("unreadable")).is_err());
    let (asked, refused) = signing_in_to(&fake, ForOne(Err("unreadable"))).await;
    assert!(refused.is_some_and(|why| why.to_string().contains("unreadable")));
    assert_eq!(asked, Vec::<String>::new());
}

#[tokio::test]
async fn with_no_credential_held_nothing_is_asked() {
    let fake = Fake::silent();
    let client = Server::<Spoken>::new(Arc::clone(&fake) as _, BASE, Arc::new(Nothing));
    let refused = client.as_admin(Method::Get, "/Items", None).await;
    assert!(
        matches!(&refused, Err(Failure::Refused { detail, .. })
            if detail == "this adapter holds no credential for Spoken: nothing written"),
        "{refused:?}"
    );
    assert!(fake.requests().is_empty());
}

#[test]
fn what_the_server_could_not_hold_or_does_not_offer_is_named_in_its_words() {
    let fake = Fake::silent();
    assert!(matches!(
        server(&fake).misshapen("an item"),
        Failure::Refused { detail, .. } if detail == "that is not an item Spoken could hold"
    ));
    assert!(matches!(
        Server::<Spoken>::unsupported("never"),
        Failure::Unsupported { service, detail, behind: None } if service == "spoken" && detail == "never"
    ));
}

#[derive(serde::Deserialize)]
struct Dated {
    #[serde(default, deserialize_with = "moment")]
    at: Option<lemonfiber_ports::Instant>,
}

#[test]
fn a_moment_is_read_where_it_names_an_instant_after_the_server_s_never() {
    let read = |json: &str| {
        serde_json::from_str::<Dated>(json)
            .ok()
            .and_then(|dated| dated.at)
            .map(lemonfiber_ports::Instant::seconds)
    };
    assert_eq!(
        read(r#"{"at":"1970-01-02T00:00:00.0000000Z"}"#),
        Some(86_400)
    );
    assert_eq!(read(r#"{"at":"0001-01-01T00:00:00.0000000Z"}"#), None);
    assert_eq!(read(r#"{"at":"soon"}"#), None);
    assert_eq!(read(r#"{"at":null}"#), None);
    assert!(serde_json::from_str::<Dated>(r#"{"at":1}"#).is_err());
}

#[test]
fn each_kind_is_filed_under_its_item_type() {
    assert_eq!(item_type(Kind::Tv), "Series");
    assert_eq!(item_type(Kind::Movies), "Movie");
}

/// A client whose credential lemonfiber writes into a directory, and that directory.
fn written(name: &str, fake: &Arc<Fake>) -> (Scratch, Server<Spoken>) {
    let dir = Scratch::new(name);
    holds(&dir, &a_password());
    let held = Arc::new(Upstream::in_directory(dir.path()));
    let client = Server::new(Arc::clone(fake) as _, BASE, held);
    (dir, client)
}

fn holds(dir: &Scratch, password: &str) {
    let held = serde_json::json!({ "username": "admin", "password": password });
    let _ = std::fs::write(dir.path().join(UPSTREAM_FILE), held.to_string());
}

async fn asked(client: &Server<Spoken>) -> Result<u16, Failure> {
    client
        .as_admin(Method::Get, "/Users", None)
        .await
        .map(|response| response.status)
}

fn is_unanswered<T>(answered: &Result<T, Failure>) -> bool {
    matches!(answered, Err(Failure::Unavailable { .. }))
}

#[tokio::test]
async fn a_refused_password_is_sent_once_however_often_the_server_is_asked() {
    let fake = Fake::in_turn(vec![
        Answer::reply(401, ""),
        Answer::reply(200, SIGNED_IN),
        Answer::reply(200, "[]"),
    ]);
    let (dir, client) = written("client-refused", &fake);
    assert!(matches!(
        asked(&client).await,
        Err(Failure::Unauthorised { service }) if service == "spoken"
    ));
    for _ in 0..20 {
        assert!(matches!(
            asked(&client).await,
            Err(Failure::Remembered { service }) if service == "spoken"
        ));
    }
    assert_eq!(fake.requests().len(), 1);

    holds(&dir, &another_password());

    assert!(matches!(asked(&client).await, Ok(200)));
}

#[tokio::test(start_paused = true)]
async fn a_closed_account_is_left_alone_for_a_while_and_said_to_be_closed_all_the_while() {
    for (said, by, opens) in [
        ("locked", ClosedBy::Locked, "wait"),
        ("off", ClosedBy::SwitchedOff, "switch it on"),
        ("neither", ClosedBy::NotTold, "switch it on"),
    ] {
        let fake = Fake::in_turn(vec![
            Answer::reply(403, said),
            Answer::reply(200, SIGNED_IN),
            Answer::reply(200, "[]"),
        ]);
        let (_dir, client) = written("client-closed", &fake);
        for _ in 0..3 {
            let answered = asked(&client).await;
            assert!(
                matches!(&answered, Err(Failure::Closed { service, closed })
                    if service == "spoken" && closed.by == by && closed.opens == opens
                        && closed.until.is_none()),
                "{said}: {answered:?}"
            );
        }
        assert_eq!(fake.requests().len(), 1);

        tokio::time::advance(Spoken::LIMITS.shut_for).await;

        assert!(matches!(asked(&client).await, Ok(200)));
    }
}

#[tokio::test]
async fn a_server_that_did_not_answer_is_asked_again() {
    let fake = Fake::in_turn(vec![
        Answer::unreached("refused"),
        Answer::reply(200, SIGNED_IN),
        Answer::reply(200, "[]"),
    ]);
    let (_dir, client) = written("client-unreached", &fake);
    assert!(is_unanswered(&asked(&client).await));
    assert!(matches!(asked(&client).await, Ok(200)));
}

/// A client whose password the server refused once, and takes at the next sign-in.
async fn refused_once(name: &str) -> (Scratch, Server<Spoken>, Credential) {
    let fake = Fake::in_turn(vec![
        Answer::reply(401, ""),
        Answer::reply(200, SIGNED_IN),
        Answer::reply(200, "[]"),
    ]);
    let (dir, client) = written(name, &fake);
    assert!(asked(&client).await.is_err());
    let held = Credential {
        username: "admin".to_owned(),
        password: a_password(),
    };
    (dir, client, held)
}

#[tokio::test]
async fn a_refused_password_is_sent_again_once_the_server_was_given_it() {
    let (_dir, client, held) = refused_once("client-given").await;
    client.given(&held);
    assert!(matches!(asked(&client).await, Ok(200)));
}

#[tokio::test]
async fn a_refused_password_is_sent_again_where_whether_it_opens_is_asked() {
    let (_dir, client, held) = refused_once("client-asked").await;
    client.ask_again(&held);
    assert!(client.signed_in(&held, "a-device").await.is_ok());
}

#[tokio::test]
async fn a_refused_password_is_sent_again_after_the_server_was_away() {
    let fake = Fake::in_turn(vec![
        Answer::reply(401, ""),
        Answer::unreached("starting"),
        Answer::reply(200, SIGNED_IN),
        Answer::reply(200, "[]"),
    ]);
    let (_dir, client) = written("client-away", &fake);
    assert!(asked(&client).await.is_err());
    assert!(!client.answers().await);
    assert!(matches!(asked(&client).await, Ok(200)));
}

/// However often it is asked for, a password the server refuses is presented below the number
/// the server locks the account at.
#[tokio::test]
async fn a_password_asked_for_over_and_over_never_locks_the_account() {
    let fake = Fake::by_path(vec![(SIGN_IN, Answer::reply(401, ""))]);
    let (_dir, client) = written("client-never-locks", &fake);
    let held = Credential {
        username: "admin".to_owned(),
        password: a_password(),
    };
    for _ in 0..20 {
        client.ask_again(&held);
        let answered = client.signed_in(&held, "a-device").await;
        assert!(answered.is_err_and(|why| why.is_unauthorised()));
    }
    assert_eq!(fake.requests().len(), 3);
}
