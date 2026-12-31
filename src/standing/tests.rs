use std::sync::Arc;

use lemonfiber_fixtures::http::{Answer, Fake};
use lemonfiber_ports::http::{Method, Response};
use lemonfiber_ports::service::Failure;
use serde_json::json;

use super::{Policy, TRIES};
use crate::client::SIGN_IN;
use crate::testing::{server, SIGNED_IN};

const COUNTED: &str = "InvalidLoginAttemptCount";

fn policy(held: serde_json::Value) -> Policy {
    serde_json::from_value(held).unwrap_or_default()
}

fn reading(held: &serde_json::Value) -> Answer {
    Answer::reply(200, json!({ "Name": "Ana", "Policy": held }).to_string())
}

fn took() -> Answer {
    Answer::reply(204, "")
}

/// What making the account hold `asked` came to, on a server that answers each write as
/// `writes` and each reading as `reads` say in turn, and how often it was written.
async fn stood(
    asked: serde_json::Value,
    writes: Vec<Answer>,
    reads: Vec<Answer>,
) -> (Result<Option<Response>, Failure>, usize) {
    let fake: Arc<Fake> = Fake::by_call(vec![
        (SIGN_IN, None, vec![Answer::reply(200, SIGNED_IN)]),
        ("/Users/a1/Policy", None, writes),
        ("/Users/a1", None, reads),
    ]);
    let came = server(&fake).stood("a1", &policy(asked), &[COUNTED]).await;
    let written = fake
        .requests()
        .iter()
        .filter(|request| request.url.ends_with("/Policy"))
        .count();
    (came, written)
}

#[tokio::test(start_paused = true)]
async fn a_change_that_does_not_stand_is_written_again_and_at_last_said() {
    let (before, asked) = (json!({ "Limit": null }), json!({ "Limit": 12 }));
    let reads = vec![reading(&before), reading(&before), reading(&asked)];
    let (came, written) = stood(asked.clone(), vec![took()], reads).await;
    assert!(matches!(came, Ok(None)), "{came:?}");
    assert_eq!(written, 3);

    let (came, written) = stood(asked, vec![took()], vec![reading(&before)]).await;
    assert!(
        matches!(&came, Err(Failure::Refused { detail, .. })
            if detail.contains("does not hold the change")),
        "{came:?}"
    );
    assert_eq!(written, TRIES);
}

#[tokio::test(start_paused = true)]
async fn an_account_is_compared_whole_but_for_what_moves_by_itself() {
    let asked = json!({
        "Limit": 12, "Remote": false, COUNTED: 0, "Folders": ["F137-A2DD", "0B"],
    });
    for (now, writes) in [
        (
            json!({ "Limit": 12, "Remote": false, COUNTED: 3, "Folders": ["f137a2dd", "0b"] }),
            1,
        ),
        (
            json!({ "Limit": 12, "Remote": true, COUNTED: 0, "Folders": ["f137a2dd", "0b"] }),
            2,
        ),
        (
            json!({ "Limit": 12, "Remote": false, COUNTED: 0, "Folders": ["f137a2dd"] }),
            2,
        ),
        (
            json!({ "Limit": 12, "Remote": false, COUNTED: 0, "Folders": ["0b", "f137a2dd"] }),
            2,
        ),
        (json!({ "Limit": 12, COUNTED: 0, "Folders": [] }), 2),
    ] {
        let reads = vec![reading(&now), reading(&asked)];
        let (came, written) = stood(asked.clone(), vec![took()], reads).await;
        assert!(matches!(came, Ok(None)), "{came:?}");
        assert_eq!(written, writes, "{now}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_change_without_an_answer_is_read_back_before_anything_is_said() {
    let (before, asked) = (json!({ "Limit": null }), json!({ "Limit": 12 }));
    for silent in [
        || Answer::unreached("gone"),
        || Answer::reply(500, "broken"),
    ] {
        let (came, written) = stood(asked.clone(), vec![silent()], vec![reading(&asked)]).await;
        assert!(matches!(came, Ok(None)), "{came:?}");
        assert_eq!(written, 1);

        let (came, written) = stood(asked.clone(), vec![silent()], vec![reading(&before)]).await;
        let said = came.err().map(|why| why.to_string()).unwrap_or_default();
        assert!(
            !said.is_empty() && !said.contains("does not hold"),
            "{said}"
        );
        assert_eq!(written, TRIES);
    }

    let unread = vec![Answer::reply(500, "unread")];
    let (came, written) = stood(asked, vec![took()], unread).await;
    let said = came.err().map(|why| why.to_string()).unwrap_or_default();
    assert!(said.contains("HTTP 500"), "{said}");
    assert_eq!(written, 1);
}

#[tokio::test(start_paused = true)]
async fn a_change_the_server_refuses_is_answered_as_it_said_and_not_written_again() {
    let asked = json!({ "Limit": 12 });
    let refused = vec![Answer::reply(400, "the last administrator")];
    let (came, written) = stood(asked.clone(), refused, vec![reading(&asked)]).await;
    assert!(
        matches!(&came, Ok(Some(refusal)) if refusal.status == 400
            && refusal.body == "the last administrator"),
        "{came:?}"
    );
    assert_eq!(written, 1);
}

/// What calling the account by `name` came to, on a server that answers each write as
/// `writes` and each reading as `reads` say in turn, and every body it was sent.
async fn named(
    name: &str,
    writes: Vec<Answer>,
    reads: Vec<Answer>,
) -> (Result<(), Failure>, Vec<serde_json::Value>) {
    let fake: Arc<Fake> = Fake::by_route_in_turn(vec![
        (Method::Post, SIGN_IN, vec![Answer::reply(200, SIGNED_IN)]),
        (Method::Post, "/Users/a1", writes),
        (Method::Get, "/Users/a1", reads),
    ]);
    let came = server(&fake).named("a1", name).await;
    let sent = fake
        .requests()
        .into_iter()
        .filter(|request| request.method == Method::Post && request.url.ends_with("/Users/a1"))
        .filter_map(|request| serde_json::from_str(&request.body?).ok())
        .collect();
    (came, sent)
}

fn account(name: &str) -> Answer {
    Answer::reply(200, json!({ "Name": name, "Language": "nl" }).to_string())
}

#[tokio::test(start_paused = true)]
async fn an_account_is_called_by_its_name_until_it_reads_so_and_kept_otherwise() {
    let reads = vec![account("drawn"), account("drawn"), account("ana")];
    let (came, sent) = named("ana", vec![took()], reads).await;
    assert!(came.is_ok(), "{came:?}");
    let written = json!({ "Name": "ana", "Language": "nl" });
    assert_eq!(sent, [written.clone(), written]);

    let (came, sent) = named("ana", vec![took()], vec![account("ana")]).await;
    assert!(came.is_ok() && sent.is_empty(), "{came:?} {sent:?}");

    let (came, sent) = named("ana", vec![took()], vec![account("drawn")]).await;
    let said = came.err().map(|why| why.to_string()).unwrap_or_default();
    assert!(said.contains("does not hold the change"), "{said}");
    assert_eq!(sent.len(), TRIES);
}

#[tokio::test(start_paused = true)]
async fn a_name_the_server_refuses_or_fails_at_is_said() {
    let refused = vec![Answer::reply(400, "that name is taken")];
    let (came, sent) = named("ana", refused, vec![account("drawn")]).await;
    let said = came.err().map(|why| why.to_string()).unwrap_or_default();
    assert!(said.contains("HTTP 400"), "{said}");
    assert_eq!(sent.len(), 1);

    let gone = vec![account("drawn"), Answer::reply(500, "unread")];
    let (came, sent) = named("ana", vec![Answer::reply(502, "broken")], gone).await;
    let said = came.err().map(|why| why.to_string()).unwrap_or_default();
    assert!(said.contains("HTTP 502"), "{said}");
    assert_eq!(sent.len(), 1);

    let silent = vec![account("drawn"), Answer::unreached("gone")];
    let (came, _) = named("ana", vec![took()], silent).await;
    assert!(matches!(came, Err(Failure::Unavailable { .. })), "{came:?}");
}

#[tokio::test(start_paused = true)]
async fn a_name_written_without_an_answer_is_read_back_before_anything_is_said() {
    let unanswered = vec![Answer::unreached("gone")];
    let reads = vec![account("drawn"), account("ana")];
    let (came, sent) = named("ana", unanswered.clone(), reads).await;
    assert!(came.is_ok(), "{came:?}");
    assert_eq!(sent.len(), 1);

    let (came, sent) = named("ana", unanswered, vec![account("drawn")]).await;
    assert!(matches!(came, Err(Failure::Unavailable { .. })), "{came:?}");
    assert_eq!(sent.len(), TRIES);
}
