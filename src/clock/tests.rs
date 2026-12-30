use lemonfiber_fixtures::http::Fake;
use lemonfiber_ports::http::Response;
use lemonfiber_ports::Instant;

use super::{now, read};
use crate::testing::server;

fn answering(status: u16, headers: Vec<(String, String)>) -> std::sync::Arc<Fake> {
    Fake::handing(move |_| {
        let headers = headers.clone();
        Box::pin(async move {
            Ok(Response {
                status,
                headers,
                body: "{}".to_owned(),
            })
        })
    })
}

#[tokio::test]
async fn a_server_is_asked_for_the_time_its_own_answer_carries() {
    let stamp = "Tue, 29 Dec 2026 00:48:15 GMT".to_owned();
    let fake = answering(200, vec![("Date".to_owned(), stamp)]);
    assert_eq!(
        now(&server(&fake)).await.ok().flatten(),
        Instant::from_service_text("2026-12-29T00:48:15Z")
    );
    assert_eq!(
        now(&server(&answering(200, Vec::new()))).await.ok(),
        Some(None)
    );
    assert!(now(&server(&answering(500, Vec::new()))).await.is_err());
}

#[test]
fn a_stamp_of_another_shape_names_no_moment() {
    assert!(read("Thu, 01 Jan 2026 00:00:00 GMT").is_some());
    for stamp in [
        "",
        "Tue, 29",
        "Tue, 29 Dec 2026 00:48:15",
        "Tue, 29 Dec 2026 00:48:15 CET",
        "Tue, 29 Dec 2026 00:48:15 GMT again",
        "Tue, 29 Dez 2026 00:48:15 GMT",
        "Tue, 99 Dec 2026 00:48:15 GMT",
    ] {
        assert_eq!(read(stamp), None, "{stamp}");
    }
}
