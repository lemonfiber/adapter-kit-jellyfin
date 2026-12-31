//! A dialect and a server for the kit's own tests.

use std::sync::Arc;
use std::time::Duration;

use lemonfiber_adapter_kit::signing::{CountedBy, Limits};
use lemonfiber_fixtures::http::Fake;
use lemonfiber_ports::service::ClosedBy;

use crate::client::{Dialect, Server};
use crate::credential::Credential;

pub(crate) const BASE: &str = "http://server:8096";

pub(crate) const SIGNED_IN: &str = r#"{"AccessToken":"token-1","User":{"Id":"admin-1"}}"#;

pub(crate) const SIGNED_IN_AGAIN: &str = r#"{"AccessToken":"token-2","User":{"Id":"admin-1"}}"#;

pub(crate) struct Spoken;

impl Dialect for Spoken {
    const SERVICE: &str = "spoken";
    const NAME: &str = "Spoken";
    const LIMITS: Limits = Limits {
        shuts_out_at: 4,
        counted_by: CountedBy::Account,
        counts_for: None,
        forgets_once_taken: true,
        at_once: 1,
        shut_for: Duration::from_secs(130),
        rates: &[],
    };
    const SIGNING_IN_HEADER: &str = "X-Signing-In";
    const TOKEN_HEADER: &str = "X-Token";

    fn signing_in(device: &str) -> String {
        format!("device={device}")
    }

    fn carrying(token: &str) -> String {
        format!("token={token}")
    }

    fn an_account(id: &str) -> bool {
        id.starts_with("admin")
    }

    fn answering(body: &str) -> bool {
        body == "up"
    }

    fn closed_by(said: &str) -> ClosedBy {
        match said {
            "locked" => ClosedBy::Locked,
            "off" => ClosedBy::SwitchedOff,
            _ => ClosedBy::NotTold,
        }
    }

    fn opens(by: ClosedBy) -> &'static str {
        match by {
            ClosedBy::Locked => "wait",
            ClosedBy::SwitchedOff | ClosedBy::NotTold => "switch it on",
        }
    }
}

pub(crate) fn administrator() -> Arc<Credential> {
    Arc::new(Credential {
        username: "admin".to_owned(),
        password: ('d'..='q').collect(),
    })
}

pub(crate) fn server(fake: &Arc<Fake>) -> Server<Spoken> {
    Server::new(Arc::clone(fake) as _, format!("{BASE}/"), administrator())
}

pub(crate) fn header<'r>(
    request: &'r lemonfiber_ports::http::Request,
    name: &str,
) -> Option<&'r str> {
    request
        .headers
        .iter()
        .find(|(named, _)| named == name)
        .map(|(_, value)| value.as_str())
}

impl crate::recounting::Recounted for Spoken {
    fn entries(start: usize, most: usize) -> String {
        format!("/System/ActivityLog/Entries?StartIndex={start}&Limit={most}")
    }

    fn told(activity: &crate::recounting::Activity) -> bool {
        ["Warn", "Error", "Fatal"].contains(&activity.severity.as_str())
            && activity.user.as_deref().is_none_or(str::is_empty)
            && !activity.kind.starts_with("user.")
    }
}
