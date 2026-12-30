//! The time a media server says it is, as every answer of its carries it.

use lemonfiber_ports::http::Method;
use lemonfiber_ports::service::Failure;
use lemonfiber_ports::Instant;

use crate::client::{Dialect, Server};

/// What anybody may ask a server, which changes nothing.
const ASKED: &str = "/System/Info/Public";

/// The header an answer names its own moment in.
const DATE: &str = "date";

/// The months an answer names, in their order.
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// What time it is at `server`, or nothing where it does not say.
///
/// # Errors
///
/// Where the server does not answer.
pub async fn now<D: Dialect>(server: &Server<D>) -> Result<Option<Instant>, Failure> {
    let request = server.request(Method::Get, ASKED, None);
    let response = server.endpoint().send(&request).await?;
    server.endpoint().expect_success(&response)?;
    Ok(response
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(DATE))
        .and_then(|(_, stamp)| read(stamp)))
}

/// The moment a header of the shape `Tue, 29 Dec 2026 00:48:15 GMT` names.
fn read(stamp: &str) -> Option<Instant> {
    let mut parts = stamp.split_once(", ")?.1.split(' ');
    let (day, month, year, time) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    if parts.next() != Some("GMT") || parts.next().is_some() {
        return None;
    }
    let month = MONTHS.iter().position(|named| *named == month)? + 1;
    Instant::from_service_text(&format!("{year}-{month:02}-{day}T{time}Z"))
}

#[cfg(test)]
mod tests;
