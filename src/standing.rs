//! What an account may do and watch, changed and seen to stand.
//!
//! A server of the family may answer a change of an account as done and hold the account as it
//! was: it writes the account back whole as it had it in memory once one of its devices signs
//! in or is active again at that moment. So an account is read back after each change and
//! compared whole, and the change is written again where it does not stand.

use std::time::Duration;

use lemonfiber_ports::http::{Method, Response};
use lemonfiber_ports::service::Failure;
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::client::{Dialect, Server};

/// What an account may do and watch, under the names its server gives them.
pub type Policy = Map<String, Value>;

/// How often a change is written before it is said not to stand.
pub const TRIES: usize = 5;

/// How long is waited before a change is written again.
const BETWEEN: Duration = Duration::from_millis(200);

const UNSTOOD: &str = "the account does not hold the change it was asked to take, so ask again";

#[derive(Deserialize)]
struct Account {
    #[serde(rename = "Policy")]
    policy: Policy,
}

impl<D: Dialect> Server<D> {
    /// What the account `id` may do and watch, `id` being one the server could hold.
    ///
    /// # Errors
    ///
    /// Where the administrator is refused, nothing answers, or the account does not read.
    pub async fn policy(&self, id: &str) -> Result<Policy, Failure> {
        let path = format!("/Users/{id}");
        let response = self.as_admin(Method::Get, &path, None).await?;
        self.endpoint()
            .decode(&response, "what the account is allowed could not be read")
            .map(|held: Account| held.policy)
    }

    /// Write `policy` on the account `id` until the account reads so, but for what `moves` by
    /// itself. Nothing is answered where it stands, and the server's own answer where it
    /// refuses the change. A change it did not answer, or failed at, may stand all the same,
    /// so it is read back like any other.
    ///
    /// # Errors
    ///
    /// Where the change does not stand after [`TRIES`] writes, or that cannot be read.
    pub async fn stood(
        &self,
        id: &str,
        policy: &Policy,
        moves: &[&str],
    ) -> Result<Option<Response>, Failure> {
        let path = format!("/Users/{id}/Policy");
        let body = Value::Object(policy.clone()).to_string();
        let mut last = self.endpoint().refused(UNSTOOD);
        for tried in 0..TRIES {
            if tried > 0 {
                tokio::time::sleep(BETWEEN).await;
            }
            let written = self.as_admin(Method::Post, &path, Some(body.clone())).await;
            let failed = match written {
                Ok(refusal) if (400..500).contains(&refusal.status) => return Ok(Some(refusal)),
                Ok(response) => self.endpoint().expect_success(&response).err(),
                Err(why) => Some(why),
            };
            match self.policy(id).await {
                Ok(now) if stands(&now, policy, moves) => return Ok(None),
                Ok(_) => last = failed.unwrap_or_else(|| self.endpoint().refused(UNSTOOD)),
                Err(why) => return Err(failed.unwrap_or(why)),
            }
        }
        Err(last)
    }
}

/// Whether `now` holds all of `policy`, but for what `moves` by itself.
fn stands(now: &Policy, policy: &Policy, moves: &[&str]) -> bool {
    policy
        .iter()
        .filter(|(key, _)| !moves.contains(&key.as_str()))
        .all(|(key, value)| alike(now.get(key).unwrap_or(&Value::Null), value))
}

/// Whether two values are one to the server, which writes an id with dashes or without.
fn alike(one: &Value, other: &Value) -> bool {
    match (one, other) {
        (Value::Array(one), Value::Array(other)) => {
            one.len() == other.len() && one.iter().zip(other).all(|(one, other)| alike(one, other))
        }
        (Value::String(one), Value::String(other)) => one
            .replace('-', "")
            .eq_ignore_ascii_case(&other.replace('-', "")),
        _ => one == other,
    }
}

#[cfg(test)]
mod tests;
