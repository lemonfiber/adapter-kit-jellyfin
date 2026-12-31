//! Whether an account opens without a password, told by signing in to it once without one.
//!
//! The try counts against the account where it is refused, so it is made to leave no trace in
//! that count: a count above none is lowered by one first, which the refusal makes right again
//! by itself, and any other is put back afterwards. What has to be put back is noted beneath
//! the adapter's configuration directory before anything is changed ([`Notes`]).

use lemonfiber_ports::http::{Method, Response};
use lemonfiber_ports::service::{Failure, Opening, Untried};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::client::{Dialect, Server, SIGN_IN};

mod notes;

pub use notes::{Noted, Notes, TRIED_FILE};

/// The device every try signs in as, so a server that lists devices lists one.
pub const TRYING_DEVICE: &str = "lemonfiber-try";

/// Where a session ends itself.
const SIGN_OUT: &str = "/Sessions/Logout";

/// The wrong passwords counted against an account, in its policy.
const WRONG_SO_FAR: &str = "InvalidLoginAttemptCount";

/// How many of them lock it, in its policy.
const WRONG_BEFORE_LOCKOUT: &str = "LoginAttemptsBeforeLockout";

/// The limit that is none.
pub const NO_LIMIT: i64 = -1;

/// Whether the account is switched off, in its policy.
const DISABLED: &str = "IsDisabled";

/// What answers the account's sign-in, in its policy.
const PROVIDER: &str = "AuthenticationProviderId";

/// How often a session a try opened is signed out before it is said to be left open.
const LEAVINGS: usize = 3;

/// The answer of a server that holds no such account.
const ABSENT: u16 = 404;

/// The answer of a server that does not take the password.
const NOT_TAKEN: u16 = 401;

/// How one server of the family says that an account is not to be tried.
pub trait Locking: Dialect {
    /// The provider that checks a password against the server's own accounts.
    const OWN_PROVIDER: &str;

    /// The provider that refuses every password, where the server has one.
    const CLOSED_PROVIDER: Option<&str>;

    /// Whether `policy` says that the account is locked after wrong passwords.
    fn locked(policy: &Map<String, Value>) -> bool;

    /// How many wrong passwords lock the account `policy` is of, [`NO_LIMIT`] where none do:
    /// nothing where the server does not say so in a number it is known to use.
    fn limit(policy: &Map<String, Value>) -> Option<i64>;
}

/// The limit `policy` names, for a server that keeps one with each account.
#[must_use]
pub fn limit_named(policy: &Map<String, Value>) -> Option<i64> {
    let limit = policy.get(WRONG_BEFORE_LOCKOUT).and_then(Value::as_i64);
    limit.filter(|limit| *limit == NO_LIMIT || *limit > 0)
}

/// Whether `policy` says that the account is switched off with as many wrong passwords counted
/// as lock it, which is how a server says that it locked it which has no other word for it.
#[must_use]
pub fn off_at_its_limit(policy: &Map<String, Value>) -> bool {
    let count = policy.get(WRONG_SO_FAR).and_then(Value::as_i64);
    let limit = limit_named(policy).filter(|limit| *limit != NO_LIMIT);
    let is_at_limit = count
        .zip(limit)
        .is_some_and(|(count, limit)| count >= limit);
    is_off(policy) && is_at_limit
}

/// Whether `policy` says that the account is switched off.
fn is_off(policy: &Map<String, Value>) -> bool {
    policy.get(DISABLED) == Some(&Value::Bool(true))
}

/// One account, as far as a try goes.
#[derive(Deserialize)]
struct Account {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Policy")]
    policy: Map<String, Value>,
}

impl Account {
    /// The wrong passwords counted against it, where that reads as a number of them.
    fn count(&self) -> Option<i64> {
        let wrong = self.policy.get(WRONG_SO_FAR).and_then(Value::as_i64);
        wrong.filter(|wrong| *wrong >= 0)
    }
}

/// What signing in without a password came to.
enum Answered {
    /// A session, by its token.
    Opened(String),
    /// The password was not taken.
    Refused,
    /// Neither.
    Unclear(String),
}

/// Why an account is left untried that nothing else says.
fn unclear(why: impl Into<String>) -> Untried {
    Untried::Unclear { why: why.into() }
}

/// Why an account the server does not hold is left untried.
fn absent() -> Untried {
    unclear("it is not there")
}

/// Why an account with `policy` is not to be tried, with the wrong passwords counted against
/// it where it is.
fn countable<D: Locking>(account: &Account) -> Result<i64, Untried> {
    let policy = &account.policy;
    if D::locked(policy) {
        return Err(Untried::Locked);
    }
    if is_off(policy) {
        return Err(Untried::Off);
    }
    let provider = policy.get(PROVIDER).and_then(Value::as_str);
    match provider.filter(|by| !by.is_empty() && !by.eq_ignore_ascii_case(D::OWN_PROVIDER)) {
        Some(by) if D::CLOSED_PROVIDER.is_some_and(|shut| by.eq_ignore_ascii_case(shut)) => {
            return Err(Untried::Closed)
        }
        Some(by) => return Err(Untried::Outside { by: by.to_owned() }),
        None => {}
    }
    let why = match (account.count(), D::limit(policy)) {
        (Some(_), Some(1)) => "one wrong password locks it",
        (Some(wrong), Some(_)) => return Ok(wrong),
        _ => "its count of wrong passwords or the limit to it does not read",
    };
    Err(unclear(why))
}

/// Note in `notes` that the account `id` had `count` wrong passwords counted.
fn noted(notes: &Notes, id: &str, count: i64) -> Result<Noted, Untried> {
    let stood = Noted {
        id: id.to_owned(),
        count,
    };
    match notes.write(&stood) {
        Ok(()) => Ok(stood),
        Err(why) => Err(unclear(format!(
            "its count of wrong passwords could not be noted: {why}"
        ))),
    }
}

impl<D: Locking> Server<D> {
    /// Whether the account `id` opens without a password, told by signing in to it once, with
    /// `notes` keeping what has to be put back.
    ///
    /// # Errors
    ///
    /// Where the administrator is refused or nothing answers.
    pub async fn opens_without_password(
        &self,
        id: &str,
        notes: &Notes,
    ) -> Result<Opening, Failure> {
        let _alone = notes.alone().await;
        if let Err(why) = self.settled_alone(notes).await {
            let because = unclear(format!(
                "an account tried before still has to get its count of wrong passwords back: {why}"
            ));
            return Ok(Opening::Untried { because });
        }
        let (name, stood) = match self.readied(id, notes).await? {
            Ok(ready) => ready,
            Err(because) => return Ok(Opening::Untried { because }),
        };
        let answered = self.tried(&name).await?;
        let left = match &answered {
            Answered::Opened(token) => self.left(token).await,
            _ => Ok(()),
        };
        self.counted_back(&stood, &answered).await?;
        let _ = notes.forget(id);
        left.map(|()| match answered {
            Answered::Opened(_) => Opening::Opens,
            Answered::Refused => Opening::Asks,
            Answered::Unclear(why) => Opening::Untried {
                because: unclear(why),
            },
        })
    }

    /// The name to sign in to the account `id` with and what `notes` now holds of it, one
    /// wrong password fewer counted where any was: or why it is not to be tried, with nothing
    /// changed. It is read again just before the change, which is made of that reading alone.
    async fn readied(
        &self,
        id: &str,
        notes: &Notes,
    ) -> Result<Result<(String, Noted), Untried>, Failure> {
        let (account, count) = match self.countable(id).await? {
            Ok(read) => read,
            Err(because) => return Ok(Err(because)),
        };
        let mut stood = match noted(notes, id, count) {
            Ok(stood) => stood,
            Err(because) => return Ok(Err(because)),
        };
        if count > 0 {
            let read = self.countable(id).await?.and_then(|(again, now)| {
                stood = noted(notes, id, now)?;
                Ok((again, now))
            });
            match read {
                Ok((again, now)) if now > 0 => self.counted(id, again, now - 1).await?,
                Ok(_) => {}
                Err(because) => {
                    let _ = notes.forget(id);
                    return Ok(Err(because));
                }
            }
        }
        Ok(Ok((account.name, stood)))
    }

    /// The account `id` with the wrong passwords counted against it, or why it is not to be
    /// tried.
    async fn countable(&self, id: &str) -> Result<Result<(Account, i64), Untried>, Failure> {
        let Some(account) = self.account(id).await? else {
            return Ok(Err(absent()));
        };
        Ok(countable::<D>(&account).map(|count| (account, count)))
    }

    /// Put back the count a try that was cut off left changed, as `notes` says: not on an
    /// account that is gone or was locked since, whose count says why.
    ///
    /// # Errors
    ///
    /// Why it could not be, with the note kept.
    pub async fn settled(&self, notes: &Notes) -> Result<(), String> {
        let _alone = notes.alone().await;
        self.settled_alone(notes).await
    }

    /// [`Self::settled`], asked again every `every` until it is.
    pub async fn settling(&self, notes: &Notes, every: std::time::Duration) {
        while self.settled(notes).await.is_err() {
            tokio::time::sleep(every).await;
        }
    }

    /// [`Self::settled`], while nothing else is tried.
    async fn settled_alone(&self, notes: &Notes) -> Result<(), String> {
        let Some(stood) = notes.read().map_err(|why| why.to_string())? else {
            return Ok(());
        };
        self.put_back(&stood).await.map_err(|why| why.to_string())?;
        notes.forget(&stood.id).map_err(|why| why.to_string())
    }

    /// Put the count of the account `stood` names at what it was, where it is there and not
    /// locked.
    async fn put_back(&self, stood: &Noted) -> Result<(), Failure> {
        let account = self.account(&stood.id).await?;
        if account.is_some_and(|one| !D::locked(&one.policy)) {
            self.recounted(&stood.id, |_| Some(stood.count)).await?;
        }
        Ok(())
    }

    /// Make the count of the account `noted` names what it was before the try `answered`.
    async fn counted_back(&self, stood: &Noted, answered: &Answered) -> Result<(), Failure> {
        let was = stood.count;
        let right = |now: i64| match answered {
            Answered::Refused if was > 0 => None,
            Answered::Opened(_) => Some(now + forgotten(was, D::LIMITS.forgets_once_taken)),
            Answered::Unclear(_) if was > 0 => Some(was).filter(|was| now < *was),
            Answered::Refused | Answered::Unclear(_) => Some(now - 1),
        };
        let account = self.account(&stood.id).await?;
        let is_shut = account.is_some_and(|one| D::locked(&one.policy) || is_off(&one.policy));
        if is_shut && was == 0 {
            return Ok(());
        }
        self.recounted(&stood.id, right).await
    }

    /// The account `id`, or nothing where the server holds none.
    async fn account(&self, id: &str) -> Result<Option<Account>, Failure> {
        let response = self
            .as_admin(Method::Get, &format!("/Users/{id}"), None)
            .await?;
        if response.status == ABSENT {
            return Ok(None);
        }
        self.endpoint()
            .decode(&response, "the account could not be read")
            .map(Some)
    }

    /// Change the count of the account `id` to what `right` makes of it, read again just
    /// before, and nothing else of its policy. Nothing is written where `right` says nothing,
    /// the count is that already, or the account is gone.
    async fn recounted(
        &self,
        id: &str,
        right: impl Fn(i64) -> Option<i64> + Send,
    ) -> Result<(), Failure> {
        let Some(account) = self.account(id).await? else {
            return Ok(());
        };
        let now = account.count().unwrap_or_default();
        let Some(wrong) = right(now).filter(|wrong| *wrong >= 0 && *wrong != now) else {
            return Ok(());
        };
        self.counted(id, account, wrong).await
    }

    /// Have `wrong` wrong passwords counted against the account `id`, and leave the rest of
    /// its policy as `account` holds it.
    async fn counted(&self, id: &str, mut account: Account, wrong: i64) -> Result<(), Failure> {
        account.policy.insert(WRONG_SO_FAR.to_owned(), wrong.into());
        let body = Value::Object(account.policy).to_string();
        let path = format!("/Users/{id}/Policy");
        let response = self.as_admin(Method::Post, &path, Some(body)).await?;
        self.endpoint().expect_success(&response)
    }

    /// Sign in once as `name` without a password.
    async fn tried(&self, name: &str) -> Result<Answered, Failure> {
        let body = serde_json::json!({ "Username": name, "Pw": "" }).to_string();
        let mut request = self.request(Method::Post, SIGN_IN, Some(body));
        request.headers.push((
            D::SIGNING_IN_HEADER.to_owned(),
            D::signing_in(TRYING_DEVICE),
        ));
        let response = self.endpoint().send(&request).await?;
        Ok(answered(&response))
    }

    /// End the session of `token`, asked again a few times where that fails.
    async fn left(&self, token: &str) -> Result<(), Failure> {
        let leaving = Self::carried(&self.request(Method::Post, SIGN_OUT, None), token);
        let mut left = Ok(());
        for _ in 0..LEAVINGS {
            left = match self.endpoint().send(&leaving).await {
                Ok(response) => self.endpoint().expect_success(&response),
                Err(why) => Err(why),
            };
            if left.is_ok() {
                break;
            }
        }
        left
    }
}

/// What `response` says of a sign-in without a password.
fn answered(response: &Response) -> Answered {
    #[derive(Deserialize)]
    struct Session {
        #[serde(rename = "AccessToken", default)]
        token: String,
    }
    if response.status == NOT_TAKEN {
        return Answered::Refused;
    }
    if !response.is_success() {
        return Answered::Unclear(format!("its sign-in answered {}", response.status));
    }
    match serde_json::from_str::<Session>(&response.body) {
        Ok(session) if !session.token.is_empty() => Answered::Opened(session.token),
        _ => Answered::Unclear("its sign-in opened no session that reads".to_owned()),
    }
}

/// How many of the `was` wrong passwords counted a server forgot on the sign-in that opened:
/// all of them where it `forgets_all`, the last one otherwise.
const fn forgotten(was: i64, forgets_all: bool) -> i64 {
    if forgets_all {
        was
    } else if was > 0 {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests;
