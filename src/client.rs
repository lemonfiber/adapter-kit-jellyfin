//! The client of one server of the Jellyfin family, which lemonfiber holds an
//! administrator's account on rather than a key, each server told apart by its
//! [`Dialect`].

use std::collections::HashMap;
use std::marker::PhantomData;
use std::sync::{Arc, Mutex, PoisonError};

use lemonfiber_adapter_kit::endpoint::Endpoint;
use lemonfiber_adapter_kit::guarding::own;
use lemonfiber_adapter_kit::signing::{Held, Judged, Limits, Signing};
use lemonfiber_ports::http::{Fetched, Http, Method, Request, Response, JSON};
use lemonfiber_ports::media::Kind;
use lemonfiber_ports::service::{Closed, ClosedBy, Failure};
use serde::Deserialize;

use crate::credential::{Credential, Holding};
use crate::sessions::Sessions;

/// Where a server signs an account in by its name and password.
pub const SIGN_IN: &str = "/Users/AuthenticateByName";

/// Where a server says which server it is to anybody.
pub const PUBLIC_INFO: &str = "/System/Info/Public";

/// The device the adapter signs its administrator in as.
pub const ADAPTER_DEVICE: &str = "lemonfiber";

/// The device an adapter sets its administrator up and changes its password as, so that
/// signing in for it ends no session [`ADAPTER_DEVICE`] holds, and the other way around.
pub const SETUP_DEVICE: &str = "lemonfiber-setup";

/// The answers that refuse the session a request carried.
const REFUSED: [u16; 2] = [401, 403];

/// The answer to a wrong password.
const WRONG: u16 = 401;

/// The answer for an account that is locked or switched off, whatever the password.
pub const SHUT: u16 = 403;

/// What one server of the family says in words of its own.
pub trait Dialect: Send + Sync + 'static {
    /// What every failure is blamed on.
    const SERVICE: &str;

    /// The server as its project names it, in what a refusal says.
    const NAME: &str;

    /// When the server locks an account after wrong passwords, and for how long.
    const LIMITS: Limits;

    /// The header a sign-in names its client and device in.
    const SIGNING_IN_HEADER: &str;

    /// The header a session's token is carried in.
    const TOKEN_HEADER: &str;

    /// What a sign-in from `device` says in [`Dialect::SIGNING_IN_HEADER`].
    fn signing_in(device: &str) -> String;

    /// What a request carrying `token` says in [`Dialect::TOKEN_HEADER`].
    fn carrying(token: &str) -> String;

    /// Whether `id`, the account a sign-in opened a session for, is one the server
    /// could hold.
    fn an_account(id: &str) -> bool;

    /// Whether `body`, the server's public information, says the server itself answers.
    fn answering(body: &str) -> bool;

    /// What closed an account, by `said`, the server's answer to a sign-in to it.
    fn closed_by(said: &str) -> ClosedBy;

    /// What opens an account closed `by` that, as an instruction to an operator.
    fn opens(by: ClosedBy) -> &'static str;
}

/// A session a sign-in opened: its token, and the account it is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The token every request of the session carries.
    pub token: String,
    /// The account it was opened for.
    pub user: String,
}

/// A client for one server, signing in as the administrator whose credential it holds.
pub struct Server<D> {
    endpoint: Endpoint,
    http: Arc<dyn Http>,
    held: Arc<dyn Holding>,
    sessions: Sessions,
    signing: Signing,
    /// What closed each account the server was shut to at its last sign-in, by its name.
    closed: Mutex<HashMap<String, ClosedBy>>,
    dialect: PhantomData<D>,
}

impl<D: Dialect> Server<D> {
    /// The server reached at `base` over `http`, signed in to with what `held` supplies.
    #[must_use]
    pub fn new(http: Arc<dyn Http>, base: impl Into<String>, held: Arc<dyn Holding>) -> Self {
        Self {
            endpoint: Endpoint::new(Arc::clone(&http), base, D::SERVICE),
            http,
            held,
            sessions: Sessions::default(),
            signing: Signing::new(D::LIMITS),
            closed: Mutex::default(),
            dialect: PhantomData,
        }
    }

    /// The endpoint every request is sent through.
    #[must_use]
    pub const fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Whether the server itself answers its public information, as its dialect reads it.
    pub async fn answers(&self) -> bool {
        let asked = self.request(Method::Get, PUBLIC_INFO, None);
        let answered = self.endpoint.send(&asked).await;
        if answered.is_err() {
            self.signing.away();
        }
        answered.is_ok_and(|response| response.is_success() && D::answering(&response.body))
    }

    /// A request to `path`, its body declared as JSON where there is one.
    #[must_use]
    pub fn request(&self, method: Method, path: &str, body: Option<String>) -> Request {
        Request {
            method,
            url: self.endpoint.url(path),
            headers: body
                .as_ref()
                .map(|_| ("Content-Type".to_owned(), JSON.to_owned()))
                .into_iter()
                .collect(),
            body,
            pinned: None,
            deadline: None,
        }
    }

    /// `request`, carrying the session `token`.
    #[must_use]
    pub fn carried(request: &Request, token: &str) -> Request {
        let mut carried = request.clone();
        carried
            .headers
            .push((D::TOKEN_HEADER.to_owned(), D::carrying(token)));
        carried
    }

    /// Send `request` and read its body as bytes, holding no more than `most`.
    ///
    /// # Errors
    ///
    /// [`Failure::Unavailable`] where nothing answered.
    pub async fn fetch(&self, request: &Request, most: usize) -> Result<Fetched, Failure> {
        self.http
            .fetch(request, most)
            .await
            .map_err(|_| Failure::Unavailable {
                service: D::SERVICE.to_owned(),
            })
    }

    /// The administrator's credential held now.
    ///
    /// # Errors
    ///
    /// A refusal saying why none is held.
    pub fn credential(&self) -> Result<Credential, Failure> {
        self.held.credential().map_err(|why| {
            self.endpoint.refused_in_parts(&[
                "this adapter holds no credential for ",
                D::NAME,
                ": ",
                why,
            ])
        })
    }

    /// `path` asked as the administrator, signing in again where the session held is
    /// refused.
    ///
    /// # Errors
    ///
    /// Where no credential is held, the sign-in is refused, or nothing answers.
    pub async fn as_admin(
        &self,
        method: Method,
        path: &str,
        body: Option<String>,
    ) -> Result<Response, Failure> {
        self.as_admin_naming(method, |_| path.to_owned(), body)
            .await
    }

    /// The path `path` names for the administrator's own account asked as that
    /// administrator, signing in again where the session held is refused.
    ///
    /// # Errors
    ///
    /// Where no credential is held, the sign-in is refused, or nothing answers.
    pub async fn as_admin_naming(
        &self,
        method: Method,
        path: impl Fn(&str) -> String + Send + Sync,
        body: Option<String>,
    ) -> Result<Response, Failure> {
        let credential = self.credential()?;
        let session = self.session(&credential, None).await?;
        let response = self.asked_as(&session, method, &path, body.clone()).await?;
        if !REFUSED.contains(&response.status) {
            return Ok(response);
        }
        let session = self.session(&credential, Some(&session.token)).await?;
        self.asked_as(&session, method, &path, body).await
    }

    /// The session held for `credential`, or the one a sign-in opens where none is held but
    /// the one `refused` names. Only one caller signs in at a time, since a server that takes
    /// a second sign-in from one device ends the session of the first.
    async fn session(
        &self,
        credential: &Credential,
        refused: Option<&str>,
    ) -> Result<Opened, Failure> {
        let _signing_in = self.sessions.signing_in().await;
        if let Some(held) = self.sessions.held(credential) {
            if refused != Some(held.token.as_str()) {
                return Ok(held);
            }
        }
        let session = self.signed_in(credential, ADAPTER_DEVICE).await?;
        self.sessions.keep(credential, &session);
        Ok(session)
    }

    /// The path `path` names for the account of `session`, asked as that account.
    async fn asked_as(
        &self,
        session: &Opened,
        method: Method,
        path: &(impl Fn(&str) -> String + Send + Sync),
        body: Option<String>,
    ) -> Result<Response, Failure> {
        let request = self.request(method, &path(&session.user), body);
        self.endpoint
            .send(&Self::carried(&request, &session.token))
            .await
    }

    /// The session signing in with `credential` from `device` opens. A credential the server
    /// refused before is not presented to it again by itself, so that it does not lock the
    /// account.
    ///
    /// # Errors
    ///
    /// Where the sign-in is refused, opens no session, names no account the server could
    /// hold, or nothing answers; [`Failure::Closed`] where the account is locked or switched
    /// off, also while it is not asked again for that; and where another server answers than
    /// the one the credential is for, which is sent nothing.
    pub async fn signed_in(
        &self,
        credential: &Credential,
        device: &str,
    ) -> Result<Opened, Failure> {
        self.is_the_one_held_for().await?;
        let body =
            serde_json::json!({ "Username": credential.username, "Pw": credential.password })
                .to_string();
        let mut request = self.request(Method::Post, SIGN_IN, Some(body));
        request
            .headers
            .push((D::SIGNING_IN_HEADER.to_owned(), D::signing_in(device)));
        let response = self
            .signing
            .presenting(
                &credential.presented(),
                self.endpoint.send(&request),
                judged,
            )
            .await
            .map_err(|held| self.still_held(credential, held))??;
        if response.status == SHUT {
            let by = D::closed_by(&response.body);
            self.shut_to().insert(credential.username.clone(), by);
            return Err(Self::closed(by));
        }
        let session: Session = self
            .endpoint
            .decode(&response, "the sign-in was not accepted")?;
        if session.access_token.is_empty() {
            return Err(self
                .endpoint
                .refused_itself("the sign-in opened no session"));
        }
        if !D::an_account(&session.user.id) {
            return Err(self.endpoint.refused_in_parts(&[
                "the sign-in named no account ",
                D::NAME,
                " could hold",
            ]));
        }
        Ok(Opened {
            token: session.access_token,
            user: session.user.id,
        })
    }

    fn shut_to(&self) -> std::sync::MutexGuard<'_, HashMap<String, ClosedBy>> {
        self.closed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Why `credential` was not presented: what closed its account, where that is why.
    fn still_held(&self, credential: &Credential, held: Held) -> Failure {
        let by = self.shut_to().get(&credential.username).copied();
        match (held, by) {
            (Held::Shut, Some(by)) => Self::closed(by),
            (held, _) => self.endpoint.held(held),
        }
    }

    /// An account closed by what `said`, the server's answer to a sign-in to it, tells.
    #[must_use]
    pub fn shut(said: &str) -> Failure {
        Self::closed(D::closed_by(said))
    }

    /// An account closed `by` that.
    fn closed(by: ClosedBy) -> Failure {
        Failure::Closed {
            service: D::SERVICE.to_owned(),
            closed: Closed {
                by,
                until: None,
                opens: own(D::opens(by)),
            },
        }
    }

    /// Note that the server was given `credential`, so that one it refused before is presented
    /// again.
    pub fn given(&self, credential: &Credential) {
        self.signing.given(&credential.presented());
    }

    /// Have `credential` presented once more though the server refused it or was shut to it,
    /// below the number it locks an account at: where whether it opens is what is to be found.
    pub fn ask_again(&self, credential: &Credential) {
        self.signing.asked_for(&credential.presented());
    }

    /// The id of the server the credential is for, where lemonfiber does not run that server.
    ///
    /// # Errors
    ///
    /// A refusal saying why it could not be read.
    pub fn held_for(&self) -> Result<Option<String>, Failure> {
        self.held.server().map_err(|why| {
            self.endpoint.refused_in_parts(&[
                "which ",
                D::NAME,
                " to sign in to is not known: ",
                why,
            ])
        })
    }

    /// The id the server answers for itself, which it tells anybody.
    ///
    /// # Errors
    ///
    /// Where nothing answers, or what does names none.
    pub async fn id(&self) -> Result<String, Failure> {
        let response = self
            .endpoint
            .send(&self.request(Method::Get, PUBLIC_INFO, None))
            .await?;
        self.endpoint
            .decode(&response, "the public information could not be read")
            .map(|told: Told| told.id)
    }

    /// Find that the server answering is the one the credential is for, where it is for one
    /// server alone. It is asked for its public information, which carries no credential.
    ///
    /// # Errors
    ///
    /// Where another server or none answers, which nothing may sign in to.
    pub async fn is_the_one_held_for(&self) -> Result<(), Failure> {
        let Some(held) = self.held_for()? else {
            return Ok(());
        };
        if self.id().await? == held {
            Ok(())
        } else {
            Err(self.endpoint.refused_in_parts(&[
                "another ",
                D::NAME,
                " answers here than the one lemonfiber was connected to, so nothing was signed in \
                 to",
            ]))
        }
    }

    /// A value the server could not hold, named by `what`.
    #[must_use]
    pub fn misshapen(&self, what: &'static str) -> Failure {
        self.endpoint
            .refused_in_parts(&["that is not ", what, " ", D::NAME, " could hold"])
    }

    /// What the server does not offer at all, for `detail`.
    #[must_use]
    pub fn unsupported(detail: &'static str) -> Failure {
        Failure::Unsupported {
            service: D::SERVICE.to_owned(),
            detail: own(detail),
            behind: None,
        }
    }
}

/// What a server's answer to a sign-in says of the credential presented.
fn judged(answered: &Result<Response, Failure>) -> Judged {
    match answered {
        Err(_) => Judged::Away,
        Ok(response) if response.is_success() => Judged::Taken,
        Ok(response) if response.status == WRONG => Judged::Refused,
        Ok(response) if response.status == SHUT => Judged::Shut,
        Ok(_) => Judged::Nothing,
    }
}

/// What a server tells anybody of itself.
#[derive(Deserialize)]
struct Told {
    #[serde(rename = "Id", default)]
    id: String,
}

#[derive(Deserialize)]
struct Session {
    #[serde(rename = "AccessToken", default)]
    access_token: String,
    #[serde(rename = "User", default)]
    user: SessionUser,
}

#[derive(Deserialize, Default)]
struct SessionUser {
    #[serde(rename = "Id", default)]
    id: String,
}

/// A moment a server wrote, where it wrote one that reads as an instant: its
/// `0001-01-01` for never, and text that names no instant, read as none.
///
/// # Errors
///
/// Where the value is neither text nor absent.
pub fn moment<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<lemonfiber_ports::Instant>, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?
        .as_deref()
        .and_then(lemonfiber_ports::Instant::from_service_text)
        .filter(|at| at.seconds() > 0))
}

/// The item type a server files a title of `kind` under.
#[must_use]
pub const fn item_type(kind: Kind) -> &'static str {
    match kind {
        Kind::Tv => "Series",
        Kind::Movies => "Movie",
    }
}

#[cfg(test)]
mod tests;
