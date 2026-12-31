//! The password of an account that administers the server, replaced so that the right is
//! never lost and never comes back with the password before.
//!
//! The server switches an account off only without the right, so the right is taken first and
//! given back last. What the account was is noted beneath the adapter's configuration
//! directory before anything of it changes. Cut off before it is off, it is put back as it
//! was. From then on it only goes forward: it stays off until it holds the new password, that
//! opens it, and no session of before is left. The note holds no password.

use std::path::Path;
use std::sync::PoisonError;
use std::time::Duration;

use lemonfiber_ports::http::Method;
use lemonfiber_ports::narration::Narrator;
use lemonfiber_ports::service::Failure;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::beneath::Beneath;
use crate::client::{Dialect, Server};
use crate::credential::Credential;
use crate::opening::Locking;
use crate::standing::Policy;

/// The file a reset of an administrator is noted in, in the adapter's configuration directory.
pub const NOTE_FILE: &str = "resetting.json";

/// The device a new password is proved from.
const PROVING_DEVICE: &str = "lemonfiber-reset";

/// How often a step is tried once the account is off.
const TRIES: usize = 5;

/// How long is waited before a step is tried again.
const BETWEEN: Duration = Duration::from_secs(1);

/// How often a note is looked for that no reset is putting right.
const EVERY: Duration = Duration::from_secs(10);

const ADMINISTRATOR: &str = "IsAdministrator";

const DISABLED: &str = "IsDisabled";

const PROVIDER: &str = "AuthenticationProviderId";

const WRONG_SO_FAR: &str = "InvalidLoginAttemptCount";

/// The answer of a server that holds no such account.
const ABSENT: u16 = 404;

/// What of an account moves by itself.
const MOVING: [&str; 1] = [WRONG_SO_FAR];

/// What is noted of the administrator whose password is replaced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Noted {
    /// The id of the server the account is at.
    server: String,
    /// The account.
    id: String,
    /// What it was allowed before.
    before: Policy,
    /// Whether it was switched off, from when on it is not put back.
    off: bool,
}

/// The administrators one adapter resets, one at a time.
pub struct Rights {
    kept: Beneath<Noted>,
    turn: Mutex<()>,
    /// What the adapter's log is still to say.
    waiting: std::sync::Mutex<Vec<String>>,
}

impl Rights {
    /// The administrators reset by the adapter whose configuration directory is
    /// `configuration`.
    #[must_use]
    pub fn in_directory(configuration: &Path) -> Self {
        Self {
            kept: Beneath::new(configuration, NOTE_FILE),
            turn: Mutex::new(()),
            waiting: std::sync::Mutex::default(),
        }
    }

    /// Whether a reset of the account `id` that was cut off owes it the right.
    #[must_use]
    pub fn owes(&self, id: &str) -> bool {
        self.kept
            .read()
            .is_ok_and(|noted| noted.is_some_and(|noted| noted.id == id))
    }

    /// Have the account `id`, called `name`, open with `password` alone and administer
    /// `server`, or leave it as it was, or switched off.
    ///
    /// # Errors
    ///
    /// Where a step fails, saying what the account is now.
    pub async fn reset<D: Locking>(
        &self,
        server: &Server<D>,
        id: &str,
        name: &str,
        password: &str,
    ) -> Result<(), Failure> {
        let _turn = self.turn.lock().await;
        let at = server.id().await?;
        let earlier = self.read(server)?.filter(|noted| noted.server == at);
        if earlier.as_ref().is_some_and(|noted| noted.id != id) {
            return Err(server.endpoint().refused(
                "the reset of another administrator was cut off and is not finished, so run that \
                 again first, and nothing was changed",
            ));
        }
        let mut noted = match earlier {
            Some(noted) => noted,
            None => Noted {
                server: at,
                id: id.to_owned(),
                before: server.policy(id).await?,
                off: false,
            },
        };
        self.noted(server, &noted)?;
        if !noted.off {
            if let Err(why) = server.shut(id).await {
                return Err(self.back(server, &noted, &why).await);
            }
            noted.off = true;
            if let Err(why) = self.noted(server, &noted) {
                return Err(self.back(server, &noted, &why).await);
            }
        }
        self.forward(server, &noted, name, password).await?;
        self.let_go(server)
    }

    /// Put what was reset back as it was, and what to say of `why` it was not.
    async fn back<D: Dialect>(&self, server: &Server<D>, noted: &Noted, why: &Failure) -> Failure {
        self.fails("switching the account off", why);
        let what = if self.put_back(server, noted).await.is_ok() {
            "the reset failed, and nothing was changed"
        } else {
            "the reset failed, and whether the account is as it was could not be seen. It is put \
             back as soon as the media server lets it"
        };
        server.endpoint().refused_after(what, why)
    }

    async fn put_back<D: Dialect>(&self, server: &Server<D>, noted: &Noted) -> Result<(), Failure> {
        if let Some(refusal) = server.stood(&noted.id, &noted.before, &MOVING).await? {
            return server.endpoint().expect_success(&refusal);
        }
        self.let_go(server)
    }

    /// Finish the reset of an account that is off, trying each step a few times, and leave it
    /// off where one fails.
    async fn forward<D: Locking>(
        &self,
        server: &Server<D>,
        noted: &Noted,
        name: &str,
        password: &str,
    ) -> Result<(), Failure> {
        let id = noted.id.as_str();
        let mut done = Ok(());
        for step in Step::ALL {
            for tried in 0..TRIES {
                if tried > 0 {
                    tokio::time::sleep(BETWEEN).await;
                }
                done = match step {
                    Step::Close => server.shut(id).await,
                    Step::Word => server.worded(id, password).await,
                    Step::Open => server.set(id, &[(DISABLED, false.into())]).await,
                    Step::Prove => server.proves(id, name, password).await,
                    Step::Promote => server.set(id, &[(ADMINISTRATOR, true.into())]).await,
                };
                if done.is_ok() {
                    break;
                }
            }
            if let Err(why) = &done {
                self.fails(step.says(), why);
                let off = server.shut(id).await;
                let how = if off.is_ok() {
                    "the reset stopped. The account is switched off and does not administer the \
                     media server. Running the reset again finishes it. It stopped at"
                } else {
                    "the reset stopped. The account may be switched on without administering the \
                     media server, and is switched off as soon as the media server lets it. \
                     Running the reset again finishes it. It stopped at"
                };
                let stopped = server.endpoint().refused_after(step.says(), why);
                return Err(server.endpoint().refused_after(how, &stopped));
            }
        }
        done
    }

    /// Put a reset that was cut off right as soon as the server lets it, for as long as this
    /// runs, saying through `narrator` which step failed and what waits for whoever runs it
    /// again.
    pub async fn put_right<D: Locking>(&self, server: &Server<D>, narrator: &dyn Narrator) {
        let mut said = String::new();
        loop {
            let now = {
                let _turn = self.turn.lock().await;
                self.settled(server).await
            };
            let waiting: Vec<String> =
                std::mem::take(&mut *self.waiting.lock().unwrap_or_else(PoisonError::into_inner));
            for one in waiting {
                narrator.say(&one).await;
            }
            if !now.is_empty() && now != said {
                narrator.say(&now).await;
            }
            said = now;
            tokio::time::sleep(EVERY).await;
        }
    }

    /// Put back what was cut off before the account was off, and keep it off after that,
    /// answering what is to be said of it.
    async fn settled<D: Locking>(&self, server: &Server<D>) -> String {
        match self.settling(server).await {
            Ok(None) => String::new(),
            Ok(Some(id)) => format!(
                "the reset of the administrator {id} was cut off after it was switched off, so it \
                 stays off. Running the reset again finishes it and gives the right back"
            ),
            Err(why) => {
                format!(
                    "the reset of an administrator that was cut off is not put right yet: {why}"
                )
            }
        }
    }

    async fn settling<D: Locking>(&self, server: &Server<D>) -> Result<Option<String>, Failure> {
        let Some(noted) = self.read(server)? else {
            return Ok(None);
        };
        if noted.server != server.id().await? {
            self.let_go(server)?;
            return Ok(None);
        }
        let path = format!("/Users/{}", noted.id);
        if server.as_admin(Method::Get, &path, None).await?.status == ABSENT {
            self.let_go(server)?;
            return Ok(None);
        }
        if !noted.off {
            self.put_back(server, &noted).await?;
            return Ok(None);
        }
        let is = |policy: &Policy, key: &str| policy.get(key) == Some(&true.into());
        let now = server.policy(&noted.id).await?;
        if is(&now, ADMINISTRATOR) {
            self.let_go(server)?;
            return Ok(None);
        }
        if !is(&now, DISABLED) {
            server.shut(&noted.id).await?;
        }
        Ok(Some(noted.id))
    }

    fn fails(&self, step: &str, why: &Failure) {
        self.says(format!(
            "the reset of an administrator failed at {step}: {why}"
        ));
    }

    /// Have the adapter's log say `what`.
    fn says(&self, what: String) {
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        waiting.push(what);
    }

    /// What is noted. A note that cannot be read is set aside and counts as none.
    fn read<D: Dialect>(&self, server: &Server<D>) -> Result<Option<Noted>, Failure> {
        if let Ok(noted) = self.kept.read() {
            return Ok(noted);
        }
        let aside = self.kept.set_aside().map_err(|why| unkept(server, &why))?;
        self.says(format!(
            "what was noted of the reset of an administrator could not be read, so it was set \
             aside as {}. An account whose reset was cut off may be switched off without the \
             right it had",
            aside.display()
        ));
        Ok(None)
    }

    fn noted<D: Dialect>(&self, server: &Server<D>, noted: &Noted) -> Result<(), Failure> {
        self.kept.write(noted).map_err(|why| unkept(server, &why))
    }

    fn let_go<D: Dialect>(&self, server: &Server<D>) -> Result<(), Failure> {
        self.kept.let_go().map_err(|why| unkept(server, &why))
    }
}

/// What finishes a reset once the account is off, in order.
#[derive(Clone, Copy)]
enum Step {
    Close,
    Word,
    Open,
    Prove,
    Promote,
}

impl Step {
    const ALL: [Self; 5] = [
        Self::Close,
        Self::Word,
        Self::Open,
        Self::Prove,
        Self::Promote,
    ];

    const fn says(self) -> &'static str {
        match self {
            Self::Close => "seeing that the account is off",
            Self::Word => "setting the new password",
            Self::Open => "switching the account on",
            Self::Prove => "signing in with the new password",
            Self::Promote => "giving the right back",
        }
    }
}

impl<D: Dialect> Server<D> {
    /// Write each of `changes` on what the account `id` is allowed, until it stands.
    async fn set(&self, id: &str, changes: &[(&str, serde_json::Value)]) -> Result<(), Failure> {
        let mut policy = self.policy(id).await?;
        for (key, value) in changes {
            policy.insert((*key).to_owned(), value.clone());
        }
        policy.insert(WRONG_SO_FAR.to_owned(), 0.into());
        self.stood(id, &policy, &MOVING)
            .await?
            .map_or(Ok(()), |refusal| self.endpoint().expect_success(&refusal))
    }

    async fn worded(&self, id: &str, password: &str) -> Result<(), Failure> {
        let body = serde_json::json!({ "NewPw": password }).to_string();
        let path = format!("/Users/{id}/Password");
        let response = self.as_admin(Method::Post, &path, Some(body)).await?;
        self.endpoint().expect_success(&response)
    }

    /// Find that `password` opens the account `id`, called `name`, by a sign-in that is ended
    /// again.
    async fn proves(&self, id: &str, name: &str, password: &str) -> Result<(), Failure> {
        let proving = Credential {
            username: name.to_owned(),
            password: password.to_owned(),
        };
        let session = match self.signed_in(&proving, PROVING_DEVICE).await {
            Err(Failure::Closed { .. }) => return Err(self.endpoint().unauthorised()),
            signed => signed?,
        };
        if session.user != id {
            return Err(self
                .endpoint()
                .refused_itself("it signed in to another account"));
        }
        let leaving = self.request(Method::Post, "/Sessions/Logout", None);
        let left = self
            .endpoint()
            .send(&Self::carried(&leaving, &session.token))
            .await?;
        self.endpoint().expect_success(&left)
    }
}

impl<D: Locking> Server<D> {
    /// Take the right from the account `id`, and switch it off under the server's own
    /// passwords.
    async fn shut(&self, id: &str) -> Result<(), Failure> {
        if self.policy(id).await?.get(ADMINISTRATOR) == Some(&true.into()) {
            self.set(id, &[(ADMINISTRATOR, false.into())]).await?;
        }
        let off = [(DISABLED, true.into()), (PROVIDER, D::OWN_PROVIDER.into())];
        self.set(id, &off).await
    }
}

fn unkept<D: Dialect>(server: &Server<D>, why: &std::io::Error) -> Failure {
    server
        .endpoint()
        .refused_by_the_machine("what is reset could not be noted beside the adapter", why)
}

#[cfg(test)]
mod tests;
