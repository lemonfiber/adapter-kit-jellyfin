//! Making the account of somebody invited, so that nobody can sign in under their name before
//! it holds its password.
//!
//! The server makes it under a name drawn at random, which is noted beneath the adapter's
//! configuration directory first. It is closed, given its password while it is closed, and
//! only then called by the name of whoever is invited and opened. An account is taken for the
//! one made by the id the server answered or by the name drawn, and never by theirs.
//!
//! A note that cannot be read stops nobody from being invited: it is set aside, and the
//! operator is told of it once.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::PoisonError;
use std::time::Duration;

use async_trait::async_trait;
use lemonfiber_adapter_kit::endpoint::Endpoint;
use lemonfiber_ports::narration::Narrator;
use lemonfiber_ports::service::{Failure, Member};
use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::beneath::Beneath;

/// The file an account being made is noted in, in the adapter's configuration directory.
pub const NOTE_FILE: &str = "inviting.json";

/// How often a note is looked for that no invitation is putting right.
const EVERY: Duration = Duration::from_secs(10);

/// How many bytes the name an account is made under is drawn from.
const DRAWN_FROM: usize = 16;

/// What a server does for an account being made.
#[async_trait]
pub trait Making: Send + Sync {
    /// Where the server is reached, which every failure is blamed on.
    fn endpoint(&self) -> &Endpoint;

    /// The id the server answers for itself.
    async fn server(&self) -> Result<String, Failure>;

    /// Every account the server holds.
    async fn accounts(&self) -> Result<Vec<Member>, Failure>;

    /// Make an account called `drawn`.
    async fn made(&self, drawn: &str) -> Result<Member, Failure>;

    /// Switch the account `id` off, which ends every session it has, and have it be as an
    /// invited one is otherwise.
    async fn closed(&self, id: &str) -> Result<(), Failure>;

    /// Have the account `id` hold `password`.
    async fn worded(&self, id: &str, password: &str) -> Result<(), Failure>;

    /// Call the account `id` by `name`.
    async fn called(&self, id: &str, name: &str) -> Result<(), Failure>;

    /// Switch the account `id` on.
    async fn opened(&self, id: &str) -> Result<(), Failure>;

    /// Have `password` alone open the account `id`, which is switched off until it does, with
    /// every session it had ended and the password proved.
    async fn reset(&self, id: &str, password: &str) -> Result<(), Failure>;

    /// Take the account `id` away.
    async fn taken_away(&self, id: &str) -> Result<(), Failure>;

    /// Switch the account `id` off, and keep it.
    async fn switched_off(&self, id: &str) -> Result<(), Failure>;
}

/// What is noted of the account an adapter makes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Noted {
    /// The id of the server the account is at.
    server: Option<String>,
    /// The account whose making was begun and is not known to have ended.
    making: Option<Attempt>,
}

/// An account whose making was begun.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    /// The name of whoever is invited.
    name: String,
    /// The name drawn for it, which it has until it holds its password.
    drawn: String,
    /// Its id, once the server answered one.
    id: Option<String>,
    /// What was left of it, once it is as right as it can be put.
    left: Option<Left>,
}

/// What is left of an account whose making was cut off, where it was not taken away.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Left {
    /// It was signed in to, and is switched off.
    Off,
    /// It administers the server, and nothing of it was changed.
    Administrator,
}

impl Left {
    /// What was done of the account, in words that follow what is said of it.
    const fn how(self) -> &'static str {
        match self {
            Self::Off => "it was signed in to since, so it was switched off and kept",
            Self::Administrator => {
                "it administers the media server now, so nothing of it was changed"
            }
        }
    }
}

impl Noted {
    /// Whether it names no account.
    const fn empty(&self) -> bool {
        self.making.is_none()
    }
}

impl Attempt {
    /// The making of an account for `name` at `server`, under the name `drawn` for it.
    fn begun(server: &dyn Making, name: &str, drawn: Option<String>) -> Result<Self, Failure> {
        Ok(Self {
            name: name.to_owned(),
            drawn: drawn.ok_or_else(|| {
                server
                    .endpoint()
                    .refused_itself("no name could be drawn at random")
            })?,
            id: None,
            left: None,
        })
    }

    /// Whether `member` is the account made: by its id where the server answered one, and by
    /// the name drawn for it where it answered none.
    fn made(&self, member: &Member) -> bool {
        self.id
            .as_ref()
            .map_or_else(|| member.name == self.drawn, |id| member.id == *id)
    }

    /// What the operator is told of what was `left`.
    fn says(&self, left: Left) -> String {
        let how = left.how();
        format!(
            "making an account for {} was cut off earlier: {how}. Look at the media server for \
             an account called {} or {}",
            self.name, self.name, self.drawn
        )
    }
}

/// The accounts one adapter makes, one at a time.
pub struct Inviting {
    kept: Beneath<Noted>,
    /// What the adapter's log is still to say.
    waiting: std::sync::Mutex<Vec<String>>,
    /// Where a note that could not be read was set aside, until the operator is told.
    unread: std::sync::Mutex<Option<PathBuf>>,
    turn: Mutex<()>,
}

impl Inviting {
    /// The accounts made by the adapter whose configuration directory is `configuration`.
    #[must_use]
    pub fn in_directory(configuration: &Path) -> Self {
        Self {
            kept: Beneath::new(configuration, NOTE_FILE),
            waiting: std::sync::Mutex::default(),
            unread: std::sync::Mutex::default(),
            turn: Mutex::new(()),
        }
    }

    /// Make the account `name` holding `password` at `server`, or leave none.
    ///
    /// # Errors
    ///
    /// Where the server cannot be asked or refuses, where an account of that name is there
    /// already, where the making cannot be noted, and where one cut off earlier is not put
    /// right or had to be left, which is told once.
    pub async fn invited(
        &self,
        server: &dyn Making,
        name: &str,
        password: &str,
    ) -> Result<Member, Failure> {
        let _turn = self.turn.lock().await;
        if let Some((cut_off, left)) = self.settled(server).await? {
            self.attempted(server, None)?;
            self.says(cut_off.says(left));
            return Err(server.endpoint().refused_in_parts(&[
                "an account whose making was cut off earlier is still there, and the adapter's \
                 log names it: ",
                left.how(),
                ". Nobody was invited now, so ask again",
            ]));
        }
        let at = server.server().await?;
        let accounts = server.accounts().await?;
        if accounts.iter().any(|member| same(&member.name, name)) {
            return Err(taken(server));
        }
        let attempt = Attempt::begun(server, name, drawn())?;
        let noted = Noted {
            server: Some(at),
            making: Some(attempt.clone()),
        };
        self.noted(server, &noted)?;
        match self.making(server, attempt, password).await {
            Ok(made) => Ok(made),
            Err(why) => Err(self.undone(server, why).await),
        }
    }

    /// Why an account was not made, saying what is left of it where anything is.
    async fn undone(&self, server: &dyn Making, why: Failure) -> Failure {
        match self.settled(server).await {
            Ok(None) => why,
            Ok(Some((cut_off, left))) => {
                let _ = self.attempted(server, None);
                self.says(cut_off.says(left));
                let undone = server.endpoint().refused_after(
                    "the account was not made whole, and the adapter's log names it",
                    &why,
                );
                server.endpoint().refused_after(left.how(), &undone)
            }
            Err(_) => server.endpoint().refused_after(
                "the account was not made, and what was made of it may still be there. It is \
                 taken away as soon as the media server lets it",
                &why,
            ),
        }
    }

    /// Put an account whose making was cut off right as soon as the server lets it, for as
    /// long as this runs, saying through `narrator` what was left of one.
    pub async fn put_right(&self, server: &dyn Making, narrator: &dyn Narrator) {
        let mut said = String::new();
        loop {
            let waiting: Vec<String> =
                std::mem::take(&mut *self.waiting.lock().unwrap_or_else(PoisonError::into_inner));
            for one in waiting {
                narrator.say(&one).await;
            }
            let (now, unread) = {
                let _turn = self.turn.lock().await;
                let now = match self.settled(server).await {
                    Ok(None) => String::new(),
                    Ok(Some((cut_off, left))) => cut_off.says(left),
                    Err(why) => {
                        format!("an account whose making was cut off is not put right yet: {why}")
                    }
                };
                (now, self.unread(server).await)
            };
            if let Some(unread) = unread {
                narrator.say(&unread).await;
            }
            if !now.is_empty() && now != said {
                narrator.say(&now).await;
            }
            said = now;
            tokio::time::sleep(EVERY).await;
        }
    }

    /// Have the adapter's log say `what`.
    fn says(&self, what: String) {
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        waiting.push(what);
    }

    async fn making(
        &self,
        server: &dyn Making,
        mut attempt: Attempt,
        password: &str,
    ) -> Result<Member, Failure> {
        let Member { id, .. } = server.made(&attempt.drawn).await?;
        attempt.id = Some(id.clone());
        self.attempted(server, Some(attempt.clone()))?;
        server.closed(&id).await?;
        server.worded(&id, password).await?;
        if let Err(why) = server.called(&id, &attempt.name).await {
            let accounts = server.accounts().await.unwrap_or_default();
            let theirs =
                |member: &Member| same(&member.name, &attempt.name) && !attempt.made(member);
            return Err(if accounts.iter().any(theirs) {
                taken(server)
            } else {
                why
            });
        }
        match made(server, &attempt).await {
            Ok(found) if found.last_seen.is_none() => server.opened(&id).await?,
            _ => server.reset(&id, password).await?,
        }
        let made = made(server, &attempt).await?;
        self.attempted(server, None)?;
        Ok(Member {
            claimed: true,
            ..made
        })
    }

    /// Put the account whose making was cut off right, answering what is left of it where it
    /// is not taken away.
    async fn settled(&self, server: &dyn Making) -> Result<Option<(Attempt, Left)>, Failure> {
        let Some(mut attempt) = self.here(server).await?.making else {
            return Ok(None);
        };
        if let Some(left) = attempt.left {
            return Ok(Some((attempt, left)));
        }
        let accounts = server.accounts().await?;
        let left = match accounts.into_iter().find(|member| attempt.made(member)) {
            Some(found) if found.access.administrator => Left::Administrator,
            Some(found) if found.last_seen.is_some() => {
                server.switched_off(&found.id).await?;
                Left::Off
            }
            found => {
                if let Some(found) = found {
                    server.taken_away(&found.id).await?;
                }
                self.attempted(server, None)?;
                return Ok(None);
            }
        };
        attempt.left = Some(left);
        self.attempted(server, Some(attempt.clone()))?;
        Ok(Some((attempt, left)))
    }

    /// What is noted of `server`. A note of another server is let go, and nothing is asked of
    /// this one for it.
    async fn here(&self, server: &dyn Making) -> Result<Noted, Failure> {
        let noted = self.read(server)?;
        if noted.empty() || noted.server == Some(server.server().await?) {
            return Ok(noted);
        }
        self.noted(server, &Noted::default())?;
        Ok(Noted::default())
    }

    /// What is noted. A note that cannot be read is set aside and counts as none.
    fn read(&self, server: &dyn Making) -> Result<Noted, Failure> {
        if let Ok(noted) = self.kept.read() {
            return Ok(noted.unwrap_or_default());
        }
        let aside = self.kept.set_aside().map_err(|why| unkept(server, &why))?;
        *self.unread.lock().unwrap_or_else(PoisonError::into_inner) = Some(aside);
        Ok(Noted::default())
    }

    /// What the operator is told, once, of a note that was set aside: where it is, and every
    /// account that looks like one made and never finished, of which nothing is changed.
    /// Nothing where none was, or while the server does not answer.
    async fn unread(&self, server: &dyn Making) -> Option<String> {
        let held = || self.unread.lock().unwrap_or_else(PoisonError::into_inner);
        let aside = held().clone()?;
        let accounts = server.accounts().await.ok()?;
        held().take();
        let unfinished: Vec<String> = accounts
            .into_iter()
            .filter(is_unfinished)
            .map(|account| account.name)
            .collect();
        let there = if unfinished.is_empty() {
            "No account under a name drawn at random is there".to_owned()
        } else {
            format!(
                "These accounts look like ones made and never finished, and nothing of them was \
                 changed: {}. Remove them at the media server",
                unfinished.join(", ")
            )
        };
        Some(format!(
            "what was noted of an account being made could not be read, so it was set aside as \
             {}. {there}. An account whose making was cut off may also have the name of somebody \
             invited",
            aside.display()
        ))
    }

    /// Keep `noted`, or no note where it names no account.
    fn noted(&self, server: &dyn Making, noted: &Noted) -> Result<(), Failure> {
        let kept = if noted.empty() {
            self.kept.let_go()
        } else {
            self.kept.write(noted)
        };
        kept.map_err(|why| unkept(server, &why))
    }

    /// Note `attempt` as the account being made, or none.
    fn attempted(&self, server: &dyn Making, attempt: Option<Attempt>) -> Result<(), Failure> {
        let mut noted = self.read(server)?;
        noted.making = attempt;
        self.noted(server, &noted)
    }
}

/// A name nobody can guess.
fn drawn() -> Option<String> {
    let mut bytes = [0_u8; DRAWN_FROM];
    SystemRandom::new().fill(&mut bytes).ok()?;
    Some(bytes.iter().fold(String::new(), |mut name, byte| {
        let _ = write!(name, "{byte:02x}");
        name
    }))
}

/// Whether `account` looks like one made under a name drawn at random and never finished:
/// nobody signed in to it, and it administers nothing.
fn is_unfinished(account: &Member) -> bool {
    account.name.len() == DRAWN_FROM * 2
        && account
            .name
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        && account.last_seen.is_none()
        && !account.access.administrator
}

/// The account `attempt` made, as `server` holds it now.
async fn made(server: &dyn Making, attempt: &Attempt) -> Result<Member, Failure> {
    let accounts = server.accounts().await?;
    accounts
        .into_iter()
        .find(|member| attempt.made(member))
        .ok_or_else(|| {
            server
                .endpoint()
                .refused_itself("the account just made is not there any more")
        })
}

fn taken(server: &dyn Making) -> Failure {
    server
        .endpoint()
        .refused_itself("somebody of that name has an account already")
}

/// Whether two names are one to a server, which tells them apart whatever their case.
fn same(one: &str, other: &str) -> bool {
    one.to_lowercase() == other.to_lowercase()
}

fn unkept(server: &dyn Making, why: &std::io::Error) -> Failure {
    server
        .endpoint()
        .refused_by_the_machine("the note of an account being made could not be kept", why)
}

#[cfg(test)]
mod tests;
