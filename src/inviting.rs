//! Making the account of somebody invited, so that none is left open where the making is
//! cut off: noted beneath the adapter's configuration directory before the server is
//! asked, and put right by that note until the account holds its password.

use std::path::Path;
use std::time::Duration;

use async_trait::async_trait;
use lemonfiber_ports::narration::Narrator;
use lemonfiber_ports::service::{Failure, Member};
use lemonfiber_ports::Instant;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::beneath::Beneath;

/// The file an account being made is noted in, in the adapter's configuration directory.
pub const NOTE_FILE: &str = "inviting.json";

/// How often a note is looked for that no invitation is putting right.
const EVERY: Duration = Duration::from_secs(10);

/// What a server does for an account being made.
#[async_trait]
pub trait Making: Send + Sync {
    /// What a failure is blamed on.
    fn service(&self) -> &'static str;

    /// The id the server answers for itself.
    async fn server(&self) -> Result<String, Failure>;

    /// Every account the server holds.
    async fn accounts(&self) -> Result<Vec<Member>, Failure>;

    /// What time it is at the server, or nothing where it does not say.
    async fn clock(&self) -> Result<Option<Instant>, Failure>;

    /// When the server made the account `id`, where it made it at `since` or later and says so.
    async fn made_at(&self, id: &str, since: Instant) -> Result<Option<Instant>, Failure>;

    /// Make the account `name`, asked to hold `password`.
    async fn made(&self, name: &str, password: &str) -> Result<Member, Failure>;

    /// Have the account `id` hold `password`, and be as an invited one is.
    async fn finished(&self, id: &str, password: &str) -> Result<(), Failure>;

    /// Have the account `id`, which is switched off, hold `password`, and only then switch it
    /// on and have it be as an invited one is.
    async fn taken_up(&self, id: &str, password: &str) -> Result<(), Failure>;

    /// Take the account `id` away.
    async fn taken_away(&self, id: &str) -> Result<(), Failure>;

    /// Switch the account `id` off, and keep it.
    async fn switched_off(&self, id: &str) -> Result<(), Failure>;
}

/// What is noted of the accounts an adapter makes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Noted {
    /// The id of the server the accounts are at.
    server: Option<String>,
    /// The account whose making was begun and is not known to have ended.
    making: Option<Attempt>,
    /// The accounts made whose ids the server never answered, each switched off until
    /// somebody of its name is invited again.
    kept: Vec<Kept>,
}

/// An account whose making was begun.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    /// The name it was asked to have, which no account had right before.
    name: String,
    /// The accounts the server held right before.
    before: Vec<String>,
    /// What time it was at the server before that, where it said.
    begun: Option<Instant>,
    /// Its id, once the server answered one.
    id: Option<String>,
    /// What was left of it, once it is as right as it can be put.
    left: Option<Left>,
}

/// An account switched off until somebody of its name is invited again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    name: String,
    id: String,
    /// Whether giving it to somebody was begun, so that it may be switched on already.
    begun: bool,
}

/// What is left of an account whose making was cut off, where it was not taken away.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Left {
    /// It is the one made, was signed in to, and is switched off.
    Off,
    /// It is the one made though its id was never answered, and waits switched off.
    Kept,
    /// It administers the server, and nothing of it was changed.
    Administrator,
    /// It may be somebody else's, since it was signed in to, and nothing of it was changed.
    Used,
    /// It cannot be told whether it is the one made, and nothing of it was changed.
    Untold,
}

impl Noted {
    /// Whether it names no account.
    fn empty(&self) -> bool {
        self.making.is_none() && self.kept.is_empty()
    }
}

impl Attempt {
    /// What the operator is told of what was `left`.
    fn says(&self, left: Left) -> String {
        let name = &self.name;
        let how = match left {
            Left::Off => "it was signed in to since, so it was switched off and kept. Look at it \
                 at the media server"
                .to_owned(),
            Left::Kept => format!("it is switched off, and is used once {name} is invited again"),
            Left::Administrator => "an account of that name administers the media server now, so \
                 nothing of it was changed. Look at it there"
                .to_owned(),
            Left::Used => format!(
                "an account of that name was signed in to, so nothing of it was changed. If it is \
                 nobody's you know, remove it at the media server and run lemonfiber invite {name}"
            ),
            Left::Untold => format!(
                "an account of that name is there, and whether it is the one made cannot be told, \
                 so nothing of it was changed and it may open without a password. If it is \
                 nobody's you know, remove it at the media server and run lemonfiber invite {name}"
            ),
        };
        format!("making an account for {name} was cut off earlier: {how}")
    }
}

/// The accounts one adapter makes, one at a time.
pub struct Inviting {
    kept: Beneath<Noted>,
    turn: Mutex<()>,
}

impl Inviting {
    /// The accounts made by the adapter whose configuration directory is `configuration`.
    #[must_use]
    pub fn in_directory(configuration: &Path) -> Self {
        Self {
            kept: Beneath::new(configuration, NOTE_FILE),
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
            self.told(server)?;
            if left != Left::Kept || !same(&cut_off.name, name) {
                return Err(refused(
                    server,
                    &format!(
                        "{}. Nobody was invited now, so ask again",
                        cut_off.says(left)
                    ),
                ));
            }
        }
        let at = server.server().await?;
        let clock = server.clock().await?;
        let held = server.accounts().await?;
        if let Some(taken) = self.taken_up(server, &held, name, password).await? {
            return Ok(taken);
        }
        if held.iter().any(|member| same(&member.name, name)) {
            return Err(refused(server, &format!("{name} has an account already")));
        }
        let attempt = Attempt {
            name: name.to_owned(),
            before: held.into_iter().map(|member| member.id).collect(),
            begun: clock,
            id: None,
            left: None,
        };
        let noted = Noted {
            server: Some(at),
            making: Some(attempt.clone()),
            ..self.here(server).await?
        };
        self.noted(server, &noted)?;
        match self.making(server, attempt, password).await {
            Ok(made) => Ok(made),
            Err(why) => Err(self.undone(server, name, why).await),
        }
    }

    /// The account kept for somebody named `name`, holding `password` and switched on, or
    /// nothing where none is kept, or the one kept is no longer as it was left.
    async fn taken_up(
        &self,
        server: &dyn Making,
        held: &[Member],
        name: &str,
        password: &str,
    ) -> Result<Option<Member>, Failure> {
        let mut noted = self.here(server).await?;
        let Some(kept) = noted.kept.iter_mut().find(|kept| same(&kept.name, name)) else {
            return Ok(None);
        };
        let id = kept.id.clone();
        let found = held.iter().find(|member| {
            member.id == id
                && same(&member.name, name)
                && member.last_seen.is_none()
                && !member.access.administrator
                && (member.access.disabled || kept.begun)
        });
        if found.is_some() {
            kept.begun = true;
            self.noted(server, &noted)?;
            server.taken_up(&id, password).await?;
        }
        noted.kept.retain(|kept| kept.id != id);
        self.noted(server, &noted)?;
        Ok(found.map(|member| {
            let mut taken = member.clone();
            taken.claimed = true;
            taken.access.disabled = false;
            taken
        }))
    }

    /// Why the account `name` was not made, saying what is left of it where anything is.
    async fn undone(&self, server: &dyn Making, name: &str, why: Failure) -> Failure {
        match self.settled(server).await {
            Ok(None) => why,
            Ok(Some((cut_off, left))) => {
                let _ = self.told(server);
                refused(server, &format!("{why}; {}", cut_off.says(left)))
            }
            Err(_) => refused(
                server,
                &format!(
                    "{why}; an account for {name} may be there without its password, and is \
                     taken away as soon as the media server lets it"
                ),
            ),
        }
    }

    /// Put an account whose making was cut off right as soon as the server lets it, for as
    /// long as this runs, saying through `narrator` what was left of one.
    pub async fn put_right(&self, server: &dyn Making, narrator: &dyn Narrator) {
        let mut said = String::new();
        loop {
            let now = {
                let _turn = self.turn.lock().await;
                match self.settled(server).await {
                    Ok(None) => String::new(),
                    Ok(Some((cut_off, left))) => cut_off.says(left),
                    Err(why) => {
                        format!("an account whose making was cut off is not put right yet: {why}")
                    }
                }
            };
            if !now.is_empty() && now != said {
                narrator.say(&now).await;
            }
            said = now;
            tokio::time::sleep(EVERY).await;
        }
    }

    async fn making(
        &self,
        server: &dyn Making,
        mut attempt: Attempt,
        password: &str,
    ) -> Result<Member, Failure> {
        let made = server.made(&attempt.name, password).await?;
        attempt.id = Some(made.id.clone());
        self.attempted(server, Some(attempt))?;
        server.finished(&made.id, password).await?;
        self.attempted(server, None)?;
        Ok(Member {
            claimed: true,
            ..made
        })
    }

    /// Put the account whose making was cut off right, answering what is left of it where it
    /// is not taken away.
    async fn settled(&self, server: &dyn Making) -> Result<Option<(Attempt, Left)>, Failure> {
        let mut noted = self.here(server).await?;
        let Some(mut attempt) = noted.making.clone() else {
            return Ok(None);
        };
        if let Some(left) = attempt.left {
            return Ok(Some((attempt, left)));
        }
        let held = server.accounts().await?;
        let found = held.into_iter().find(|member| match &attempt.id {
            Some(id) => member.id == *id,
            None => same(&member.name, &attempt.name) && !attempt.before.contains(&member.id),
        });
        let Some(found) = found else {
            self.attempted(server, None)?;
            return Ok(None);
        };
        let left = if found.access.administrator {
            Left::Administrator
        } else if attempt.id.is_some() {
            if found.last_seen.is_none() {
                server.taken_away(&found.id).await?;
                self.attempted(server, None)?;
                return Ok(None);
            }
            server.switched_off(&found.id).await?;
            Left::Off
        } else if found.last_seen.is_some() {
            Left::Used
        } else if made_since(server, &found.id, attempt.begun).await? {
            server.switched_off(&found.id).await?;
            noted.kept.push(Kept {
                name: attempt.name.clone(),
                id: found.id,
                begun: false,
            });
            Left::Kept
        } else {
            Left::Untold
        };
        attempt.left = Some(left);
        noted.making = Some(attempt.clone());
        self.noted(server, &noted)?;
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

    fn read(&self, server: &dyn Making) -> Result<Noted, Failure> {
        let noted = self.kept.read().map_err(|why| unkept(server, &why))?;
        Ok(noted.unwrap_or_default())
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

    /// Note `attempt` as the account being made, beside the accounts kept.
    fn attempted(&self, server: &dyn Making, attempt: Option<Attempt>) -> Result<(), Failure> {
        let mut noted = self.read(server)?;
        noted.making = attempt;
        self.noted(server, &noted)
    }

    /// Let go of the account whose making was cut off, once what is left of it is told.
    fn told(&self, server: &dyn Making) -> Result<(), Failure> {
        self.attempted(server, None)
    }
}

/// Whether the server says that it made the account `id` at `begun` or later, by its own
/// time.
async fn made_since(
    server: &dyn Making,
    id: &str,
    begun: Option<Instant>,
) -> Result<bool, Failure> {
    let Some(begun) = begun else {
        return Ok(false);
    };
    let made = server.made_at(id, begun).await?;
    Ok(made.is_some_and(|made| made >= begun))
}

/// Whether two names are one to a server, which tells them apart whatever their case.
fn same(one: &str, other: &str) -> bool {
    one.to_lowercase() == other.to_lowercase()
}

fn refused(server: &dyn Making, detail: &str) -> Failure {
    Failure::Refused {
        service: server.service().to_owned(),
        detail: detail.to_owned(),
    }
}

fn unkept(server: &dyn Making, why: &str) -> Failure {
    refused(
        server,
        &format!("the note of an account being made could not be kept: {why}"),
    )
}

#[cfg(test)]
mod tests;
