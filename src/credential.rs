//! The credential an adapter signs in to its server with, as lemonfiber writes it into
//! the adapter's configuration directory.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use lemonfiber_contract::adapter::UPSTREAM_FILE;

const USERNAME: &str = "username";

const PASSWORD: &str = "password";

/// The part naming the id of the server the credential is for, where lemonfiber does not run
/// that server.
const SERVER: &str = "server";

/// An account on the server and its password.
#[derive(Clone, PartialEq, Eq)]
pub struct Credential {
    /// The account's name.
    pub username: String,
    /// Its password.
    pub password: String,
}

impl Credential {
    /// The account and its password as what is presented to the server, the name first.
    pub(crate) const fn presented(&self) -> [&str; 2] {
        [self.username.as_str(), self.password.as_str()]
    }
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Credential")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

/// Where the credential a sign-in uses comes from.
pub trait Holding: Send + Sync {
    /// The credential held now.
    ///
    /// # Errors
    ///
    /// Why no credential is held, in words that name no part of one.
    fn credential(&self) -> Result<Credential, String>;

    /// The id the server tells itself apart by, where a sign-in goes to that server alone.
    ///
    /// # Errors
    ///
    /// Why it could not be read, in words that name no part of a credential.
    fn server(&self) -> Result<Option<String>, String> {
        Ok(None)
    }
}

impl Holding for Credential {
    fn credential(&self) -> Result<Credential, String> {
        Ok(self.clone())
    }
}

/// The credential lemonfiber wrote into one configuration directory, whose password is empty
/// only where it wrote an empty one.
#[derive(Debug, Clone)]
pub struct Upstream(PathBuf);

impl Upstream {
    /// The credential lemonfiber writes into `configuration`.
    #[must_use]
    pub fn in_directory(configuration: &Path) -> Self {
        Self(configuration.to_path_buf())
    }

    /// Every part lemonfiber wrote, by its name.
    fn parts(&self) -> Result<BTreeMap<String, String>, String> {
        lemonfiber_adapter_kit::upstream_in(&self.0).map_err(|why| {
            if why.kind() == ErrorKind::InvalidData {
                format!("{UPSTREAM_FILE} is not an object of named strings")
            } else {
                format!("{UPSTREAM_FILE} could not be read: {why}")
            }
        })
    }
}

impl Holding for Upstream {
    fn server(&self) -> Result<Option<String>, String> {
        Ok(self.parts()?.remove(SERVER).filter(|id| !id.is_empty()))
    }

    fn credential(&self) -> Result<Credential, String> {
        let mut parts = self.parts()?;
        let named = |name: &str| format!("{UPSTREAM_FILE} names no {name}");
        Ok(Credential {
            username: parts
                .remove(USERNAME)
                .filter(|username| !username.is_empty())
                .ok_or_else(|| named(USERNAME))?,
            password: parts.remove(PASSWORD).ok_or_else(|| named(PASSWORD))?,
        })
    }
}

#[cfg(test)]
mod tests;
