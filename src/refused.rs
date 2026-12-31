//! The credential the server refused last, noted so that it is not sent at every request: a
//! server that counts wrong passwords locks its administrator over them.
//!
//! The note holds no password. It holds a mark of the credential, keyed with the key
//! lemonfiber wrote for the adapter, and fits no other credential and no other key.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ring::hmac;
use serde::{Deserialize, Serialize};

use crate::beneath::Beneath;
use crate::credential::Credential;

const NOTE_FILE: &str = "refused.json";

/// For how many seconds a credential that was refused is not sent again. A server may refuse
/// the right one for a while too, where somebody else's wrong passwords locked the account.
const HELD_BACK: u64 = 300;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Noted {
    mark: Vec<u8>,
    /// When it was refused, in seconds since the Unix epoch.
    at: u64,
}

/// The credential refused last, noted beneath one configuration directory.
pub(crate) struct Refused {
    configuration: PathBuf,
    kept: Beneath<Noted>,
}

impl Refused {
    pub(crate) fn in_directory(configuration: &Path) -> Self {
        Self {
            configuration: configuration.to_path_buf(),
            kept: Beneath::new(configuration, NOTE_FILE),
        }
    }

    /// Whether `credential` was refused within [`HELD_BACK`]. A note of another one is let go.
    pub(crate) fn lately(&self, credential: &Credential) -> bool {
        let Ok(Some(noted)) = self.kept.read() else {
            return false;
        };
        let fits = self
            .key()
            .is_some_and(|key| hmac::verify(&key, &named(credential), &noted.mark).is_ok());
        if !fits {
            self.let_go();
        }
        fits && now()
            .checked_sub(noted.at)
            .is_some_and(|since| since < HELD_BACK)
    }

    /// Note that `credential` was refused now. Where it cannot be noted it is sent again at
    /// the next request.
    pub(crate) fn note(&self, credential: &Credential) {
        if let Some(key) = self.key() {
            let _ = self.kept.write(&Noted {
                mark: hmac::sign(&key, &named(credential)).as_ref().to_vec(),
                at: now(),
            });
        }
    }

    pub(crate) fn let_go(&self) {
        let _ = self.kept.let_go();
    }

    fn key(&self) -> Option<hmac::Key> {
        let key = lemonfiber_adapter_kit::key_in(&self.configuration).ok()?;
        (!key.is_empty()).then(|| hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes()))
    }
}

/// `credential` as one text, its two parts told apart by a byte neither holds.
fn named(credential: &Credential) -> Vec<u8> {
    [
        credential.username.as_bytes(),
        credential.password.as_bytes(),
    ]
    .join(&0)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[cfg(test)]
mod tests;
