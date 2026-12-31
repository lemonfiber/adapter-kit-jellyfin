//! What a try has to put back, noted beneath the adapter's configuration directory before it
//! changes anything, readable by the adapter's user alone and replaced whole.

use std::path::Path;

use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, MutexGuard};

use crate::beneath::Beneath;

/// The file in an adapter's configuration directory a try notes the account in.
pub const TRIED_FILE: &str = "tried.json";

/// The account a try is made on, and the wrong passwords counted against it before.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Noted {
    /// The account, by the server's id.
    pub id: String,
    /// The count before the try.
    pub count: i64,
}

/// Where tries are noted, one at a time.
#[derive(Debug)]
pub struct Notes {
    kept: Beneath<Noted>,
    alone: Mutex<()>,
}

impl Notes {
    /// Notes kept beneath `configuration`.
    #[must_use]
    pub fn beneath(configuration: &Path) -> Self {
        Self {
            kept: Beneath::new(configuration, TRIED_FILE),
            alone: Mutex::new(()),
        }
    }

    /// Hold every other try off.
    pub(super) async fn alone(&self) -> MutexGuard<'_, ()> {
        self.alone.lock().await
    }

    /// Let a note of the account `id` go, where one is kept.
    ///
    /// # Errors
    ///
    /// Why the note could not be read or taken away.
    pub fn forget(&self, id: &str) -> std::io::Result<()> {
        match self.read()? {
            Some(noted) if noted.id == id => self.kept.let_go(),
            _ => Ok(()),
        }
    }

    /// The note kept, or nothing where none is. One that cannot be read is set aside and
    /// counts as none: what it held is one account's count of wrong passwords, which a try
    /// leaves off by one at most.
    ///
    /// # Errors
    ///
    /// Why one that cannot be read could not be set aside.
    pub(super) fn read(&self) -> std::io::Result<Option<Noted>> {
        match self.kept.read() {
            Err(_) => self.kept.set_aside().map(|_| None),
            read => read,
        }
    }

    /// Keep `noted` in place of what is kept.
    ///
    /// # Errors
    ///
    /// Why it could not be written.
    pub(super) fn write(&self, noted: &Noted) -> std::io::Result<()> {
        self.kept.write(noted)
    }
}
