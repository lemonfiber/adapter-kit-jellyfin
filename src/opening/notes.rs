//! What a try has to put back, noted beneath the adapter's configuration directory before it
//! changes anything, readable by the adapter's user alone and replaced whole.

use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, MutexGuard};

/// The file in an adapter's configuration directory a try notes the account in.
pub const TRIED_FILE: &str = "tried.json";

/// The file a note is written to before it is renamed over [`TRIED_FILE`].
const STAGED_FILE: &str = "tried.json.new";

/// Read and written by the adapter's user alone.
const OWNER_ONLY: u32 = 0o600;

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
    configuration: PathBuf,
    alone: Mutex<()>,
}

impl Notes {
    /// Notes kept beneath `configuration`.
    #[must_use]
    pub fn beneath(configuration: &Path) -> Self {
        Self {
            configuration: configuration.to_path_buf(),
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
    pub fn forget(&self, id: &str) -> Result<(), String> {
        match self.read()? {
            Some(noted) if noted.id == id => {
                std::fs::remove_file(self.at()).map_err(|why| self.named(&why))
            }
            _ => Ok(()),
        }
    }

    /// The note kept, or nothing where none is.
    ///
    /// # Errors
    ///
    /// Why it could not be read.
    pub(super) fn read(&self) -> Result<Option<Noted>, String> {
        let written = match std::fs::read(self.at()) {
            Ok(written) => written,
            Err(why) if why.kind() == ErrorKind::NotFound => return Ok(None),
            Err(why) => return Err(self.named(&why)),
        };
        serde_json::from_slice(&written)
            .map(Some)
            .map_err(|_| format!("{} is not a note of a try", self.at().display()))
    }

    /// Keep `noted` in place of what is kept.
    ///
    /// # Errors
    ///
    /// Why it could not be written.
    pub(super) fn write(&self, noted: &Noted) -> Result<(), String> {
        let staged = self.configuration.join(STAGED_FILE);
        let written = serde_json::to_vec(noted).map_err(|why| why.to_string())?;
        let _ = std::fs::remove_file(&staged);
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(OWNER_ONLY)
            .open(&staged)
            .and_then(|mut file| {
                file.write_all(&written)?;
                file.sync_all()
            })
            .and_then(|()| std::fs::rename(&staged, self.at()))
            .map_err(|why| self.named(&why))
    }

    /// Where the note is kept.
    fn at(&self) -> PathBuf {
        self.configuration.join(TRIED_FILE)
    }

    /// `why`, naming the file.
    fn named(&self, why: &std::io::Error) -> String {
        format!("{}: {why}", self.at().display())
    }
}
