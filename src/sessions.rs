//! The sessions a client holds, by the credential that opened each, the password held
//! only as its digest.

use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::client::Opened;
use crate::credential::Credential;

type Key = (String, Vec<u8>);

/// The sessions a client holds, by the credential that opened each.
#[derive(Debug, Default)]
pub(crate) struct Sessions(Mutex<BTreeMap<Key, Opened>>);

impl Sessions {
    pub(crate) fn held(&self, credential: &Credential) -> Option<Opened> {
        self.0.lock().ok()?.get(&filed(credential)).cloned()
    }

    pub(crate) fn keep(&self, credential: &Credential, opened: &Opened) {
        if let Ok(mut held) = self.0.lock() {
            held.clear();
            held.insert(filed(credential), opened.clone());
        }
    }

    pub(crate) fn forget(&self, credential: &Credential) {
        if let Ok(mut held) = self.0.lock() {
            held.remove(&filed(credential));
        }
    }
}

fn filed(credential: &Credential) -> Key {
    let digest = ring::digest::digest(&ring::digest::SHA256, credential.password.as_bytes());
    (credential.username.clone(), digest.as_ref().to_vec())
}
