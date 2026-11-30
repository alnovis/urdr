//! The system key store behind `urdr_app::secrets::Store`: Keychain on
//! macOS, the Secret Service on Linux, Credential Manager on Windows.
//! `URDR_KEY_STORE=off` turns it off: tests, and hosts that keep secrets
//! in systemd credentials only.

use std::path::PathBuf;

use keyring::{Entry, Error};
use urdr_app::secrets::{Env, NoStore, Secrets, Store, StoreError};

/// Entries live under this service name, one per variable name.
const SERVICE: &str = "urdr";
pub const SWITCH: &str = "URDR_KEY_STORE";

#[cfg(target_os = "macos")]
const ABSENT: &str = "no keychain";
#[cfg(all(unix, not(target_os = "macos")))]
const ABSENT: &str = "no Secret Service session";
#[cfg(not(unix))]
const ABSENT: &str = "no key store on this system";
/// An opened store that did not answer: the keychain prompt was denied or
/// could not be shown, the keyring is locked, or it failed.
const REFUSED: &str = "access denied, locked or failed";

struct System;

impl Store for System {
    fn state(&self) -> Result<(), StoreError> {
        Ok(())
    }

    fn get(&self, name: &str) -> Result<Option<String>, StoreError> {
        match entry(name)?.get_password() {
            Ok(value) => Ok(Some(value)),
            Err(Error::NoEntry) => Ok(None),
            Err(e) => Err(refused(&e)),
        }
    }

    fn set(&self, name: &str, value: &str) -> Result<(), StoreError> {
        entry(name)?.set_password(value).map_err(|e| refused(&e))
    }

    fn delete(&self, name: &str) -> Result<bool, StoreError> {
        match entry(name)?.delete_credential() {
            Ok(()) => Ok(true),
            Err(Error::NoEntry) => Ok(false),
            Err(e) => Err(refused(&e)),
        }
    }
}

fn entry(name: &str) -> Result<Entry, StoreError> {
    Entry::new(SERVICE, name).map_err(|e| refused(&e))
}

fn refused(error: &Error) -> StoreError {
    tracing::debug!(%error, "key store");
    StoreError::Refused(REFUSED)
}

/// The secrets of this process: the system store unless turned off or
/// absent, systemd credentials when systemd gave a directory, the
/// environment.
pub fn secrets() -> Secrets {
    let store: Box<dyn Store> = if std::env::var_os(SWITCH).is_some_and(|v| v == "off") {
        Box::new(NoStore("turned off by URDR_KEY_STORE=off"))
    } else if let Err(error) = Entry::store_status() {
        tracing::debug!(%error, "key store");
        Box::new(NoStore(ABSENT))
    } else {
        Box::new(System)
    };
    let credentials = std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from);
    let env: Env = Box::new(|name| std::env::var(name).ok());
    Secrets::new(store, credentials, env)
}
