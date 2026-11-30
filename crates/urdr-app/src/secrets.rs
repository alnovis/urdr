//! Secrets and where they live (threat-model.md, "Friction: local stdio
//! mode"): the key store first, then systemd credentials, then the
//! environment. A key store that cannot answer is skipped, not fatal. The
//! master secret behind tokens comes from the store or a systemd
//! credential, else from a file of mode 0600, made once under a lock.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// The name of the master secret in the key store and among systemd
/// credentials; source secrets go by their environment variable names.
pub const MASTER: &str = "URDR_MASTER";
/// The file of the master secret, and its lock, in the config directory.
const MASTER_FILE: &str = "master";
const MASTER_LOCK: &str = ".master.lock";

/// Why the key store cannot answer, as a fixed text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unavailable(pub &'static str);

/// A key store: the system's, or one a test brings.
pub trait Store: Send + Sync {
    fn get(&self, name: &str) -> Result<Option<String>, Unavailable>;
    fn set(&self, name: &str, value: &str) -> Result<(), Unavailable>;
    /// Whether there was one to delete.
    fn delete(&self, name: &str) -> Result<bool, Unavailable>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Store,
    Systemd,
    Environment,
}

/// A secret, where it came from, and the places below that hold it too.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Found {
    pub value: Option<String>,
    pub from: Option<Place>,
    pub shadowed: Vec<Place>,
}

type Env = Box<dyn Fn(&str) -> Option<String> + Send + Sync>;

pub struct Secrets {
    store: Box<dyn Store>,
    /// `$CREDENTIALS_DIRECTORY`, when systemd gave one.
    credentials: Option<PathBuf>,
    env: Env,
}

/// Where the master secret came from; a file is a fallback worth a warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MasterSource {
    Store,
    Systemd,
    File { created: bool },
}

#[derive(Debug, PartialEq, Eq)]
pub enum MasterError {
    /// The file is readable or writable by others than its owner.
    Permissions(PathBuf),
    /// What a place holds is not 64 hex digits.
    Corrupt(&'static str),
    /// The file or its lock could not be used.
    Io(PathBuf),
}

impl MasterError {
    pub fn text(&self) -> String {
        match self {
            MasterError::Permissions(path) => format!(
                "{} is open to others than its owner; run chmod 600 {}",
                path.display(),
                path.display()
            ),
            MasterError::Corrupt(place) => {
                format!("the master secret in {place} is not 64 hex digits")
            }
            MasterError::Io(path) => format!("cannot use {}", path.display()),
        }
    }
}

impl Secrets {
    pub fn new(store: Box<dyn Store>, credentials: Option<PathBuf>, env: Env) -> Self {
        Self {
            store,
            credentials,
            env,
        }
    }

    /// The key store's state: Ok when it answers.
    pub fn store_state(&self) -> Result<(), Unavailable> {
        self.store.get(MASTER).map(|_| ())
    }

    pub fn store(&self) -> &dyn Store {
        self.store.as_ref()
    }

    /// The secret `name` from the first place that holds a non-empty one.
    pub fn find(&self, name: &str) -> Found {
        let held = [
            (Place::Store, self.store.get(name).ok().flatten()),
            (Place::Systemd, self.credential(name)),
            (Place::Environment, (self.env)(name)),
        ];
        let mut found = Found::default();
        for (place, value) in held {
            let Some(value) = value.filter(|v| !v.is_empty()) else {
                continue;
            };
            if found.value.is_none() {
                found.value = Some(value);
                found.from = Some(place);
            } else {
                found.shadowed.push(place);
            }
        }
        found
    }

    fn credential(&self, name: &str) -> Option<String> {
        let path = self.credentials.as_ref()?.join(name);
        let text = std::fs::read_to_string(path).ok()?;
        Some(text.trim_end_matches(['\n', '\r']).to_string())
    }

    /// The master secret; made once when no place holds one, under a lock
    /// in `dir`, so two processes starting together agree on it.
    pub fn master(&self, dir: &Path) -> Result<([u8; 32], MasterSource), MasterError> {
        if let Some(found) = self.held_master(dir)? {
            return Ok(found);
        }
        std::fs::create_dir_all(dir).map_err(|_| MasterError::Io(dir.to_path_buf()))?;
        let lock_path = dir.join(MASTER_LOCK);
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)
            .map_err(|_| MasterError::Io(lock_path.clone()))?;
        lock.lock()
            .map_err(|_| MasterError::Io(lock_path.clone()))?;
        // Another process may have made it while this one waited.
        if let Some(found) = self.held_master(dir)? {
            return Ok(found);
        }
        let mut master = [0u8; 32];
        getrandom::fill(&mut master).map_err(|_| MasterError::Io(lock_path.clone()))?;
        let text = hex(&master);
        if self.store.set(MASTER, &text).is_ok() {
            return Ok((master, MasterSource::Store));
        }
        let path = dir.join(MASTER_FILE);
        write_private(&path, &text).map_err(|_| MasterError::Io(path.clone()))?;
        Ok((master, MasterSource::File { created: true }))
    }

    fn held_master(&self, dir: &Path) -> Result<Option<([u8; 32], MasterSource)>, MasterError> {
        if let Ok(Some(text)) = self.store.get(MASTER) {
            let master = unhex(&text).ok_or(MasterError::Corrupt("the key store"))?;
            return Ok(Some((master, MasterSource::Store)));
        }
        if let Some(text) = self.credential(MASTER) {
            let master = unhex(&text).ok_or(MasterError::Corrupt("systemd credentials"))?;
            return Ok(Some((master, MasterSource::Systemd)));
        }
        let path = dir.join(MASTER_FILE);
        let Ok(mut file) = File::open(&path) else {
            return Ok(None);
        };
        if !private(&file) {
            return Err(MasterError::Permissions(path));
        }
        let mut text = String::new();
        file.read_to_string(&mut text)
            .map_err(|_| MasterError::Io(path.clone()))?;
        let master = unhex(text.trim_end()).ok_or(MasterError::Corrupt("the master file"))?;
        Ok(Some((master, MasterSource::File { created: false })))
    }
}

#[cfg(unix)]
fn private(file: &File) -> bool {
    use std::os::unix::fs::PermissionsExt;
    file.metadata()
        .is_ok_and(|meta| meta.permissions().mode() & 0o077 == 0)
}

#[cfg(not(unix))]
fn private(_: &File) -> bool {
    true
}

#[cfg(unix)]
fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(text.as_bytes())
}

#[cfg(not(unix))]
fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(text.as_bytes())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests;
