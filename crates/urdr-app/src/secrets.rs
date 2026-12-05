//! Secrets and where they live (threat-model.md, "Friction: local stdio
//! mode"): the key store first, then systemd credentials, then the
//! environment. A key store that cannot answer is skipped, not fatal. The
//! master secret behind tokens comes from the store or a systemd
//! credential, else from a file of mode 0600, made once under a lock; a
//! store that is there but refuses keeps it from being made anew.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use urdr_config::catalog::Catalog;
use urdr_config::http::{Auth, env_name, env_prefix, secret_name};
use urdr_config::source::Source as SourceConfig;
use urdr_config::text::ConfigText;
use urdr_source::http::{may_be_empty, secrets};

/// The name of the master secret in the key store and among systemd
/// credentials; source secrets go by their environment variable names.
pub const MASTER: &str = "URDR_MASTER";
/// The file of the master secret, its lock, and where it is written before
/// it is renamed into place, in the config directory.
const MASTER_FILE: &str = "secret/master";
const MASTER_LOCK: &str = "secret/.master.lock";
const MASTER_ASIDE: &str = "secret/.master.tmp";
/// The directory of all three, mode 0700: one path to deny, which exists
/// before any of them does.
const SECRET_DIR: &str = "secret";

/// The master file of the config directory `dir`.
pub fn master_file(dir: &Path) -> PathBuf {
    dir.join(MASTER_FILE)
}

/// Why the key store cannot answer, as a fixed text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    /// There is no store to ask: no Secret Service session, turned off.
    Absent(&'static str),
    /// The store is there and did not answer: access denied, locked, a
    /// failure. What it holds is unknown.
    Refused(&'static str),
}

impl StoreError {
    pub fn reason(self) -> &'static str {
        match self {
            StoreError::Absent(reason) | StoreError::Refused(reason) => reason,
        }
    }
}

/// A key store: the system's, or one a test brings.
pub trait Store: Send + Sync {
    /// Ok when there is a store to ask; asks nothing of it.
    fn state(&self) -> Result<(), StoreError>;
    fn get(&self, name: &str) -> Result<Option<String>, StoreError>;
    fn set(&self, name: &str, value: &str) -> Result<(), StoreError>;
    /// Whether there was one to delete.
    fn delete(&self, name: &str) -> Result<bool, StoreError>;
}

/// No key store, for the reason given.
pub struct NoStore(pub &'static str);

impl Store for NoStore {
    fn state(&self) -> Result<(), StoreError> {
        Err(StoreError::Absent(self.0))
    }

    fn get(&self, _: &str) -> Result<Option<String>, StoreError> {
        Err(StoreError::Absent(self.0))
    }

    fn set(&self, _: &str, _: &str) -> Result<(), StoreError> {
        Err(StoreError::Absent(self.0))
    }

    fn delete(&self, _: &str) -> Result<bool, StoreError> {
        Err(StoreError::Absent(self.0))
    }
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
    /// The first place that holds it empty, when none holds a value.
    pub empty: Option<Place>,
}

impl Found {
    /// What a source is given: the value, or an empty one set as such,
    /// which only the password of basic auth may be.
    pub fn for_source(self) -> Option<String> {
        self.value.or(self.empty.map(|_| String::new()))
    }
}

impl Place {
    pub fn text(self) -> &'static str {
        match self {
            Place::Store => "key store",
            Place::Systemd => "systemd credential",
            Place::Environment => "environment",
        }
    }
}

pub type Env = Box<dyn Fn(&str) -> Option<String> + Send + Sync>;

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
    /// The store is there but did not answer: it may hold the master, so
    /// none is made elsewhere, or earlier tokens could not be revealed.
    StoreRefused(&'static str),
    /// The file is readable or writable by others than its owner.
    Permissions(PathBuf),
    /// What a place holds is not 64 hex digits.
    Corrupt(&'static str),
    /// The file or its lock could not be used.
    Io(PathBuf),
}

impl MasterError {
    /// A fixed short reason, for the header of output whose tokens cannot
    /// be revealed.
    pub fn reason(&self) -> &'static str {
        match self {
            MasterError::StoreRefused(_) => "key store refused",
            MasterError::Permissions(_) => "master file open to others",
            MasterError::Corrupt(_) => "master secret corrupt",
            MasterError::Io(_) => "master file unusable",
        }
    }

    pub fn text(&self) -> String {
        match self {
            MasterError::StoreRefused(reason) => format!(
                "the key store did not give the master secret ({reason}); allow urd at the keychain prompt or unlock the keyring"
            ),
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

    /// Secrets from the environment only, with no store and no systemd
    /// credentials: tests and embedding.
    pub fn environment(env: Env) -> Self {
        Self::new(Box::new(NoStore("none given")), None, env)
    }

    /// Whether there is a key store to ask.
    pub fn store_state(&self) -> Result<(), StoreError> {
        self.store.state()
    }

    pub fn store(&self) -> &dyn Store {
        self.store.as_ref()
    }

    /// The secret `name` from the first place that holds a non-empty one;
    /// with none, the first that holds it empty.
    pub fn find(&self, name: &str) -> Found {
        let held = [
            (Place::Store, self.store.get(name).ok().flatten()),
            (Place::Systemd, self.credential(name)),
            (Place::Environment, (self.env)(name)),
        ];
        let mut found = Found::default();
        let mut empty = None;
        for (place, value) in held {
            let Some(value) = value else {
                continue;
            };
            if value.is_empty() {
                empty = empty.or(Some(place));
                continue;
            }
            if found.value.is_none() {
                found.value = Some(value);
                found.from = Some(place);
            } else {
                found.shadowed.push(place);
            }
        }
        if found.value.is_none() {
            found.empty = empty;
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
        // Made first, even when the store holds the master: a sandbox entry
        // for a path that does not exist yet has no effect on Linux.
        let secret_dir = dir.join(SECRET_DIR);
        create_private_dir(&secret_dir).map_err(|_| MasterError::Io(secret_dir.clone()))?;
        if let Some(found) = self.held_master(dir)? {
            return Ok(found);
        }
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
        match self.store.set(MASTER, &text) {
            Ok(()) => return Ok((master, MasterSource::Store)),
            Err(StoreError::Refused(reason)) => return Err(MasterError::StoreRefused(reason)),
            Err(StoreError::Absent(_)) => {}
        }
        // Written whole aside and renamed into place: a reader without the
        // lock sees no file or a full one, never an empty one.
        let path = dir.join(MASTER_FILE);
        let aside = dir.join(MASTER_ASIDE);
        let _ = std::fs::remove_file(&aside);
        write_private(&aside, &text).map_err(|_| MasterError::Io(aside.clone()))?;
        std::fs::rename(&aside, &path).map_err(|_| MasterError::Io(path.clone()))?;
        Ok((master, MasterSource::File { created: true }))
    }

    /// Where the master secret is now, without making one.
    pub fn master_place(&self, dir: &Path) -> Result<Option<MasterSource>, MasterError> {
        Ok(self.held_master(dir)?.map(|(_, from)| from))
    }

    fn held_master(&self, dir: &Path) -> Result<Option<([u8; 32], MasterSource)>, MasterError> {
        let refused = match self.store.get(MASTER) {
            Ok(Some(text)) => {
                let master = unhex(&text).ok_or(MasterError::Corrupt("the key store"))?;
                return Ok(Some((master, MasterSource::Store)));
            }
            Ok(None) | Err(StoreError::Absent(_)) => None,
            Err(StoreError::Refused(reason)) => Some(reason),
        };
        let found = self.master_elsewhere(dir)?;
        match (found, refused) {
            (Some(found), _) => Ok(Some(found)),
            (None, Some(reason)) => Err(MasterError::StoreRefused(reason)),
            (None, None) => Ok(None),
        }
    }

    fn master_elsewhere(
        &self,
        dir: &Path,
    ) -> Result<Option<([u8; 32], MasterSource)>, MasterError> {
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

/// Secrets a source takes, by what `urd secret` calls them.
const KINDS: [&str; 3] = ["user", "password", "token"];

/// Whose secret `urd secret set` or `remove` means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Address<'a> {
    /// A source: the set of credentials it names, else its own secrets.
    Source(&'a str),
    /// A set of credentials by name.
    Credentials(&'a str),
    /// A source's own secrets even when it names a set: what it read
    /// before it moved to one.
    Own(&'a str),
}

/// The variable a command addresses, the set it belongs to, and the
/// sources that read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub name: ConfigText,
    pub set: Option<String>,
    pub users: Vec<String>,
}

impl Target {
    /// `credentials qa-logs, used by dev, qa`, or nothing for a source's own.
    pub fn shared(&self) -> Option<String> {
        self.set.as_ref().map(|set| {
            let users = if self.users.is_empty() {
                "no source".to_string()
            } else {
                self.users.join(", ")
            };
            format!("credentials {set}, used by {users}")
        })
    }
}

/// For `urd secret set`: the source or set must be configured and take
/// `what`.
pub fn set_target(catalog: &Catalog, address: Address<'_>, what: &str) -> Result<Target, String> {
    match address {
        Address::Source(source) | Address::Own(source) => {
            let Some(config) = catalog.sources.get(source) else {
                return Err(format!(
                    "unknown source {source}; sources: {}",
                    names(catalog.sources.keys().map(ConfigText::as_str))
                ));
            };
            let taken = taken(&prefix(source, config), auth(config));
            if taken.is_empty() {
                return Err(format!("source {source} takes no secrets"));
            }
            let target = remove_target(catalog, address, what);
            if !taken.iter().any(|(_, n)| *n == target.name) {
                let kinds: Vec<&str> = taken.iter().map(|(kind, _)| *kind).collect();
                return Err(format!(
                    "source {source} takes no {what}; it takes: {}",
                    kinds.join(", ")
                ));
            }
            Ok(target)
        }
        Address::Credentials(set) => {
            let target = remove_target(catalog, address, what);
            if target.users.is_empty() {
                let sets: BTreeSet<&str> = catalog
                    .sources
                    .values()
                    .filter_map(|config| credentials(config))
                    .collect();
                return Err(format!(
                    "no source names credentials {set}; sets: {}",
                    names(sets.into_iter())
                ));
            }
            let kinds: BTreeSet<&str> = target
                .users
                .iter()
                .filter_map(|user| catalog.sources.get(user.as_str()))
                .flat_map(|config| taken(&prefix_of_set(set), auth(config)))
                .map(|(kind, _)| kind)
                .collect();
            if !kinds.contains(what) {
                return Err(format!(
                    "credentials {set} take no {what}; they take: {}",
                    names(kinds.into_iter())
                ));
            }
            Ok(target)
        }
    }
}

/// For `urd secret remove`: a source or set no longer configured may still
/// have a secret in the store, so any name is taken.
pub fn remove_target(catalog: &Catalog, address: Address<'_>, what: &str) -> Target {
    let what = what.to_ascii_uppercase();
    let set = match address {
        Address::Source(source) => catalog
            .sources
            .get(source)
            .and_then(credentials)
            .map(str::to_string),
        Address::Credentials(set) => Some(set.to_string()),
        Address::Own(_) => None,
    };
    match (set, address) {
        (Some(set), _) => Target {
            name: secret_name(&prefix_of_set(&set), &what),
            users: users(catalog, &set),
            set: Some(set),
        },
        (None, Address::Source(source) | Address::Own(source)) => Target {
            name: env_name(source, &what),
            set: None,
            users: vec![source.to_string()],
        },
        (None, Address::Credentials(_)) => unreachable!("a set address names its set"),
    }
}

/// For `urd secret remove`, the target unless another configured owner
/// reads the same variable under another name: `--credentials
/// team_logs` gives the key of `team-logs`, `--own team_qa` the key
/// of source `team-qa`. A key no one configured reads, an orphan, goes.
pub fn removable(catalog: &Catalog, address: Address<'_>, what: &str) -> Result<Target, String> {
    let target = remove_target(catalog, address, what);
    for (source, config) in &catalog.sources {
        let reads = taken(&prefix(source, config), auth(config))
            .iter()
            .any(|(_, name)| *name == target.name);
        if !reads {
            continue;
        }
        let other = match (address, credentials(config)) {
            (Address::Credentials(set), Some(owner)) if owner != set => {
                Some(format!("credentials {owner}"))
            }
            (Address::Own(name) | Address::Source(name), None) if source.as_str() != name => {
                Some(format!("source {source}"))
            }
            _ => None,
        };
        if let Some(other) = other {
            return Err(format!(
                "{} is read by {other}, not by {}; remove it by that name",
                target.name,
                match address {
                    Address::Credentials(set) => format!("credentials {set}"),
                    Address::Own(name) | Address::Source(name) => format!("source {name}"),
                }
            ));
        }
    }
    Ok(target)
}

/// The sources that name `set`, in name order.
fn users(catalog: &Catalog, set: &str) -> Vec<String> {
    catalog
        .sources
        .iter()
        .filter(|(_, config)| credentials(config) == Some(set))
        .map(|(name, _)| name.to_string())
        .collect()
}

fn names<'a>(names: impl Iterator<Item = &'a str>) -> String {
    let names: Vec<&str> = names.collect();
    if names.is_empty() {
        "none".into()
    } else {
        names.join(", ")
    }
}

fn auth(config: &SourceConfig) -> Option<&Auth> {
    match config {
        SourceConfig::Http(http) => http.auth.as_ref(),
        SourceConfig::File(_) => None,
    }
}

fn credentials(config: &SourceConfig) -> Option<&str> {
    match config {
        SourceConfig::Http(http) => http.credentials.as_deref(),
        SourceConfig::File(_) => None,
    }
}

/// The prefix of the secrets a source reads.
pub(crate) fn prefix(source: &str, config: &SourceConfig) -> String {
    match config {
        SourceConfig::Http(http) => http.secret_prefix(source),
        SourceConfig::File(_) => env_prefix(source),
    }
}

fn prefix_of_set(set: &str) -> String {
    urdr_config::http::credentials_prefix(set)
}

/// The secrets read under `prefix` by an auth, as (kind, variable).
pub(crate) fn taken(prefix: &str, auth: Option<&Auth>) -> Vec<(&'static str, ConfigText)> {
    let Some(auth) = auth else {
        return Vec::new();
    };
    let names = secrets(prefix, auth);
    KINDS
        .into_iter()
        .map(|kind| (kind, secret_name(prefix, &kind.to_ascii_uppercase())))
        .filter(|(_, name)| names.contains(name))
        .collect()
}

/// What a source finds of one secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Held(Place),
    /// Set empty, which this secret may be.
    Empty(Place),
    Missing,
}

impl State {
    /// Secret `kind` of `auth` as `found`: an empty one counts only where
    /// it may be empty.
    pub(crate) fn of(found: &Found, auth: &Auth, kind: &str) -> Self {
        match (found.from, found.empty) {
            (Some(place), _) => State::Held(place),
            (None, Some(place)) if may_be_empty(auth, kind) => State::Empty(place),
            _ => State::Missing,
        }
    }

    /// The state as a list says it.
    pub(crate) fn text(self) -> String {
        match self {
            State::Held(place) => place.text().to_string(),
            State::Empty(place) => format!("{} (empty)", place.text()),
            State::Missing => "missing".to_string(),
        }
    }
}

/// `urd secret list`: where each secret of every source comes from, and
/// the master secret; never a value.
pub fn list(catalog: &Catalog, secrets: &Secrets, dir: &Path) -> String {
    let mut text = match secrets.store_state() {
        Ok(()) => "key store: available\n".to_string(),
        Err(e) => format!("key store: unavailable ({})\n", e.reason()),
    };
    // A secret of a set shows once, with the sources that read it; the
    // order is that of sources and kinds.
    let mut held: Vec<(ConfigText, (String, &'static str, &Auth))> = Vec::new();
    for (source, config) in &catalog.sources {
        let owner = match credentials(config) {
            Some(set) => format!("{set} (credentials: {})", users(catalog, set).join(", ")),
            None => source.to_string(),
        };
        let Some(source_auth) = auth(config) else {
            continue;
        };
        for (kind, name) in taken(&prefix(source, config), Some(source_auth)) {
            if !held.iter().any(|(known, _)| *known == name) {
                held.push((name, (owner.clone(), kind, source_auth)));
            }
        }
    }
    let mut rows: Vec<[String; 4]> = Vec::new();
    for (name, (owner, kind, auth)) in held {
        let found = secrets.find(name.as_str());
        let mut from = State::of(&found, auth, kind).text();
        if !found.shadowed.is_empty() {
            let shadowed: Vec<&str> = found.shadowed.iter().map(|p| p.text()).collect();
            from.push_str(&format!(", shadows {}", shadowed.join(", ")));
        }
        rows.push([owner, kind.to_string(), name.to_string(), from]);
    }
    let master = match secrets.master_place(dir) {
        Ok(Some(MasterSource::Store)) => Place::Store.text().to_string(),
        Ok(Some(MasterSource::Systemd)) => Place::Systemd.text().to_string(),
        Ok(Some(MasterSource::File { .. })) => {
            format!("file {}", dir.join(MASTER_FILE).display())
        }
        Ok(None) => "not made yet".to_string(),
        Err(e) => e.text(),
    };
    rows.push(["master".into(), "-".into(), MASTER.into(), master]);
    let width = |column: usize| rows.iter().map(|row| row[column].len()).max().unwrap_or(0);
    let widths = [width(0), width(1), width(2)];
    for row in &rows {
        text.push_str(&format!(
            "{:w0$}  {:w1$}  {:w2$}  {}\n",
            row[0],
            row[1],
            row[2],
            row[3],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2]
        ));
    }
    text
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
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

#[cfg(unix)]
fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()
}

#[cfg(not(unix))]
fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()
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
