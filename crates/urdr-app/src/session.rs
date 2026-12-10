//! One session (architecture.md, "Sessions and state"): its epoch, its
//! handles, and the use cases `timeline`, `messages` and `message` over the
//! configured sources.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use jiff::{SignedDuration, Timestamp};
use tokio::sync::Semaphore;
use urdr_config::catalog::Catalog;
use urdr_config::config::{Class, TextMode};
use urdr_config::http::{Filter, HttpSource, QueryLanguage};
use urdr_config::logical::Carried;
use urdr_config::pattern;
use urdr_config::profile::{GroupType, KeyShown, Profile, Search, SimpleType, WindowMode};
use urdr_config::source::Source as SourceConfig;
use urdr_config::text::ConfigText;
use urdr_decode::tree;
use urdr_engine::Engine;
use urdr_model::id::{ExternalId, InternalId, Scope};
use urdr_model::message::{Level, Message};
use urdr_model::norm::NormText;
use urdr_model::raw::FieldRef;
use urdr_render::{BUDGET, Folder, Timeline};
use urdr_sanitize::detect::{Detectors, Piece};
use urdr_sanitize::safe::SafeText;
use urdr_sanitize::safe_format;
use urdr_sanitize::sanitize::{Counts, LinkTarget, SafeMessage, Sanitizer};
use urdr_sanitize::token::{TOKEN_SCHEME, Tokenizer, Unresolved, Widths, is_token};
use urdr_source::file::{FileError, FileSource};
use urdr_source::http::{Compiled, HttpError, HttpFetch, PagingError};
use urdr_source::map::MapError;
use urdr_source::{Budget, FetchError, Fetched, Notice, Request, Source, Term};

use crate::audit::{Audit, Field};
use crate::cache::{self, Cache, Handle, MAX_BYTES, MAX_HANDLES};
use crate::error::AppError;
use crate::pipeline::{self, Page, Prepared, Record, Terms, join_notices};
use crate::row_links::row_links;
use crate::secrets::Secrets;
use crate::service_values::service_values;

/// The most messages one fetch may return unless the source sets its own
/// (mcp.md, "Cache and handles").
pub const MAX_MESSAGES: usize = urdr_config::source::MAX_MESSAGES;
/// Cards of `messages` by default and at most.
pub const LIMIT: usize = 50;
pub const MAX_LIMIT: usize = 200;

pub struct TimelineRequest<'a> {
    pub profile: &'a str,
    pub key: &'a str,
    pub source: &'a str,
    pub from: Option<Timestamp>,
    pub to: Option<Timestamp>,
    /// The present, for the default window.
    pub now: Timestamp,
    /// A row filter: a group of the profile's `row.filters` and its value.
    pub filter: Option<(&'a str, &'a str)>,
}

#[derive(Default)]
pub struct MessagesRequest<'a> {
    pub handle: &'a str,
    pub row: Option<&'a str>,
    pub service: Option<&'a str>,
    pub level: Option<&'a str>,
    pub contains: Option<&'a str>,
    pub offset: usize,
    pub limit: Option<usize>,
}

/// The source served another call for `waited`; `left` of `max` is less
/// than one request (nothing fetched), or with None the rest ran out.
fn busy_source(
    source: &ConfigText,
    waited: std::time::Duration,
    left: Option<std::time::Duration>,
    max: std::time::Duration,
) -> AppError {
    let span = |d: std::time::Duration| {
        crate::error::span(SignedDuration::try_from(d).unwrap_or(SignedDuration::MAX))
    };
    let busy = safe_format!(
        "source ",
        SafeText::from(source.clone()),
        " was busy with another fetch for ",
        span(waited)
    );
    let reason = match left {
        Some(left) => safe_format!(
            busy,
            "; ",
            span(left),
            " of max_fetch_time ",
            span(max),
            " left is less than one request; try again"
        ),
        None => safe_format!(
            busy,
            ", and max_fetch_time ",
            span(max),
            " ran out; try again"
        ),
    };
    AppError::Refused { reason }
}

/// A short lock; a panic under it leaves data that is still consistent
/// (each critical section is one insert or one lookup).
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A session. Calls may run at once (an MCP client sends them in
/// parallel): the cache and the ids sit under short locks never held
/// across an await, and each source serves one fetch at a time.
pub struct App {
    shared: Arc<Shared>,
    cache: Mutex<Cache>,
    ids: Mutex<Ids>,
    places: BTreeMap<ConfigText, SourceState>,
    secrets: Arc<Secrets>,
    audit: Arc<Audit>,
}

/// What a session keeps per source.
struct SourceState {
    /// The HTTP client, made at the source's first fetch.
    client: OnceLock<Arc<HttpFetch>>,
    /// One fetch at a time, held for the network part only.
    busy: Arc<Semaphore>,
}

/// What does not change in a session, shared with the blocking analysis.
struct Shared {
    catalog: Catalog,
    detectors: Detectors,
    tokens: Tokenizer,
    /// The compiled `map` of every HTTP source.
    maps: BTreeMap<ConfigText, Arc<Compiled>>,
    /// Why this session's tokens cannot be revealed: the master is random.
    unrevealable: Option<&'static str>,
}

/// What `open` checked before the fetch, handed to the blocking analysis.
struct Analysis {
    id: u64,
    name: ConfigText,
    source_name: ConfigText,
    key: NormText,
    shown_key: SafeText,
    window: (Timestamp, Timestamp),
    started: std::time::Instant,
    /// The ids of the main fetch's messages when an expansion added more:
    /// the others only join rows as `bind = "expand"` events.
    first: Option<HashSet<InternalId>>,
    expansion: Option<Expanded>,
    filter: Option<RowFilter>,
    /// The filter's `filter_search` replaced the profile's search.
    narrowed: bool,
    /// The source's retention, as its config says.
    retention: Option<SignedDuration>,
    /// The retention, when the window starts before it.
    before_retention: Option<SignedDuration>,
    /// Why the audit log records nothing, for a header notice.
    audit_unavailable: Option<&'static str>,
}

/// A row filter of a request, checked against the profile: a group of
/// `row.filters`, its value in canonical form, and the value as output
/// shows it (a number made from the parsed value, not the caller's text).
#[derive(Clone)]
struct RowFilter {
    group: ConfigText,
    value: String,
    shown: SafeText,
}

fn row_filter(
    profile_name: &ConfigText,
    profile: &Profile,
    group: &str,
    value: &str,
) -> Result<RowFilter, AppError> {
    let Some(group) = profile.row.filters.iter().find(|f| f.as_str() == group) else {
        return Err(AppError::UnknownFilter {
            profile: profile_name.clone(),
            filters: profile.row.filters.clone(),
        });
    };
    let decimal = matches!(
        profile.types.get(group.as_str()),
        Some(GroupType::Simple(SimpleType::Decimal))
    );
    let value = value.trim();
    if decimal {
        let format = pattern::compile(r"^-?\d{1,20}(\.\d{1,20})?$").expect("a fixed pattern");
        let Some(shown) = SafeText::checked_key(&NormText::new(value), &format) else {
            return Err(AppError::FilterValue {
                group: group.clone(),
                kind: "a decimal number",
            });
        };
        Ok(RowFilter {
            group: group.clone(),
            value: value.to_string(),
            shown,
        })
    } else {
        let Ok(number) = value.parse::<i64>() else {
            return Err(AppError::FilterValue {
                group: group.clone(),
                kind: "an integer",
            });
        };
        Ok(RowFilter {
            group: group.clone(),
            value: number.to_string(),
            shown: SafeText::from(number),
        })
    }
}

/// A filter's search with its group's value put in; `{key}` stays for the
/// usual substitution.
fn filled(search: &Search, group: &ConfigText, value: &str) -> Search {
    let placeholder = format!("{{{group}}}");
    match search {
        Search::Contains(text) => Search::Contains(text.replace(&placeholder, value)),
        Search::Prefix(text) => Search::Prefix(text.replace(&placeholder, value)),
        Search::Field { field, equals } => Search::Field {
            field: field.clone(),
            equals: equals.replace(&placeholder, value),
        },
    }
}

/// What a narrowed fetch left out, from the filter's search: its template
/// with the shown key and value put in.
fn narrowed_notice(filter: &RowFilter, search: &Search, shown_key: &SafeText) -> SafeText {
    let group = SafeText::from(filter.group.clone());
    let (field, parts) = search.parts();
    let mut text = SafeText::default();
    for part in parts {
        match part {
            urdr_config::template::Part::Text(piece) => text.push(&SafeText::from(piece)),
            urdr_config::template::Part::Name(name) if name == "key" => text.push(shown_key),
            urdr_config::template::Part::Name(name) if name == filter.group.as_str() => {
                text.push(&filter.shown)
            }
            urdr_config::template::Part::Name(_) => {}
        }
    }
    let target = match field {
        Some(field) => safe_format!("with ", SafeText::from(field.clone()), " = ", text),
        None => safe_format!("containing '", text, "'"),
    };
    safe_format!(
        "notice: fetch narrowed by filter ",
        group.clone(),
        " = ",
        filter.shown.clone(),
        " to messages ",
        target,
        "; messages without it are not shown, such as rejections logged without ",
        group
    )
}

/// The engine of a profile for a key, with the request's filter.
fn engine<'p>(
    profile: &'p Profile,
    key: &str,
    filter: Option<&RowFilter>,
) -> Result<Engine<'p>, urdr_engine::EngineError> {
    let engine = Engine::new(profile, key)?;
    Ok(match filter {
        Some(filter) => engine.filtered(urdr_engine::Filter {
            group: filter.group.to_string(),
            value: filter.value.clone(),
        }),
        None => engine,
    })
}

/// Expansion values go into a query this many at a time.
const EXPAND_BATCH: usize = 50;

/// What an expansion did, for the header (sources.md, "Expansion").
enum Expanded {
    Done {
        values: usize,
        messages: usize,
        skipped: usize,
        /// The source searched the field as text.
        text_search: bool,
    },
    Stopped {
        values: usize,
        max: usize,
    },
    /// The source's request carries no `{query}` for the field terms.
    Skipped,
}

/// The source of a timeline and what its fetches share.
struct Place<'a> {
    name: &'a ConfigText,
    source: &'a SourceConfig,
    client: Option<&'a Arc<HttpFetch>>,
    window: (Timestamp, Timestamp),
    budget: &'a Budget,
    /// How the profile's terms go to this source.
    terms: &'a Terms<'a>,
    /// The profile, by name, for a refusal of its terms.
    profile: &'a ConfigText,
}

impl Place<'_> {
    /// The terms of one fetch, or the refusal of a field the source gives
    /// no search for, before any request.
    fn prepare(&self, terms: Vec<Term>) -> Result<Prepared, AppError> {
        self.terms
            .prepare(terms)
            .map_err(|_| AppError::PairRefused {
                profile: self.profile.clone(),
                source: self.name.clone(),
            })
    }
}

/// Where handle numbers come from: random in work, counted from 1 in
/// golden output, printed the same way.
pub(crate) enum Ids {
    Random,
    Counted(u64),
}

impl App {
    pub fn new(catalog: Catalog, tokens: Tokenizer) -> Result<Self, String> {
        Self::with_limits(catalog, tokens, MAX_HANDLES, MAX_BYTES)
    }

    /// The stored master and a random epoch of this process (obfuscation.md,
    /// "Epochs"). Without the master, a random one and a header that says
    /// why the tokens cannot be revealed. A link to a profile the catalog
    /// lacks is a warning, not a refusal: one broken link must not turn
    /// every profile off.
    pub fn for_process(
        catalog: Catalog,
        master: Result<[u8; 32], &'static str>,
    ) -> Result<Self, String> {
        for (profile, target) in missing_link_targets(&catalog) {
            tracing::warn!(%profile, %target, "link target profile not configured");
        }
        let random = |e: getrandom::Error| format!("no random bytes for the epoch: {e}");
        match master {
            Ok(master) => Self::new(catalog, Tokenizer::with_master(&master).map_err(random)?),
            Err(reason) => {
                let mut app = Self::new(catalog, Tokenizer::for_process().map_err(random)?)?;
                Arc::get_mut(&mut app.shared)
                    .expect("not shared before it is returned")
                    .unrevealable = Some(reason);
                Ok(app)
            }
        }
    }

    /// For `urd reveal`: the master and the epoch of the output that showed
    /// `token`, looking for the values behind it.
    pub fn for_reveal(
        catalog: Catalog,
        master: &[u8; 32],
        epoch_id: [u8; 8],
        token: &str,
    ) -> Result<Self, String> {
        let tokens = Tokenizer::new(master, epoch_id)
            .watching(token)
            .ok_or_else(|| {
                format!("{token} is not a token: <category:hex> with 12 or 16 digits")
            })?;
        Self::new(catalog, tokens)
    }

    /// The epoch and token scheme of this session, as the timeline header
    /// has them: the CLI prints it before a page of `messages` or
    /// `message`, whose own process has an epoch no header showed.
    pub fn epoch_line(&self) -> SafeText {
        epoch_text(&self.shared)
    }

    /// The canonical values that gave the token `for_reveal` looks for.
    pub fn revealed(&self) -> Vec<String> {
        self.shared.tokens.watched()
    }

    /// The warning for a window that starts before what `source` keeps.
    pub fn before_retention(
        &self,
        source: &str,
        from: Timestamp,
        now: Timestamp,
    ) -> Option<String> {
        let kept = self.shared.catalog.sources.get(source)?.retention()?;
        let kept = SignedDuration::try_from(kept.0).unwrap_or(SignedDuration::MAX);
        let oldest = now.checked_sub(kept).ok()?;
        (from < oldest).then(|| {
            format!(
                "the window starts before the retention of source {source} ({}); the messages behind the token may be gone",
                crate::error::span(kept).as_str()
            )
        })
    }

    pub(crate) fn counted_ids(self) -> Self {
        *lock(&self.ids) = Ids::Counted(0);
        self
    }

    fn next_id(&self) -> u64 {
        match &mut *lock(&self.ids) {
            Ids::Random => random_id(),
            Ids::Counted(last) => {
                *last += 1;
                *last
            }
        }
    }

    pub fn with_limits(
        catalog: Catalog,
        tokens: Tokenizer,
        max_handles: usize,
        max_bytes: usize,
    ) -> Result<Self, String> {
        // Only tokens the model may pass back as a key: of contact
        // categories some profile keys by (mcp.md, "Tokens as input").
        let keyed = catalog
            .profiles
            .values()
            .filter_map(|p| p.key_category.as_deref())
            .filter(|c| catalog.config.class_of(c) == Some(Class::Contact))
            .map(str::to_string);
        let tokens = tokens.remembering(keyed);
        let detectors = Detectors::new(&catalog.config)?;
        let mut maps = BTreeMap::new();
        let mut problems = Vec::new();
        for (name, source) in &catalog.sources {
            if let SourceConfig::Http(config) = source {
                match Compiled::new(config) {
                    Ok(jq) => {
                        maps.insert(name.clone(), Arc::new(jq));
                    }
                    Err(e) => problems.push(format!("source {name}: {e}")),
                }
            }
        }
        if !problems.is_empty() {
            return Err(problems.join("\n"));
        }
        let places = catalog
            .sources
            .keys()
            .map(|name| {
                let state = SourceState {
                    client: OnceLock::new(),
                    busy: Arc::new(Semaphore::new(1)),
                };
                (name.clone(), state)
            })
            .collect();
        Ok(Self {
            shared: Arc::new(Shared {
                catalog,
                detectors,
                tokens,
                maps,
                unrevealable: None,
            }),
            cache: Mutex::new(Cache::new(max_handles, max_bytes)),
            ids: Mutex::new(Ids::Random),
            places,
            secrets: Arc::new(Secrets::environment(Box::new(|name| {
                std::env::var(name).ok()
            }))),
            audit: Arc::new(Audit::none()),
        })
    }

    /// Calls recorded in this audit log instead of none.
    pub fn with_audit(mut self, audit: Arc<Audit>) -> Self {
        self.audit = audit;
        self
    }

    pub fn audit(&self) -> &Audit {
        &self.audit
    }

    /// Text a caller gave, as the audit log may hold it: whole tokens as
    /// they are; anything else through the detectors of personal and
    /// secret categories, without opaque, so an order's UUID stays readable
    /// and a phone becomes a token.
    pub fn audit_text(&self, text: &str) -> String {
        if is_token(text) {
            return text.to_string();
        }
        let scan = self
            .shared
            .detectors
            .scan_personal(&NormText::new(text), &self.shared.tokens);
        let mut widths = Widths::with_long(self.shared.tokens.long_tokens());
        for piece in &scan.pieces {
            if let Piece::Token(token) = piece {
                widths.add(token);
            }
        }
        scan.pieces
            .iter()
            .map(|piece| match piece {
                Piece::Text(text) => text.as_str().to_string(),
                Piece::Token(token) => widths.text(token).to_string(),
                Piece::Key => "<key>".to_string(),
            })
            .collect()
    }

    /// `contains` as the audit log holds it: a whole token as it is, other
    /// text by its length only, since a model may write anything there.
    fn audit_contains(text: &str) -> String {
        if is_token(text) {
            text.to_string()
        } else {
            format!("{} chars", text.chars().count())
        }
    }

    /// Source secrets from these places instead of the environment alone.
    pub fn with_secrets(mut self, secrets: Arc<Secrets>) -> Self {
        self.secrets = secrets;
        self
    }

    fn place(&self, name: &ConfigText) -> &SourceState {
        self.places
            .get(name)
            .expect("App::new keeps a state for every source")
    }

    /// The source's HTTP client in this session, made at its first fetch:
    /// its secrets are looked up then, and its connections
    /// stay open for the next pages and timelines. A failure is not kept.
    /// Two first fetches at once may both make one; the first kept wins.
    fn client(&self, name: &ConfigText, config: &HttpSource) -> Result<Arc<HttpFetch>, AppError> {
        let slot = &self.place(name).client;
        if let Some(client) = slot.get() {
            return Ok(Arc::clone(client));
        }
        let jq = Arc::clone(
            self.shared
                .maps
                .get(name)
                .expect("App::new compiles every HTTP source's jq"),
        );
        let client = HttpFetch::new(name, config, jq, |var| self.secrets.find(var).for_source())
            .map_err(|e| source_error(name, e.into()))?;
        let _ = slot.set(Arc::new(client));
        Ok(Arc::clone(slot.get().expect("set above")))
    }

    /// The key to search for and how the header shows it. A profile with a
    /// `key_category` takes a token this session issued, never a value
    /// from the model, and shows the key as that token; any other profile
    /// takes its key as written (mcp.md, "Tokens as input").
    fn key(
        &self,
        name: &ConfigText,
        profile: &Profile,
        given: &str,
    ) -> Result<(NormText, SafeText), AppError> {
        let tokens = &self.shared.tokens;
        let value = match (&profile.key_category, tokens.resolve(given)) {
            (None, Err(Unresolved::NotAToken)) => given.to_string(),
            (None, _) => {
                return Err(AppError::KeyAsWritten {
                    profile: name.clone(),
                });
            }
            (Some(_), Err(Unresolved::NotAToken)) => {
                return Err(AppError::KeyFromUser {
                    profile: name.clone(),
                });
            }
            (Some(_), Err(Unresolved::Evicted)) => return Err(AppError::TokenGone),
            (Some(_), Err(Unresolved::Unknown)) => return Err(AppError::TokenUnknown),
            (Some(category), Ok(found)) if found.category == category.as_str() => found.canonical,
            (Some(category), Ok(_)) => {
                return Err(AppError::TokenCategory {
                    profile: name.clone(),
                    category: category.clone(),
                });
            }
        };
        let key = NormText::new(&value);
        let format = pattern::compile(&profile.key).map_err(|_| AppError::ProfileConfig {
            profile: name.clone(),
        })?;
        let shown = SafeText::checked_key(&key, &format).ok_or_else(|| AppError::KeyFormat {
            profile: name.clone(),
            format: profile.key.clone(),
            example: profile
                .key_category
                .is_none()
                .then(|| profile.example.clone()),
        })?;
        let shown = match (&profile.key_category, profile.key_shown) {
            (Some(category), _) => {
                let token = tokens.token(category, &value);
                let mut widths = Widths::with_long(tokens.long_tokens());
                widths.add(&token);
                widths.text(&token)
            }
            (None, KeyShown::Scanned) => self.scanned(&key),
            (None, KeyShown::AsWritten) => shown,
        };
        Ok((key, shown))
    }

    /// `text` through the detectors of personal and secret categories, as
    /// [`Self::audit_text`] writes it.
    fn scanned(&self, text: &NormText) -> SafeText {
        let scan = self
            .shared
            .detectors
            .scan_personal(text, &self.shared.tokens);
        let mut widths = Widths::with_long(self.shared.tokens.long_tokens());
        for piece in &scan.pieces {
            if let Piece::Token(token) = piece {
                widths.add(token);
            }
        }
        let mut out = SafeText::default();
        for piece in &scan.pieces {
            match piece {
                Piece::Text(text) => out.push(text),
                Piece::Token(token) => out.push(&widths.text(token)),
                Piece::Key => out.push(&SafeText::literal("<key>")),
            }
        }
        out
    }

    /// The category to ask the user for when `profile` is called without a
    /// key: None for a profile that takes its key as written. A credential
    /// category is refused, since only a server page may ask for it.
    pub fn asked_key(&self, profile: &str) -> Result<Option<String>, AppError> {
        let catalog = &self.shared.catalog;
        let (name, profile) =
            catalog
                .profiles
                .get_key_value(profile)
                .ok_or_else(|| AppError::UnknownProfile {
                    known: catalog.profiles.keys().cloned().collect(),
                })?;
        let Some(category) = &profile.key_category else {
            return Ok(None);
        };
        match catalog.config.class_of(category) {
            Some(Class::Contact) => Ok(Some(category.to_string())),
            _ => Err(AppError::KeyNotLocal {
                profile: name.clone(),
            }),
        }
    }

    /// The key of a command: `--key` for a profile that takes its key as
    /// written; for a sensitive one never `--key`, only what `prompt` reads
    /// at the terminal (None: no terminal), turned into a token.
    pub fn command_line_key(
        &self,
        profile: &str,
        given: Option<&str>,
        prompt: impl FnOnce(&str) -> Option<String>,
    ) -> Result<String, AppError> {
        let catalog = &self.shared.catalog;
        let (name, config) =
            catalog
                .profiles
                .get_key_value(profile)
                .ok_or_else(|| AppError::UnknownProfile {
                    known: catalog.profiles.keys().cloned().collect(),
                })?;
        if config.key_category.is_none() {
            return given
                .map(str::to_string)
                .ok_or_else(|| AppError::KeyMissing {
                    profile: name.clone(),
                });
        }
        if given.is_some() {
            return Err(AppError::KeyOnCommandLine {
                profile: name.clone(),
            });
        }
        let category = self
            .asked_key(profile)?
            .expect("a profile with a key_category");
        let value = prompt(&category).ok_or_else(|| AppError::KeyNeedsTerminal {
            profile: name.clone(),
        })?;
        self.key_token(profile, &value)
    }

    /// The token of a key the user gave for `profile`: it must pass the
    /// category's detector, and its canonical form, the one tokens are made
    /// from, must match the profile's key. The value goes nowhere else; the
    /// token joins the session's map, so the timeline takes it as its key.
    pub fn key_token(&self, profile: &str, value: &str) -> Result<String, AppError> {
        let catalog = &self.shared.catalog;
        let (name, profile) =
            catalog
                .profiles
                .get_key_value(profile)
                .ok_or_else(|| AppError::UnknownProfile {
                    known: catalog.profiles.keys().cloned().collect(),
                })?;
        let Some(category) = &profile.key_category else {
            return Err(AppError::KeyAsWritten {
                profile: name.clone(),
            });
        };
        let refused = || AppError::KeyFromUserFormat {
            profile: name.clone(),
            format: profile.key.clone(),
        };
        let given = NormText::new(value);
        if self.shared.detectors.detects(category, &given) == Some(false) {
            return Err(refused());
        }
        let canonical = self.shared.detectors.canonical_for(category, &given);
        let format = pattern::compile(&profile.key).map_err(|_| AppError::ProfileConfig {
            profile: name.clone(),
        })?;
        if SafeText::checked_key(&NormText::new(&canonical), &format).is_none() {
            return Err(refused());
        }
        let tokens = &self.shared.tokens;
        let token = tokens.token(category, &canonical);
        let mut widths = Widths::with_long(tokens.long_tokens());
        widths.add(&token);
        Ok(widths.text(&token).to_string())
    }

    /// The configured sources as the model sees them: no url, no auth.
    pub fn sources(&self) -> SafeText {
        crate::listing::sources(&self.shared.catalog)
    }

    /// The configured profiles: what each is for and how to call it.
    pub fn profiles(&self) -> SafeText {
        crate::listing::profiles(&self.shared.catalog)
    }

    pub async fn timeline(&self, request: &TimelineRequest<'_>) -> Result<SafeText, AppError> {
        let handle = self.open(request).await?;
        self.opened_page(&handle)
    }

    /// The CLI's line to go on from a handle in another process: the same
    /// request with the window explicit and the number of messages to expect.
    pub fn continuation(&self, handle: &str) -> Result<SafeText, AppError> {
        let id = cache::parse(handle).ok_or(AppError::UnknownHandle)?;
        let handle = lock(&self.cache).get(id)?;
        let scanned = self
            .shared
            .catalog
            .profiles
            .get(handle.profile.as_str())
            .is_some_and(|p| p.key_shown == KeyShown::Scanned);
        Ok(safe_format!(
            "rerun: urd messages ",
            handle.arguments.clone(),
            " --expect-messages ",
            SafeText::from(handle.messages.len()),
            SafeText::literal(if scanned {
                "\nadd --key with the phrase as given: the header shows it scanned"
            } else {
                ""
            })
        ))
    }

    /// The window of `handle` and the number of messages it holds, for a
    /// session to fetch the same messages again in `urd reveal`.
    pub fn handle_window(&self, handle: &str) -> Result<((Timestamp, Timestamp), usize), AppError> {
        let id = cache::parse(handle).ok_or(AppError::UnknownHandle)?;
        let handle = lock(&self.cache).get(id)?;
        Ok((handle.window, handle.messages.len()))
    }

    /// The epoch of this session, 16 hex digits as the header shows it.
    pub fn epoch(&self) -> SafeText {
        self.shared.tokens.epoch()
    }

    /// Refuses when the window of `handle` holds another number of messages
    /// than `expected`.
    pub fn expect_messages(&self, handle: &str, expected: usize) -> Result<(), AppError> {
        let id = cache::parse(handle).ok_or(AppError::UnknownHandle)?;
        let now = lock(&self.cache).get(id)?.messages.len();
        if now == expected {
            Ok(())
        } else {
            Err(AppError::MessagesChanged { now, expected })
        }
    }

    /// Fetches, analyzes and sanitizes, keeps the result under a new handle
    /// and returns its name. The fetch is I/O; parsing, the engine and
    /// sanitizing run on a blocking thread (architecture.md, "Concurrency").
    /// A caller that drops the future (a cancelled MCP request) leaves no
    /// handle: it is kept only after the analysis is awaited.
    pub async fn open(&self, request: &TimelineRequest<'_>) -> Result<String, AppError> {
        let result = self.open_unaudited(request).await;
        let mut fields = vec![
            ("epoch", Field::text(self.shared.tokens.epoch().as_str())),
            ("profile", Field::long(self.audit_text(request.profile))),
            ("source", Field::long(self.audit_text(request.source))),
            ("key", Field::long(self.audit_text(request.key))),
        ];
        fields.extend(request.from.map(|t| ("from", Field::text(t.to_string()))));
        fields.extend(request.to.map(|t| ("to", Field::text(t.to_string()))));
        if let Some((group, value)) = request.filter {
            fields.push((
                "filter",
                Field::long(format!(
                    "{}={}",
                    self.audit_text(group),
                    self.audit_text(value)
                )),
            ));
        }
        match &result {
            Ok(name) => {
                fields.push(("handle", Field::text(name.as_str())));
                let handle = cache::parse(name).and_then(|id| lock(&self.cache).get(id).ok());
                if let Some(handle) = handle {
                    fields.push(("messages", Field::number(handle.messages.len())));
                    let mut tokens = BTreeMap::new();
                    for message in &handle.messages {
                        message.count_tokens(&mut tokens);
                    }
                    let tokens = tokens
                        .into_iter()
                        .map(|(category, count)| (category, serde_json::Value::from(count)))
                        .collect();
                    fields.push(("tokens", Field::Short(serde_json::Value::Object(tokens))));
                }
            }
            Err(error) => fields.push(("refused", Field::long(error.text().as_str()))),
        }
        self.audit.record("timeline", fields);
        result
    }

    async fn open_unaudited(&self, request: &TimelineRequest<'_>) -> Result<String, AppError> {
        let started = std::time::Instant::now();
        let id = self.next_id();
        let shared = Arc::clone(&self.shared);
        let catalog = &shared.catalog;
        let (name, profile) = catalog
            .profiles
            .get_key_value(request.profile)
            .ok_or_else(|| AppError::UnknownProfile {
                known: catalog.profiles.keys().cloned().collect(),
            })?;
        let (source_name, source) =
            catalog
                .sources
                .get_key_value(request.source)
                .ok_or_else(|| AppError::UnknownSource {
                    known: catalog.sources.keys().cloned().collect(),
                })?;
        // Before the key, the credentials and any request: the pair as
        // urd profile check --source sees it.
        let terms =
            Terms::new(&catalog.config, profile, source_name.as_str(), source).map_err(|_| {
                AppError::PairRefused {
                    profile: name.clone(),
                    source: source_name.clone(),
                }
            })?;
        if profile.window == WindowMode::Explicit
            && (request.from.is_none() || request.to.is_none())
        {
            return Err(AppError::WindowRequired {
                profile: name.clone(),
            });
        }
        let (key, shown_key) = self.key(name, profile, request.key)?;
        let filter = request
            .filter
            .map(|(group, value)| row_filter(name, profile, group, value))
            .transpose()?;
        // A filter with filter_search narrows the fetch: its terms replace
        // the profile's, since the backend joins terms with OR.
        let narrowed = filter.as_ref().and_then(|f| {
            profile
                .row
                .filter_search
                .get(f.group.as_str())
                .map(|search| filled(search, &f.group, &f.value))
        });
        let search = match &narrowed {
            Some(search) => vec![search.clone()],
            None => profile.search.clone(),
        };
        let max_window = source
            .max_window()
            .map(|span| SignedDuration::try_from(span.0).unwrap_or(SignedDuration::MAX));
        let window = window(
            request.from,
            request.to,
            request.now,
            max_window,
            source_name,
        )?;
        // A hint, never a refusal: the backend may keep more than it says.
        let retention = source
            .retention()
            .map(|span| SignedDuration::try_from(span.0).unwrap_or(SignedDuration::MAX));
        let before_retention = retention.filter(|kept| {
            request
                .now
                .checked_sub(*kept)
                .is_ok_and(|oldest| window.0 < oldest)
        });
        let client = match source {
            SourceConfig::Http(config) => Some(self.client(source_name, config)?),
            SourceConfig::File(_) => None,
        };
        // One budget for the timeline: the main fetch, its retries and the
        // expansion batches.
        let budget = match source {
            SourceConfig::Http(config) => Budget::new(config.max_requests()),
            SourceConfig::File(_) => Budget::unlimited(),
        };
        let at = Place {
            name: source_name,
            source,
            client: client.as_ref(),
            window,
            budget: &budget,
            terms: &terms,
            profile: name,
        };
        let filters = &profile.row.filters;
        // The source is busy for the network part only: the analysis
        // below runs without it.
        let busy = Arc::clone(&self.place(source_name).busy);
        let (permit, waited) = match Arc::clone(&busy).try_acquire_owned() {
            Ok(permit) => (permit, None),
            Err(_) => {
                let queued = std::time::Instant::now();
                let permit = busy.acquire_owned().await.expect("never closed");
                (permit, Some(queued.elapsed()))
            }
        };
        // The whole call keeps within max_fetch_time, the wait included:
        // an MCP client gives up on a call that runs too long, and a fetch
        // that cannot finish one request only loads the backend.
        let limits = match source {
            SourceConfig::Http(config) => Some((config.max_fetch_time.0, config.timeout.0)),
            SourceConfig::File(_) => None,
        };
        let left = limits
            .map(|(max, _)| (started + max).saturating_duration_since(std::time::Instant::now()));
        if let (Some(waited), Some((max, timeout)), Some(left)) = (waited, limits, left)
            && left < timeout
        {
            return Err(busy_source(source_name, waited, Some(left), max));
        }
        let network = async {
            let fetched = fetch(&at, &search, &key)
                .await
                .map_err(|e| e.with_filters(filters))?;
            match &profile.expand {
                Some(expand) => {
                    let (fetched, first, expansion) =
                        expand_fetch(&shared, name, &at, &key, filter.clone(), expand, fetched)
                            .await
                            .map_err(|e| e.with_filters(filters))?;
                    Ok((fetched, first, Some(expansion)))
                }
                None => Ok((fetched, None, None)),
            }
        };
        let (fetched, first, expansion) = match (left, limits) {
            (Some(left), Some((max, _))) => tokio::time::timeout(left, network)
                .await
                .unwrap_or_else(|_| {
                    Err(match waited {
                        Some(waited) => busy_source(source_name, waited, None, max),
                        None => source_error(
                            source_name,
                            FetchError::Paging(PagingError::Deadline { after: max }),
                        ),
                    })
                })?,
            _ => network.await?,
        };
        drop(permit);
        let analysis = Analysis {
            id,
            name: name.clone(),
            source_name: source_name.clone(),
            key,
            shown_key,
            window,
            started,
            first,
            expansion,
            filter,
            narrowed: narrowed.is_some(),
            retention,
            before_retention,
            audit_unavailable: self.audit.unavailable(),
        };
        let handle = tokio::task::spawn_blocking(move || Self::analyze(&shared, analysis, fetched))
            .await
            .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))?;
        lock(&self.cache).insert(handle);
        Ok(format!("h-{id:016x}"))
    }

    /// The blocking part of `open`: identify, decode, the engine, the
    /// sanitizer, row links and the header, as a handle to keep.
    fn analyze(shared: &Shared, analysis: Analysis, page: Page) -> Result<Handle, AppError> {
        let Page { records, notices } = page;
        let Analysis {
            id,
            name,
            source_name,
            key,
            shown_key,
            window,
            started,
            first,
            expansion,
            filter,
            narrowed,
            retention,
            before_retention,
            audit_unavailable,
        } = analysis;
        let profile = shared
            .catalog
            .profiles
            .get(name.as_str())
            .expect("the profile was looked up before the fetch");
        // Every record keeps the id the fetch gave it.
        let mut records = records;
        pipeline::sort(&mut records);
        let not_carried: usize = records.iter().map(|r| r.dropped.len()).sum();
        // By position, as the messages: the collector's keys of a record.
        let (sorted, carried): (Vec<(InternalId, Message)>, Vec<Option<Carried>>) = records
            .into_iter()
            .map(|r| ((r.id, r.message), r.carried))
            .unzip();
        let expanded: Vec<bool> = sorted
            .iter()
            .map(|(id, _)| first.as_ref().is_some_and(|ids| !ids.contains(id)))
            .collect();
        let messages: Vec<&Message> = sorted.iter().map(|(_, m)| m).collect();
        // Parsed once, for both lanes (architecture.md, "Pipeline").
        let texts: Vec<_> = messages.iter().map(|m| tree::text(&m.text).tree).collect();
        let fields: Vec<_> = messages
            .iter()
            .map(|m| tree::fields(&m.fields).tree)
            .collect();
        let engine =
            engine(profile, &key, filter.as_ref()).map_err(|_| AppError::ProfileConfig {
                profile: name.clone(),
            })?;
        // `roots` is by position in `sorted`, as `messages`, `texts` and
        // `fields` are.
        let urdr_engine::Analyzed { report, roots } =
            engine.run_sorted(&sorted, texts.clone(), fields.clone(), &expanded);
        let without_group = filter.as_ref().map_or(0, |f| {
            report
                .rows
                .iter()
                .filter(|row| !row.values.contains_key(f.group.as_str()))
                .count()
        });
        let sanitizer = Sanitizer::new(
            &shared.catalog.config,
            profile,
            &shared.detectors,
            &shared.tokens,
            Some(&key),
        )
        .map_err(|_| AppError::ProfileConfig {
            profile: name.clone(),
        })?
        .with_links(link_targets(&shared.catalog, profile))
        .with_projections(&profile.service_value_paths());
        let mut counts = Counts::default();
        let safe: Vec<SafeMessage> = messages
            .iter()
            .zip(&texts)
            .zip(&fields)
            .zip(&carried)
            .zip(&roots)
            .map(|((((message, text), fields), carried), root)| {
                // The rule the engine applied names the JSON in the text,
                // else the service's [[json_root]].
                let root = root.as_deref();
                let safe = match carried {
                    Some(carried) => {
                        sanitizer.logical_message(message, text, fields, root, carried)
                    }
                    None => sanitizer.message(message, text, fields, root),
                };
                counts.hidden += safe.counts.hidden;
                counts.merged += safe.counts.merged;
                counts.ambiguous += safe.counts.ambiguous;
                counts.allow_on_object += safe.counts.allow_on_object;
                counts.refused += safe.counts.refused;
                safe
            })
            .collect();
        // Once, over every message the handle keeps, the expansion's too:
        // no page or filter changes how times read.
        let days = urdr_render::Days::of(safe.iter().map(|m| m.time));
        // What protects a field a value of the report was read from: its
        // record by id, the field found in it as the engine found it.
        let position: HashMap<InternalId, usize> = sorted
            .iter()
            .enumerate()
            .map(|(i, (id, _))| (*id, i))
            .collect();
        let resolve = |read: &FieldRef| {
            let &i = position.get(&read.message)?;
            sanitizer.field_decision(&fields[i], &texts[i], read, carried[i].as_ref())
        };
        // The engine counted services over these same messages.
        let service_of: HashMap<&str, usize> = report
            .services
            .iter()
            .enumerate()
            .map(|(i, s)| (s.service.text.as_str(), i))
            .collect();
        let services: Vec<usize> = messages
            .iter()
            .map(|m| service_of[m.service.as_str()])
            .collect();
        // Under rules-only no field reaches output, and every message would
        // count as one without the field.
        let fields = match shared.catalog.config.text_for(profile) {
            TextMode::Full => profile.service_values.len(),
            TextMode::RulesOnly => 0,
        };
        let values = service_values(&safe, &services, fields);
        let report = sanitizer.report(report, resolve);
        let rows: Vec<Vec<usize>> = report
            .report
            .rows
            .iter()
            .map(|row| row.messages.iter().map(|id| id.position()).collect())
            .collect();
        let links = row_links(&safe, &rows, &profile.correlate);

        let handle_name = safe_format!("h-", SafeText::hex(id));
        let source_text = SafeText::from(source_name.clone());
        let profile_text = SafeText::from(name.clone());
        // Fractions of a second stay: a message at the edge of the window
        // would fall out of a rerun cut to whole seconds.
        let from = SafeText::time(window.0, "%Y-%m-%dT%H:%M:%S%.fZ");
        let to = SafeText::time(window.1, "%Y-%m-%dT%H:%M:%S%.fZ");
        // A scanned key is not the key: the call needs the phrase as given.
        let rerun_key = match profile.key_shown {
            KeyShown::AsWritten => shown_key.clone(),
            KeyShown::Scanned => SafeText::literal("(the phrase as given)"),
        };
        let rerun = safe_format!(
            "timeline(profile=",
            profile_text.clone(),
            ", key=",
            rerun_key,
            ", source=",
            source_text.clone(),
            ", from=",
            from.clone(),
            ", to=",
            to.clone(),
            filter
                .as_ref()
                .map_or(SafeText::default(), |f| safe_format!(
                    ", filter=",
                    SafeText::from(f.group.clone()),
                    "=",
                    f.shown.clone()
                )),
            ")"
        );
        // A sensitive key is asked again by the next command: its token
        // means nothing in another process. A scanned key is not the key:
        // `continuation` says to add it.
        let key_argument = match (&profile.key_category, profile.key_shown) {
            (None, KeyShown::AsWritten) => safe_format!(" --key ", shown_key.clone()),
            _ => SafeText::default(),
        };
        let arguments = safe_format!(
            "--profile ",
            profile_text.clone(),
            key_argument,
            " --source ",
            source_text.clone(),
            " --from ",
            from,
            " --to ",
            to,
            filter
                .as_ref()
                .map_or(SafeText::default(), |f| safe_format!(
                    " --filter ",
                    SafeText::from(f.group.clone()),
                    "=",
                    f.shown.clone()
                ))
        );
        let mut header = safe_format!(
            "handle: ",
            handle_name.clone(),
            " | ",
            epoch_text(shared),
            "\nkey ",
            shown_key,
            " | profile ",
            profile_text,
            " | source ",
            source_text,
            " | ",
            window_text(window),
            " | ",
            SafeText::from(safe.len()),
            " messages",
            // The day of the messages found, apart from the window asked.
            days.date()
                .map_or(SafeText::default(), |date| safe_format!(" on ", date)),
            // Limits refuse a fetch rather than cut it; only a full page of
            // a source without paging may have lost some.
            SafeText::literal(
                if notices.iter().any(|n| matches!(n, Notice::PageFull { .. })) {
                    ""
                } else {
                    " (fetch complete)"
                }
            )
        );
        if let Some(filter) = &filter {
            let group = SafeText::from(filter.group.clone());
            header = safe_format!(
                header,
                "\nfilter ",
                group.clone(),
                " = ",
                filter.shown.clone()
            );
            if without_group > 0 {
                header = safe_format!(
                    header,
                    "; ",
                    SafeText::from(without_group),
                    " rows without ",
                    group,
                    " kept"
                );
            }
        }
        let sanitized = sanitized_counts(&counts, &report.counts, not_carried);
        if !sanitized.as_str().is_empty() {
            header = safe_format!(header, "\nsanitized: ", sanitized);
        }
        if let (true, Some(filter)) = (narrowed, &filter) {
            let search = &profile.row.filter_search[filter.group.as_str()];
            header = safe_format!(header, "\n", narrowed_notice(filter, search, &shown_key));
        }
        for found in &notices {
            header = safe_format!(header, "\n", notice(&source_name, profile, found));
        }
        if let (Some(expanded), Some(expand)) = (&expansion, &profile.expand) {
            header = safe_format!(
                header,
                "\n",
                expansion_notice(&source_name, &expand.field, expanded)
            );
        }
        if let Some(kept) = before_retention {
            let kept = crate::error::span(kept);
            header = safe_format!(
                header,
                "\nnotice: window starts before the retention of source ",
                SafeText::from(source_name.clone()),
                " (",
                kept.clone(),
                "); messages older than ",
                kept,
                " may be missing"
            );
        }
        if let Some(reason) = audit_unavailable {
            header = safe_format!(
                header,
                "\nnotice: audit log unavailable (",
                SafeText::literal(reason),
                "); this run is not recorded"
            );
        }
        if safe.is_empty() {
            header = safe_format!(
                header,
                "\n\nNo messages in the window. The window is the time a message reached the source, not the time in the data."
            );
            if retention.is_none() {
                header = safe_format!(header, " The source may not keep messages this old.");
            }
        }
        let long = shared.tokens.long_tokens();
        let bytes = safe
            .iter()
            .enumerate()
            .map(|(i, m)| {
                urdr_render::message(ExternalId::from_position(i), m, &long)
                    .as_str()
                    .len()
            })
            .sum();
        // Counts, handles and configured names only (architecture.md,
        // "urdr's own logs").
        tracing::info!(
            handle = %handle_name,
            profile = %name,
            source = %source_name,
            messages = safe.len(),
            rows = rows.len(),
            hidden = counts.hidden,
            elapsed_ms = started.elapsed().as_millis(),
            "timeline"
        );
        Ok(Handle {
            id,
            name: handle_name,
            header,
            profile: name,
            report,
            messages: safe,
            rows,
            window,
            days,
            row_links: links,
            service_values: values,
            rerun,
            arguments,
            bytes,
        })
    }

    /// The report of a handle again, rows from `offset`, without a fetch.
    pub fn timeline_page(&self, handle: &str, offset: usize) -> Result<SafeText, AppError> {
        self.audited_page(handle, ("offset", offset), None)
    }

    /// The events of a handle that found no row, from event `from` (from
    /// 0), and nothing else, without a fetch.
    pub fn unattached_page(&self, handle: &str, from: usize) -> Result<SafeText, AppError> {
        self.audited_page(handle, ("unattached", from), Some(from))
    }

    fn audited_page(
        &self,
        handle: &str,
        (name, n): (&'static str, usize),
        unattached: Option<usize>,
    ) -> Result<SafeText, AppError> {
        let offset = if unattached.is_some() { 0 } else { n };
        let result = self.timeline_page_unaudited(handle, offset, unattached);
        let mut fields = vec![
            ("epoch", Field::text(self.shared.tokens.epoch().as_str())),
            ("handle", Field::long(self.audit_text(handle))),
            (name, Field::number(n)),
        ];
        if let Err(error) = &result {
            fields.push(("refused", Field::long(error.text().as_str())));
        }
        self.audit.record("timeline page", fields);
        result
    }

    /// The first page of a handle `open` just made and recorded.
    pub fn opened_page(&self, handle: &str) -> Result<SafeText, AppError> {
        self.timeline_page_unaudited(handle, 0, None)
    }

    fn timeline_page_unaudited(
        &self,
        handle: &str,
        offset: usize,
        unattached: Option<usize>,
    ) -> Result<SafeText, AppError> {
        let id = cache::parse(handle).ok_or(AppError::UnknownHandle)?;
        let handle = lock(&self.cache).get(id)?;
        let profile = profile(&self.shared.catalog, &handle.profile)?;
        if handle.messages.is_empty() {
            return Ok(handle.header.clone());
        }
        Ok(urdr_render::timeline(&Timeline {
            header: handle.header.clone(),
            report: &handle.report,
            profile,
            handle: handle.name.clone(),
            row_links: handle.row_links.clone(),
            service_values: handle.service_values.clone(),
            days: handle.days,
            offset,
            unattached,
            budget: BUDGET,
            long: self.shared.tokens.long_tokens(),
            messages: &handle.messages,
        }))
    }

    pub fn messages(&self, request: &MessagesRequest) -> Result<SafeText, AppError> {
        let result = self.messages_unaudited(request);
        let mut fields = vec![
            ("epoch", Field::text(self.shared.tokens.epoch().as_str())),
            ("handle", Field::long(self.audit_text(request.handle))),
            ("offset", Field::number(request.offset)),
        ];
        fields.extend(request.limit.map(|n| ("limit", Field::number(n))));
        for (name, value) in [
            ("row", request.row),
            ("service", request.service),
            ("level", request.level),
        ] {
            fields.extend(value.map(|v| (name, Field::long(self.audit_text(v)))));
        }
        fields.extend(
            request
                .contains
                .map(|c| ("contains", Field::long(Self::audit_contains(c)))),
        );
        if let Err(error) = &result {
            fields.push(("refused", Field::long(error.text().as_str())));
        }
        self.audit.record("messages", fields);
        result
    }

    fn messages_unaudited(&self, request: &MessagesRequest) -> Result<SafeText, AppError> {
        let id = cache::parse(request.handle).ok_or(AppError::UnknownHandle)?;
        let handle = lock(&self.cache).get(id)?;
        let long = self.shared.tokens.long_tokens();
        let level = request.level.map(level).transpose()?;
        let row: Option<&Vec<usize>> = match request.row {
            None => None,
            Some(text) => Some(
                text.strip_prefix('r')
                    .and_then(|n| n.parse::<usize>().ok())
                    .and_then(|n| n.checked_sub(1))
                    .and_then(|i| handle.rows.get(i))
                    .ok_or(AppError::NoRow {
                        rows: handle.rows.len(),
                    })?,
            ),
        };
        // Filters see sanitized text only (mcp.md, "Filters work on
        // pseudonymized text only").
        let matching: Vec<(ExternalId, &SafeMessage)> = handle
            .messages
            .iter()
            .enumerate()
            .filter(|(i, m)| {
                let id = ExternalId::from_position(*i);
                let card = urdr_render::message(id, m, &long);
                row.is_none_or(|r| r.contains(i))
                    && level.is_none_or(|l| m.level == l)
                    && request
                        .service
                        .is_none_or(|s| card.as_str().split_whitespace().nth(3) == Some(s))
                    && request.contains.is_none_or(|c| card.as_str().contains(c))
            })
            .map(|(i, m)| (ExternalId::from_position(i), m))
            .collect();
        tracing::debug!(
            handle = %handle.name,
            matching = matching.len(),
            offset = request.offset,
            "messages"
        );
        let limit = request.limit.unwrap_or(LIMIT).clamp(1, MAX_LIMIT);
        let page: Vec<_> = matching
            .iter()
            .skip(request.offset)
            .take(limit)
            .copied()
            .collect();
        let first = matching
            .first()
            .map(|(id, m)| urdr_render::message(*id, m, &long));
        // Under rules-only a card is its head alone: the width is not used.
        let config = &self.shared.catalog.config;
        let card_width = match self.shared.catalog.profiles.get(handle.profile.as_str()) {
            Some(profile) if config.text_for(profile) == TextMode::Full => profile.card_width,
            _ => None,
        };
        Ok(urdr_render::cards(
            &page,
            matching.len(),
            &handle.name,
            &urdr_render::Filters {
                repeated: next_filters(request, first.as_ref()),
                contains: request.contains,
            },
            request.offset,
            handle.days,
            &long,
            card_width,
        ))
    }

    /// [`Self::message_with`] folded, naming the call that unfolds.
    pub fn message(&self, handle: &str, id: &str) -> Result<SafeText, AppError> {
        self.message_with(handle, id, false, Unfold::Call)
    }

    /// One message; with `full`, the values its profile folds unfolded.
    pub fn message_with(
        &self,
        handle: &str,
        id: &str,
        full: bool,
        unfold: Unfold,
    ) -> Result<SafeText, AppError> {
        let result = self.message_unaudited(handle, id, full, unfold);
        let mut fields = vec![
            ("epoch", Field::text(self.shared.tokens.epoch().as_str())),
            ("handle", Field::long(self.audit_text(handle))),
            ("id", Field::long(self.audit_text(id))),
            ("full", Field::flag(full)),
        ];
        if let Err(error) = &result {
            fields.push(("refused", Field::long(error.text().as_str())));
        }
        self.audit.record("message", fields);
        result
    }

    fn message_unaudited(
        &self,
        handle: &str,
        id: &str,
        full: bool,
        unfold: Unfold,
    ) -> Result<SafeText, AppError> {
        let handle_id = cache::parse(handle).ok_or(AppError::UnknownHandle)?;
        let handle = lock(&self.cache).get(handle_id)?;
        let position = id
            .strip_prefix('m')
            .and_then(|n| n.parse::<usize>().ok())
            .and_then(|n| n.checked_sub(1))
            .filter(|&p| p < handle.messages.len())
            .ok_or(AppError::NoMessage {
                messages: handle.messages.len(),
            })?;
        let id = ExternalId::from_position(position);
        let message = &handle.messages[position];
        let long = self.shared.tokens.long_tokens();
        let folds = match self.shared.catalog.profiles.get(handle.profile.as_str()) {
            Some(profile) if !full => profile.folds.as_slice(),
            _ => &[],
        };
        if folds.is_empty() {
            return Ok(urdr_render::message(id, message, &long));
        }
        let folders: Vec<Folder> = folds.iter().map(Folder::new).collect();
        let unfold = match unfold {
            Unfold::Call => safe_format!(
                "message(handle=",
                handle.name.clone(),
                ", id=",
                SafeText::from(id),
                ", full=true)"
            ),
            Unfold::Flag => SafeText::literal("rerun with --full"),
        };
        Ok(urdr_render::folded_message(
            id, message, &long, &folders, &unfold,
        ))
    }
}

/// How a folded `message` says to get it unfolded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unfold {
    /// `message(handle=..., id=..., full=true)`, for MCP.
    Call,
    /// `rerun with --full`, for the CLI.
    Flag,
}

/// The targets of a profile's links that the catalog configures: their key
/// format and key category.
fn link_targets(catalog: &Catalog, profile: &Profile) -> BTreeMap<String, LinkTarget> {
    profile
        .links
        .iter()
        .filter_map(|link| {
            let target = catalog.profiles.get(link.profile.as_str())?;
            // A scanned key is no key to follow, and its broad format would
            // print a value of the log as written: dropped and counted.
            if target.key_shown == KeyShown::Scanned {
                return None;
            }
            let key = pattern::compile(&target.key).ok()?;
            let category = target.key_category.as_deref().map(str::to_string);
            Some((link.profile.to_string(), LinkTarget { key, category }))
        })
        .collect()
}

/// Links to profiles the catalog does not configure; the server starts
/// anyway and such links are dropped and counted at run time.
fn missing_link_targets(catalog: &Catalog) -> Vec<(ConfigText, ConfigText)> {
    catalog
        .profiles
        .iter()
        .flat_map(|(name, profile)| {
            profile
                .links
                .iter()
                .filter(|link| !catalog.profiles.contains_key(link.profile.as_str()))
                .map(move |link| (name.clone(), link.profile.clone()))
        })
        .collect()
}

fn profile<'c>(catalog: &'c Catalog, name: &ConfigText) -> Result<&'c Profile, AppError> {
    catalog
        .profiles
        .get(name.as_str())
        .ok_or_else(|| AppError::UnknownProfile {
            known: catalog.profiles.keys().cloned().collect(),
        })
}

pub(crate) fn random_id() -> u64 {
    let mut bytes = [0; 8];
    // Without randomness from the system no handle is safe to hand out.
    getrandom::fill(&mut bytes).expect("the system gives random bytes");
    u64::from_le_bytes(bytes)
}

/// A time argument by mcp.md, "Time": ISO-8601, UTC when written without a
/// zone, a bare date at midnight UTC. `name` is the argument, for the error.
pub fn parse_time(name: &'static str, text: &str) -> Result<Timestamp, AppError> {
    let utc = jiff::tz::TimeZone::UTC;
    text.parse::<Timestamp>()
        .ok()
        .or_else(|| {
            let civil = text.parse::<jiff::civil::DateTime>().ok().or_else(|| {
                text.parse::<jiff::civil::Date>()
                    .ok()
                    .map(|d| d.at(0, 0, 0, 0))
            })?;
            utc.to_timestamp(civil).ok()
        })
        .ok_or(AppError::Time { name })
}

/// The window by mcp.md, "Time": none -> the last 24 hours; only `from` ->
/// until now; only `to` -> 24 hours before it. A source's `max_window`
/// shortens the default span; a window the caller set wider is refused.
fn window(
    from: Option<Timestamp>,
    to: Option<Timestamp>,
    now: Timestamp,
    max: Option<SignedDuration>,
    source: &ConfigText,
) -> Result<(Timestamp, Timestamp), AppError> {
    let day = SignedDuration::from_hours(24);
    let span = max.map_or(day, |max| max.min(day));
    let (from, to) = match (from, to) {
        (Some(from), Some(to)) => (from, to),
        (Some(from), None) => (from, now),
        (None, Some(to)) => (to - span, to),
        (None, None) => (now - span, now),
    };
    if from >= to {
        return Err(AppError::EmptyWindow);
    }
    let asked = to.duration_since(from);
    match max {
        Some(max) if asked > max => Err(AppError::WindowTooWide {
            source: source.clone(),
            asked,
            max,
        }),
        _ => Ok((from, to)),
    }
}

/// `epoch 7c41a2d9e0b35f18 | tokens 2`, with the reason when the tokens
/// cannot be revealed.
fn epoch_text(shared: &Shared) -> SafeText {
    safe_format!(
        "epoch ",
        shared.tokens.epoch(),
        shared
            .unrevealable
            .map_or(SafeText::default(), |reason| safe_format!(
                " (not revealable: ",
                SafeText::literal(reason),
                ")"
            )),
        " | tokens ",
        SafeText::from(u64::from(TOKEN_SCHEME))
    )
}

fn window_text(window: (Timestamp, Timestamp)) -> SafeText {
    let (from, to) = window;
    let same_day = from.strftime("%Y-%m-%d").to_string() == to.strftime("%Y-%m-%d").to_string();
    let end = if same_day {
        SafeText::time(to, "%H:%M:%S")
    } else {
        SafeText::time(to, "%Y-%m-%d %H:%M:%S")
    };
    safe_format!(SafeText::time(from, "%Y-%m-%d %H:%M:%S"), "..", end, " UTC")
}

/// What sanitizing hid or joined, only the counts that are not zero.
fn sanitized_counts(
    messages: &Counts,
    report: &urdr_sanitize::report::ReportCounts,
    not_carried: usize,
) -> SafeText {
    let parts = [
        ("hidden ", messages.hidden),
        ("merged ", messages.merged + report.merged),
        ("invalid ", report.invalid),
        ("cut ", report.cut),
        ("links dropped ", report.links_dropped),
        ("report values hidden ", report.hidden),
        ("ambiguous paths ", messages.ambiguous),
        ("allowed objects ", messages.allow_on_object),
        ("fields not carried ", not_carried),
        ("fields hidden by source policy ", messages.refused),
    ];
    let mut out = SafeText::default();
    for (label, count) in parts.into_iter().filter(|(_, n)| *n > 0) {
        if !out.as_str().is_empty() {
            out.push(&SafeText::literal(", "));
        }
        out.push(&safe_format!(
            SafeText::literal(label),
            SafeText::from(count)
        ));
        if label == "hidden " {
            out.push(&SafeText::literal(
                " (values of fields and JSON keys the profile does not allow; hiding does not remove messages)",
            ));
        }
    }
    out
}

/// The filters of a `messages` request as its next page repeats them,
/// `, row=r2, level=error`. A filter is said back only as part of `card`, a
/// message it matched: what the caller wrote is shown only once it is in
/// the output already.
fn next_filters(request: &MessagesRequest, card: Option<&SafeText>) -> SafeText {
    let mut out = SafeText::default();
    let Some(card) = card else {
        return out;
    };
    let shown = |text: Option<&str>| text.and_then(|t| card.part(t));
    if let Some(row) = request
        .row
        .and_then(|r| r.strip_prefix('r'))
        .and_then(|n| n.parse::<usize>().ok())
    {
        out = safe_format!(out, ", row=r", SafeText::from(row));
    }
    if let Some(service) = shown(request.service) {
        out = safe_format!(out, ", service=", service);
    }
    if let Some(level) = request.level.and_then(|l| level(l).ok()) {
        let name = match level {
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
            Level::Debug => "debug",
            Level::Unknown => "unknown",
        };
        out = safe_format!(out, ", level=", SafeText::literal(name));
    }
    if let Some(contains) = shown(request.contains) {
        out = safe_format!(out, ", contains=\"", contains.escaped_for_quotes(), "\"");
    }
    if let Some(limit) = request.limit {
        out = safe_format!(out, ", limit=", SafeText::from(limit));
    }
    out
}

fn level(text: &str) -> Result<Level, AppError> {
    match text {
        "error" => Ok(Level::Error),
        "warn" => Ok(Level::Warn),
        "info" => Ok(Level::Info),
        "debug" => Ok(Level::Debug),
        "unknown" => Ok(Level::Unknown),
        _ => Err(AppError::Level),
    }
}

/// The messages of the window that may concern the key, by the profile's
/// search terms.
async fn fetch(at: &Place<'_>, search: &[Search], key: &NormText) -> Result<Page, AppError> {
    let prepared = at.prepare(urdr_source::terms(search, key))?;
    let request = Request {
        terms: prepared.backend,
        key: key.to_string(),
        from: at.window.0,
        to: at.window.1,
        max_messages: at.source.max_messages(),
        budget: at.budget.clone(),
    };
    let fetched = fetch_from(at, &request)
        .await
        .map_err(|e| source_error(at.name, e))?;
    let mut notices = fetched.notices;
    notices.extend(at.terms.notices(&prepared.as_text));
    // The backend's match is coarse; the file source's is the reference,
    // and the result is the intersection of the two. The source's filter
    // is checked the same way.
    let kept = at.terms.keep(
        fetched.messages,
        filter_of(at.source),
        &prepared.local,
        &mut Scope::default(),
    );
    if kept.filtered > 0 {
        notices.push(Notice::FilterNotMatched {
            count: kept.filtered,
        });
    }
    if kept.unmatched > 0 {
        notices.push(Notice::NotMatched {
            count: kept.unmatched,
        });
    }
    Ok(Page {
        records: kept.records,
        notices,
    })
}

/// The filter of a source, which every message it returns must meet.
fn filter_of(source: &SourceConfig) -> Option<&Filter> {
    match source {
        SourceConfig::Http(http) => http.filter.as_ref(),
        SourceConfig::File(_) => None,
    }
}

/// One request to the source, as the backend answers it.
async fn fetch_from(at: &Place<'_>, request: &Request) -> Result<Fetched, FetchError> {
    match (at.source, at.client) {
        (SourceConfig::Http(_), Some(client)) => client.fetch(request).await,
        (SourceConfig::Http(_), None) => unreachable!("open makes the client of an HTTP source"),
        (SourceConfig::File(config), _) => FileSource::new(config)?.fetch(request).await,
    }
}

/// The second fetch (sources.md, "Expansion"): values of the expansion
/// field from the rows of a first engine pass, in batches, filtered by
/// their own condition, merged without the messages the first fetch
/// already has. Returns the merged messages, the ids of the first fetch's,
/// and what happened.
async fn expand_fetch(
    shared: &Arc<Shared>,
    profile_name: &ConfigText,
    at: &Place<'_>,
    key: &NormText,
    filter: Option<RowFilter>,
    expand: &urdr_config::profile::Expand,
    mut first: Page,
) -> Result<(Page, Option<HashSet<InternalId>>, Expanded), AppError> {
    let expansion = {
        let (shared, name, key) = (Arc::clone(shared), profile_name.clone(), key.to_string());
        // In the order the final pass sorts them.
        pipeline::sort(&mut first.records);
        let sorted = pipeline::pairs(&first.records);
        tokio::task::spawn_blocking(move || {
            let profile = shared
                .catalog
                .profiles
                .get(name.as_str())
                .expect("the profile was looked up before the fetch");
            engine(profile, &key, filter.as_ref()).map(|engine| engine.expansion(&sorted))
        })
        .await
        .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))
        .map_err(|_| AppError::ProfileConfig {
            profile: profile_name.clone(),
        })?
    };
    if expansion.values.len() > expand.max_values {
        let stopped = Expanded::Stopped {
            values: expansion.values.len(),
            max: expand.max_values,
        };
        return Ok((first, None, stopped));
    }
    if let SourceConfig::Http(config) = at.source
        && !config.uses_query()
    {
        return Ok((first, None, Expanded::Skipped));
    }
    let max = at.source.max_messages();
    let first_ids: HashSet<InternalId> = first.records.iter().map(|r| r.id).collect();
    // The messages the first fetch lacks, by the ids of what the source
    // returned: two messages alike only in the fields a profile names
    // stay two.
    let is_new = |record: &Record| !first_ids.contains(&record.id);
    // One count of identical messages for all batches.
    let mut scope = Scope::default();
    let mut found: Vec<Record> = Vec::new();
    let mut notices = Vec::new();
    let mut text_search = false;
    // Logical fields looked for in the text, named once for all batches.
    let mut as_text: Vec<String> = Vec::new();
    let mut unmatched = 0;
    let mut filtered = 0;
    for batch in expansion.values.chunks(EXPAND_BATCH) {
        let terms: Vec<Term> = batch
            .iter()
            .map(|value| Term::Field {
                path: expand.field.to_string(),
                value: value.clone(),
            })
            .collect();
        let prepared = at.prepare(terms)?;
        for field in &prepared.as_text {
            if !as_text.contains(field) {
                as_text.push(field.clone());
            }
        }
        let request = Request {
            terms: prepared.backend,
            key: key.to_string(),
            from: at.window.0,
            to: at.window.1,
            max_messages: max,
            budget: at.budget.clone(),
        };
        // A batch that alone passes the limit has no exact total.
        let fetched = fetch_from(at, &request).await.map_err(|e| match e {
            FetchError::TooMany { .. } | FetchError::Map(MapError::TooMany { .. }) => {
                AppError::MoreThanMax {
                    max,
                    filters: Vec::new(),
                }
            }
            other => source_error(at.name, other),
        })?;
        for notice in fetched.notices {
            match notice {
                Notice::FieldAsText { .. } => text_search = true,
                other => notices.push(other),
            }
        }
        // The source's filter, then the expansion's own condition, not the
        // key's terms.
        let kept = at.terms.keep(
            fetched.messages,
            filter_of(at.source),
            &prepared.local,
            &mut scope,
        );
        filtered += kept.filtered;
        unmatched += kept.unmatched;
        found.extend(kept.records);
        // The limit counts both fetches, each message once.
        let count = first.records.len() + found.iter().filter(|r| is_new(r)).count();
        if count > max {
            return Err(AppError::TooMany {
                count,
                max,
                filters: Vec::new(),
            });
        }
    }
    notices.extend(at.terms.notices(&as_text));
    if filtered > 0 {
        notices.push(Notice::FilterNotMatched { count: filtered });
    }
    if unmatched > 0 {
        notices.push(Notice::NotMatched { count: unmatched });
    }
    let new: Vec<Record> = found.into_iter().filter(|r| is_new(r)).collect();
    let done = Expanded::Done {
        values: expansion.values.len(),
        messages: new.len(),
        skipped: expansion.skipped,
        text_search,
    };
    let mut merged = first;
    merged.records.extend(new);
    join_notices(&mut merged.notices, notices);
    Ok((merged, Some(first_ids), done))
}

/// The header line of an expansion, from fixed templates.
fn expansion_notice(source: &ConfigText, field: &ConfigText, expanded: &Expanded) -> SafeText {
    let field = SafeText::from(field.clone());
    let source = SafeText::from(source.clone());
    match expanded {
        Expanded::Done {
            values,
            messages,
            skipped,
            text_search,
        } => {
            let line = if *text_search {
                safe_format!(
                    "notice: expansion by ",
                    field,
                    " used text search (source ",
                    source,
                    " has no field search): ",
                    SafeText::from(*values),
                    " values, ",
                    SafeText::from(*messages),
                    " messages found"
                )
            } else {
                safe_format!(
                    "notice: expanded by ",
                    field,
                    ": ",
                    SafeText::from(*values),
                    " values, ",
                    SafeText::from(*messages),
                    " messages"
                )
            };
            if *skipped > 0 {
                safe_format!(
                    line,
                    "; ",
                    SafeText::from(*skipped),
                    " values skipped (no match)"
                )
            } else {
                line
            }
        }
        Expanded::Stopped { values, max } => safe_format!(
            "notice: expansion by ",
            field,
            " stopped: ",
            SafeText::from(*values),
            " values > max_values ",
            SafeText::from(*max)
        ),
        Expanded::Skipped => safe_format!(
            "notice: expansion by ",
            field,
            " skipped: source ",
            source,
            " sends no {query}"
        ),
    }
}

/// A fetch error as the step that failed, never the source's own text:
/// fixed templates with config names and numbers.
pub fn source_error(name: &ConfigText, error: FetchError) -> AppError {
    let failed = |step: SafeText| {
        tracing::warn!(source = %name, step = step.as_str(), "fetch failed");
        AppError::Source {
            source: name.clone(),
            step,
        }
    };
    let literal = |step: &'static str| failed(SafeText::literal(step));
    let refused = |reason: SafeText| {
        tracing::warn!(source = %name, reason = reason.as_str(), "fetch refused");
        AppError::Refused { reason }
    };
    let number = |n: usize| SafeText::from(n);
    match error {
        FetchError::TooMany { count, max } => {
            tracing::warn!(source = %name, count, max, "fetch refused");
            AppError::TooMany {
                count,
                max,
                filters: Vec::new(),
            }
        }
        FetchError::Map(MapError::TooMany { max }) => {
            tracing::warn!(source = %name, max, "fetch refused");
            AppError::MoreThanMax {
                max,
                filters: Vec::new(),
            }
        }
        FetchError::File(FileError::Io { .. }) => literal("reading the file"),
        FetchError::File(FileError::Config { .. }) => literal("configuration"),
        FetchError::File(_) => literal("parsing a line"),
        FetchError::Http(error) => match error {
            HttpError::Variables { names } => {
                tracing::warn!(source = %name, "no credentials");
                AppError::NoCredentials {
                    source: name.clone(),
                    missing: names,
                }
            }
            HttpError::CaFile { .. } => literal("reading the CA file"),
            HttpError::Tls { reason } => {
                failed(safe_format!("TLS setup: ", SafeText::literal(reason)))
            }
            HttpError::Build { reason } => failed(safe_format!(
                "building the request: ",
                SafeText::literal(reason)
            )),
            HttpError::Connect => literal("connecting: connection or TLS handshake failed"),
            HttpError::Timeout => literal(
                "waiting for an answer: no answer within the timeout; HTTPS_PROXY is ignored, a source connects to its url directly",
            ),
            HttpError::Redirect { status } => failed(safe_format!(
                "the answer: redirect ",
                number(status.into()),
                " refused, a source does not follow redirects"
            )),
            HttpError::Status { status } => {
                failed(safe_format!("the answer: status ", number(status.into())))
            }
            HttpError::TooLarge { max } => failed(safe_format!(
                "the answer: a response over max_page_bytes ",
                number(max),
                "; lower the page size"
            )),
            HttpError::Transport => literal("the request"),
            HttpError::Budget { max } => refused(safe_format!(
                "request budget max_requests ",
                number(max),
                " spent; narrow the window or raise page_size"
            )),
            HttpError::PublicAddress { address, plain } => {
                let address = SafeText::from(address);
                failed(if plain {
                    safe_format!(
                        "connecting: plain http to a public address ",
                        address,
                        "; use https"
                    )
                } else {
                    safe_format!(
                        "connecting: ",
                        address,
                        " is a public address; transport = \"private-network\" connects only to private ones"
                    )
                })
            }
            HttpError::Untrusted => literal(
                "TLS: the server's certificate is not trusted; set ca, or tls_verify for a private network",
            ),
            HttpError::PinMismatch { server } => {
                let format =
                    pattern::compile(r"^sha256//[A-Za-z0-9+/]{43}=$").expect("a fixed pattern");
                match SafeText::checked_key(&NormText::new(&server), &format) {
                    Some(pin) => failed(safe_format!(
                        "TLS: the server's key ",
                        pin,
                        " matches no pin; the certificate may have been regenerated"
                    )),
                    None => literal("TLS: the server's key matches no pin"),
                }
            }
        },
        FetchError::Paging(PagingError::Stall { page_size }) => refused(safe_format!(
            "page_size ",
            number(page_size),
            " messages or more share one timestamp; raise page_size (up to the server limit) or narrow the window"
        )),
        FetchError::Paging(PagingError::NoProgress) => failed(SafeText::literal(
            "paging: a page brought no new messages, the paging does not advance",
        )),
        FetchError::Paging(PagingError::Deadline { after }) => {
            let after = if after.subsec_millis() == 0 {
                safe_format!(SafeText::from(after.as_secs()), "s")
            } else {
                let ms = u64::try_from(after.as_millis()).unwrap_or(u64::MAX);
                safe_format!(SafeText::from(ms), "ms")
            };
            refused(safe_format!(
                "fetch from source ",
                SafeText::from(name.clone()),
                " exceeded ",
                after,
                "; narrow the window"
            ))
        }
        FetchError::Map(MapError::Cursor) => literal("paging: the cursor expression failed"),
        FetchError::Map(MapError::Count { field }) => failed(safe_format!(
            SafeText::literal(field),
            ": the expression did not give a count"
        )),
        FetchError::Map(MapError::Reported { count }) => failed(safe_format!(
            "the answer: the backend reported ",
            number(count),
            " errors"
        )),
        FetchError::Map(MapError::NotJson { at }) => {
            failed(safe_format!("the answer: not JSON at byte ", number(at)))
        }
        FetchError::Map(MapError::Failed { output }) => {
            failed(safe_format!("map: failed at output ", number(output)))
        }
        FetchError::Map(MapError::Output { output, problem }) => failed(safe_format!(
            "map: output ",
            number(output),
            ": ",
            SafeText::literal(problem)
        )),
    }
}

/// `field` as the profile writes it, wherever a fetch selects by it: the
/// search, a row filter's search, the expansion; never the notice's own
/// text.
fn selecting_field(profile: &Profile, field: &str) -> SafeText {
    profile
        .search
        .iter()
        .chain(profile.row.filter_search.values())
        .find_map(|s| match s {
            Search::Field { field: f, .. } if f.as_str() == field => Some(f),
            _ => None,
        })
        .or_else(|| {
            let expand = &profile.expand.as_ref()?.field;
            (expand.as_str() == field).then_some(expand)
        })
        .map(|f| SafeText::from(f.clone()))
        .unwrap_or_else(|| SafeText::literal("(a field)"))
}

/// A notice of the fetch as a header line, from fixed templates: field
/// names come from the profile, the rest are numbers and config names.
fn notice(source: &ConfigText, profile: &Profile, notice: &Notice) -> SafeText {
    let source = SafeText::from(source.clone());
    match notice {
        Notice::FieldAsText { field, language } => {
            let field = selecting_field(profile, field);
            let language = SafeText::literal(match language {
                QueryLanguage::Lucene => "lucene",
                QueryLanguage::Logql => "logql",
                QueryLanguage::Sql => "sql",
            });
            safe_format!(
                "notice: source ",
                source,
                " has no field search in ",
                language,
                "; field ",
                field,
                " was searched as text, the core still matches the field exactly"
            )
        }
        Notice::FieldDeclaredText { field } => safe_format!(
            "notice: source ",
            source,
            " searched field ",
            selecting_field(profile, field),
            " as text, as configured; the core checked the field exactly"
        ),
        Notice::PageFull { page_size } => safe_format!(
            "notice: page is full (page_size ",
            SafeText::from(*page_size),
            ") and the source has no paging; messages may be missing"
        ),
        Notice::NotMatched { count } => safe_format!(
            "notice: ",
            SafeText::from(*count),
            " messages from the source did not match the search exactly and were dropped"
        ),
        Notice::FilterNotMatched { count } => safe_format!(
            "notice: ",
            SafeText::from(*count),
            " messages from the source did not meet its filter exactly and were dropped"
        ),
        Notice::OutsideWindow { count, by } => {
            let count = SafeText::from(*count);
            if *by <= SignedDuration::from_secs(1) {
                safe_format!("notice: ", count, " messages at the window edges dropped")
            } else if *by < SignedDuration::from_mins(30) {
                safe_format!(
                    "notice: ",
                    count,
                    " messages outside the window by up to ",
                    urdr_render::duration(*by),
                    " dropped"
                )
            } else {
                safe_format!(
                    "notice: ",
                    count,
                    " messages outside the window by up to ",
                    urdr_render::duration(*by),
                    " dropped; check tz of source ",
                    source
                )
            }
        }
    }
}

#[cfg(test)]
mod tests;
