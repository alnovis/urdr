//! One session (architecture.md, "Sessions and state"): its epoch, its
//! handles, and the use cases `timeline`, `messages` and `message` over the
//! configured sources.

use jiff::{SignedDuration, Timestamp};
use urdr_config::catalog::Catalog;
use urdr_config::pattern;
use urdr_config::profile::{Profile, Search};
use urdr_config::source::Source as SourceConfig;
use urdr_config::text::ConfigText;
use urdr_decode::tree;
use urdr_engine::Engine;
use urdr_model::id::{ExternalId, identify};
use urdr_model::message::{Level, Message};
use urdr_model::norm::NormText;
use urdr_render::{BUDGET, Timeline};
use urdr_sanitize::detect::Detectors;
use urdr_sanitize::safe::SafeText;
use urdr_sanitize::safe_format;
use urdr_sanitize::sanitize::{Counts, SafeMessage, Sanitizer};
use urdr_sanitize::token::{TOKEN_SCHEME, Tokenizer};
use urdr_source::file::{FileError, FileSource};
use urdr_source::{FetchError, Request, Source, Term};

use crate::cache::{self, Cache, Handle, MAX_BYTES, MAX_HANDLES};
use crate::error::AppError;
use crate::row_links::row_links;

/// The most messages one fetch may return (mcp.md, "Cache and handles").
pub const MAX_MESSAGES: usize = 10_000;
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

pub struct App {
    catalog: Catalog,
    detectors: Detectors,
    tokens: Tokenizer,
    cache: Cache,
}

impl App {
    pub fn new(catalog: Catalog, tokens: Tokenizer) -> Result<Self, String> {
        Self::with_limits(catalog, tokens, MAX_HANDLES, MAX_BYTES)
    }

    pub fn with_limits(
        catalog: Catalog,
        tokens: Tokenizer,
        max_handles: usize,
        max_bytes: usize,
    ) -> Result<Self, String> {
        let detectors = Detectors::new(&catalog.config)?;
        Ok(Self {
            catalog,
            detectors,
            tokens,
            cache: Cache::new(max_handles, max_bytes),
        })
    }

    pub fn timeline(&mut self, request: &TimelineRequest) -> Result<SafeText, AppError> {
        let (name, profile) = self
            .catalog
            .profiles
            .get_key_value(request.profile)
            .ok_or_else(|| AppError::UnknownProfile {
                known: self.catalog.profiles.keys().cloned().collect(),
            })?;
        let (source_name, source) = self
            .catalog
            .sources
            .get_key_value(request.source)
            .ok_or_else(|| AppError::UnknownSource {
                known: self.catalog.sources.keys().cloned().collect(),
            })?;
        if profile.key_category.is_some() {
            return Err(AppError::KeyFromUser {
                profile: name.clone(),
            });
        }
        let key = NormText::new(request.key);
        let format = pattern::compile(&profile.key).map_err(|_| AppError::ProfileConfig {
            profile: name.clone(),
        })?;
        let shown_key =
            SafeText::checked_key(&key, &format).ok_or_else(|| AppError::KeyFormat {
                profile: name.clone(),
                format: profile.key.clone(),
                example: profile
                    .key_category
                    .is_none()
                    .then(|| profile.example.clone()),
            })?;
        let window = window(request.from, request.to, request.now)?;
        let fetched = fetch(source_name, source, profile, &key, window)?;
        let sorted = identify(fetched);
        let messages: Vec<&Message> = sorted.iter().map(|(_, m)| m).collect();
        // Parsed once, for both lanes (architecture.md, "Pipeline").
        let texts: Vec<_> = messages.iter().map(|m| tree::text(&m.text).tree).collect();
        let fields: Vec<_> = messages
            .iter()
            .map(|m| tree::fields(&m.fields).tree)
            .collect();
        let engine = Engine::new(profile, &key).map_err(|_| AppError::ProfileConfig {
            profile: name.clone(),
        })?;
        let report = engine.run_sorted(&messages, fields.clone());
        let sanitizer = Sanitizer::new(
            &self.catalog.config,
            profile,
            &self.detectors,
            &self.tokens,
            Some(&key),
        )
        .map_err(|_| AppError::ProfileConfig {
            profile: name.clone(),
        })?;
        let mut counts = Counts::default();
        let safe: Vec<SafeMessage> = messages
            .iter()
            .zip(&texts)
            .zip(&fields)
            .map(|((message, text), fields)| {
                let safe = sanitizer.message(message, text, fields, None);
                counts.hidden += safe.counts.hidden;
                counts.merged += safe.counts.merged;
                counts.ambiguous += safe.counts.ambiguous;
                counts.allow_on_object += safe.counts.allow_on_object;
                safe
            })
            .collect();
        let report = sanitizer.report(report);
        let rows: Vec<Vec<usize>> = report
            .report
            .rows
            .iter()
            .map(|row| row.messages.iter().map(|id| id.position()).collect())
            .collect();
        let links = row_links(&safe, &rows, &profile.correlate);

        let id = random_id();
        let handle_name = safe_format!("h-", SafeText::hex(id));
        let source_text = SafeText::from(source_name.clone());
        let profile_text = SafeText::from(name.clone());
        let rerun = safe_format!(
            "timeline(profile=",
            profile_text.clone(),
            ", key=",
            shown_key.clone(),
            ", source=",
            source_text.clone(),
            ", from=",
            SafeText::time(window.0, "%Y-%m-%dT%H:%M:%SZ"),
            ", to=",
            SafeText::time(window.1, "%Y-%m-%dT%H:%M:%SZ"),
            ")"
        );
        let mut header = safe_format!(
            "handle: ",
            handle_name.clone(),
            " | epoch ",
            self.tokens.epoch(),
            " | tokens ",
            SafeText::from(u64::from(TOKEN_SCHEME)),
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
            " messages"
        );
        let sanitized = sanitized_counts(&counts, &report.counts);
        if !sanitized.as_str().is_empty() {
            header = safe_format!(header, "\nsanitized: ", sanitized);
        }
        if safe.is_empty() {
            header = safe_format!(
                header,
                "\n\nNo messages in the window. The window is the time a message reached the source, not the time in the data; check the source's retention."
            );
        }
        let bytes = safe
            .iter()
            .enumerate()
            .map(|(i, m)| {
                urdr_render::message(ExternalId::from_position(i), m)
                    .as_str()
                    .len()
            })
            .sum();
        self.cache.insert(Handle {
            id,
            name: handle_name,
            header,
            profile: name.clone(),
            report,
            messages: safe,
            rows,
            window,
            row_links: links,
            rerun,
            bytes,
        });
        self.timeline_page(&format!("h-{id:016x}"), 0)
    }

    /// The report of a handle again, rows from `offset`, without a fetch.
    pub fn timeline_page(&mut self, handle: &str, offset: usize) -> Result<SafeText, AppError> {
        let id = cache::parse(handle).ok_or(AppError::UnknownHandle)?;
        let handle = self.cache.get(id)?;
        let profile = profile(&self.catalog, &handle.profile)?;
        if handle.messages.is_empty() {
            return Ok(handle.header.clone());
        }
        Ok(urdr_render::timeline(&Timeline {
            header: handle.header.clone(),
            report: &handle.report,
            profile,
            handle: handle.name.clone(),
            row_links: handle.row_links.clone(),
            window: handle.window,
            offset,
            budget: BUDGET,
        }))
    }

    pub fn messages(&mut self, request: &MessagesRequest) -> Result<SafeText, AppError> {
        let id = cache::parse(request.handle).ok_or(AppError::UnknownHandle)?;
        let handle = self.cache.get(id)?;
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
                let card = urdr_render::message(id, m);
                row.is_none_or(|r| r.contains(i))
                    && level.is_none_or(|l| m.level == l)
                    && request
                        .service
                        .is_none_or(|s| card.as_str().split_whitespace().nth(3) == Some(s))
                    && request.contains.is_none_or(|c| card.as_str().contains(c))
            })
            .map(|(i, m)| (ExternalId::from_position(i), m))
            .collect();
        let limit = request.limit.unwrap_or(LIMIT).clamp(1, MAX_LIMIT);
        let page: Vec<_> = matching
            .iter()
            .skip(request.offset)
            .take(limit)
            .copied()
            .collect();
        Ok(urdr_render::cards(
            &page,
            matching.len(),
            &handle.name,
            request.offset,
        ))
    }

    pub fn message(&mut self, handle: &str, id: &str) -> Result<SafeText, AppError> {
        let handle_id = cache::parse(handle).ok_or(AppError::UnknownHandle)?;
        let handle = self.cache.get(handle_id)?;
        let position = id
            .strip_prefix('m')
            .and_then(|n| n.parse::<usize>().ok())
            .and_then(|n| n.checked_sub(1))
            .filter(|&p| p < handle.messages.len())
            .ok_or(AppError::NoMessage {
                messages: handle.messages.len(),
            })?;
        Ok(urdr_render::message(
            ExternalId::from_position(position),
            &handle.messages[position],
        ))
    }
}

fn profile<'c>(catalog: &'c Catalog, name: &ConfigText) -> Result<&'c Profile, AppError> {
    catalog
        .profiles
        .get(name.as_str())
        .ok_or_else(|| AppError::UnknownProfile {
            known: catalog.profiles.keys().cloned().collect(),
        })
}

fn random_id() -> u64 {
    let mut bytes = [0; 8];
    // Without randomness from the system no handle is safe to hand out.
    getrandom::fill(&mut bytes).expect("the system gives random bytes");
    u64::from_le_bytes(bytes)
}

/// The window by mcp.md, "Time": none -> the last 24 hours; only `from` ->
/// until now; only `to` -> 24 hours before it.
fn window(
    from: Option<Timestamp>,
    to: Option<Timestamp>,
    now: Timestamp,
) -> Result<(Timestamp, Timestamp), AppError> {
    let day = SignedDuration::from_hours(24);
    let (from, to) = match (from, to) {
        (Some(from), Some(to)) => (from, to),
        (Some(from), None) => (from, now),
        (None, Some(to)) => (to - day, to),
        (None, None) => (now - day, now),
    };
    if from < to {
        Ok((from, to))
    } else {
        Err(AppError::EmptyWindow)
    }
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
fn sanitized_counts(messages: &Counts, report: &urdr_sanitize::report::ReportCounts) -> SafeText {
    let parts = [
        ("hidden ", messages.hidden),
        ("merged ", messages.merged + report.merged),
        ("invalid ", report.invalid),
        ("cut ", report.cut),
        ("ambiguous paths ", messages.ambiguous),
        ("allowed objects ", messages.allow_on_object),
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
fn fetch(
    name: &ConfigText,
    source: &SourceConfig,
    profile: &Profile,
    key: &NormText,
    window: (Timestamp, Timestamp),
) -> Result<Vec<Message>, AppError> {
    let failed = |step: &'static str| AppError::Source {
        source: name.clone(),
        step,
    };
    let SourceConfig::File(config) = source;
    let source = FileSource::new(config).map_err(|_| failed("configuration"))?;
    let terms = profile
        .search
        .iter()
        .map(|search| match search {
            Search::Contains(template) => Term::Contains(template.replace("{key}", key)),
            Search::Prefix(template) => Term::Prefix(template.replace("{key}", key)),
        })
        .collect();
    let request = Request {
        terms,
        from: window.0,
        to: window.1,
        max_messages: MAX_MESSAGES,
    };
    source.fetch(&request).map_err(|e| match e {
        FetchError::TooMany { count, max } => AppError::TooMany { count, max },
        FetchError::File(FileError::Io { .. }) => failed("reading the file"),
        FetchError::File(FileError::Config { .. }) => failed("configuration"),
        FetchError::File(_) => failed("parsing a line"),
    })
}
