//! The `Source` trait; declarative HTTP sources (requests, paging, escaping,
//! auth), the file source, presets, search by field, the expansion fetch.
//! The only crate that talks to backends.
//!
//! Depends on `urdr-model` and `urdr-config`. Must not depend on
//! `urdr-sanitize`, `urdr-engine` or `urdr-render`.

pub mod file;
pub mod http;
pub mod map;
pub mod presets;
pub mod query;
pub mod record;
pub mod time;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use jiff::{SignedDuration, Timestamp};
use urdr_config::http::QueryLanguage;
use urdr_config::profile::Search;
use urdr_model::message::Message;

/// A search term with the key already substituted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Term {
    Contains(String),
    Prefix(String),
    /// The field at `path` (dotted, the longest existing key at every
    /// level) written as text equals `value`.
    Field {
        path: String,
        value: String,
    },
    /// The value at `path` of the JSON line (identifiers joined by dots,
    /// nested), as the backend extracts it, equals `value`. Only LogQL
    /// sends it, and a query holds no other kind of term with it.
    Json {
        path: String,
        value: String,
    },
    /// The value of key `entry` of map column `column` equals `value`, the
    /// key present. Only SQL with `{query}` sends it.
    Map {
        column: String,
        entry: String,
        value: String,
    },
}

/// A profile's search terms with `key` put in for `{key}`.
pub fn terms(search: &[Search], key: &str) -> Vec<Term> {
    search
        .iter()
        .map(|s| match s {
            Search::Contains(template) => Term::Contains(template.replace("{key}", key)),
            Search::Prefix(template) => Term::Prefix(template.replace("{key}", key)),
            Search::Field { field, equals } => Term::Field {
                path: field.to_string(),
                value: equals.replace("{key}", key),
            },
        })
        .collect()
}

/// Messages in `[from, to)` that probably contain one of `terms` (all when
/// there are none); `key` for a request template's `{key}`.
#[derive(Debug, Clone)]
pub struct Request {
    pub terms: Vec<Term>,
    pub key: String,
    pub from: Timestamp,
    pub to: Timestamp,
    pub max_messages: usize,
    /// The requests the timeline may still send.
    pub budget: Budget,
}

/// The requests a timeline may still send to its source, shared by all its
/// fetches: the main one, retries and expansion.
#[derive(Debug, Clone)]
pub struct Budget {
    left: Arc<AtomicUsize>,
    max: usize,
}

impl Budget {
    pub fn new(max: usize) -> Self {
        Self {
            left: Arc::new(AtomicUsize::new(max)),
            max,
        }
    }

    /// For a source that sends no requests.
    pub fn unlimited() -> Self {
        Self::new(usize::MAX)
    }

    /// One request, if any is left.
    pub fn take(&self) -> bool {
        let mut left = self.left.load(Ordering::Relaxed);
        while left > 0 {
            match self.left.compare_exchange_weak(
                left,
                left - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(now) => left = now,
            }
        }
        false
    }

    pub fn max(&self) -> usize {
        self.max
    }
}

/// What a fetch returned, and what the reader of the result must know
/// about it.
#[derive(Debug)]
pub struct Fetched {
    pub messages: Vec<Message>,
    pub notices: Vec<Notice>,
    /// The address the last answer came from, for an HTTP source.
    pub peer: Option<std::net::IpAddr>,
}

/// A fact about a fetch for the header, from a fixed set: config names and
/// numbers only, never data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// A field search the query language cannot express, sent as
    /// `contains`; the core still matches the field exactly.
    FieldAsText {
        field: String,
        language: QueryLanguage,
    },
    /// A logical field the source declares searched as text
    /// (`{ text = true }`), sent as `contains` while other fields of the
    /// same query may be searched as fields; the core matches it exactly.
    FieldDeclaredText { field: String },
    /// As many messages as `page_size`: the backend may have cut the page.
    PageFull { page_size: usize },
    /// Messages outside the window, dropped; `by` is the farthest.
    OutsideWindow { count: usize, by: SignedDuration },
    /// Messages the backend returned that the reference rule of the search
    /// terms does not match, dropped (sources.md, "the backend query is a
    /// coarse prefilter").
    NotMatched { count: usize },
    /// Messages without the source's filter field or with another value,
    /// dropped.
    FilterNotMatched { count: usize },
}

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error(transparent)]
    File(#[from] file::FileError),
    #[error(transparent)]
    Http(#[from] http::HttpError),
    #[error(transparent)]
    Map(#[from] map::MapError),
    #[error(transparent)]
    Paging(#[from] http::PagingError),
    #[error("fetch refused: {count} messages > max_messages {max}; narrow the window")]
    TooMany { count: usize, max: usize },
}

/// The messages in `[from, to)`, and a notice of those outside: backends
/// differ on whether the window's end is included, and a wrong zone moves
/// messages by hours.
pub fn within_window(
    messages: Vec<Message>,
    from: Timestamp,
    to: Timestamp,
) -> (Vec<Message>, Option<Notice>) {
    let mut by = SignedDuration::ZERO;
    let mut count = 0;
    let kept = messages
        .into_iter()
        .filter(|m| {
            let off = if m.time < from {
                from.duration_since(m.time)
            } else if m.time >= to {
                m.time.duration_since(to)
            } else {
                return true;
            };
            count += 1;
            by = by.max(off);
            false
        })
        .collect();
    let notice = (count > 0).then_some(Notice::OutsideWindow { count, by });
    (kept, notice)
}

/// A source answers only "the messages in this window that probably contain
/// these terms" and may return extra ones; exact matching runs in the core
/// (docs/sources.md). Asynchronous: fetching is I/O on `tokio`
/// (architecture.md, "Concurrency").
pub trait Source {
    fn fetch(&self, request: &Request) -> impl Future<Output = Result<Fetched, FetchError>> + Send;
}
