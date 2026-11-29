//! The `Source` trait; declarative HTTP sources (requests, paging, escaping,
//! auth), the file source, presets, search by field, the expansion fetch.
//! The only crate that talks to backends.
//!
//! Depends on `urdr-model` and `urdr-config`. Must not depend on
//! `urdr-sanitize`, `urdr-engine` or `urdr-render`.

pub mod file;
pub mod http;
pub mod level;
pub mod query;
pub mod time;

use jiff::Timestamp;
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
}

/// A profile's search terms with `key` put in for `{key}`.
pub fn terms(search: &[Search], key: &str) -> Vec<Term> {
    search
        .iter()
        .map(|s| match s {
            Search::Contains(template) => Term::Contains(template.replace("{key}", key)),
            Search::Prefix(template) => Term::Prefix(template.replace("{key}", key)),
            Search::Field { field, equals } => Term::Field {
                path: field.clone(),
                value: equals.replace("{key}", key),
            },
        })
        .collect()
}

/// Messages in `[from, to)` that probably contain one of `terms` (all when
/// there are none).
#[derive(Debug, Clone)]
pub struct Request {
    pub terms: Vec<Term>,
    pub from: Timestamp,
    pub to: Timestamp,
    pub max_messages: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error(transparent)]
    File(#[from] file::FileError),
    #[error("fetch refused: {count} messages > max_messages {max}; narrow the window")]
    TooMany { count: usize, max: usize },
}

/// A source answers only "the messages in this window that probably contain
/// these terms" and may return extra ones; exact matching runs in the core
/// (docs/sources.md). Asynchronous: fetching is I/O on `tokio`
/// (architecture.md, "Concurrency").
pub trait Source {
    fn fetch(
        &self,
        request: &Request,
    ) -> impl Future<Output = Result<Vec<Message>, FetchError>> + Send;
}
