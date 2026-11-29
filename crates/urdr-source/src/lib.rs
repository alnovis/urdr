//! The `Source` trait; declarative HTTP sources (requests, paging, escaping,
//! auth), the file source, presets, search by field, the expansion fetch.
//! The only crate that talks to backends.
//!
//! Depends on `urdr-model` and `urdr-config`. Must not depend on
//! `urdr-sanitize`, `urdr-engine` or `urdr-render`.

pub mod file;
pub mod level;
pub mod time;

use jiff::Timestamp;
use urdr_model::message::Message;

/// A search term with the key already substituted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Term {
    Contains(String),
    Prefix(String),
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
    #[error(
        "fetch refused: {count} messages > max_messages {max}; narrow the window or use a filter"
    )]
    TooMany { count: usize, max: usize },
}

/// A source answers only "the messages in this window that probably contain
/// these terms" and may return extra ones; exact matching runs in the core
/// (docs/sources.md). Synchronous while the file source is the only one; the
/// HTTP sources of phase 4 decide whether it becomes async.
pub trait Source {
    fn fetch(&self, request: &Request) -> Result<Vec<Message>, FetchError>;
}
