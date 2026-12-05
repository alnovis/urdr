//! Handles of one session: an LRU bounded in handles and in bytes of their
//! sanitized messages (mcp.md, "Cache and handles"). An evicted handle is
//! remembered with the call that rebuilds it.

use std::collections::VecDeque;
use std::sync::Arc;

use jiff::Timestamp;
use urdr_config::text::ConfigText;
use urdr_sanitize::report::SafeReport;
use urdr_sanitize::safe::SafeText;
use urdr_sanitize::sanitize::SafeMessage;

use crate::error::AppError;

pub const MAX_HANDLES: usize = 5;
pub const MAX_BYTES: usize = 256 << 20;
/// Evicted handles remembered for the "expired" error.
const REMEMBERED: usize = 64;

/// One `timeline`: everything later calls need, already sanitized.
pub(crate) struct Handle {
    pub id: u64,
    pub name: SafeText,
    pub header: SafeText,
    pub profile: ConfigText,
    pub report: SafeReport,
    pub messages: Vec<SafeMessage>,
    /// The positions of each row's messages.
    pub rows: Vec<Vec<usize>>,
    /// The window asked for.
    pub window: (Timestamp, Timestamp),
    /// The days of `messages`, which decide how every page dates times.
    pub days: urdr_render::Days,
    pub row_links: Vec<urdr_render::RowLink>,
    pub service_values: Vec<urdr_render::FieldValues>,
    /// The `timeline(...)` call that fetches it again.
    pub rerun: SafeText,
    /// The same request as CLI arguments, the window explicit.
    pub arguments: SafeText,
    pub bytes: usize,
}

pub(crate) struct Cache {
    /// Most recent first.
    handles: VecDeque<Arc<Handle>>,
    expired: VecDeque<(u64, SafeText, SafeText)>,
    max_handles: usize,
    max_bytes: usize,
}

impl Cache {
    pub fn new(max_handles: usize, max_bytes: usize) -> Self {
        Self {
            handles: VecDeque::new(),
            expired: VecDeque::new(),
            max_handles,
            max_bytes,
        }
    }

    pub fn insert(&mut self, handle: Handle) {
        self.handles.push_front(Arc::new(handle));
        while self.handles.len() > self.max_handles.max(1)
            || (self.handles.len() > 1
                && self.handles.iter().map(|h| h.bytes).sum::<usize>() > self.max_bytes)
        {
            let old = self.handles.pop_back().expect("more than one handle");
            tracing::info!(handle = %old.name, bytes = old.bytes, "handle evicted");
            self.expired
                .push_front((old.id, old.name.clone(), old.rerun.clone()));
            self.expired.truncate(REMEMBERED);
        }
    }

    /// The handle, now the most recent; an evicted one gives the call that
    /// rebuilds it. Shared, so the caller renders it without the lock.
    pub fn get(&mut self, id: u64) -> Result<Arc<Handle>, AppError> {
        if let Some(i) = self.handles.iter().position(|h| h.id == id) {
            let handle = self.handles.remove(i).expect("found above");
            self.handles.push_front(Arc::clone(&handle));
            return Ok(handle);
        }
        match self.expired.iter().find(|(old, ..)| *old == id) {
            Some((_, name, rerun)) => Err(AppError::HandleExpired {
                handle: name.clone(),
                rerun: rerun.clone(),
            }),
            None => Err(AppError::UnknownHandle),
        }
    }
}

/// The id of `h-` and 16 hex digits.
pub(crate) fn parse(text: &str) -> Option<u64> {
    let hex = text.strip_prefix("h-")?;
    (hex.len() == 16)
        .then(|| u64::from_str_radix(hex, 16).ok())
        .flatten()
}
