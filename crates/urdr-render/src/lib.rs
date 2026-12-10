//! Output from the sanitized report and messages: section order, column
//! templates and check titles from the profile, budget, truncation lines,
//! data blocks, message cards. Everything it writes is `SafeText` made by
//! the sanitizer, literals of the program, numbers and times; it makes no
//! `SafeText` from other text.
//!
//! Depends on `urdr-model`, `urdr-sanitize` and `urdr-config` (to read the
//! profile). Must not depend on `urdr-engine` or `urdr-source`.

mod fold;
mod messages;
mod text;
mod timeline;

pub use fold::Folder;
pub use messages::{CARD, Filters, MESSAGE, cards, folded_message, message};
pub use text::{Days, duration};
pub use timeline::{FieldValues, More, RowLink, Timeline, ValueSpan, timeline};

/// The default most characters of a response, about 6 000 tokens.
pub const BUDGET: usize = 24_000;

#[cfg(test)]
mod tests;
