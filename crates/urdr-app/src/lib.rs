//! Sessions, handles, cache and limits; the use cases `timeline`, `messages`,
//! `message`, `reveal`, `token`; the audit log; the key store. Declares the
//! `AskKey` trait that `urdr-mcp` implements.
//!
//! Depends on every library crate above it. Must not depend on `rmcp` or
//! `clap`.

pub mod audit;
mod cache;
pub mod check;
pub mod error;
pub mod golden;
mod listing;
mod pipeline;
mod row_links;
pub mod secrets;
mod service_values;
pub mod session;
pub mod sources;

pub use cache::{MAX_BYTES, MAX_HANDLES};
pub use error::AppError;
pub use session::{App, MessagesRequest, TimelineRequest, Unfold, parse_time};
pub use urdr_sanitize::safe::SafeText;
pub use urdr_sanitize::token::TOKEN_SCHEME;
pub use urdr_source::presets::all as presets;
