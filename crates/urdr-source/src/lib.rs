//! The `Source` trait; declarative HTTP sources (requests, paging, escaping,
//! auth), the file source, presets, search by field, the expansion fetch.
//! The only crate that talks to backends.
//!
//! Depends on `urdr-model` and `urdr-config`. Must not depend on
//! `urdr-sanitize`, `urdr-engine` or `urdr-render`.

pub mod file;
