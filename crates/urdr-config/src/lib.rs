//! TOML schema of the urdr config: sources, profiles, categories, schemas;
//! loading, merging, validation; the JSON Schema for editors.
//!
//! Depends on `urdr-model`. Must not depend on `urdr-source` or any network
//! crate.

pub mod catalog;
pub mod config;
pub mod error;
pub mod http;
pub mod logical;
pub mod path;
pub mod pattern;
pub mod place;
pub mod preset;
pub mod profile;
pub mod scenario;
pub mod source;
pub mod template;
pub mod text;
pub mod text_key;
