//! Sessions, handles, cache and limits; the use cases `timeline`, `messages`,
//! `message`, `reveal`, `token`; the audit log; the key store. Declares the
//! `AskKey` trait that `urdr-mcp` implements.
//!
//! Depends on every library crate above it. Must not depend on `rmcp` or
//! `clap`.

pub mod check;
