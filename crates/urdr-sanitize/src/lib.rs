//! The only code that can create `SafeText`: forged-token escaping,
//! allowlist, detectors, checksum primitives, canonical forms, HMAC tokens,
//! epochs, the token map.
//!
//! Depends on `urdr-model` and `urdr-config`. Must not depend on
//! `urdr-engine`, `urdr-source` or `urdr-render`.

pub mod canonical;
pub mod checksum;
pub mod detect;
pub mod report;
pub mod safe;
pub mod sanitize;
pub mod token;
