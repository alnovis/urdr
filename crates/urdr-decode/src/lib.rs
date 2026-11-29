//! Turns messages into raw trees: Unicode normalization; URL encoding, JSON
//! escapes, base64 and JSON inside text; protobuf (text, binary) and TLV
//! behind the features `proto` and `tlv`.
//!
//! Depends on `urdr-model` and `urdr-config`. Must not depend on
//! `urdr-sanitize` or `urdr-source`.

pub mod tree;
pub mod unicode;
