//! Turns messages into raw trees: URL encoding, JSON escapes, base64 and
//! JSON inside text, with the Unicode step (`urdr_model::norm::NormText`)
//! after every layer; protobuf (text, binary) and TLV behind the features
//! `proto` and `tlv`.
//!
//! Depends on `urdr-model` and `urdr-config`. Must not depend on
//! `urdr-sanitize` or `urdr-source`.

pub mod tree;
