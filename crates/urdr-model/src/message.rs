use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::Deserialize;
use serde_json::Value;

use crate::norm::NormText;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
    #[default]
    Unknown,
}

/// A log message as every source reduces it (docs/sources.md, "Normalized message").
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub time: Timestamp,
    pub service: NormText,
    #[serde(default)]
    pub level: Level,
    pub text: NormText,
    #[serde(default)]
    pub fields: BTreeMap<String, Value>,
}
