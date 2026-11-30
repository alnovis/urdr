use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use crate::norm::NormText;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
    #[default]
    Unknown,
}

impl Level {
    /// A level name or syslog number as sources write it; anything else is
    /// `Unknown`. A source will be able to override the mapping in config;
    /// this is the default.
    pub fn from_source(text: &str) -> Level {
        match text.trim().to_ascii_lowercase().as_str() {
            "0" | "1" | "2" | "3" | "emerg" | "emergency" | "alert" | "crit" | "critical"
            | "fatal" | "panic" | "err" | "error" | "e" | "f" => Level::Error,
            "4" | "warn" | "warning" | "w" => Level::Warn,
            "5" | "6" | "notice" | "info" | "information" | "informational" | "i" => Level::Info,
            "7" | "debug" | "trace" | "verbose" | "d" | "t" | "v" => Level::Debug,
            _ => Level::Unknown,
        }
    }
}

impl<'de> Deserialize<'de> for Level {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match Value::deserialize(deserializer)? {
            Value::String(s) => Ok(Level::from_source(&s)),
            Value::Number(n) => Ok(Level::from_source(&n.to_string())),
            _ => Err(D::Error::custom("level is not a string or a number")),
        }
    }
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

impl Message {
    /// The field at a dotted `path` written as text, as the source gives
    /// it: a string as it is, a number or a boolean in its JSON form. Every
    /// level takes the longest key that exists, so `a.b` may be one key.
    pub fn field_text(&self, path: &str) -> Option<String> {
        let parts: Vec<&str> = path.split('.').collect();
        let top = |key: &str| self.fields.get(key);
        field(&top, &parts).and_then(as_text)
    }
}

/// The value at dotted `parts`, by the longest existing key at every level;
/// `get` looks a key up in the current object.
fn field<'v>(get: &dyn Fn(&str) -> Option<&'v Value>, parts: &[&str]) -> Option<&'v Value> {
    (1..=parts.len()).rev().find_map(|taken| {
        let value = get(&parts[..taken].join("."))?;
        if taken == parts.len() {
            return Some(value);
        }
        match value {
            Value::Object(inner) => field(&|key: &str| inner.get(key), &parts[taken..]),
            _ => None,
        }
    })
}

/// A scalar as it is written: strings as they are, numbers and booleans in
/// their JSON form.
fn as_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Array(_) | Value::Object(_) | Value::Null => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_syslog_numbers() {
        assert_eq!(Level::from_source("ERR"), Level::Error);
        assert_eq!(Level::from_source("3"), Level::Error);
        assert_eq!(Level::from_source(" Warning "), Level::Warn);
        assert_eq!(Level::from_source("6"), Level::Info);
        assert_eq!(Level::from_source("TRACE"), Level::Debug);
        assert_eq!(Level::from_source("loud"), Level::Unknown);
    }
}
