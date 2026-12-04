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
        self.field_at(path).and_then(|(value, _)| as_text(value))
    }

    /// The value at a dotted `path` and the keys it was found by, one per
    /// level: `meta.operator` may be one key or two.
    pub fn field_at(&self, path: &str) -> Option<(&Value, Vec<String>)> {
        let parts: Vec<&str> = path.split('.').collect();
        let top = |key: &str| self.fields.get(key);
        field(&top, &parts)
    }
}

/// The value at dotted `parts`, by the longest existing key at every level,
/// with the keys taken; `get` looks a key up in the current object.
fn field<'v>(
    get: &dyn Fn(&str) -> Option<&'v Value>,
    parts: &[&str],
) -> Option<(&'v Value, Vec<String>)> {
    (1..=parts.len()).rev().find_map(|taken| {
        let key = parts[..taken].join(".");
        let value = get(&key)?;
        if taken == parts.len() {
            return Some((value, vec![key]));
        }
        match value {
            Value::Object(inner) => {
                let (found, mut keys) = field(&|k: &str| inner.get(k), &parts[taken..])?;
                keys.insert(0, key);
                Some((found, keys))
            }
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

    #[test]
    fn a_field_is_found_with_the_keys_it_was_taken_by() {
        let message = |fields: Value| Message {
            time: "2026-11-29T10:00:00Z".parse().unwrap(),
            service: "s".into(),
            level: Level::Info,
            text: "t".into(),
            fields: serde_json::from_value(fields).unwrap(),
        };
        let flat = message(serde_json::json!({"meta.operator": "a"}));
        let nested = message(serde_json::json!({"meta": {"operator": "b"}}));
        let keys = |m: &Message| m.field_at("meta.operator").map(|(_, keys)| keys);
        assert_eq!(keys(&flat), Some(vec!["meta.operator".to_string()]));
        assert_eq!(
            keys(&nested),
            Some(vec!["meta".to_string(), "operator".to_string()])
        );
        // The longest key first; a shorter one when the longer leads
        // nowhere.
        let both = message(serde_json::json!({"a.b": {"x": 1}, "a": {"b": {"c": 2}}}));
        assert_eq!(
            both.field_at("a.b.c").map(|(v, keys)| (v.clone(), keys)),
            Some((
                serde_json::json!(2),
                vec!["a".to_string(), "b".to_string(), "c".to_string()]
            ))
        );
        assert_eq!(both.field_text("a.b.x").as_deref(), Some("1"));
    }
}
