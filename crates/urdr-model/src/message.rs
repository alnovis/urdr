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
