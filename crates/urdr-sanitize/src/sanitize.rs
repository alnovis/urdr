use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::{Captures, Regex};
use serde_json::Value;

use urdr_model::message::Message;

use crate::token::Tokenizer;

/// A value that went through `Sanitizer`. The field is private, so nothing
/// outside this module can make one, and output is built only from this type.
#[derive(Debug, Clone, PartialEq)]
pub struct Sanitized<T>(T);

impl<T> Sanitized<T> {
    pub fn get(&self) -> &T {
        &self.0
    }
}

static FORGED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)<([a-z][a-z0-9_]*:[0-9a-f]{12}(?:[0-9a-f]{4})?|key)>").unwrap()
});

static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b").unwrap()
});

pub struct Sanitizer {
    tokens: Tokenizer,
    allow: BTreeSet<String>,
    key: Option<String>,
}

impl Sanitizer {
    /// `key` is the key the timeline was asked for, if any (the `<key>` rule).
    pub fn new(
        tokens: Tokenizer,
        allow: impl IntoIterator<Item = String>,
        key: Option<&str>,
    ) -> Self {
        Self {
            tokens,
            allow: allow.into_iter().collect(),
            key: key.map(str::to_owned),
        }
    }

    pub fn message(&self, message: Message) -> Sanitized<Message> {
        let fields: BTreeMap<String, Value> = message
            .fields
            .into_iter()
            .filter(|(name, _)| self.allow.contains(name))
            .filter_map(|(name, value)| self.scalar(value).map(|value| (name, value)))
            .collect();
        Sanitized(Message {
            service: self.text(&message.service),
            text: self.text(&message.text),
            fields,
            ..message
        })
    }

    /// Objects and arrays are dropped until allow-list paths reach inside them.
    fn scalar(&self, value: Value) -> Option<Value> {
        match value {
            Value::String(s) => Some(Value::String(self.text(&s))),
            Value::Number(n) => {
                let raw = n.to_string();
                let clean = self.text(&raw);
                Some(if clean == raw {
                    Value::Number(n)
                } else {
                    Value::String(clean)
                })
            }
            Value::Bool(_) | Value::Null => Some(value),
            Value::Array(_) | Value::Object(_) => None,
        }
    }

    fn text(&self, input: &str) -> String {
        let clean = strip_unsafe_chars(input);
        let unforged = FORGED.replace_all(&clean, "<!$1>");
        EMAIL
            .replace_all(&unforged, |c: &Captures| {
                let canonical = c[0].to_lowercase();
                if self.key.as_deref().map(str::to_lowercase) == Some(canonical.clone()) {
                    "<key>".to_owned()
                } else {
                    self.tokens.token("email", &canonical)
                }
            })
            .into_owned()
    }
}

/// Control characters other than newline and tab, bidi controls and
/// zero-width characters. Removed before detection, so they cannot split a
/// value and hide it from a detector.
fn strip_unsafe_chars(input: &str) -> String {
    input
        .chars()
        .filter(|&c| {
            !(c.is_control() && c != '\n' && c != '\t'
                || matches!(c,
                    '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{061C}'
                    | '\u{FEFF}'))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use urdr_model::message::Level;

    fn sanitizer(allow: &[&str], key: Option<&str>) -> Sanitizer {
        Sanitizer::new(
            Tokenizer::new(b"master", [7; 8]),
            allow.iter().map(|s| s.to_string()),
            key,
        )
    }

    fn message(text: &str, fields: Value) -> Message {
        Message {
            time: "2026-11-28T10:00:00Z".parse().unwrap(),
            service: "checkout".into(),
            level: Level::Info,
            text: text.into(),
            fields: serde_json::from_value(fields).unwrap(),
        }
    }

    #[test]
    fn spelling_variants_give_one_token() {
        let s = sanitizer(&[], None);
        let a = s.text("buyer alice@example.com");
        let b = s.text("buyer Alice@EXAMPLE.com");
        assert_eq!(a, b);
        assert!(a.starts_with("buyer <email:"), "{a}");
        assert!(!a.contains("alice"));
    }

    #[test]
    fn requested_key_is_written_as_key() {
        let s = sanitizer(&[], Some("Alice@Example.com"));
        assert_eq!(
            s.text("from alice@example.com to bob@example.com"),
            format!(
                "from <key> to {}",
                Tokenizer::new(b"master", [7; 8]).token("email", "bob@example.com")
            )
        );
    }

    #[test]
    fn forged_tokens_are_rewritten() {
        let s = sanitizer(&[], None);
        assert_eq!(
            s.text("<email:000000000000> <OPAQUE:0123456789abcdef> <key>"),
            "<!email:000000000000> <!OPAQUE:0123456789abcdef> <!key>"
        );
    }

    #[test]
    fn hidden_characters_do_not_split_a_value() {
        let s = sanitizer(&[], None);
        let out = s.text("alice\u{200B}@exa\u{202E}mple.com\u{0007}");
        assert!(out.starts_with("<email:"), "{out}");
        assert!(!out.contains("alice") && !out.contains("mple"), "{out}");
    }

    #[test]
    fn fields_pass_only_if_allowed_and_are_sanitized() {
        let s = sanitizer(&["trace_id", "contact", "count", "body"], None);
        let out = s.message(message(
            "x",
            serde_json::json!({
                "trace_id": "ab12",
                "contact": "alice@example.com",
                "count": 3,
                "body": { "sku": "x1" },
                "secret": "hunter2",
            }),
        ));
        let fields = &out.get().fields;
        assert_eq!(
            fields.keys().collect::<Vec<_>>(),
            ["contact", "count", "trace_id"]
        );
        assert!(fields["contact"].as_str().unwrap().starts_with("<email:"));
        assert_eq!(fields["count"], 3);
    }

    #[test]
    fn service_is_sanitized_too() {
        let s = sanitizer(&[], None);
        let mut m = message("x", serde_json::json!({}));
        m.service = "alice@example.com".into();
        assert!(s.message(m).get().service.starts_with("<email:"));
    }
}
