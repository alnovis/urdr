//! What the engine reads from a message. Rules and the entity see only the
//! text after the Unicode step, cut to `MATCH_LIMIT`; values are reached by
//! path. Phase 3 puts the decoded tree behind `value` without touching the
//! rules (profiles.md, "Regexes").

use std::borrow::Cow;

use serde_json::Value;
use urdr_decode::unicode::normalize;
use urdr_model::message::Message;

use crate::MATCH_LIMIT;

pub(crate) struct Input<'m> {
    message: &'m Message,
    normalized: Cow<'m, str>,
    matched: usize,
}

impl<'m> Input<'m> {
    pub(crate) fn new(message: &'m Message) -> Self {
        let normalized = normalize(&message.text);
        let matched = cut_at(&normalized);
        Self {
            message,
            normalized,
            matched,
        }
    }

    pub(crate) fn service(&self) -> &str {
        &self.message.service
    }

    /// The text rules and the entity match.
    pub(crate) fn text(&self) -> &str {
        &self.normalized[..self.matched]
    }

    pub(crate) fn cut(&self) -> bool {
        self.matched < self.normalized.len()
    }

    /// A field of the message by its name, or by a dotted path into nested
    /// objects when no field has the whole name; strings after the Unicode
    /// step, numbers and booleans as written, anything else none.
    #[allow(dead_code, reason = "first used by fields.<group> = { field }")]
    pub(crate) fn value(&self, path: &str) -> Option<String> {
        let found = match self.message.fields.get(path) {
            Some(value) => value,
            None => {
                let mut parts = path.split('.');
                let mut value = self.message.fields.get(parts.next()?)?;
                for part in parts {
                    value = value.get(part)?;
                }
                value
            }
        };
        match found {
            Value::String(s) => Some(normalize(s).into_owned()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            Value::Null | Value::Array(_) | Value::Object(_) => None,
        }
    }
}

/// The length of the text cut to `MATCH_LIMIT` bytes at a char boundary.
fn cut_at(text: &str) -> usize {
    if text.len() <= MATCH_LIMIT {
        return text.len();
    }
    let mut end = MATCH_LIMIT;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    end
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(fields: Value) -> Message {
        Message {
            time: "2026-11-28T10:00:00Z".parse().unwrap(),
            service: "checkout".into(),
            level: Default::default(),
            text: "x".into(),
            fields: serde_json::from_value(fields).unwrap(),
        }
    }

    #[test]
    fn values_by_name_then_by_path() {
        // A full-width digit one, which the Unicode step makes 1.
        let m = message(serde_json::json!({
            "demo.order.id": "o-\u{FF11}",
            "order": {"id": "o-2", "items": [1]},
            "n": 7,
            "ok": true,
        }));
        let input = Input::new(&m);
        assert_eq!(input.value("demo.order.id").as_deref(), Some("o-1"));
        assert_eq!(input.value("order.id").as_deref(), Some("o-2"));
        assert_eq!(input.value("n").as_deref(), Some("7"));
        assert_eq!(input.value("ok").as_deref(), Some("true"));
        assert_eq!(input.value("order"), None);
        assert_eq!(input.value("order.items"), None);
        assert_eq!(input.value("order.missing"), None);
    }

    #[test]
    fn text_is_normalized_and_cut() {
        let mut m = message(serde_json::json!({}));
        m.text = format!("\u{FF14}{}", "a".repeat(MATCH_LIMIT));
        let input = Input::new(&m);
        assert!(input.cut());
        assert!(input.text().starts_with('4'));
        assert_eq!(input.text().len(), MATCH_LIMIT);
    }
}
