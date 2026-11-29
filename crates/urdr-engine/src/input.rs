//! What the engine reads from a message. Rules and the entity see only the
//! text after the Unicode step, cut to `MATCH_LIMIT`; values are reached by
//! path through the decoded fields (profiles.md, "Regexes").

use std::borrow::Cow;
use std::cell::OnceCell;

use urdr_decode::unicode::normalize;
use urdr_model::message::Message;
use urdr_model::tree::Tree;

use crate::MATCH_LIMIT;

pub(crate) struct Input<'m> {
    message: &'m Message,
    normalized: Cow<'m, str>,
    matched: usize,
    fields: OnceCell<Tree<String>>,
}

impl<'m> Input<'m> {
    pub(crate) fn new(message: &'m Message) -> Self {
        let normalized = normalize(&message.text);
        let matched = cut_at(&normalized);
        Self {
            message,
            normalized,
            matched,
            fields: OnceCell::new(),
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
    /// and decoded objects when no field has the whole name. A string comes
    /// as written after the Unicode step, not decoded, like the text rules
    /// see; numbers and booleans as written; objects, arrays and null none.
    #[allow(dead_code, reason = "first used by fields.<group> = { field }")]
    pub(crate) fn value(&self, path: &str) -> Option<String> {
        let root = self
            .fields
            .get_or_init(|| urdr_decode::tree::fields(&self.message.fields).tree);
        let found = match child(root, path) {
            Some(node) => node,
            None => path.split('.').try_fold(root, child)?,
        };
        source(found)
    }
}

/// The value under `key`, through any decoded layers around the object.
fn child<'t>(node: &'t Tree<String>, key: &str) -> Option<&'t Tree<String>> {
    match node {
        Tree::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        Tree::Decoded { decoded, .. } => child(decoded, key),
        _ => None,
    }
}

/// A node as it was written, after the Unicode step.
fn source(node: &Tree<String>) -> Option<String> {
    match node {
        Tree::Text(text) => Some(text.clone()),
        Tree::Number(n) => Some(n.to_string()),
        Tree::Bool(b) => Some(b.to_string()),
        Tree::Decoded { original, .. } | Tree::Opaque { original, .. } => Some(original.clone()),
        Tree::Join(parts) => parts.iter().map(source).collect(),
        Tree::Object(_) | Tree::Array(_) | Tree::Null => None,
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
    use serde_json::Value;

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
    fn paths_reach_into_decoded_payloads() {
        // A JSON string holding an object with a base64 value, which holds
        // JSON again.
        let inner = "eyJ1c2VyIjoidS03In0="; // {"user":"u-7"}
        let m = message(serde_json::json!({
            "payload": format!("{{\"order\":{{\"id\":\"o-3\",\"auth\":\"{inner}\"}}}}"),
            "note": "sent %41 here",
        }));
        let input = Input::new(&m);
        assert_eq!(input.value("payload.order.id").as_deref(), Some("o-3"));
        assert_eq!(
            input.value("payload.order.auth.user").as_deref(),
            Some("u-7")
        );
        assert_eq!(input.value("payload.order.auth").as_deref(), Some(inner));
        assert_eq!(
            input.value("payload").as_deref(),
            Some(format!("{{\"order\":{{\"id\":\"o-3\",\"auth\":\"{inner}\"}}}}").as_str())
        );
        assert_eq!(input.value("note").as_deref(), Some("sent %41 here"));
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
