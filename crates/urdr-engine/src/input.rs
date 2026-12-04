//! What the engine reads from a message. Rules and the entity see only the
//! text after the Unicode step, cut to `MATCH_LIMIT`; values are reached by
//! path through the decoded fields, or through JSON inside the text under a
//! rule's `root` (profiles.md, "Regexes", "Values from fields").

use std::cell::OnceCell;

use urdr_config::path::{Part, Path};
use urdr_model::message::Message;
use urdr_model::norm::NormText;
use urdr_model::tree::{Layer, Tree};

use crate::MATCH_LIMIT;

pub(crate) struct Input<'m> {
    message: &'m Message,
    matched: usize,
    text: OnceCell<Tree<NormText>>,
    fields: OnceCell<Tree<NormText>>,
}

/// The decoded text and fields of a message, when the caller built them.
pub(crate) type Trees = (Tree<NormText>, Tree<NormText>);

impl<'m> Input<'m> {
    /// Without `trees`, the text and the fields are decoded on the first
    /// `value` that needs them.
    pub(crate) fn new(message: &'m Message, trees: Option<Trees>) -> Self {
        let (text, fields) = match trees {
            Some((text, fields)) => (OnceCell::from(text), OnceCell::from(fields)),
            None => (OnceCell::new(), OnceCell::new()),
        };
        Self {
            message,
            matched: cut_at(&message.text),
            text,
            fields,
        }
    }

    pub(crate) fn service(&self) -> &str {
        &self.message.service
    }

    /// The text rules and the entity match.
    pub(crate) fn text(&self) -> &str {
        &self.message.text[..self.matched]
    }

    pub(crate) fn cut(&self) -> bool {
        self.matched < self.message.text.len()
    }

    /// A field of the message, or a value inside nested and decoded objects,
    /// by the longest existing key at every level (`Path::find`, on the
    /// matcher the sanitizer uses). A path that starts with `root` goes into
    /// the first JSON inside the text instead; the sanitizer takes every JSON
    /// there. A string comes as written
    /// after the Unicode step, not decoded, like the text rules see; numbers
    /// and booleans as written; objects, arrays and null none.
    pub(crate) fn value(&self, root: Option<&str>, path: &Path) -> Option<String> {
        if into_text(root, path) {
            let text = self
                .text
                .get_or_init(|| urdr_decode::tree::text(&self.message.text).tree);
            let named = Tree::Object(vec![(NormText::new(root?), first_json(text)?.clone())]);
            return source(path.find(&named)?.node);
        }
        let fields = self
            .fields
            .get_or_init(|| urdr_decode::tree::fields(&self.message.fields).tree);
        source(path.find(fields)?.node)
    }
}

/// Whether `path` goes into the JSON inside the text: it starts with the
/// rule's `root`.
pub(crate) fn into_text(root: Option<&str>, path: &Path) -> bool {
    matches!(
        (root, path.parts().first()),
        (Some(root), Some(Part::Key { name, arrays: 0 })) if name == root
    )
}

/// The first JSON payload of a decoded text, through other layers.
fn first_json(tree: &Tree<NormText>) -> Option<&Tree<NormText>> {
    match tree {
        Tree::Decoded {
            layer: Layer::Json, ..
        } => Some(tree),
        Tree::Decoded { decoded, .. } => first_json(decoded),
        Tree::Join(parts) => parts.iter().find_map(first_json),
        _ => None,
    }
}

/// A node as it was written, after the Unicode step.
fn source(node: &Tree<NormText>) -> Option<String> {
    match node {
        Tree::Text(text) => Some(text.to_string()),
        Tree::Number(n) => Some(n.to_string()),
        Tree::Bool(b) => Some(b.to_string()),
        Tree::Decoded { original, .. } | Tree::Opaque { original, .. } => {
            Some(original.to_string())
        }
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

    fn value(input: &Input, path: &str) -> Option<String> {
        input.value(None, &Path::parse(path).unwrap())
    }

    #[test]
    fn a_path_under_the_root_goes_into_json_inside_the_text() {
        let mut m = message(serde_json::json!({"body": {"id": "from a field"}}));
        m.text = r#"stored {"order":{"id":"o-7"}} and {"order":{"id":"o-8"}}"#.into();
        let input = Input::new(&m, None);
        let path = Path::parse("body.order.id").unwrap();
        assert_eq!(input.value(Some("body"), &path).as_deref(), Some("o-7"));
        // Without the root the same path goes into the fields.
        assert_eq!(
            input
                .value(None, &Path::parse("body.id").unwrap())
                .as_deref(),
            Some("from a field")
        );
        assert_eq!(
            input.value(Some("body"), &Path::parse("body.missing").unwrap()),
            None
        );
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
        let input = Input::new(&m, None);
        assert_eq!(value(&input, "demo.order.id").as_deref(), Some("o-1"));
        assert_eq!(value(&input, "order.id").as_deref(), Some("o-2"));
        assert_eq!(value(&input, "n").as_deref(), Some("7"));
        assert_eq!(value(&input, "ok").as_deref(), Some("true"));
        assert_eq!(value(&input, "order"), None);
        assert_eq!(value(&input, "order.items"), None);
        assert_eq!(value(&input, "order.missing"), None);
    }

    #[test]
    fn a_flat_key_wins_over_a_nested_object_as_in_the_sanitizer() {
        let m = message(serde_json::json!({
            "demo.order.id": "flat",
            "demo": {"order": {"id": "nested"}},
        }));
        assert_eq!(
            value(&Input::new(&m, None), "demo.order.id").as_deref(),
            Some("flat")
        );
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
        let input = Input::new(&m, None);
        assert_eq!(value(&input, "payload.order.id").as_deref(), Some("o-3"));
        assert_eq!(
            value(&input, "payload.order.auth.user").as_deref(),
            Some("u-7")
        );
        assert_eq!(value(&input, "payload.order.auth").as_deref(), Some(inner));
        assert_eq!(
            value(&input, "payload").as_deref(),
            Some(format!("{{\"order\":{{\"id\":\"o-3\",\"auth\":\"{inner}\"}}}}").as_str())
        );
        assert_eq!(value(&input, "note").as_deref(), Some("sent %41 here"));
    }

    #[test]
    fn text_is_normalized_and_cut() {
        let mut m = message(serde_json::json!({}));
        m.text = format!("\u{FF14}{}", "a".repeat(MATCH_LIMIT)).into();
        let input = Input::new(&m, None);
        assert!(input.cut());
        assert!(input.text().starts_with('4'));
        assert_eq!(input.text().len(), MATCH_LIMIT);
    }
}
