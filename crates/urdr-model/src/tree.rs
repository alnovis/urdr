//! The raw tree of a parsed message or payload (docs/architecture.md, "Data
//! model"). It keeps decoded payloads next to their originals for the
//! analysis lane and the header counts; the sanitized tree of urdr-sanitize
//! has no node that can hold an original, so output cannot carry one.

use serde_json::Number;

#[derive(Debug, Clone, PartialEq)]
pub enum Tree<T> {
    /// Keys are text like values: a key can be a value (an id, a login) and
    /// then goes through the sanitizer too.
    Object(Vec<(T, Tree<T>)>),
    Array(Vec<Tree<T>>),
    Text(T),
    Number(Number),
    Bool(bool),
    Null,
    /// Text with decoded payloads inside it, in their original order.
    Join(Vec<Tree<T>>),
    /// A payload decoded from `original` through `layer`.
    Decoded {
        layer: Layer,
        original: T,
        decoded: Box<Tree<T>>,
    },
    /// A payload that is output as `<opaque>`; the original is kept so the
    /// token can be computed from it.
    Opaque {
        reason: OpaqueReason,
        original: T,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Layer {
    Url,
    Escape,
    Base64,
    Json,
    /// A JWT: an object of `header`, `payload` and `signature`.
    Jwt,
    /// Basic credentials after the word `basic`: `user:pass` in base64.
    Basic,
    Proto,
    Tlv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpaqueReason {
    /// Still decodable to printable text after the deepest allowed layer.
    Depth,
    /// A payload of this layer that did not decode.
    Unparsed(Layer),
    /// Decoded, and binary by nature, such as the signature of a JWT.
    Binary,
    /// Left when the decoding limits ran out.
    Limit,
}

impl<T> Tree<T> {
    /// The same tree with every key, text and original passed through `f`.
    pub fn map<U>(self, f: &mut impl FnMut(T) -> U) -> Tree<U> {
        match self {
            Tree::Object(entries) => Tree::Object(
                entries
                    .into_iter()
                    .map(|(key, value)| (f(key), value.map(f)))
                    .collect(),
            ),
            Tree::Array(items) => Tree::Array(items.into_iter().map(|i| i.map(f)).collect()),
            Tree::Text(text) => Tree::Text(f(text)),
            Tree::Number(n) => Tree::Number(n),
            Tree::Bool(b) => Tree::Bool(b),
            Tree::Null => Tree::Null,
            Tree::Join(parts) => Tree::Join(parts.into_iter().map(|p| p.map(f)).collect()),
            Tree::Decoded {
                layer,
                original,
                decoded,
            } => Tree::Decoded {
                layer,
                original: f(original),
                decoded: Box::new(decoded.map(f)),
            },
            Tree::Opaque { reason, original } => Tree::Opaque {
                reason,
                original: f(original),
            },
        }
    }

    /// Every key and text in document order, decoded payloads in place of
    /// their originals; originals are left out.
    pub fn texts(&self) -> Vec<&T> {
        let mut out = Vec::new();
        self.collect_texts(&mut out);
        out
    }

    fn collect_texts<'a>(&'a self, out: &mut Vec<&'a T>) {
        match self {
            Tree::Object(entries) => {
                for (key, value) in entries {
                    out.push(key);
                    value.collect_texts(out);
                }
            }
            Tree::Array(items) | Tree::Join(items) => {
                items.iter().for_each(|i| i.collect_texts(out));
            }
            Tree::Text(text) => out.push(text),
            Tree::Decoded { decoded, .. } => decoded.collect_texts(out),
            Tree::Number(_) | Tree::Bool(_) | Tree::Null | Tree::Opaque { .. } => {}
        }
    }

    /// How many payloads of each layer the tree decoded, for the header.
    pub fn layers(&self) -> Vec<Layer> {
        let mut out = Vec::new();
        self.collect_layers(&mut out);
        out
    }

    fn collect_layers(&self, out: &mut Vec<Layer>) {
        match self {
            Tree::Object(entries) => entries.iter().for_each(|(_, v)| v.collect_layers(out)),
            Tree::Array(items) | Tree::Join(items) => {
                items.iter().for_each(|i| i.collect_layers(out));
            }
            Tree::Decoded { layer, decoded, .. } => {
                out.push(*layer);
                decoded.collect_layers(out);
            }
            Tree::Text(_) | Tree::Number(_) | Tree::Bool(_) | Tree::Null | Tree::Opaque { .. } => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> Tree<String> {
        Tree::Text(s.to_string())
    }

    /// `order {"user":{"id":"u-1"}} token dXNlcg==` with the JSON decoded and
    /// a base64 payload whose content is the word "user".
    fn sample() -> Tree<String> {
        Tree::Join(vec![
            text("order "),
            Tree::Decoded {
                layer: Layer::Json,
                original: r#"{"user":{"id":"u-1"}}"#.into(),
                decoded: Box::new(Tree::Object(vec![(
                    "user".into(),
                    Tree::Object(vec![("id".into(), text("u-1"))]),
                )])),
            },
            text(" token "),
            Tree::Decoded {
                layer: Layer::Base64,
                original: "dXNlcg==".into(),
                decoded: Box::new(text("user")),
            },
            Tree::Opaque {
                reason: OpaqueReason::Depth,
                original: "WlZoV...".into(),
            },
            Tree::Array(vec![Tree::Number(7.into()), Tree::Bool(true), Tree::Null]),
        ])
    }

    #[test]
    fn texts_take_decoded_payloads_and_leave_out_originals() {
        assert_eq!(
            sample().texts(),
            ["order ", "user", "id", "u-1", " token ", "user"]
        );
    }

    #[test]
    fn layers_are_counted_once_per_payload() {
        assert_eq!(sample().layers(), [Layer::Json, Layer::Base64]);
    }

    #[test]
    fn map_reaches_keys_texts_and_originals() {
        let mut seen = Vec::new();
        let mapped = sample().map(&mut |s: String| {
            seen.push(s.clone());
            s.len()
        });
        assert!(seen.contains(&r#"{"user":{"id":"u-1"}}"#.to_string()));
        assert!(seen.contains(&"WlZoV...".to_string()));
        let Tree::Join(parts) = mapped else {
            panic!("join expected");
        };
        assert_eq!(
            parts[4],
            Tree::Opaque {
                reason: OpaqueReason::Depth,
                original: 8
            }
        );
        assert_eq!(
            parts[5],
            Tree::Array(vec![Tree::Number(7.into()), Tree::Bool(true), Tree::Null])
        );
    }
}
