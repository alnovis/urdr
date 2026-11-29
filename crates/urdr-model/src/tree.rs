//! Parsed messages and payloads (docs/architecture.md, "Data model").

use serde_json::Number;

/// A node and the decoding layers it came through, shown in header counts.
#[derive(Debug, Clone, PartialEq)]
pub struct Tree<T> {
    pub node: Node<T>,
    pub layers: Vec<Layer>,
}

/// Object keys are text like values: a key can be a value (an id, a login)
/// and then goes through the sanitizer too.
#[derive(Debug, Clone, PartialEq)]
pub enum Node<T> {
    Object(Vec<(T, Tree<T>)>),
    Array(Vec<Tree<T>>),
    Text(T),
    Number(Number),
    Bool(bool),
    Null,
    /// A payload of this layer that did not decode, and its length in bytes.
    Unparsed {
        layer: Layer,
        len: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Layer {
    Url,
    Escape,
    Base64,
    Json,
    Proto,
    Tlv,
}

impl<T> Tree<T> {
    pub fn new(node: Node<T>) -> Self {
        Self {
            node,
            layers: Vec::new(),
        }
    }

    /// The same tree with every key and text value passed through `f`.
    pub fn map<U>(self, f: &mut impl FnMut(T) -> U) -> Tree<U> {
        let Tree { node, layers } = self;
        let node = match node {
            Node::Object(entries) => Node::Object(
                entries
                    .into_iter()
                    .map(|(key, value)| (f(key), value.map(f)))
                    .collect(),
            ),
            Node::Array(items) => Node::Array(items.into_iter().map(|item| item.map(f)).collect()),
            Node::Text(text) => Node::Text(f(text)),
            Node::Number(n) => Node::Number(n),
            Node::Bool(b) => Node::Bool(b),
            Node::Null => Node::Null,
            Node::Unparsed { layer, len } => Node::Unparsed { layer, len },
        };
        Tree { node, layers }
    }

    /// Every key and text value in document order.
    pub fn texts(&self) -> Vec<&T> {
        let mut out = Vec::new();
        self.collect_texts(&mut out);
        out
    }

    fn collect_texts<'a>(&'a self, out: &mut Vec<&'a T>) {
        match &self.node {
            Node::Object(entries) => {
                for (key, value) in entries {
                    out.push(key);
                    value.collect_texts(out);
                }
            }
            Node::Array(items) => items.iter().for_each(|item| item.collect_texts(out)),
            Node::Text(text) => out.push(text),
            Node::Number(_) | Node::Bool(_) | Node::Null | Node::Unparsed { .. } => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> Tree<String> {
        Tree::new(Node::Text(s.to_string()))
    }

    fn sample() -> Tree<String> {
        let mut inner = Tree::new(Node::Object(vec![("id".into(), text("u-1"))]));
        inner.layers = vec![Layer::Base64, Layer::Json];
        Tree::new(Node::Object(vec![
            ("user".into(), inner),
            (
                "items".into(),
                Tree::new(Node::Array(vec![
                    text("a"),
                    Tree::new(Node::Number(7.into())),
                    Tree::new(Node::Unparsed {
                        layer: Layer::Proto,
                        len: 12,
                    }),
                ])),
            ),
        ]))
    }

    #[test]
    fn texts_lists_keys_and_values_in_document_order() {
        let tree = sample();
        assert_eq!(tree.texts(), ["user", "id", "u-1", "items", "a"]);
    }

    #[test]
    fn map_touches_keys_and_texts_and_keeps_the_rest() {
        let mapped = sample().map(&mut |s: String| s.len());
        assert_eq!(mapped.texts(), [&4, &2, &3, &5, &1]);
        let Node::Object(entries) = &mapped.node else {
            panic!("object expected");
        };
        assert_eq!(entries[0].1.layers, [Layer::Base64, Layer::Json]);
        let Node::Array(items) = &entries[1].1.node else {
            panic!("array expected");
        };
        assert_eq!(items[1].node, Node::Number(7.into()));
        assert_eq!(
            items[2].node,
            Node::Unparsed {
                layer: Layer::Proto,
                len: 12
            }
        );
    }
}
