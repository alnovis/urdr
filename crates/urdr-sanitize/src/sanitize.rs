//! Sanitizing a decoded message (obfuscation.md, "Pipeline" steps 3 to 5,
//! "Allow-list paths", "Categories and paths"). The result, `SafeNode`, has
//! no variant that can hold an original or an unscanned string.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use regex::Regex;
use serde_json::Number;
use urdr_config::config::{Config, TextMode};
use urdr_config::path::{Part, Path};
use urdr_config::profile::{GroupType, Profile};
use urdr_model::message::{Level, Message};
use urdr_model::norm::NormText;
use urdr_model::tree::{Layer, Tree};

use crate::detect::{Detectors, Piece, is_secret_key, is_unset, node_token};
use crate::safe::SafeText;
use crate::token::{Token, Tokenizer};

#[derive(Debug, Clone, PartialEq)]
pub enum SafeNode {
    /// Kept entries, and how many were hidden.
    Object {
        entries: Vec<(SafeKey, SafeNode)>,
        hidden: usize,
    },
    Array(Vec<SafeNode>),
    Text(Vec<Piece>),
    /// Text with decoded payloads, all of them sanitized.
    Join(Vec<SafeNode>),
    Number(Number),
    Bool(bool),
    Null,
    Token(Token),
    Key,
}

impl SafeMessage {
    /// Adds the tokens of this message to `into`, by category.
    pub fn count_tokens(&self, into: &mut BTreeMap<String, usize>) {
        self.service.count_tokens(into);
        for node in [&self.text, &self.fields].into_iter().flatten() {
            node.count_tokens(into);
        }
    }
}

impl SafeNode {
    /// Adds the tokens of this node to `into`, by category: what was
    /// replaced, for the audit log.
    pub fn count_tokens(&self, into: &mut BTreeMap<String, usize>) {
        fn add(into: &mut BTreeMap<String, usize>, token: &Token) {
            *into.entry(token.category().to_string()).or_default() += 1;
        }
        match self {
            SafeNode::Object { entries, .. } => {
                for (key, node) in entries {
                    if let SafeKey::Token(token) = key {
                        add(into, token);
                    }
                    node.count_tokens(into);
                }
            }
            SafeNode::Array(nodes) | SafeNode::Join(nodes) => {
                for node in nodes {
                    node.count_tokens(into);
                }
            }
            SafeNode::Text(pieces) => {
                for piece in pieces {
                    if let Piece::Token(token) = piece {
                        add(into, token);
                    }
                }
            }
            SafeNode::Token(token) => add(into, token),
            SafeNode::Number(_) | SafeNode::Bool(_) | SafeNode::Null | SafeNode::Key => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum SafeKey {
    /// A name written in the config or the profile.
    Name(SafeText),
    /// A key matched by `*`, which may be a value.
    Token(Token),
    Key,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SafeMessage {
    pub time: Timestamp,
    pub level: Level,
    pub service: SafeNode,
    /// None in `rules-only` mode, like `fields`.
    pub text: Option<SafeNode>,
    pub fields: Option<SafeNode>,
    pub counts: Counts,
}

/// What sanitizing hid or joined, for the header.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Keys and values dropped because no path allows them.
    pub hidden: usize,
    /// Partly overlapping matches merged into one token.
    pub merged: usize,
    /// Paths that took the longest of several existing keys.
    pub ambiguous: usize,
    /// Allowed paths that led to an object or an array, shown empty.
    pub allow_on_object: usize,
}

#[derive(Debug, Clone, PartialEq)]
enum Target {
    Allow,
    Category(String),
}

/// Where a path pattern has got to: the next part, and how many `[]` of
/// the part just taken are still to come.
#[derive(Debug, Clone, Copy, PartialEq)]
struct State {
    pattern: usize,
    part: usize,
    arrays: usize,
}

/// One profile's sanitizer over one tokenizer.
pub struct Sanitizer<'a> {
    pub(crate) detectors: &'a Detectors,
    pub(crate) tokens: &'a Tokenizer,
    patterns: Vec<(Path, Target)>,
    roots: BTreeMap<String, String>,
    pub(crate) named: BTreeSet<String>,
    pub(crate) types: BTreeMap<String, GroupType>,
    pub(crate) text: TextMode,
    pub(crate) key: Option<NormText>,
    pub(crate) links: BTreeMap<String, LinkTarget>,
}

/// What a link's value must be to be printed: a key of the target profile.
#[derive(Debug, Clone)]
pub struct LinkTarget {
    /// The target profile's key format, matched against the whole value.
    pub key: Regex,
    /// The target's `key_category`: its key is printed as a token of it.
    pub category: Option<String>,
}

impl<'a> Sanitizer<'a> {
    pub fn new(
        config: &Config,
        profile: &Profile,
        detectors: &'a Detectors,
        tokens: &'a Tokenizer,
        key: Option<&str>,
    ) -> Result<Self, Vec<String>> {
        let categories = config.categories_for(profile)?;
        let patterns = categories
            .into_iter()
            .map(|(path, category)| (path, Target::Category(category)))
            .chain(profile.allow.iter().map(|p| (p.clone(), Target::Allow)))
            .collect();
        let named = profile
            .stages
            .iter()
            .cloned()
            .chain(
                profile
                    .rules
                    .iter()
                    .flat_map(|r| [r.service.clone(), r.stage.clone()])
                    .flatten(),
            )
            .collect();
        Ok(Self {
            detectors,
            tokens,
            patterns,
            roots: profile
                .json_roots
                .iter()
                .map(|r| (r.service.clone(), r.root.clone()))
                .collect(),
            named,
            types: profile.types.clone(),
            text: config.text_for(profile),
            key: key.map(NormText::new),
            links: BTreeMap::new(),
        })
    }

    /// The configured targets of the profile's links, by profile name; a
    /// link to a profile not given here is not printed.
    pub fn with_links(mut self, links: BTreeMap<String, LinkTarget>) -> Self {
        self.links = links;
        self
    }

    /// `text` and `fields` are the decoded text and fields of `message`;
    /// `rule_root` names JSON inside the text when the matching rule does.
    pub fn message(
        &self,
        message: &Message,
        text: &Tree<NormText>,
        fields: &Tree<NormText>,
        rule_root: Option<&str>,
    ) -> SafeMessage {
        let mut counts = Counts::default();
        let service = if self.named.contains(message.service.as_str()) {
            SafeNode::Text(vec![Piece::Text(SafeText::new(
                message.service.to_string(),
            ))])
        } else {
            SafeNode::Text(self.scan(&message.service, &mut counts))
        };
        let (text, fields) = match self.text {
            TextMode::RulesOnly => (None, None),
            TextMode::Full => {
                let root = rule_root
                    .or_else(|| self.roots.get(message.service.as_str()).map(String::as_str));
                let states = match root {
                    Some(root) => self.enter(&self.start(), &[root], root, &mut counts).0,
                    None => Vec::new(),
                };
                let text = self.text_node(text, &states, &mut counts);
                let fields = self.structure(fields, &self.start(), &mut counts);
                (Some(text), fields)
            }
        };
        SafeMessage {
            time: message.time,
            level: message.level,
            service,
            text,
            fields,
            counts,
        }
    }

    fn start(&self) -> Vec<State> {
        (0..self.patterns.len())
            .map(|pattern| State {
                pattern,
                part: 0,
                arrays: 0,
            })
            .collect()
    }

    fn scan(&self, text: &NormText, counts: &mut Counts) -> Vec<Piece> {
        let scan = self.detectors.scan(text, self.key.as_ref(), self.tokens);
        counts.merged += scan.merged;
        scan.pieces
    }

    fn complete(&self, state: &State) -> bool {
        state.arrays == 0 && state.part == self.patterns[state.pattern].0.parts().len()
    }

    /// The states after taking `key` in an object holding `keys`, and
    /// whether a literal part (not `*`) took it. At every level a pattern
    /// takes only the longest existing key.
    fn enter(
        &self,
        states: &[State],
        keys: &[&str],
        key: &str,
        counts: &mut Counts,
    ) -> (Vec<State>, bool) {
        let mut next = Vec::new();
        let mut literal = false;
        for state in states.iter().filter(|s| s.arrays == 0) {
            let parts = self.patterns[state.pattern].0.parts();
            match parts.get(state.part) {
                None => {}
                Some(Part::Any) => next.push(State {
                    pattern: state.pattern,
                    part: state.part + 1,
                    arrays: 0,
                }),
                Some(Part::Key { .. }) => {
                    let existing: Vec<(usize, usize)> = (1..=parts.len() - state.part)
                        .filter_map(|n| {
                            let (joined, arrays) = join(&parts[state.part..state.part + n])?;
                            keys.contains(&joined.as_str()).then_some((n, arrays))
                        })
                        .collect();
                    let Some(&(longest, arrays)) = existing.last() else {
                        continue;
                    };
                    let (joined, _) =
                        join(&parts[state.part..state.part + longest]).expect("joined above");
                    if joined == key {
                        if existing.len() > 1 {
                            counts.ambiguous += 1;
                        }
                        literal = true;
                        next.push(State {
                            pattern: state.pattern,
                            part: state.part + longest,
                            arrays,
                        });
                    }
                }
            }
        }
        (next, literal)
    }

    /// The message text: text is written scanned, JSON inside it only
    /// through paths under its root.
    fn text_node(&self, node: &Tree<NormText>, states: &[State], counts: &mut Counts) -> SafeNode {
        match node {
            Tree::Text(text) => SafeNode::Text(self.scan(text, counts)),
            Tree::Join(parts) => SafeNode::Join(
                parts
                    .iter()
                    .map(|p| self.text_node(p, states, counts))
                    .collect(),
            ),
            Tree::Decoded { decoded, .. } if !atomic(node) => {
                self.text_node(decoded, states, counts)
            }
            Tree::Object(_) | Tree::Array(_) => {
                self.structure(node, states, counts)
                    .unwrap_or(SafeNode::Object {
                        entries: Vec::new(),
                        hidden: 1,
                    })
            }
            _ => self.scalar(node, counts),
        }
    }

    /// An object or array reached by `states`: only what paths allow.
    fn structure(
        &self,
        node: &Tree<NormText>,
        states: &[State],
        counts: &mut Counts,
    ) -> Option<SafeNode> {
        match node {
            Tree::Decoded { decoded, .. } if !atomic(node) => {
                self.structure(decoded, states, counts)
            }
            Tree::Object(entries) => {
                let keys: Vec<&str> = entries.iter().map(|(k, _)| k.as_str()).collect();
                let mut kept = Vec::new();
                let mut hidden = 0;
                for (key, value) in entries {
                    let (next, literal) = self.enter(states, &keys, key, counts);
                    match self.entry(value, key, &next, counts) {
                        Some(safe) => {
                            let key = if literal {
                                SafeKey::Name(SafeText::new(key.to_string()))
                            } else {
                                self.key_token(key, counts)
                            };
                            kept.push((key, safe));
                        }
                        None => hidden += 1,
                    }
                }
                counts.hidden += hidden;
                Some(SafeNode::Object {
                    entries: kept,
                    hidden,
                })
            }
            Tree::Array(items) => {
                let next: Vec<State> = states
                    .iter()
                    .filter(|s| s.arrays > 0)
                    .map(|s| State {
                        arrays: s.arrays - 1,
                        ..*s
                    })
                    .collect();
                if next.is_empty() {
                    counts.hidden += 1;
                    return None;
                }
                Some(SafeNode::Array(
                    items
                        .iter()
                        .filter_map(|item| self.entry(item, "", &next, counts))
                        .collect(),
                ))
            }
            _ => None,
        }
    }

    /// A value under a key, by the states that reached it.
    fn entry(
        &self,
        value: &Tree<NormText>,
        key: &str,
        states: &[State],
        counts: &mut Counts,
    ) -> Option<SafeNode> {
        if states.is_empty() {
            return None;
        }
        let category = states
            .iter()
            .find_map(|s| match &self.patterns[s.pattern].1 {
                Target::Category(c) if self.complete(s) => Some(c.as_str()),
                _ => None,
            });
        if let Some(category) = category {
            return Some(self.whole(value, category));
        }
        if is_secret_key(key) {
            let unset = matches!(value, Tree::Text(text) if is_unset(text));
            return Some(if unset {
                self.scalar(value, counts)
            } else {
                self.whole(value, "secret")
            });
        }
        if self.detectors.is_person_key(key) && matches!(shape(value), Shape::Scalar) {
            let unset = matches!(value, Tree::Text(text) if is_unset(text));
            return Some(if unset {
                self.scalar(value, counts)
            } else {
                self.whole(value, "person")
            });
        }
        let allowed = states.iter().any(|s| self.complete(s));
        match (allowed, shape(value)) {
            (true, Shape::Scalar) => Some(self.scalar(value, counts)),
            (true, _) => {
                counts.allow_on_object += 1;
                Some(SafeNode::Object {
                    entries: Vec::new(),
                    hidden: 1,
                })
            }
            (false, Shape::Scalar) => None,
            (false, _) => self.structure(value, states, counts),
        }
    }

    /// A scalar of an allowed path.
    fn scalar(&self, node: &Tree<NormText>, counts: &mut Counts) -> SafeNode {
        match node {
            Tree::Text(text) => SafeNode::Text(self.scan(text, counts)),
            Tree::Join(parts) => SafeNode::Join(
                parts
                    .iter()
                    .map(|part| match shape(part) {
                        Shape::Scalar => self.scalar(part, counts),
                        _ => {
                            counts.hidden += 1;
                            SafeNode::Object {
                                entries: Vec::new(),
                                hidden: 1,
                            }
                        }
                    })
                    .collect(),
            ),
            Tree::Number(n) => {
                let pieces = self.scan(&NormText::new(&n.to_string()), counts);
                match pieces.as_slice() {
                    [Piece::Text(_)] => SafeNode::Number(n.clone()),
                    _ => SafeNode::Text(pieces),
                }
            }
            Tree::Bool(b) => SafeNode::Bool(*b),
            Tree::Null => SafeNode::Null,
            Tree::Opaque { original, .. } => SafeNode::Token(self.tokens.token("opaque", original)),
            Tree::Decoded { decoded, .. } => match node_token(node, self.tokens) {
                Some(token) => SafeNode::Token(token),
                None => self.scalar(decoded, counts),
            },
            Tree::Object(_) | Tree::Array(_) => SafeNode::Object {
                entries: Vec::new(),
                hidden: 1,
            },
        }
    }

    /// A whole value as one token of `category`: a scalar by its text, an
    /// object or array by its canonical JSON.
    fn whole(&self, value: &Tree<NormText>, category: &str) -> SafeNode {
        let raw = value_string(value);
        let canonical = self.detectors.canonical_for(category, &raw);
        if self
            .key
            .as_deref()
            .is_some_and(|key| self.detectors.canonical_for(category, key) == canonical)
        {
            return SafeNode::Key;
        }
        SafeNode::Token(self.tokens.token(category, &canonical))
    }

    /// A key matched by `*`: a detector's token when one takes the whole
    /// key, else an opaque token.
    fn key_token(&self, key: &NormText, counts: &mut Counts) -> SafeKey {
        match self.scan(key, counts).as_slice() {
            [Piece::Token(token)] => SafeKey::Token(token.clone()),
            [Piece::Key] => SafeKey::Key,
            _ => SafeKey::Token(self.tokens.token("opaque", key)),
        }
    }
}

/// The name a run of parts joins to, and the `[]` after its last part; none
/// when a part before the last has `[]` or is `*`.
fn join(parts: &[Part]) -> Option<(String, usize)> {
    let mut names = Vec::new();
    let mut arrays = 0;
    for (i, part) in parts.iter().enumerate() {
        match part {
            Part::Key { name, arrays: a } if *a == 0 || i == parts.len() - 1 => {
                names.push(name.as_str());
                arrays = *a;
            }
            _ => return None,
        }
    }
    Some((names.join("."), arrays))
}

/// A JWT or Basic node, replaced whole.
fn atomic(node: &Tree<NormText>) -> bool {
    matches!(
        node,
        Tree::Decoded {
            layer: Layer::Jwt | Layer::Basic,
            ..
        }
    )
}

enum Shape {
    Scalar,
    Object,
    Array,
}

fn shape(node: &Tree<NormText>) -> Shape {
    match node {
        Tree::Object(_) => Shape::Object,
        Tree::Array(_) => Shape::Array,
        Tree::Decoded { decoded, .. } if !atomic(node) => shape(decoded),
        _ => Shape::Scalar,
    }
}

/// A value as text: a string as it reads after decoding, an object or array
/// as canonical JSON with sorted keys.
fn value_string(node: &Tree<NormText>) -> String {
    match node {
        Tree::Text(text) => text.to_string(),
        Tree::Number(n) => n.to_string(),
        Tree::Bool(b) => b.to_string(),
        Tree::Null => "null".into(),
        Tree::Opaque { original, .. } => original.to_string(),
        Tree::Decoded { original, .. } if atomic(node) => original.to_string(),
        Tree::Decoded { decoded, .. } => value_string(decoded),
        Tree::Join(parts) => parts.iter().map(value_string).collect(),
        Tree::Object(_) | Tree::Array(_) => canonical_json(node),
    }
}

fn canonical_json(node: &Tree<NormText>) -> String {
    match node {
        Tree::Object(entries) => {
            let mut sorted: Vec<_> = entries.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            let inner: Vec<String> = sorted
                .into_iter()
                .map(|(k, v)| format!("{}:{}", quote(k), canonical_json(v)))
                .collect();
            format!("{{{}}}", inner.join(","))
        }
        Tree::Array(items) => {
            let inner: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", inner.join(","))
        }
        Tree::Number(n) => n.to_string(),
        Tree::Bool(b) => b.to_string(),
        Tree::Null => "null".into(),
        Tree::Decoded { decoded, .. } if !atomic(node) => canonical_json(decoded),
        _ => quote(&value_string(node)),
    }
}

fn quote(text: &str) -> String {
    serde_json::Value::String(text.to_string()).to_string()
}

#[cfg(test)]
mod tests;
