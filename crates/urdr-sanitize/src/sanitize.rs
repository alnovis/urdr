//! Sanitizing a decoded message (obfuscation.md, "Pipeline" steps 3 to 5,
//! "Allow-list paths", "Categories and paths"). The result, `SafeNode`, has
//! no variant that can hold an original or an unscanned string.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use regex::Regex;
use serde_json::Number;
use urdr_config::config::{Config, QuotedValues, TextMode};
use urdr_config::logical;
use urdr_config::path::{Entered, Matcher, Path, State, enters};
use urdr_config::profile::{GroupType, Profile};
use urdr_model::escape;
use urdr_model::message::{Level, Message};
use urdr_model::norm::NormText;
use urdr_model::tree::{Layer, Tree};

use crate::detect::{Detectors, Piece, is_unset, node_token, quoted_values};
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
    /// Values of the projected paths (`Sanitizer::with_projections`), each
    /// the node output shows; none in `rules-only` mode.
    pub projected: Vec<Projected>,
}

/// A node a projected path reached, as kept in `text` or `fields`. A path
/// that only projects allows nothing: a node is recorded only when `allow`
/// or `[categories]` kept it.
#[derive(Debug, Clone, PartialEq)]
pub struct Projected {
    /// The index of the path given to `with_projections`.
    pub projection: usize,
    /// The keys from the root to the node: names, or tokens of keys a `*`
    /// took. JSON in the text starts with its root name; array items add
    /// no key.
    pub keys: Vec<SafeKey>,
    /// An allowed object or array is shown empty, as in `fields`.
    pub node: SafeNode,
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
    /// Logical fields hidden because their collector's keys would protect
    /// them otherwise than their logical name does; counted in `hidden`
    /// too.
    pub refused: usize,
}

#[derive(Debug, Clone, PartialEq)]
enum Target {
    Allow,
    Category(String),
    /// Records what the others keep; decides nothing.
    Project(usize),
}

/// One profile's sanitizer over one tokenizer.
pub struct Sanitizer<'a> {
    pub(crate) detectors: &'a Detectors,
    pub(crate) tokens: &'a Tokenizer,
    /// Paths of categories, of `allow` and of projections, with what each
    /// one does.
    paths: Vec<Path>,
    targets: Vec<Target>,
    roots: BTreeMap<String, String>,
    pub(crate) named: BTreeSet<String>,
    pub(crate) types: BTreeMap<String, GroupType>,
    pub(crate) text: TextMode,
    pub(crate) key: Option<NormText>,
    pub(crate) links: BTreeMap<String, LinkTarget>,
    /// When quoted values in text are hidden: the keys whose values are
    /// not.
    quoted_hidden: Option<BTreeSet<String>>,
}

/// A value bounded where the log wrote it, which goes as one piece.
#[derive(Debug, Clone, Copy)]
struct Bounded {
    /// Where its key starts.
    key: usize,
    start: usize,
    end: usize,
    by: By,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum By {
    /// After a secret or person key: a token of that category.
    Key(&'static str),
    /// Quoted, when quoted values are hidden.
    Quoted,
}

/// A value that goes as one piece, from `start` to `end` of the joined
/// source of a text's parts.
struct Span {
    start: usize,
    end: usize,
    piece: Piece,
}

/// The parts of a text laid out in their source: where each starts and
/// ends in the source of them all.
struct Layout<'p> {
    parts: &'p [Tree<NormText>],
    sources: Vec<String>,
    bounds: Vec<(usize, usize)>,
    source: String,
}

impl<'p> Layout<'p> {
    /// None when a part has no source text.
    fn new(parts: &'p [Tree<NormText>]) -> Option<Self> {
        let sources = parts.iter().map(source).collect::<Option<Vec<String>>>()?;
        let mut bounds = Vec::with_capacity(parts.len());
        let mut at = 0;
        for s in &sources {
            bounds.push((at, at + s.len()));
            at += s.len();
        }
        let source = sources.concat();
        Some(Self {
            parts,
            sources,
            bounds,
            source,
        })
    }

    /// The part that holds position `at`.
    fn part_at(&self, at: usize) -> Option<usize> {
        (0..self.parts.len()).find(|&i| self.bounds[i].0 <= at && at < self.bounds[i].1)
    }

    /// The parts a range touches.
    fn touched(&self, start: usize, end: usize) -> Vec<usize> {
        (0..self.parts.len())
            .filter(|&i| self.bounds[i].0 < end && self.bounds[i].1 > start)
            .collect()
    }

    /// A quoted JSON object or array alone goes by paths.
    fn structure(&self, touched: &[usize], start: usize, end: usize) -> bool {
        matches!(touched, [i] if self.bounds[*i] == (start, end)
            && !matches!(shape(&self.parts[*i]), Shape::Scalar))
    }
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
        let (paths, targets) = categories
            .into_iter()
            .map(|(path, category)| (path, Target::Category(category)))
            .chain(profile.allow.iter().map(|p| (p.clone(), Target::Allow)))
            .unzip();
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
            paths,
            targets,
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
            quoted_hidden: (config.quoted_values_for(profile) == QuotedValues::Hidden)
                .then(|| profile.text_keys.iter().cloned().collect()),
        })
    }

    /// The configured targets of the profile's links, by profile name; a
    /// link to a profile not given here is not printed.
    pub fn with_links(mut self, links: BTreeMap<String, LinkTarget>) -> Self {
        self.links = links;
        self
    }

    /// Paths whose values `SafeMessage::projected` records, by index.
    pub fn with_projections(mut self, paths: &[Path]) -> Self {
        for (i, path) in paths.iter().enumerate() {
            self.paths.push(path.clone());
            self.targets.push(Target::Project(i));
        }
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
        self.message_of(message, text, fields, rule_root, None)
    }

    /// A message under logical names (`urdr_config::logical::normalize`):
    /// each field keeps the protection its collector's keys gave it, on top
    /// of what its logical name gives.
    pub fn logical_message(
        &self,
        message: &Message,
        text: &Tree<NormText>,
        fields: &Tree<NormText>,
        rule_root: Option<&str>,
        carried: &logical::Carried,
    ) -> SafeMessage {
        self.message_of(message, text, fields, rule_root, Some(carried))
    }

    fn message_of(
        &self,
        message: &Message,
        text: &Tree<NormText>,
        fields: &Tree<NormText>,
        rule_root: Option<&str>,
        carried: Option<&logical::Carried>,
    ) -> SafeMessage {
        let mut counts = Counts::default();
        let service = if self.named.contains(message.service.as_str()) {
            SafeNode::Text(vec![Piece::Text(SafeText::new(
                message.service.to_string(),
            ))])
        } else {
            SafeNode::Text(self.scan(&message.service, &mut counts))
        };
        let mut projected = Vec::new();
        let (text, fields) = match self.text {
            TextMode::RulesOnly => (None, None),
            TextMode::Full => {
                let root = rule_root
                    .or_else(|| self.roots.get(message.service.as_str()).map(String::as_str));
                let states = match root {
                    Some(root) => self.enter(&self.start(), &[root], root, &mut counts).states,
                    None => Vec::new(),
                };
                let text = self.text_node(text, &states, &mut counts, &mut projected);
                if let Some(root) = root {
                    let name = SafeKey::Name(SafeText::new(root.to_string()));
                    for found in &mut projected {
                        found.keys.insert(0, name.clone());
                    }
                }
                let fields =
                    self.structure(fields, &self.start(), &mut counts, &mut projected, carried);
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
            projected,
        }
    }

    /// Whether any of `states` can keep a node: projections decide nothing.
    fn permits(&self, states: &[State]) -> bool {
        states
            .iter()
            .any(|s| !matches!(self.targets[s.path()], Target::Project(_)))
    }

    fn projection(&self, path: usize) -> bool {
        matches!(self.targets[path], Target::Project(_))
    }

    /// Records `node`, just kept under `key`, for the projections `states`
    /// complete, and puts `key` in front of what was recorded below it
    /// (from `mark` on).
    fn record(
        &self,
        states: &[State],
        key: Option<&SafeKey>,
        node: &SafeNode,
        projected: &mut Vec<Projected>,
        mark: usize,
    ) {
        if let Some(key) = key {
            for found in &mut projected[mark..] {
                found.keys.insert(0, key.clone());
            }
        }
        for state in states.iter().filter(|s| self.complete(s)) {
            if let Target::Project(projection) = self.targets[state.path()] {
                projected.push(Projected {
                    projection,
                    keys: key.into_iter().cloned().collect(),
                    node: node.clone(),
                });
            }
        }
    }

    fn matcher(&self) -> Matcher<'_> {
        Matcher::new(&self.paths)
    }

    fn start(&self) -> Vec<State> {
        self.matcher().start()
    }

    fn scan(&self, text: &NormText, counts: &mut Counts) -> Vec<Piece> {
        let scan = self.detectors.scan(text, self.key.as_ref(), self.tokens);
        counts.merged += scan.merged;
        scan.pieces
    }

    fn complete(&self, state: &State) -> bool {
        self.matcher().complete(state)
    }

    /// The states after taking `key` in an object holding `keys`.
    fn enter(&self, states: &[State], keys: &[&str], key: &str, counts: &mut Counts) -> Entered {
        let entered = self.matcher().key(states, keys, key);
        counts.ambiguous += entered
            .ambiguous
            .iter()
            .filter(|&&p| !self.projection(p))
            .count();
        entered
    }

    /// The message text: text is written scanned, JSON inside it only
    /// through paths under its root.
    fn text_node(
        &self,
        node: &Tree<NormText>,
        states: &[State],
        counts: &mut Counts,
        projected: &mut Vec<Projected>,
    ) -> SafeNode {
        match node {
            Tree::Text(_) if self.quoted_hidden.is_some() => self.join_node(
                std::slice::from_ref(node),
                Vec::new(),
                states,
                counts,
                projected,
            ),
            Tree::Text(text) => SafeNode::Text(self.scan(text, counts)),
            Tree::Join(parts) => self.join_node(parts, Vec::new(), states, counts, projected),
            Tree::Decoded {
                layer: layer @ (Layer::Url | Layer::Escape),
                original,
                decoded,
            } => self.layer_node(*layer, original, decoded, states, counts, projected),
            Tree::Decoded { decoded, .. } if !atomic(node) => {
                self.text_node(decoded, states, counts, projected)
            }
            Tree::Object(_) | Tree::Array(_) => self
                .structure(node, states, counts, projected, None)
                .unwrap_or(SafeNode::Object {
                    entries: Vec::new(),
                    hidden: 1,
                }),
            _ => self.scalar(node, counts),
        }
    }

    /// Text a URL or escape layer decoded as a whole. A value after a
    /// secret or person key, or a quoted one, is bounded in the source,
    /// decoded alone, and found at the same place of the decoded text,
    /// where it becomes one piece (`join_node`); the rest goes as before. A
    /// value that cannot be placed so takes the whole text into one opaque
    /// token: it may hold values of several keys, and no one key's
    /// category, a contact one least of all, may stand for a secret among
    /// them.
    fn layer_node(
        &self,
        layer: Layer,
        original: &NormText,
        decoded: &Tree<NormText>,
        states: &[State],
        counts: &mut Counts,
        projected: &mut Vec<Projected>,
    ) -> SafeNode {
        let found = self.bounded(original.as_str());
        if found.is_empty() {
            return self.text_node(decoded, states, counts, projected);
        }
        let whole = || {
            let token = self
                .detectors
                .key_value_token("opaque", original.as_str(), self.tokens);
            SafeNode::Text(vec![Piece::Token(token)])
        };
        let json = layer == Layer::Escape && escape::json_escaped(original.as_str());
        // Normalized as the decoded text is, so offsets in one are offsets
        // in the other.
        let resolve = |text: &str| -> Option<String> {
            let decoded = match layer {
                Layer::Url => match escape::percent_decoded(text) {
                    None => Some(text.to_string()),
                    Some(decoded) => decoded,
                },
                _ => Some(escape::unescape_as(text, json)),
            };
            decoded.map(|decoded| NormText::new(&decoded).as_str().to_string())
        };
        let Some(text) = source(decoded) else {
            return whole();
        };
        let mut forced: Vec<(usize, usize, By)> = Vec::new();
        for found in &found {
            if forced.last().is_some_and(|&(_, end, _)| found.start < end) {
                continue;
            }
            let source = original.as_str();
            let (Some(before), Some(value)) = (
                resolve(&source[..found.start]),
                resolve(&source[found.start..found.end]),
            ) else {
                return whole();
            };
            let (start, end) = (before.len(), before.len() + value.len());
            if text.get(start..end) != Some(value.as_str()) {
                return whole();
            }
            forced.push((start, end, found.by));
        }
        match decoded {
            Tree::Join(parts) => self.join_node(parts, forced, states, counts, projected),
            Tree::Text(_) => self.join_node(
                std::slice::from_ref(decoded),
                forced,
                states,
                counts,
                projected,
            ),
            _ => whole(),
        }
    }

    /// Text with decoded payloads in it. A value after a secret or person
    /// key, or a quoted one, is bounded by the source, as it was written:
    /// when it takes in a decoded payload, the whole value, payload, tail
    /// and all, is one piece (`bounded_piece`), whatever decoding made of it
    /// (a quote, a line break, JSON). A pair wholly inside one payload is
    /// that payload's own. A quoted value is one piece in plain text too,
    /// unless it is one JSON object or array alone, which goes by paths.
    /// `forced` are values a layer around the parts found already, in the
    /// parts' source. Every other part goes as it would alone. One text
    /// part gives one text node.
    fn join_node(
        &self,
        parts: &[Tree<NormText>],
        forced: Vec<(usize, usize, By)>,
        states: &[State],
        counts: &mut Counts,
        projected: &mut Vec<Projected>,
    ) -> SafeNode {
        let alone = |counts: &mut Counts, projected: &mut Vec<Projected>| match parts {
            [Tree::Text(text)] => SafeNode::Text(self.scan(text, counts)),
            _ => SafeNode::Join(
                parts
                    .iter()
                    .map(|p| self.text_node(p, states, counts, projected))
                    .collect(),
            ),
        };
        let Some(layout) = Layout::new(parts) else {
            return alone(counts, projected);
        };
        let mut spans = self.spans(&layout, forced);
        if spans.is_empty() {
            return alone(counts, projected);
        }
        spans.sort_by_key(|span| span.start);
        let out = self.emit(&layout, &spans, states, counts, projected);
        // One text stays one text node: timeline cuts it and fold reads it.
        if let [Tree::Text(_)] = parts {
            return SafeNode::Text(
                out.into_iter()
                    .flat_map(|node| match node {
                        SafeNode::Text(pieces) => pieces,
                        _ => Vec::new(),
                    })
                    .collect(),
            );
        }
        SafeNode::Join(out)
    }

    /// The pieces of a text: first those the layer around found, then the
    /// values found in the parts' source, each left out when it overlaps
    /// one taken already.
    fn spans(&self, layout: &Layout, forced: Vec<(usize, usize, By)>) -> Vec<Span> {
        let mut spans: Vec<Span> = Vec::new();
        for (start, end, by) in forced {
            if by == By::Quoted && layout.structure(&layout.touched(start, end), start, end) {
                continue;
            }
            spans.push(Span {
                start,
                end,
                piece: self.bounded_piece(by, &layout.source[start..end]),
            });
        }
        for found in self.bounded(&layout.source) {
            if let Some(span) = self.found_span(layout, found, &spans) {
                spans.push(span);
            }
        }
        spans
    }

    /// A value found in the parts' source as one piece, unless it overlaps
    /// a piece taken, scanning finds it by itself, or it is a structure
    /// that goes by paths.
    fn found_span(&self, layout: &Layout, found: Bounded, spans: &[Span]) -> Option<Span> {
        let parts = layout.parts;
        let (mut start, mut end) = (found.start, found.end);
        let touched = layout.touched(start, end);
        let decoded = touched.iter().any(|&i| !matches!(parts[i], Tree::Text(_)));
        let own = layout
            .part_at(found.key)
            .is_some_and(|k| touched.iter().all(|&i| i == k));
        let taken = spans
            .iter()
            .any(|span| span.start < end && span.end > start);
        let skip = match found.by {
            // Scanning plain text finds these by itself.
            By::Key(_) => !decoded || own,
            By::Quoted => (own && decoded) || layout.structure(&touched, start, end),
        };
        if taken || skip {
            return None;
        }
        // A payload is never split: the value takes all of it.
        for &i in &touched {
            if !matches!(parts[i], Tree::Text(_)) {
                start = start.min(layout.bounds[i].0);
                end = end.max(layout.bounds[i].1);
            }
        }
        let value: String = touched
            .iter()
            .map(|&i| match &parts[i] {
                Tree::Text(text) => {
                    let (a, b) = layout.bounds[i];
                    text.as_str()[start.max(a) - a..end.min(b) - a].to_string()
                }
                part => plain(part).unwrap_or_else(|| layout.sources[i].clone()),
            })
            .collect();
        Some(Span {
            start,
            end,
            piece: self.bounded_piece(found.by, &value),
        })
    }

    /// The parts in order, with the pieces in place. A payload a piece
    /// starts in gives the piece, one a piece only runs into gives
    /// nothing, any other goes alone.
    fn emit(
        &self,
        layout: &Layout,
        spans: &[Span],
        states: &[State],
        counts: &mut Counts,
        projected: &mut Vec<Projected>,
    ) -> Vec<SafeNode> {
        let mut out = Vec::new();
        for (i, part) in layout.parts.iter().enumerate() {
            let (a, b) = layout.bounds[i];
            let Tree::Text(text) = part else {
                match spans.iter().find(|span| span.start < b && span.end > a) {
                    Some(span) if span.start >= a => {
                        out.push(SafeNode::Text(vec![span.piece.clone()]));
                    }
                    Some(_) => {}
                    None => out.push(self.text_node(part, states, counts, projected)),
                }
                continue;
            };
            self.emit_text(text, (a, b), spans, counts, &mut out);
        }
        out
    }

    /// A text part from `a` to `b` of the source: a piece where a span
    /// starts in it, what lies between them scanned.
    fn emit_text(
        &self,
        text: &NormText,
        (a, b): (usize, usize),
        spans: &[Span],
        counts: &mut Counts,
        out: &mut Vec<SafeNode>,
    ) {
        let mut at = a;
        while at < b {
            match spans.iter().find(|span| span.start < b && span.end > at) {
                Some(span) => {
                    if span.start > at {
                        let before = NormText::new(&text.as_str()[at - a..span.start - a]);
                        out.push(SafeNode::Text(self.scan(&before, counts)));
                    }
                    if span.start >= at {
                        out.push(SafeNode::Text(vec![span.piece.clone()]));
                    }
                    at = span.end.min(b);
                }
                None => {
                    let rest = NormText::new(&text.as_str()[at - a..b - a]);
                    out.push(SafeNode::Text(self.scan(&rest, counts)));
                    at = b;
                }
            }
        }
    }

    /// The values in `text` that go as one piece each, bounded where the
    /// log wrote them: those after secret and person keys, and, when quoted
    /// values are hidden, the quoted ones but those of `text_keys` and empty
    /// ones. A key's
    /// value that takes in a quoted one whole keeps it; a quoted value it
    /// overlaps only in part takes it in.
    fn bounded(&self, text: &str) -> Vec<Bounded> {
        let mut found: Vec<Bounded> = self
            .detectors
            .key_values(text)
            .into_iter()
            .map(|v| Bounded {
                key: v.key,
                start: v.start,
                end: v.end,
                by: By::Key(v.category),
            })
            .collect();
        let Some(open) = &self.quoted_hidden else {
            return found;
        };
        for quoted in quoted_values(text) {
            if open.contains(quoted.name) || quoted.start == quoted.end {
                continue;
            }
            let (mut start, mut end) = (quoted.start, quoted.end);
            let kept = |v: &Bounded| matches!(v.by, By::Key(_)) && v.start <= start && end <= v.end;
            if found.iter().any(kept) {
                continue;
            }
            loop {
                let before = found.len();
                found.retain(|v| {
                    let overlaps = v.start < end && v.end > start;
                    if overlaps {
                        start = start.min(v.start);
                        end = end.max(v.end);
                    }
                    !overlaps
                });
                if found.len() == before {
                    break;
                }
            }
            found.push(Bounded {
                key: quoted.key,
                start,
                end,
                by: By::Quoted,
            });
        }
        found.sort_by_key(|v| v.start);
        found
    }

    /// The piece of a bounded `value`: a key's value as a token of its
    /// category; a quoted one as a detector writes it whole, else one
    /// opaque token.
    fn bounded_piece(&self, by: By, value: &str) -> Piece {
        let category = match by {
            By::Key(category) => category,
            By::Quoted => {
                let scan =
                    self.detectors
                        .scan(&NormText::new(value), self.key.as_ref(), self.tokens);
                if let [piece @ (Piece::Token(_) | Piece::Key)] = scan.pieces.as_slice() {
                    return piece.clone();
                }
                "opaque"
            }
        };
        Piece::Token(self.detectors.key_value_token(category, value, self.tokens))
    }

    /// An object or array reached by `states`: only what paths allow. The
    /// fields of a logical message come with `carried`, the collector's
    /// keys of each.
    fn structure(
        &self,
        node: &Tree<NormText>,
        states: &[State],
        counts: &mut Counts,
        projected: &mut Vec<Projected>,
        carried: Option<&logical::Carried>,
    ) -> Option<SafeNode> {
        match node {
            Tree::Decoded { decoded, .. } if !atomic(node) => {
                self.structure(decoded, states, counts, projected, carried)
            }
            Tree::Object(entries) => {
                let keys: Vec<&str> = entries.iter().map(|(k, _)| k.as_str()).collect();
                let mut kept = Vec::new();
                let mut hidden = 0;
                for (key, value) in entries {
                    let next = self.enter(states, &keys, key, counts);
                    let mark = projected.len();
                    let policy = carried
                        .and_then(|c| c.keys(key))
                        .map(|raw| self.policy(raw));
                    match self.entry(value, key, &next.states, counts, projected, policy) {
                        Some(safe) => {
                            let literal = next.literal.iter().any(|&p| !self.projection(p));
                            let key = if literal {
                                SafeKey::Name(SafeText::new(key.to_string()))
                            } else {
                                self.key_token(key, counts)
                            };
                            self.record(&next.states, Some(&key), &safe, projected, mark);
                            kept.push((key, safe));
                        }
                        None => {
                            projected.truncate(mark);
                            hidden += 1;
                        }
                    }
                }
                counts.hidden += hidden;
                Some(SafeNode::Object {
                    entries: kept,
                    hidden,
                })
            }
            Tree::Array(items) => {
                let next = self.matcher().item(states);
                if !self.permits(&next) {
                    counts.hidden += 1;
                    return None;
                }
                let mut kept = Vec::new();
                for item in items {
                    let mark = projected.len();
                    match self.entry(item, "", &next, counts, projected, None) {
                        Some(safe) => {
                            self.record(&next, None, &safe, projected, mark);
                            kept.push(safe);
                        }
                        None => projected.truncate(mark),
                    }
                }
                Some(SafeNode::Array(kept))
            }
            _ => None,
        }
    }

    /// A value under a key, by the states that reached it; a logical
    /// field's `policy` adds the protection of its collector's keys.
    fn entry(
        &self,
        value: &Tree<NormText>,
        key: &str,
        states: &[State],
        counts: &mut Counts,
        projected: &mut Vec<Projected>,
        policy: Option<Protection>,
    ) -> Option<SafeNode> {
        if !self.permits(states) {
            return None;
        }
        let unset = matches!(value, Tree::Text(text) if is_unset(text));
        match self.choose(states, key, policy.as_ref()) {
            Protection::Hidden => {
                counts.refused += 1;
                return None;
            }
            Protection::Category(category) => return Some(self.whole(value, &category)),
            Protection::Secret => {
                return Some(if unset {
                    self.scalar(value, counts)
                } else {
                    self.whole(value, "secret")
                });
            }
            Protection::Person if matches!(shape(value), Shape::Scalar) => {
                return Some(if unset {
                    self.scalar(value, counts)
                } else {
                    self.whole(value, "person")
                });
            }
            Protection::Person | Protection::Open => {}
        }
        let allowed = states
            .iter()
            .any(|s| self.complete(s) && self.targets[s.path()] == Target::Allow);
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
            (false, _) => self.structure(value, states, counts, projected, None),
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

/// A part of text as the log wrote it: a payload by its original. None for
/// a part that has no text of its own.
fn source(node: &Tree<NormText>) -> Option<String> {
    match node {
        Tree::Text(text) => Some(text.to_string()),
        Tree::Decoded { original, .. } | Tree::Opaque { original, .. } => {
            Some(original.to_string())
        }
        Tree::Join(parts) => parts.iter().map(source).collect(),
        _ => None,
    }
}

/// What a part says once decoded, for the token of a value it is in; None
/// where decoding made structure rather than text.
fn plain(node: &Tree<NormText>) -> Option<String> {
    match node {
        Tree::Text(text) => Some(text.to_string()),
        Tree::Join(parts) => parts.iter().map(plain).collect(),
        Tree::Decoded {
            decoded, original, ..
        } => plain(decoded).or_else(|| Some(original.to_string())),
        Tree::Opaque { original, .. } => Some(original.to_string()),
        _ => None,
    }
}

/// A JWT or Basic node, replaced whole.
fn atomic(node: &Tree<NormText>) -> bool {
    matches!(node, Tree::Decoded { layer, .. } if !enters(*layer))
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

mod policy;

pub use policy::{FieldDecision, Protection, Whole};

#[cfg(test)]
mod tests;
