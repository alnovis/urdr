//! Paths into structured fields and decoded JSON (obfuscation.md,
//! "Allow-list paths"): parts joined by `.`, `*` for any key, `[]` after a
//! part for the items of an array. A field name may hold dots itself, so
//! parts are kept apart and joined only when matched: at every level a path
//! takes the longest existing key.
//!
//! One matcher follows paths for every reader: the engine over the raw tree
//! (`Path::find`) and the sanitizer over the tree it builds. Each walks its
//! own tree and reports the steps, so a path names the same node for both.

use std::fmt;

use serde::{Deserialize, Deserializer};
use urdr_model::tree::{Layer, Tree};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Path {
    text: String,
    parts: Vec<Part>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Part {
    /// A key, then `arrays` times `[]`.
    Key { name: String, arrays: usize },
    /// `*`: any key.
    Any,
}

/// A node a path led to.
#[derive(Debug, Clone, PartialEq)]
pub struct Found<'t, T> {
    pub node: &'t Tree<T>,
    /// A shorter key also existed at some level where a longer one was taken.
    pub ambiguous: bool,
    /// The keys taken on the way, from the root: what a walk of the tree
    /// under them meets.
    pub steps: Vec<Step<'t, T>>,
}

/// One key a path took: the key, every key of the object it is in, and the
/// node under it.
#[derive(Debug, Clone, PartialEq)]
pub struct Step<'t, T> {
    pub key: &'t str,
    pub keys: Vec<&'t str>,
    pub node: &'t Tree<T>,
}

impl Path {
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.is_empty() {
            return Err("an empty path".into());
        }
        let parts = text
            .split('.')
            .map(|part| {
                if part == "*" {
                    return Ok(Part::Any);
                }
                let mut name = part;
                let mut arrays = 0;
                while let Some(rest) = name.strip_suffix("[]") {
                    name = rest;
                    arrays += 1;
                }
                if name.is_empty() {
                    Err(format!("path '{text}' has an empty part"))
                } else if name.contains(['[', ']', '*']) {
                    Err(format!(
                        "path '{text}': '*' must be a whole part and '[]' must end one"
                    ))
                } else {
                    Ok(Part::Key {
                        name: name.to_string(),
                        arrays,
                    })
                }
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            text: text.to_string(),
            parts,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn parts(&self) -> &[Part] {
        &self.parts
    }

    /// The node a path of plain keys leads to, through decoded layers the
    /// matcher enters; none for a path with `*` or `[]`, which name many
    /// nodes.
    pub fn find<'t, T: AsRef<str>>(&self, root: &'t Tree<T>) -> Option<Found<'t, T>> {
        let plain = self
            .parts
            .iter()
            .all(|part| matches!(part, Part::Key { arrays: 0, .. }));
        if !plain {
            return None;
        }
        let matcher = Matcher::new(std::slice::from_ref(self));
        let mut ambiguous = false;
        let (node, steps) = find(&matcher, root, &matcher.start(), &mut ambiguous)?;
        Some(Found {
            node,
            ambiguous,
            steps,
        })
    }
}

/// The node and the steps to it; a branch that leads nowhere leaves no
/// step behind.
fn find<'t, T: AsRef<str>>(
    matcher: &Matcher,
    node: &'t Tree<T>,
    states: &[State],
    ambiguous: &mut bool,
) -> Option<(&'t Tree<T>, Vec<Step<'t, T>>)> {
    if states.iter().any(|s| matcher.complete(s)) {
        return Some((node, Vec::new()));
    }
    match node {
        Tree::Decoded { layer, decoded, .. } if enters(*layer) => {
            find(matcher, decoded, states, ambiguous)
        }
        Tree::Object(entries) => {
            let keys: Vec<&str> = entries.iter().map(|(k, _)| k.as_ref()).collect();
            entries.iter().find_map(|(key, value)| {
                let entered = matcher.key(states, &keys, key.as_ref());
                if entered.states.is_empty() {
                    return None;
                }
                *ambiguous |= !entered.ambiguous.is_empty();
                let (found, mut steps) = find(matcher, value, &entered.states, ambiguous)?;
                steps.insert(
                    0,
                    Step {
                        key: key.as_ref(),
                        keys: keys.clone(),
                        node: value,
                    },
                );
                Some((found, steps))
            })
        }
        _ => None,
    }
}

/// The first JSON payload of a decoded text, through other layers: the
/// JSON a rule's `root` names.
pub fn first_json<T>(tree: &Tree<T>) -> Option<&Tree<T>> {
    match tree {
        Tree::Decoded {
            layer: Layer::Json, ..
        } => Some(tree),
        Tree::Decoded { decoded, .. } => first_json(decoded),
        Tree::Join(parts) => parts.iter().find_map(first_json),
        _ => None,
    }
}

/// The first JSON of a decoded text under the name `root`, the tree a path
/// starting with a rule's root is found in.
pub fn under_root<T: Clone>(root: T, text: &Tree<T>) -> Option<Tree<T>> {
    Some(Tree::Object(vec![(root, first_json(text)?.clone())]))
}

/// A node as a rule's group reads it: as it was written, after the Unicode
/// step; none for an object, an array or null.
pub fn value_text<T: AsRef<str>>(node: &Tree<T>) -> Option<String> {
    match node {
        Tree::Text(text) => Some(text.as_ref().to_string()),
        Tree::Number(n) => Some(n.to_string()),
        Tree::Bool(b) => Some(b.to_string()),
        Tree::Decoded { original, .. } | Tree::Opaque { original, .. } => {
            Some(original.as_ref().to_string())
        }
        Tree::Join(parts) => parts.iter().map(value_text).collect(),
        Tree::Object(_) | Tree::Array(_) | Tree::Null => None,
    }
}

/// Whether a walk goes into a decoded layer. A JWT and Basic credentials
/// are replaced whole, so no path names a part of them.
pub fn enters(layer: Layer) -> bool {
    !matches!(layer, Layer::Jwt | Layer::Basic)
}

/// Paths followed along a walk of a tree. The walker starts with `start`,
/// and at every object key or array item asks which states go on.
#[derive(Debug, Clone, Copy)]
pub struct Matcher<'p> {
    paths: &'p [Path],
}

/// Where one path has got to: its next part, and how many `[]` of the part
/// just taken are still to come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State {
    path: usize,
    part: usize,
    arrays: usize,
}

impl State {
    /// The index of the path in the matcher's paths.
    pub fn path(&self) -> usize {
        self.path
    }
}

/// The states after a key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Entered {
    pub states: Vec<State>,
    /// The paths whose literal part (not `*`) took the key.
    pub literal: Vec<usize>,
    /// The paths that took the longest of several existing keys.
    pub ambiguous: Vec<usize>,
}

impl<'p> Matcher<'p> {
    pub fn new(paths: &'p [Path]) -> Self {
        Self { paths }
    }

    pub fn start(&self) -> Vec<State> {
        (0..self.paths.len())
            .map(|path| State {
                path,
                part: 0,
                arrays: 0,
            })
            .collect()
    }

    /// Whether the path of `state` has reached its end here.
    pub fn complete(&self, state: &State) -> bool {
        state.arrays == 0 && state.part == self.paths[state.path].parts.len()
    }

    /// The states after taking `key` in an object holding `keys`. At every
    /// level a path takes only the longest existing key.
    pub fn key(&self, states: &[State], keys: &[&str], key: &str) -> Entered {
        let mut entered = Entered::default();
        for state in states.iter().filter(|s| s.arrays == 0) {
            let parts = &self.paths[state.path].parts;
            match parts.get(state.part) {
                None => {}
                Some(Part::Any) => entered.states.push(State {
                    path: state.path,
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
                            entered.ambiguous.push(state.path);
                        }
                        entered.literal.push(state.path);
                        entered.states.push(State {
                            path: state.path,
                            part: state.part + longest,
                            arrays,
                        });
                    }
                }
            }
        }
        entered
    }

    /// The states for the items of an array: those with a `[]` still to
    /// come.
    pub fn item(&self, states: &[State]) -> Vec<State> {
        states
            .iter()
            .filter(|s| s.arrays > 0)
            .map(|s| State {
                arrays: s.arrays - 1,
                ..*s
            })
            .collect()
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

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl<'de> Deserialize<'de> for Path {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Path::parse(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> Tree<String> {
        Tree::Text(s.to_string())
    }

    fn object(entries: Vec<(&str, Tree<String>)>) -> Tree<String> {
        Tree::Object(
            entries
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }

    #[test]
    fn parts_keys_any_and_arrays() {
        let path = Path::parse("body.items[].sku").unwrap();
        assert_eq!(
            path.parts(),
            [
                Part::Key {
                    name: "body".into(),
                    arrays: 0
                },
                Part::Key {
                    name: "items".into(),
                    arrays: 1
                },
                Part::Key {
                    name: "sku".into(),
                    arrays: 0
                },
            ]
        );
        assert_eq!(Path::parse("limits.*.used").unwrap().parts()[1], Part::Any);
        assert_eq!(
            Path::parse("m[][]").unwrap().parts(),
            [Part::Key {
                name: "m".into(),
                arrays: 2
            }]
        );
    }

    #[test]
    fn malformed_paths_are_refused() {
        for bad in [
            "", "a..b", ".a", "a.", "[]", "a.[]", "a[]b", "a*", "*[]", "a]",
        ] {
            assert!(Path::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_longest_existing_key_wins_at_every_level() {
        let root = object(vec![
            ("demo.order.id", t("flat")),
            (
                "demo",
                object(vec![("order", object(vec![("id", t("nested"))]))]),
            ),
            ("trace_id", t("t-1")),
        ]);
        let found = Path::parse("demo.order.id").unwrap().find(&root).unwrap();
        assert_eq!(found.node, &t("flat"));
        assert!(found.ambiguous);
        let found = Path::parse("trace_id").unwrap().find(&root).unwrap();
        assert_eq!(found.node, &t("t-1"));
        assert!(!found.ambiguous);
    }

    #[test]
    fn keys_with_dots_below_the_top_and_decoded_layers() {
        let root = object(vec![(
            "attrs",
            Tree::Decoded {
                layer: urdr_model::tree::Layer::Json,
                original: "{...}".into(),
                decoded: Box::new(object(vec![("http.status", t("200"))])),
            },
        )]);
        let found = Path::parse("attrs.http.status")
            .unwrap()
            .find(&root)
            .unwrap();
        assert_eq!(found.node, &t("200"));
        assert!(Path::parse("attrs.http").unwrap().find(&root).is_none());
    }

    #[test]
    fn jwt_and_basic_layers_are_not_entered() {
        use urdr_model::tree::Layer;
        for layer in [Layer::Jwt, Layer::Basic] {
            let root = object(vec![(
                "auth",
                Tree::Decoded {
                    layer,
                    original: "...".into(),
                    decoded: Box::new(object(vec![("sub", t("u-1"))])),
                },
            )]);
            assert!(
                Path::parse("auth.sub").unwrap().find(&root).is_none(),
                "{layer:?}"
            );
        }
    }

    #[test]
    fn paths_of_many_nodes_find_none() {
        let root = object(vec![("a", object(vec![("b", t("x"))]))]);
        assert!(Path::parse("a.*").unwrap().find(&root).is_none());
        assert!(Path::parse("a[]").unwrap().find(&root).is_none());
    }
}
