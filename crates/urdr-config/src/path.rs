//! Paths into structured fields and decoded JSON (obfuscation.md,
//! "Allow-list paths"): parts joined by `.`, `*` for any key, `[]` after a
//! part for the items of an array. A field name may hold dots itself, so
//! parts are kept apart and joined only when matched: at every level a path
//! takes the longest existing key.

use std::fmt;

use serde::{Deserialize, Deserializer};
use urdr_model::tree::Tree;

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
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Found<'t, T> {
    pub node: &'t Tree<T>,
    /// A shorter key also existed at some level where a longer one was taken.
    pub ambiguous: bool,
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

    /// The node a path of plain keys leads to, through decoded layers; none
    /// for a path with `*` or `[]`, which name many nodes.
    pub fn find<'t, T: AsRef<str>>(&self, root: &'t Tree<T>) -> Option<Found<'t, T>> {
        let names: Vec<&str> = self
            .parts
            .iter()
            .map(|part| match part {
                Part::Key { name, arrays: 0 } => Some(name.as_str()),
                _ => None,
            })
            .collect::<Option<_>>()?;
        let mut ambiguous = false;
        let node = find(root, &names, &mut ambiguous)?;
        Some(Found { node, ambiguous })
    }
}

fn find<'t, T: AsRef<str>>(
    node: &'t Tree<T>,
    names: &[&str],
    ambiguous: &mut bool,
) -> Option<&'t Tree<T>> {
    if names.is_empty() {
        return Some(node);
    }
    match node {
        Tree::Decoded { decoded, .. } => find(decoded, names, ambiguous),
        Tree::Object(entries) => {
            let child = |n: usize| {
                let key = names[..n].join(".");
                entries
                    .iter()
                    .find(|(k, _)| k.as_ref() == key)
                    .map(|(_, v)| v)
            };
            let longest = (1..=names.len()).rev().find(|&n| child(n).is_some())?;
            if (1..longest).any(|n| child(n).is_some()) {
                *ambiguous = true;
            }
            find(child(longest)?, &names[longest..], ambiguous)
        }
        _ => None,
    }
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
    fn paths_of_many_nodes_find_none() {
        let root = object(vec![("a", object(vec![("b", t("x"))]))]);
        assert!(Path::parse("a.*").unwrap().find(&root).is_none());
        assert!(Path::parse("a[]").unwrap().find(&root).is_none());
    }
}
