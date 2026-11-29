//! Mentions of the entity in message text (profiles.md, "Regexes").

use std::collections::BTreeMap;

use regex::Regex;
use urdr_config::{pattern, profile};

use crate::EngineError;

pub(crate) struct Entity {
    pattern: Regex,
    boundary: Option<Regex>,
}

impl Entity {
    /// The key goes into the pattern escaped: it comes from the model.
    pub(crate) fn new(config: &profile::Entity, key: &str) -> Result<Self, EngineError> {
        let text = config.pattern.replace("{key}", &regex::escape(key));
        let pattern =
            pattern::compile(&text).map_err(|e| EngineError::Pattern(format!("entity: {e}")))?;
        let boundary = config
            .boundary
            .as_deref()
            .map(pattern::compile)
            .transpose()
            .map_err(|e| EngineError::Pattern(format!("entity boundary: {e}")))?;
        Ok(Self { pattern, boundary })
    }

    /// Group values of every mention whose neighbouring characters are
    /// outside `boundary`. A rejected match does not hide one that starts
    /// later inside it: the search resumes one character after its start.
    pub(crate) fn mentions(&self, text: &str) -> Vec<BTreeMap<String, String>> {
        let mut found = Vec::new();
        let mut at = 0;
        while at <= text.len() {
            let Some(caps) = self.pattern.captures_at(text, at) else {
                break;
            };
            let whole = caps.get(0).expect("group 0 always matches");
            let next = next_char(text, whole.start());
            if self.bounded(text, whole.start(), whole.end()) {
                found.push(
                    self.pattern
                        .capture_names()
                        .flatten()
                        .filter_map(|name| {
                            caps.name(name)
                                .map(|m| (name.to_string(), m.as_str().to_string()))
                        })
                        .collect(),
                );
                at = whole.end().max(next);
            } else {
                at = next;
            }
        }
        found
    }

    fn bounded(&self, text: &str, start: usize, end: usize) -> bool {
        let Some(boundary) = &self.boundary else {
            return true;
        };
        let outside =
            |c: Option<char>| c.is_none_or(|c| !boundary.is_match(c.encode_utf8(&mut [0; 4])));
        outside(text[..start].chars().next_back()) && outside(text[end..].chars().next())
    }
}

fn next_char(text: &str, at: usize) -> usize {
    text[at..]
        .chars()
        .next()
        .map_or(text.len() + 1, |c| at + c.len_utf8())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entity(key: &str) -> Entity {
        Entity::new(
            &profile::Entity {
                pattern: r"{key}_(?P<till>\d+)_(?P<seq>\d+)".into(),
                boundary: Some("[0-9_]".into()),
            },
            key,
        )
        .unwrap()
    }

    fn seqs(found: Vec<BTreeMap<String, String>>) -> Vec<String> {
        found.into_iter().map(|m| m["seq"].clone()).collect()
    }

    #[test]
    fn boundary_rejects_longer_numbers_around_the_key() {
        let e = entity("1042");
        assert_eq!(
            seqs(e.mentions("x 1042_7_418 and 1042_7_419.")),
            ["418", "419"]
        );
        assert!(e.mentions("11042_7_418").is_empty());
        assert!(e.mentions("1042_7_418_9").is_empty());
        assert_eq!(seqs(e.mentions("id=1042_7_418;")), ["418"]);
    }

    #[test]
    fn a_rejected_match_does_not_hide_a_later_one() {
        let e = Entity::new(
            &profile::Entity {
                pattern: r"{key}_(?P<till>\d+)_(?P<seq>\d+)".into(),
                boundary: Some("[0-9]".into()),
            },
            "1",
        )
        .unwrap();
        // "1_1_2" is rejected by the 5 before it; "1_2_3" starts inside it.
        assert_eq!(seqs(e.mentions("51_1_2_3")), ["3"]);
        assert!(entity("10").mentions("1010_1_2").is_empty());
    }

    #[test]
    fn key_is_escaped() {
        let e = entity("10.42");
        assert!(e.mentions("10x42_1_2").is_empty());
        assert_eq!(seqs(e.mentions("10.42_1_2")), ["2"]);
    }
}
