//! Profile rules matched against messages.

use std::collections::BTreeMap;

use regex::Regex;
use urdr_config::path::Path;
use urdr_config::pattern;
use urdr_config::profile::{self, FieldValue, Role};

use crate::EngineError;
use crate::input::Input;

pub(crate) struct Rule {
    service: Option<String>,
    pattern: Regex,
    fields: Vec<(String, Field)>,
    root: Option<String>,
    each: Option<(String, Regex)>,
    pub(crate) origin: bool,
}

/// Where one group of `fields` takes its value.
enum Field {
    Regex(Regex),
    Path { path: Path, cut: Option<Regex> },
}

impl Rule {
    pub(crate) fn new(index: usize, config: &profile::Rule) -> Result<Self, EngineError> {
        let compile = |text: &str, place: &str| {
            pattern::compile(text)
                .map_err(|e| EngineError::Pattern(format!("rule {} {place}: {e}", index + 1)))
        };
        Ok(Self {
            service: config.service.clone(),
            pattern: compile(&config.pattern, "match")?,
            fields: config
                .fields
                .iter()
                .map(|(name, value)| {
                    let place = format!("fields.{name}");
                    let field = match value {
                        FieldValue::Regex(text) => Field::Regex(compile(text, &place)?),
                        FieldValue::Path(path) => Field::Path {
                            path: path.field.clone(),
                            cut: path
                                .pattern
                                .as_deref()
                                .map(|text| compile(text, &place))
                                .transpose()?,
                        },
                    };
                    Ok((name.clone(), field))
                })
                .collect::<Result<_, EngineError>>()?,
            root: config.root.clone(),
            each: config
                .each
                .as_ref()
                .map(|each| Ok((each.group.clone(), compile(&each.pattern, "each.match")?)))
                .transpose()?,
            origin: config.role == Some(Role::Origin),
        })
    }

    /// One set of groups per item of `each`, the item's groups over the
    /// message's; without `each`, the message's groups once.
    pub(crate) fn items(&self, groups: &BTreeMap<String, String>) -> Vec<BTreeMap<String, String>> {
        let Some((group, pattern)) = &self.each else {
            return vec![groups.clone()];
        };
        let Some(list) = groups.get(group) else {
            return Vec::new();
        };
        pattern
            .captures_iter(list)
            .map(|caps| {
                let mut item = groups.clone();
                for name in pattern.capture_names().flatten() {
                    if let Some(m) = caps.name(name) {
                        item.insert(name.to_string(), m.as_str().to_string());
                    }
                }
                item
            })
            .collect()
    }

    /// The named groups of the match and the first match of every field
    /// regex, or `None` when the rule does not apply.
    pub(crate) fn groups(&self, input: &Input) -> Option<BTreeMap<String, String>> {
        if self.service.as_ref().is_some_and(|s| s != input.service()) {
            return None;
        }
        let text = input.text();
        let caps = self.pattern.captures(text)?;
        let mut groups: BTreeMap<String, String> = self
            .pattern
            .capture_names()
            .flatten()
            .filter_map(|name| {
                caps.name(name)
                    .map(|m| (name.to_string(), m.as_str().to_string()))
            })
            .collect();
        for (name, field) in &self.fields {
            let value = match field {
                Field::Regex(regex) => regex
                    .captures(text)
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str().to_string()),
                Field::Path { path, cut } => {
                    input
                        .value(self.root.as_deref(), path)
                        .and_then(|value| match cut {
                            None => Some(value),
                            Some(cut) => cut
                                .captures(&value)
                                .and_then(|c| c.get(1))
                                .map(|m| m.as_str().to_string()),
                        })
                }
            };
            if let Some(value) = value {
                groups.insert(name.clone(), value);
            }
        }
        Some(groups)
    }
}
