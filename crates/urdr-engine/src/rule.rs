//! Profile rules matched against messages.

use regex::Regex;
use urdr_config::path::Path;
use urdr_config::pattern;
use urdr_config::profile::{self, FieldValue, Role};
use urdr_model::id::InternalId;
use urdr_model::raw::FieldRef;

use crate::input::{Input, into_text};
use crate::{EngineError, Groups, Value};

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
    /// message's; without `each`, the message's groups once. An item's
    /// groups come from the value `each` parsed, so they keep where that
    /// value was read, even when one replaces a group of the same name.
    pub(crate) fn items(&self, groups: &Groups) -> Vec<Groups> {
        let Some((group, pattern)) = &self.each else {
            return vec![groups.clone()];
        };
        let Some(list) = groups.get(group) else {
            return Vec::new();
        };
        pattern
            .captures_iter(&list.text)
            .map(|caps| {
                let mut item = groups.clone();
                for name in pattern.capture_names().flatten() {
                    if let Some(m) = caps.name(name) {
                        let value = Value {
                            text: m.as_str().to_string(),
                            field: list.field.clone(),
                        };
                        item.insert(name.to_string(), value);
                    }
                }
                item
            })
            .collect()
    }

    /// The named groups of the match and the first match of every field
    /// regex, or `None` when the rule does not apply. A value read from a
    /// field of `message`, or cut from one, says so.
    pub(crate) fn groups(&self, input: &Input, message: InternalId) -> Option<Groups> {
        if self.service.as_ref().is_some_and(|s| s != input.service()) {
            return None;
        }
        let text = input.text();
        let caps = self.pattern.captures(text)?;
        let mut groups: Groups = self
            .pattern
            .capture_names()
            .flatten()
            .filter_map(|name| {
                caps.name(name)
                    .map(|m| (name.to_string(), Value::plain(m.as_str())))
            })
            .collect();
        for (name, field) in &self.fields {
            let value = match field {
                Field::Regex(regex) => regex
                    .captures(text)
                    .and_then(|c| c.get(1))
                    .map(|m| Value::plain(m.as_str())),
                Field::Path { path, cut } => {
                    let root = self.root.as_deref();
                    let read = FieldRef {
                        message,
                        path: path.as_str().to_string(),
                        in_text: into_text(root, path),
                    };
                    input
                        .value(root, path)
                        .and_then(|value| match cut {
                            None => Some(value),
                            Some(cut) => cut
                                .captures(&value)
                                .and_then(|c| c.get(1))
                                .map(|m| m.as_str().to_string()),
                        })
                        .map(|text| Value {
                            text,
                            field: Some(read),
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
