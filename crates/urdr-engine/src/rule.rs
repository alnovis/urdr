//! Profile rules matched against messages.

use std::collections::BTreeMap;

use regex::Regex;
use urdr_config::pattern;
use urdr_config::profile::{self, Role};
use urdr_model::message::Message;

use crate::EngineError;

pub(crate) struct Rule {
    service: Option<String>,
    pattern: Regex,
    fields: Vec<(String, Regex)>,
    each: Option<(String, Regex)>,
    pub(crate) origin: bool,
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
                .map(|(name, text)| Ok((name.clone(), compile(text, &format!("fields.{name}"))?)))
                .collect::<Result<_, EngineError>>()?,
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
    /// regex, or `None` when the rule does not apply to the message.
    pub(crate) fn groups(&self, message: &Message) -> Option<BTreeMap<String, String>> {
        if self.service.as_ref().is_some_and(|s| *s != message.service) {
            return None;
        }
        let caps = self.pattern.captures(&message.text)?;
        let mut groups: BTreeMap<String, String> = self
            .pattern
            .capture_names()
            .flatten()
            .filter_map(|name| {
                caps.name(name)
                    .map(|m| (name.to_string(), m.as_str().to_string()))
            })
            .collect();
        for (name, regex) in &self.fields {
            if let Some(value) = regex.captures(&message.text).and_then(|c| c.get(1)) {
                groups.insert(name.clone(), value.as_str().to_string());
            }
        }
        Some(groups)
    }
}
