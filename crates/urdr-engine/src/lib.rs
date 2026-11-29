//! The profile engine: rules, rows, binding, expansion values, trace, checks,
//! row links, follow-up links. Produces `Report<Raw>`.
//!
//! Depends on `urdr-model`, `urdr-config` and `urdr-decode`. Must not depend
//! on `urdr-sanitize`, `urdr-source`, `urdr-render` or any network crate.

mod entity;
mod identity;
mod rule;

use std::collections::BTreeMap;

use jiff::Timestamp;
use urdr_config::pattern;
use urdr_config::profile::{self, Bind, Create, Profile};
use urdr_config::template::{Piece, pieces};
use urdr_model::id::{ExternalId, identify};
use urdr_model::message::Message;
use urdr_model::raw::{Origin, Raw};
use urdr_model::report::{Event, Outcome, Part, Report, Row, ServiceCount};

type Groups = BTreeMap<String, String>;

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    /// The key itself is not echoed: it may be a value.
    #[error("key does not match the format of the profile")]
    Key,
    #[error("{0}")]
    Pattern(String),
}

/// A profile compiled for one key.
pub struct Engine<'p> {
    profile: &'p Profile,
    key: String,
    entity: Option<entity::Entity>,
    rules: Vec<rule::Rule>,
}

struct RowState {
    values: Groups,
    start: Timestamp,
    messages: Vec<ExternalId>,
    events: Vec<Event<Raw>>,
}

/// The row an event goes to, and whether the fixed rule had a real choice.
type Target = Option<(usize, bool)>;

impl<'p> Engine<'p> {
    pub fn new(profile: &'p Profile, key: &str) -> Result<Self, EngineError> {
        let key_format = pattern::compile(&profile.key)
            .map_err(|e| EngineError::Pattern(format!("key: {e}")))?;
        if !key_format.is_match(key) {
            return Err(EngineError::Key);
        }
        Ok(Self {
            profile,
            key: key.to_string(),
            entity: profile
                .entity
                .as_ref()
                .map(|e| entity::Entity::new(e, key))
                .transpose()?,
            rules: profile
                .rules
                .iter()
                .enumerate()
                .map(|(i, r)| rule::Rule::new(i, r))
                .collect::<Result<_, _>>()?,
        })
    }

    /// The report for messages in any order: they are sorted by time and
    /// internal id first, and positions in that order are their ids. Rows
    /// come first, events second, so an event logged before its row (clock
    /// skew) still finds it.
    pub fn run(&self, messages: Vec<Message>) -> Report<Raw> {
        let sorted = identify(messages);
        let messages: Vec<&Message> = sorted.iter().map(|(_, m)| m).collect();
        let matched: Vec<Option<(usize, Groups)>> =
            messages.iter().map(|m| self.first_rule(m)).collect();
        let mentions: Vec<Vec<Groups>> = messages
            .iter()
            .map(|m| {
                self.entity
                    .as_ref()
                    .map(|e| e.mentions(&m.text))
                    .unwrap_or_default()
            })
            .collect();

        let mut rows: Vec<RowState> = Vec::new();
        for (index, message) in messages.iter().enumerate() {
            let created: Vec<&Groups> = match self.profile.row.create {
                Create::Origin => matched[index]
                    .iter()
                    .filter(|(rule, _)| self.rules[*rule].origin)
                    .map(|(_, groups)| groups)
                    .collect(),
                Create::Mention => mentions[index].iter().collect(),
            };
            for values in created {
                let known = self.profile.row.create == Create::Mention
                    && rows.iter().any(|r| self.same(&r.values, values));
                if self.complete(values) && !known {
                    rows.push(RowState {
                        values: values.clone(),
                        start: message.time,
                        messages: vec![ExternalId::from_position(index)],
                        events: Vec::new(),
                    });
                }
            }
        }

        let mut unattached = Vec::new();
        for (index, message) in messages.iter().enumerate() {
            let Some((rule_index, groups)) = &matched[index] else {
                continue;
            };
            let config = &self.profile.rules[*rule_index];
            let (Some(bind), Some(outcome)) = (config.bind, config.outcome) else {
                continue;
            };
            let outcome = outcome_of(outcome);
            let targets: Vec<(Target, Groups)> = match bind {
                Bind::Follows => vec![(follows(&rows, message.time), groups.clone())],
                Bind::Group => vec![(
                    self.choose(&rows, groups, outcome, message.time),
                    groups.clone(),
                )],
                Bind::Entity => {
                    let mut seen: Vec<&Groups> = Vec::new();
                    let mut targets = Vec::new();
                    for mention in &mentions[index] {
                        if seen.contains(&mention) {
                            continue;
                        }
                        seen.push(mention);
                        let target = self.choose(&rows, mention, outcome, message.time);
                        if let Some((row, _)) = target {
                            self.backfill(&mut rows[row], mention);
                        }
                        let mut event_groups = mention.clone();
                        event_groups.extend(groups.clone());
                        targets.push((target, event_groups));
                    }
                    if targets.is_empty() {
                        targets.push((None, groups.clone()));
                    }
                    targets
                }
            };
            for (target, event_groups) in targets {
                for item in self.rules[*rule_index].items(&event_groups) {
                    let event = Event {
                        message: ExternalId::from_position(index),
                        outcome,
                        label: self.label(config, &item),
                        category: config.category.clone(),
                        ambiguous: target.is_some_and(|(_, ambiguous)| ambiguous),
                    };
                    match target {
                        Some((row, _)) => {
                            rows[row].messages.push(event.message);
                            rows[row].events.push(event);
                        }
                        None => unattached.push(event),
                    }
                }
            }
        }

        Report {
            rows: rows.into_iter().map(into_row).collect(),
            unattached,
            services: service_counts(&messages),
        }
    }

    /// The first rule that applies decides what the message is.
    fn first_rule(&self, message: &Message) -> Option<(usize, Groups)> {
        self.rules
            .iter()
            .enumerate()
            .find_map(|(i, r)| r.groups(message).map(|g| (i, g)))
    }

    /// The fixed rule among rows of the same entity: a rejection goes to the
    /// last row started at or before it, anything else to the first row.
    /// Ambiguous whenever more than one row was a candidate.
    fn choose(
        &self,
        rows: &[RowState],
        groups: &Groups,
        outcome: Outcome,
        time: Timestamp,
    ) -> Target {
        let candidates: Vec<usize> = (0..rows.len())
            .filter(|&i| self.same(&rows[i].values, groups))
            .collect();
        let first = *candidates.first()?;
        let chosen = match outcome {
            Outcome::Rejected => candidates
                .iter()
                .rev()
                .copied()
                .find(|&i| rows[i].start <= time)
                .unwrap_or(first),
            Outcome::Passed | Outcome::Note => first,
        };
        Some((chosen, candidates.len() > 1))
    }

    /// Missing `row.backfill` values taken from an entity mention bound to it.
    fn backfill(&self, row: &mut RowState, mention: &Groups) {
        for group in &self.profile.row.backfill {
            if !row.values.contains_key(group) {
                if let Some(value) = mention.get(group) {
                    row.values.insert(group.clone(), value.clone());
                }
            }
        }
    }

    fn label(&self, rule: &profile::Rule, groups: &Groups) -> Vec<Part<Raw>> {
        let Some(template) = &rule.label else {
            return Vec::new();
        };
        pieces(template)
            .into_iter()
            .filter_map(|piece| match piece {
                Piece::Text(text) => Some(Part::Text(text.to_string())),
                Piece::Name("key") => Some(Part::Value(Raw {
                    text: self.key.clone(),
                    origin: Origin::Key,
                })),
                Piece::Name(name) => groups.get(name).map(|text| {
                    Part::Value(Raw {
                        text: text.clone(),
                        origin: Origin::Group(name.to_string()),
                    })
                }),
            })
            .collect()
    }

    /// Every group of `row.required` has a value.
    fn complete(&self, groups: &Groups) -> bool {
        self.profile
            .row
            .required
            .iter()
            .all(|g| groups.contains_key(g))
    }

    fn same(&self, a: &Groups, b: &Groups) -> bool {
        identity::same(a, b, &self.profile.row.identity, &self.profile.types)
    }
}

/// The last row started at or before the event. Ambiguous on a tie in time:
/// the row started together with the event, or together with the row before
/// it, and the order of equal times says nothing about causality.
fn follows(rows: &[RowState], time: Timestamp) -> Target {
    let chosen = rows.iter().rposition(|r| r.start <= time)?;
    let tie =
        rows[chosen].start == time || (chosen > 0 && rows[chosen - 1].start == rows[chosen].start);
    Some((chosen, tie))
}

fn outcome_of(outcome: profile::Outcome) -> Outcome {
    match outcome {
        profile::Outcome::Passed => Outcome::Passed,
        profile::Outcome::Rejected => Outcome::Rejected,
        profile::Outcome::Note => Outcome::Note,
    }
}

fn into_row(state: RowState) -> Row<Raw> {
    let RowState {
        values,
        start: _,
        mut messages,
        events,
    } = state;
    messages.sort();
    messages.dedup();
    Row {
        values: values
            .into_iter()
            .map(|(group, text)| {
                let origin = Origin::Group(group.clone());
                (group, Raw { text, origin })
            })
            .collect(),
        messages,
        events,
    }
}

/// Most messages first; ties by name, so the order never depends on input.
fn service_counts(messages: &[&Message]) -> Vec<ServiceCount<Raw>> {
    let mut services: BTreeMap<&str, usize> = BTreeMap::new();
    for message in messages {
        *services.entry(&message.service).or_default() += 1;
    }
    let mut counts: Vec<(&str, usize)> = services.into_iter().collect();
    counts.sort_by(|(a, n), (b, m)| m.cmp(n).then(a.cmp(b)));
    counts
        .into_iter()
        .map(|(service, messages)| ServiceCount {
            service: Raw {
                text: service.to_string(),
                origin: Origin::Service,
            },
            messages,
        })
        .collect()
}

#[cfg(test)]
mod tests;
