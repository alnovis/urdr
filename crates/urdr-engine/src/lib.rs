//! The profile engine: rules, rows, binding, expansion values, trace, checks,
//! row links, follow-up links. Produces `Report<Raw>`.
//!
//! Depends on `urdr-model`, `urdr-config` and `urdr-decode`. Must not depend
//! on `urdr-sanitize`, `urdr-source`, `urdr-render` or any network crate.

mod entity;
mod identity;
mod rule;

use std::collections::BTreeMap;

use urdr_config::pattern;
use urdr_config::profile::{Create, Profile};
use urdr_model::id::{ExternalId, identify};
use urdr_model::message::Message;
use urdr_model::raw::{Origin, Raw};
use urdr_model::report::{Report, Row, ServiceCount};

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
    entity: Option<entity::Entity>,
    rules: Vec<rule::Rule>,
}

struct RowState {
    values: BTreeMap<String, String>,
    messages: Vec<ExternalId>,
}

impl<'p> Engine<'p> {
    pub fn new(profile: &'p Profile, key: &str) -> Result<Self, EngineError> {
        let key_format = pattern::compile(&profile.key)
            .map_err(|e| EngineError::Pattern(format!("key: {e}")))?;
        if !key_format.is_match(key) {
            return Err(EngineError::Key);
        }
        Ok(Self {
            profile,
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
    /// internal id first, and positions in that order are their ids.
    pub fn run(&self, messages: Vec<Message>) -> Report<Raw> {
        let sorted = identify(messages);
        let mut rows: Vec<RowState> = Vec::new();
        let mut services: BTreeMap<&str, usize> = BTreeMap::new();
        for (index, (_, message)) in sorted.iter().enumerate() {
            let position = ExternalId::from_position(index);
            *services.entry(&message.service).or_default() += 1;
            match self.profile.row.create {
                Create::Origin => {
                    // The first rule that applies decides what the message is.
                    let matched = self
                        .rules
                        .iter()
                        .find_map(|r| r.groups(message).map(|g| (r, g)));
                    if let Some((rule, groups)) = matched {
                        if rule.origin && self.complete(&groups) {
                            rows.push(RowState {
                                values: groups,
                                messages: vec![position],
                            });
                        }
                    }
                }
                Create::Mention => {
                    let mentions = self
                        .entity
                        .as_ref()
                        .map(|e| e.mentions(&message.text))
                        .unwrap_or_default();
                    for mention in mentions {
                        if self.complete(&mention)
                            && !rows.iter().any(|r| self.same(&r.values, &mention))
                        {
                            rows.push(RowState {
                                values: mention,
                                messages: vec![position],
                            });
                        }
                    }
                }
            }
        }
        Report {
            rows: rows.into_iter().map(into_row).collect(),
            services: service_counts(services),
        }
    }

    /// Every group of `row.required` has a value.
    fn complete(&self, groups: &BTreeMap<String, String>) -> bool {
        self.profile
            .row
            .required
            .iter()
            .all(|g| groups.contains_key(g))
    }

    fn same(&self, a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> bool {
        identity::same(a, b, &self.profile.row.identity, &self.profile.types)
    }
}

fn into_row(state: RowState) -> Row<Raw> {
    Row {
        values: state
            .values
            .into_iter()
            .map(|(group, text)| {
                let origin = Origin::Group(group.clone());
                (group, Raw { text, origin })
            })
            .collect(),
        messages: state.messages,
    }
}

/// Most messages first; ties by name, so the order never depends on input.
fn service_counts(services: BTreeMap<&str, usize>) -> Vec<ServiceCount<Raw>> {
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
mod tests {
    use super::*;

    const PROFILE: &str = r#"
key = '^[0-9.]{1,20}$'
example = "1042"

[entity]
pattern = '{key}_(?P<till>\d+)_(?P<seq>\d+)'
boundary = '[0-9_]'

[row]
identity = ["till", "seq"]
required = ["seq"]
create = "origin"

[types]
seq = "int"
till = "int"

[[rule]]
service = "order-api"
match = '^Order parsed\. Order: (?P<kind>\w+) \{'
role = "origin"
fields.seq = '(?m)^receiptNumber: "?(\d+)'
fields.till = '(?m)^tillId: "?(\d+)'

[[rule]]
service = "order-api"
match = '^Order parsed'
bind = "follows"
outcome = "note"
label = "order parsed again"
"#;

    fn profile(create: &str) -> Profile {
        Profile::from_toml(&PROFILE.replace("create = \"origin\"", create)).unwrap()
    }

    fn message(time: &str, service: &str, text: &str) -> Message {
        Message {
            time: format!("2026-11-28T10:00:{time}Z").parse().unwrap(),
            service: service.into(),
            level: Default::default(),
            text: text.into(),
            fields: BTreeMap::new(),
        }
    }

    fn order(time: &str, till: &str, seq: &str) -> Message {
        message(
            time,
            "order-api",
            &format!("Order parsed. Order: SALE {{\ntillId: {till}\nreceiptNumber: \"{seq}\"\n}}"),
        )
    }

    fn values(report: &Report<Raw>) -> Vec<BTreeMap<&str, &str>> {
        report
            .rows
            .iter()
            .map(|r| {
                r.values
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.text.as_str()))
                    .collect()
            })
            .collect()
    }

    fn batch() -> Vec<Message> {
        vec![
            order("01", "7", "418"),
            message("02", "dedup-worker", "order 1042_7_418 is deduplicated"),
            order("03", "7", "418"),
            order("04", "8", "419"),
            message(
                "05",
                "ledger-etl",
                "Order parsed. Order: SALE {\nreceiptNumber: 1\n}",
            ),
            message(
                "06",
                "order-api",
                "Order parsed. Order: SALE {\ntillId: 9\n}",
            ),
        ]
    }

    #[test]
    fn every_origin_message_starts_a_row() {
        let profile = profile("create = \"origin\"");
        let report = Engine::new(&profile, "1042").unwrap().run(batch());
        assert_eq!(
            values(&report),
            [
                BTreeMap::from([("kind", "SALE"), ("seq", "418"), ("till", "7")]),
                BTreeMap::from([("kind", "SALE"), ("seq", "418"), ("till", "7")]),
                BTreeMap::from([("kind", "SALE"), ("seq", "419"), ("till", "8")]),
            ]
        );
        let firsts: Vec<_> = report
            .rows
            .iter()
            .map(|r| r.messages[0].to_string())
            .collect();
        assert_eq!(firsts, ["m1", "m3", "m4"]);
    }

    #[test]
    fn rows_from_the_first_mention_only() {
        let profile = profile("create = \"mention\"");
        let report = Engine::new(&profile, "1042").unwrap().run(vec![
            message("01", "a", "got 1042_7_418"),
            message("02", "b", "1042_07_0418 again, and 1042_7_419"),
            message("03", "c", "11042_7_420 is another store"),
        ]);
        assert_eq!(
            values(&report),
            [
                BTreeMap::from([("seq", "418"), ("till", "7")]),
                BTreeMap::from([("seq", "419"), ("till", "7")]),
            ]
        );
    }

    #[test]
    fn input_order_does_not_change_the_report() {
        let profile = profile("create = \"origin\"");
        let engine = Engine::new(&profile, "1042").unwrap();
        let mut shuffled = batch();
        shuffled.reverse();
        shuffled.swap(1, 4);
        assert_eq!(engine.run(shuffled), engine.run(batch()));
    }

    #[test]
    fn services_are_counted_most_first() {
        let profile = profile("create = \"origin\"");
        let report = Engine::new(&profile, "1042").unwrap().run(batch());
        let counts: Vec<_> = report
            .services
            .iter()
            .map(|s| (s.service.text.as_str(), s.messages))
            .collect();
        assert_eq!(
            counts,
            [("order-api", 4), ("dedup-worker", 1), ("ledger-etl", 1)]
        );
    }

    #[test]
    fn a_key_outside_the_profile_format_is_refused_without_echo() {
        let profile = profile("create = \"origin\"");
        let error = Engine::new(&profile, "10a42").err().unwrap();
        assert_eq!(
            error.to_string(),
            "key does not match the format of the profile"
        );
    }
}
