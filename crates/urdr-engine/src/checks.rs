//! Checks of the profile and the ones that are always on (profiles.md,
//! "Checks"), and follow-up links. A finding is reported only when something
//! was found.

use std::collections::{BTreeMap, BTreeSet};

use jiff::SignedDuration;
use urdr_config::profile::{Check, GroupType, Profile};
use urdr_config::text::ConfigText;
use urdr_model::id::ExternalId;
use urdr_model::message::{Level, Message};
use urdr_model::raw::{FieldRef, Gap, Raw};
use urdr_model::report::{Event, EventRef, Finding, Link, Outcome};

use crate::identity::canonical;
use crate::trace::first_time;
use crate::{RowState, gathered};

pub(crate) fn findings(
    profile: &Profile,
    rows: &[RowState],
    messages: &[&Message],
    unattached: &[Event<Raw, ConfigText>],
) -> Vec<Finding<Raw, ConfigText, Gap>> {
    let types = &profile.types;
    let mut found = Vec::new();
    for (check, config) in profile.checks.iter().enumerate() {
        match config {
            Check::Duplicate {
                value,
                group_by,
                compare,
                ..
            } => found.extend(duplicates(
                check,
                rows,
                value,
                group_by.as_deref(),
                compare,
                types,
            )),
            Check::Gaps {
                value, group_by, ..
            } => found.extend(gaps(check, rows, value, group_by.as_deref(), types)),
            Check::Category { category, .. } => {
                let events = event_refs(rows, unattached, |e| {
                    e.category.as_deref() == Some(category.as_str())
                });
                if !events.is_empty() {
                    found.push(Finding::Category { check, events });
                }
            }
            Check::Missing { from, to, .. } => {
                let missing: Vec<usize> = (0..rows.len())
                    .filter(|&i| {
                        first_time(&rows[i], from, messages).is_some()
                            && first_time(&rows[i], to, messages).is_none()
                    })
                    .collect();
                if !missing.is_empty() {
                    found.push(Finding::Missing {
                        check,
                        rows: missing,
                    });
                }
            }
            Check::Latency { from, to, max, .. } => {
                let max = SignedDuration::try_from(max.0).unwrap_or(SignedDuration::MAX);
                for (row, state) in rows.iter().enumerate() {
                    let (Some(a), Some(b)) = (
                        first_time(state, from, messages),
                        first_time(state, to, messages),
                    ) else {
                        continue;
                    };
                    let delay = b.duration_since(a);
                    if delay > max {
                        found.push(Finding::Latency { check, row, delay });
                    }
                }
            }
        }
    }
    let rejected = event_refs(rows, unattached, |e| e.outcome == Outcome::Rejected);
    if !rejected.is_empty() {
        found.push(Finding::Rejected { events: rejected });
    }
    let with_level = |level: Level| -> Vec<ExternalId> {
        (0..messages.len())
            .filter(|&i| messages[i].level == level)
            .map(ExternalId::from_position)
            .collect()
    };
    let (errors, warnings) = (with_level(Level::Error), with_level(Level::Warn));
    if !errors.is_empty() || !warnings.is_empty() {
        found.push(Finding::Levels { errors, warnings });
    }
    found
}

/// Rows with the same value within one `group_by` value, in the order of
/// their first row, and the `compare` groups that differ between them.
fn duplicates(
    check: usize,
    rows: &[RowState],
    value: &str,
    group_by: Option<&str>,
    compare: &[ConfigText],
    types: &BTreeMap<String, GroupType>,
) -> Vec<Finding<Raw, ConfigText, Gap>> {
    let mut by_value: BTreeMap<(Option<String>, String), Vec<usize>> = BTreeMap::new();
    for (i, row) in rows.iter().enumerate() {
        let Some(v) = row.values.get(value) else {
            continue;
        };
        let group = group_by.and_then(|g| key(row, g, types));
        by_value
            .entry((group, canonical(&v.text, types.get(value)).into_owned()))
            .or_default()
            .push(i);
    }
    let mut repeated: Vec<Vec<usize>> = by_value.into_values().filter(|r| r.len() > 1).collect();
    repeated.sort_by_key(|r| r[0]);
    repeated
        .into_iter()
        .map(|same| {
            let differ = compare
                .iter()
                .filter(|c| {
                    let seen: BTreeSet<Option<String>> =
                        same.iter().map(|&i| key(&rows[i], c, types)).collect();
                    seen.len() > 1
                })
                .cloned()
                .collect();
            // Each shown value stands for every row of the repeat.
            let gather = |group: &str| {
                gathered(
                    group,
                    same.iter().filter_map(|&i| rows[i].values.get(group)),
                )
            };
            Finding::Duplicate {
                check,
                group: group_by.and_then(gather),
                value: gather(value).expect("rows were grouped by this value"),
                rows: same,
                differ,
            }
        })
        .collect()
}

/// Integers missing in the sequence of `value` within each `group_by` value.
fn gaps(
    check: usize,
    rows: &[RowState],
    value: &str,
    group_by: Option<&str>,
    types: &BTreeMap<String, GroupType>,
) -> Vec<Finding<Raw, ConfigText, Gap>> {
    // Per group value: its rows, and the rows holding each number, all of
    // them, since every one of them is a bound a range reveals.
    type Numbers = BTreeMap<i128, Vec<usize>>;
    let mut per_group: BTreeMap<Option<String>, (Vec<usize>, Numbers)> = BTreeMap::new();
    for (i, row) in rows.iter().enumerate() {
        let Some(n) = row
            .values
            .get(value)
            .and_then(|v| v.text.parse::<i128>().ok())
        else {
            continue;
        };
        let group = group_by.and_then(|g| key(row, g, types));
        let (members, numbers) = per_group.entry(group).or_default();
        members.push(i);
        numbers.entry(n).or_default().push(i);
    }
    // The fields the value was read from in `of`, each once.
    let reads = |of: &[usize]| -> Vec<FieldRef> {
        let mut reads: Vec<FieldRef> = Vec::new();
        for read in of
            .iter()
            .filter_map(|&i| rows[i].values.get(value)?.field.clone())
        {
            if !reads.contains(&read) {
                reads.push(read);
            }
        }
        reads
    };
    let mut found: Vec<(usize, Finding<Raw, ConfigText, Gap>)> = per_group
        .into_values()
        .filter_map(|(members, numbers)| {
            let numbers: Vec<(i128, Vec<usize>)> = numbers.into_iter().collect();
            // A range reveals only the two numbers around it.
            let missing: Vec<Gap> = numbers
                .windows(2)
                .filter(|w| w[1].0 - w[0].0 > 1)
                .map(|w| {
                    let mut around = w[0].1.clone();
                    around.extend(&w[1].1);
                    Gap {
                        first: w[0].0 + 1,
                        last: w[1].0 - 1,
                        reads: reads(&around),
                    }
                })
                .collect();
            (!missing.is_empty()).then(|| {
                let values = members
                    .iter()
                    .filter_map(|&i| group_by.and_then(|g| rows[i].values.get(g)));
                let finding = Finding::Gaps {
                    check,
                    group: group_by.and_then(|g| gathered(g, values)),
                    missing,
                };
                (members[0], finding)
            })
        })
        .collect();
    found.sort_by_key(|(first, _)| *first);
    found.into_iter().map(|(_, finding)| finding).collect()
}

/// Rows with a value of each link group, one link per distinct value.
pub(crate) fn links(profile: &Profile, rows: &[RowState]) -> Vec<Link<Raw, ConfigText>> {
    let mut found = Vec::new();
    for link in &profile.links {
        let mut by_value: Vec<(String, Vec<usize>)> = Vec::new();
        for (i, row) in rows.iter().enumerate() {
            let Some(value) = key(row, &link.group, &profile.types) else {
                continue;
            };
            match by_value.iter_mut().find(|(v, _)| *v == value) {
                Some((_, existing)) => existing.push(i),
                None => by_value.push((value, vec![i])),
            }
        }
        // The value stands for every row that holds it.
        found.extend(by_value.into_iter().map(|(_, of)| {
            let values = of.iter().filter_map(|&i| rows[i].values.get(&link.group));
            Link {
                profile: link.profile.clone(),
                value: gathered(&link.group, values).expect("the rows have the group"),
                rows: of,
            }
        }));
    }
    found
}

fn event_refs(
    rows: &[RowState],
    unattached: &[Event<Raw, ConfigText>],
    wanted: impl Fn(&Event<Raw, ConfigText>) -> bool,
) -> Vec<EventRef> {
    let mut refs: Vec<EventRef> = Vec::new();
    for (row, state) in rows.iter().enumerate() {
        for (event, e) in state.events.iter().enumerate() {
            if wanted(e) {
                refs.push(EventRef::Row { row, event });
            }
        }
    }
    for (i, e) in unattached.iter().enumerate() {
        if wanted(e) {
            refs.push(EventRef::Unattached(i));
        }
    }
    refs
}

/// The canonical value of a group, for comparing rows.
fn key(row: &RowState, group: &str, types: &BTreeMap<String, GroupType>) -> Option<String> {
    row.values
        .get(group)
        .map(|v| canonical(&v.text, types.get(group)).into_owned())
}
