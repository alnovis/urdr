//! Trace columns and cells by stage (profiles.md, "Trace").

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use urdr_model::id::ExternalId;
use urdr_model::message::Message;
use urdr_model::report::{Cell, Outcome};

use crate::RowState;

/// The stage of a message of the row: its rule's stage when it is an event,
/// otherwise its service.
fn stage_of<'a>(row: &'a RowState, id: ExternalId, messages: &[&'a Message]) -> &'a str {
    row.stages
        .get(&id)
        .map_or(messages[id.position()].service.as_str(), String::as_str)
}

/// The trace points of a row with their stages: its messages except the one
/// that created it and messages that are only notes.
fn points<'a>(row: &'a RowState, messages: &[&'a Message]) -> Vec<(ExternalId, &'a str)> {
    let notes: BTreeSet<ExternalId> = row
        .events
        .iter()
        .filter(|e| e.outcome == Outcome::Note)
        .map(|e| e.message)
        .collect();
    let other: BTreeSet<ExternalId> = row
        .events
        .iter()
        .filter(|e| e.outcome != Outcome::Note)
        .map(|e| e.message)
        .collect();
    row.messages
        .iter()
        .copied()
        .filter(|&id| id != row.origin && (!notes.contains(&id) || other.contains(&id)))
        .map(|id| (id, stage_of(row, id, messages)))
        .collect()
}

fn first_point(row: &RowState, stage: &str, messages: &[&Message]) -> Option<Timestamp> {
    points(row, messages)
        .into_iter()
        .filter(|(_, s)| *s == stage)
        .map(|(id, _)| messages[id.position()].time)
        .min()
}

/// When the row reached `stage`, for checks: the start for the stage where
/// it was created, else its first trace point there.
pub(crate) fn first_time(row: &RowState, stage: &str, messages: &[&Message]) -> Option<Timestamp> {
    if row.origin_stage == stage {
        return Some(row.start);
    }
    first_point(row, stage, messages)
}

/// The first trace point of the stage after the row started and whether the
/// stage rejected the row; `Start` for the stage where the row was created
/// when nothing else happened there.
pub(crate) fn cell(row: &RowState, stage: &str, messages: &[&Message]) -> Cell {
    let rejected = row
        .events
        .iter()
        .any(|e| e.outcome == Outcome::Rejected && stage_of(row, e.message, messages) == stage);
    match first_point(row, stage, messages) {
        Some(time) => Cell::Seen {
            delay: time.duration_since(row.start),
            rejected,
        },
        None if row.origin_stage == stage => Cell::Start,
        None => Cell::Absent,
    }
}

/// The profile's stages in order, then the other stages with trace points by
/// the median of their delays and by name; a stage without a trace point in
/// any row has no column.
pub(crate) fn columns(rows: &[RowState], stages: &[String], messages: &[&Message]) -> Vec<String> {
    let mut delays: BTreeMap<&str, Vec<i128>> = BTreeMap::new();
    for row in rows {
        let seen: BTreeSet<&str> = points(row, messages).into_iter().map(|(_, s)| s).collect();
        for stage in seen {
            if let Cell::Seen { delay, .. } = cell(row, stage, messages) {
                delays.entry(stage).or_default().push(delay.as_nanos());
            }
        }
    }
    let mut other: Vec<(f64, &str)> = delays
        .iter_mut()
        .filter(|(stage, _)| !stages.iter().any(|s| s == *stage))
        .map(|(stage, values)| {
            values.sort();
            (median(values), *stage)
        })
        .collect();
    other.sort_by(|(a, x), (b, y)| a.total_cmp(b).then(x.cmp(y)));
    stages
        .iter()
        .map(String::as_str)
        .filter(|stage| delays.contains_key(stage))
        .chain(other.into_iter().map(|(_, stage)| stage))
        .map(str::to_string)
        .collect()
}

/// The middle value, or the mean of the two middle ones.
fn median(sorted: &[i128]) -> f64 {
    let middle = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[middle] as f64
    } else {
        (sorted[middle - 1] as f64 + sorted[middle] as f64) / 2.0
    }
}
