//! Trace columns and cells: where a row got to and when.

use std::collections::{BTreeMap, BTreeSet};

use jiff::{SignedDuration, Timestamp};
use urdr_model::id::ExternalId;
use urdr_model::message::Message;
use urdr_model::report::{Cell, Outcome};

use crate::RowState;

/// The time of the first message of `service` that belongs to the row, the
/// one that created it included; for checks.
pub(crate) fn first_time(
    row: &RowState,
    service: &str,
    messages: &[&Message],
) -> Option<Timestamp> {
    row.messages
        .iter()
        .map(|id| messages[id.position()])
        .filter(|m| m.service == service)
        .map(|m| m.time)
        .min()
}

/// The trace points of a row: its messages except the one that created it
/// and messages that are only notes (profiles.md, "Notes").
fn points(row: &RowState) -> Vec<ExternalId> {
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
        .collect()
}

/// The first trace point of `service` after the row started, and whether the
/// service rejected the row; the service that created the row is at least
/// `+0`, since the row exists because of its message.
pub(crate) fn cell(row: &RowState, service: &str, messages: &[&Message]) -> Cell {
    let rejected = row.events.iter().any(|e| {
        e.outcome == Outcome::Rejected && messages[e.message.position()].service == service
    });
    let first = points(row)
        .into_iter()
        .map(|id| messages[id.position()])
        .filter(|m| m.service == service)
        .map(|m| m.time)
        .min();
    match first {
        Some(time) => Cell::Seen {
            delay: time.duration_since(row.start),
            rejected,
        },
        None if messages[row.origin.position()].service == service => Cell::Seen {
            delay: SignedDuration::ZERO,
            rejected,
        },
        None => Cell::Absent,
    }
}

/// The profile's stages in order, then every other service with a trace
/// point or the origin of a row, by the median of its delays, then by name.
pub(crate) fn columns(rows: &[RowState], stages: &[String], messages: &[&Message]) -> Vec<String> {
    let mut delays: BTreeMap<&str, Vec<i128>> = BTreeMap::new();
    for row in rows {
        let services: BTreeSet<&str> = points(row)
            .into_iter()
            .chain([row.origin])
            .map(|id| messages[id.position()].service.as_str())
            .filter(|s| !stages.iter().any(|stage| stage == s))
            .collect();
        for service in services {
            if let Cell::Seen { delay, .. } = cell(row, service, messages) {
                delays.entry(service).or_default().push(delay.as_nanos());
            }
        }
    }
    let mut other: Vec<(f64, &str)> = delays
        .into_iter()
        .map(|(service, mut values)| {
            values.sort();
            (median(&values), service)
        })
        .collect();
    other.sort_by(|(a, x), (b, y)| a.total_cmp(b).then(x.cmp(y)));
    stages
        .iter()
        .cloned()
        .chain(other.into_iter().map(|(_, service)| service.to_string()))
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
