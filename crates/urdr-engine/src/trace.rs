//! Trace cells: where a row got to and when.

use jiff::Timestamp;
use urdr_model::message::Message;
use urdr_model::report::{Cell, Outcome};

use crate::RowState;

/// The time of the first message of `service` that belongs to the row.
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

/// One cell per stage: absent, or the delay of the stage's first message
/// after the row started, and whether the stage rejected the row.
pub(crate) fn cells(row: &RowState, stages: &[String], messages: &[&Message]) -> Vec<Cell> {
    stages
        .iter()
        .map(|stage| match first_time(row, stage, messages) {
            None => Cell::Absent,
            Some(time) => Cell::Seen {
                delay: time.duration_since(row.start),
                rejected: row.events.iter().any(|e| {
                    e.outcome == Outcome::Rejected
                        && messages[e.message.position()].service == *stage
                }),
            },
        })
        .collect()
}
