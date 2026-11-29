//! The result of a timeline, generic over its text type: the engine builds
//! `Report<Raw>`, the sanitizer maps it to `Report<SafeText>`. It grows with
//! the engine; every `map` destructures without `..`, so a new field does not
//! compile until it is mapped.

use std::collections::BTreeMap;

use crate::id::ExternalId;

#[derive(Debug, Clone, PartialEq)]
pub struct Report<T> {
    pub rows: Vec<Row<T>>,
    /// Events whose binding found no row; never dropped silently.
    pub unattached: Vec<Event<T>>,
    pub services: Vec<ServiceCount<T>>,
}

/// A row of the trace: the group values of the message that created it (its
/// identity is the subset named by the profile's `row.identity`), the
/// messages that belong to it by position in the sorted batch, and its
/// events in time order.
#[derive(Debug, Clone, PartialEq)]
pub struct Row<T> {
    pub values: BTreeMap<String, T>,
    pub messages: Vec<ExternalId>,
    pub events: Vec<Event<T>>,
}

/// What a rule said about a message, bound to a row.
#[derive(Debug, Clone, PartialEq)]
pub struct Event<T> {
    pub message: ExternalId,
    pub outcome: Outcome,
    pub label: Vec<Part<T>>,
    pub category: Option<String>,
    /// Bound by the fixed rule while it had a real choice to make.
    pub ambiguous: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Passed,
    Rejected,
    Note,
}

/// A piece of a label: template text from the profile, or a value from a log.
#[derive(Debug, Clone, PartialEq)]
pub enum Part<T> {
    Text(String),
    Value(T),
}

#[derive(Debug, Clone, PartialEq)]
pub struct ServiceCount<T> {
    pub service: T,
    pub messages: usize,
}

impl<T> Report<T> {
    pub fn map<U>(self, mut f: impl FnMut(T) -> U) -> Report<U> {
        let Report {
            rows,
            unattached,
            services,
        } = self;
        Report {
            rows: rows.into_iter().map(|row| row.map(&mut f)).collect(),
            unattached: unattached.into_iter().map(|e| e.map(&mut f)).collect(),
            services: services.into_iter().map(|s| s.map(&mut f)).collect(),
        }
    }
}

impl<T> Row<T> {
    fn map<U>(self, f: &mut impl FnMut(T) -> U) -> Row<U> {
        let Row {
            values,
            messages,
            events,
        } = self;
        Row {
            values: values
                .into_iter()
                .map(|(group, value)| (group, f(value)))
                .collect(),
            messages,
            events: events.into_iter().map(|e| e.map(f)).collect(),
        }
    }
}

impl<T> Event<T> {
    fn map<U>(self, f: &mut impl FnMut(T) -> U) -> Event<U> {
        let Event {
            message,
            outcome,
            label,
            category,
            ambiguous,
        } = self;
        Event {
            message,
            outcome,
            label: label
                .into_iter()
                .map(|part| match part {
                    Part::Text(text) => Part::Text(text),
                    Part::Value(value) => Part::Value(f(value)),
                })
                .collect(),
            category,
            ambiguous,
        }
    }
}

impl<T> ServiceCount<T> {
    fn map<U>(self, f: &mut impl FnMut(T) -> U) -> ServiceCount<U> {
        let ServiceCount { service, messages } = self;
        ServiceCount {
            service: f(service),
            messages,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(label: &'static str) -> Event<&'static str> {
        Event {
            message: ExternalId::from_position(4),
            outcome: Outcome::Rejected,
            label: vec![Part::Text("receipt ".into()), Part::Value(label)],
            category: Some("warning".into()),
            ambiguous: true,
        }
    }

    #[test]
    fn map_changes_texts_only() {
        let report = Report {
            rows: vec![Row {
                values: BTreeMap::from([("seq".to_string(), "418")]),
                messages: vec![ExternalId::from_position(0), ExternalId::from_position(4)],
                events: vec![event("seq")],
            }],
            unattached: vec![event("lost")],
            services: vec![ServiceCount {
                service: "order-api",
                messages: 3,
            }],
        };
        let mapped = report.map(|s| s.to_uppercase());
        assert_eq!(mapped.rows[0].values["seq"], "418");
        assert_eq!(
            mapped.rows[0].messages,
            [ExternalId::from_position(0), ExternalId::from_position(4)]
        );
        let mapped_event = &mapped.rows[0].events[0];
        assert_eq!(
            mapped_event.label,
            [
                Part::Text("receipt ".into()),
                Part::Value("SEQ".to_string())
            ]
        );
        assert!(mapped_event.ambiguous);
        assert_eq!(mapped_event.outcome, Outcome::Rejected);
        assert_eq!(
            mapped.unattached[0].label[1],
            Part::Value("LOST".to_string())
        );
        assert_eq!(mapped.services[0].service, "ORDER-API");
        assert_eq!(mapped.services[0].messages, 3);
    }
}
