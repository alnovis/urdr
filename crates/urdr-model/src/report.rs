//! The result of a timeline, generic over its two text types: `T` for
//! values that came from logs, `C` for strings written in the profile; and
//! over `G`, a range a gaps check found missing. The engine builds
//! `Report<Raw, ConfigText, Gap>`, the sanitizer maps it to safe output
//! types, where a range is two numbers. Every `map` destructures without
//! `..`, so a new field does not compile until it is mapped. Rows are
//! referred to by index, checks by their index in the profile.

use std::collections::BTreeMap;

use jiff::{SignedDuration, Timestamp};

use crate::id::ExternalId;

#[derive(Debug, Clone, PartialEq)]
pub struct Report<T, C, G = (i128, i128)> {
    pub header: Header,
    /// Trace columns: the profile's stages in order, then other stages of
    /// the rows by median delay, only those with a trace point in some row.
    /// Every row has one cell each.
    pub columns: Vec<T>,
    pub rows: Vec<Row<T, C>>,
    /// Events whose binding found no row; never dropped silently.
    pub unattached: Vec<Event<T, C>>,
    pub findings: Vec<Finding<T, C, G>>,
    pub links: Vec<Link<T, C>>,
    pub services: Vec<ServiceCount<T>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub messages: usize,
    /// Messages whose text was cut before matching (profiles.md, "Regexes").
    pub cut: usize,
}

/// A row of the trace: the group values of the message that created it (its
/// identity is the subset named by the profile's `row.identity`), when it
/// started, the messages that belong to it by position in the sorted batch,
/// its events in time order, and one trace cell per column of the report.
#[derive(Debug, Clone, PartialEq)]
pub struct Row<T, C> {
    pub values: BTreeMap<String, T>,
    pub start: Timestamp,
    pub messages: Vec<ExternalId>,
    pub events: Vec<Event<T, C>>,
    pub cells: Vec<Cell>,
}

/// What a rule said about a message, bound to a row.
#[derive(Debug, Clone, PartialEq)]
pub struct Event<T, C> {
    pub message: ExternalId,
    pub outcome: Outcome,
    pub label: Vec<Part<T, C>>,
    pub category: Option<C>,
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
pub enum Part<T, C> {
    Text(C),
    Value(T),
}

/// A row at one stage (profiles.md, "Trace"): no event of the stage, the
/// stage where the row was created and nothing else happened there, or the
/// first trace point came `delay` after the row started (negative: clock
/// skew). Trace points are the row's messages except the one that created it
/// and notes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cell {
    Absent,
    Start,
    Seen {
        delay: SignedDuration,
        rejected: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventRef {
    Row { row: usize, event: usize },
    Unattached(usize),
}

/// What a check found; `check` is the index of the check in the profile.
#[derive(Debug, Clone, PartialEq)]
pub enum Finding<T, C, G = (i128, i128)> {
    Duplicate {
        check: usize,
        group: Option<T>,
        value: T,
        rows: Vec<usize>,
        differ: Vec<C>,
    },
    /// Integers missing between the lowest and highest value, as ranges.
    Gaps {
        check: usize,
        group: Option<T>,
        missing: Vec<G>,
    },
    Category {
        check: usize,
        events: Vec<EventRef>,
    },
    Missing {
        check: usize,
        rows: Vec<usize>,
    },
    Latency {
        check: usize,
        row: usize,
        delay: SignedDuration,
    },
    /// Always on.
    Rejected {
        events: Vec<EventRef>,
    },
    /// Always on.
    Levels {
        errors: Vec<ExternalId>,
        warnings: Vec<ExternalId>,
    },
}

/// A value that is a key of another profile: the output offers the call.
#[derive(Debug, Clone, PartialEq)]
pub struct Link<T, C> {
    pub profile: C,
    pub value: T,
    pub rows: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ServiceCount<T> {
    pub service: T,
    pub messages: usize,
}

impl<T, C, G> Report<T, C, G> {
    /// `f` maps values from logs, `g` strings of the profile, `h` the
    /// missing ranges of gaps: a range it gives none for is left out, and a
    /// gaps finding left without ranges with it.
    pub fn map<U, D, H>(
        self,
        mut f: impl FnMut(T) -> U,
        mut g: impl FnMut(C) -> D,
        mut h: impl FnMut(G) -> Option<H>,
    ) -> Report<U, D, H> {
        let Report {
            header,
            columns,
            rows,
            unattached,
            findings,
            links,
            services,
        } = self;
        Report {
            header,
            columns: columns.into_iter().map(&mut f).collect(),
            rows: rows
                .into_iter()
                .map(|row| row.map(&mut f, &mut g))
                .collect(),
            unattached: unattached
                .into_iter()
                .map(|e| e.map(&mut f, &mut g))
                .collect(),
            findings: findings
                .into_iter()
                .filter_map(|x| x.map(&mut f, &mut g, &mut h))
                .collect(),
            links: links.into_iter().map(|l| l.map(&mut f, &mut g)).collect(),
            services: services.into_iter().map(|s| s.map(&mut f)).collect(),
        }
    }
}

impl<T, C> Row<T, C> {
    fn map<U, D>(self, f: &mut impl FnMut(T) -> U, g: &mut impl FnMut(C) -> D) -> Row<U, D> {
        let Row {
            values,
            start,
            messages,
            events,
            cells,
        } = self;
        Row {
            values: values
                .into_iter()
                .map(|(group, value)| (group, f(value)))
                .collect(),
            start,
            messages,
            events: events.into_iter().map(|e| e.map(f, g)).collect(),
            cells,
        }
    }
}

impl<T, C> Event<T, C> {
    fn map<U, D>(self, f: &mut impl FnMut(T) -> U, g: &mut impl FnMut(C) -> D) -> Event<U, D> {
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
                    Part::Text(text) => Part::Text(g(text)),
                    Part::Value(value) => Part::Value(f(value)),
                })
                .collect(),
            category: category.map(g),
            ambiguous,
        }
    }
}

impl<T, C, G> Finding<T, C, G> {
    /// None for gaps whose every range `h` left out.
    fn map<U, D, H>(
        self,
        f: &mut impl FnMut(T) -> U,
        g: &mut impl FnMut(C) -> D,
        h: &mut impl FnMut(G) -> Option<H>,
    ) -> Option<Finding<U, D, H>> {
        Some(match self {
            Finding::Duplicate {
                check,
                group,
                value,
                rows,
                differ,
            } => Finding::Duplicate {
                check,
                group: group.map(&mut *f),
                value: f(value),
                rows,
                differ: differ.into_iter().map(g).collect(),
            },
            Finding::Gaps {
                check,
                group,
                missing,
            } => {
                let missing: Vec<H> = missing.into_iter().filter_map(h).collect();
                if missing.is_empty() {
                    return None;
                }
                Finding::Gaps {
                    check,
                    group: group.map(&mut *f),
                    missing,
                }
            }
            Finding::Category { check, events } => Finding::Category { check, events },
            Finding::Missing { check, rows } => Finding::Missing { check, rows },
            Finding::Latency { check, row, delay } => Finding::Latency { check, row, delay },
            Finding::Rejected { events } => Finding::Rejected { events },
            Finding::Levels { errors, warnings } => Finding::Levels { errors, warnings },
        })
    }
}

impl<T, C> Link<T, C> {
    fn map<U, D>(self, f: &mut impl FnMut(T) -> U, g: &mut impl FnMut(C) -> D) -> Link<U, D> {
        let Link {
            profile,
            value,
            rows,
        } = self;
        Link {
            profile: g(profile),
            value: f(value),
            rows,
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

    fn event(label: &'static str) -> Event<&'static str, &'static str> {
        Event {
            message: ExternalId::from_position(4),
            outcome: Outcome::Rejected,
            label: vec![Part::Text("receipt "), Part::Value(label)],
            category: Some("warning"),
            ambiguous: true,
        }
    }

    #[test]
    fn map_changes_texts_only() {
        let start: Timestamp = "2026-11-28T10:00:00Z".parse().unwrap();
        let seen = Cell::Seen {
            delay: SignedDuration::from_millis(80),
            rejected: false,
        };
        let report = Report {
            header: Header {
                messages: 9,
                cut: 1,
            },
            columns: vec!["order-api", "irkkt-sender"],
            rows: vec![Row {
                values: BTreeMap::from([("seq".to_string(), "418")]),
                start,
                messages: vec![ExternalId::from_position(0), ExternalId::from_position(4)],
                events: vec![event("seq")],
                cells: vec![seen, Cell::Absent],
            }],
            unattached: vec![event("lost")],
            findings: vec![
                Finding::Duplicate {
                    check: 0,
                    group: Some("till 7"),
                    value: "seq",
                    rows: vec![0, 1],
                    differ: vec!["total"],
                },
                Finding::Gaps {
                    check: 1,
                    group: None,
                    missing: vec![(3, 4), (7, 9)],
                },
            ],
            links: vec![Link {
                profile: "payments",
                value: "p-1",
                rows: vec![0],
            }],
            services: vec![ServiceCount {
                service: "order-api",
                messages: 3,
            }],
        };
        // A range `h` gives nothing for is left out; gaps without ranges go.
        let none = report.clone().map(
            |s| s.to_string(),
            |c| c.to_string(),
            |_: (i128, i128)| None::<(i128, i128)>,
        );
        assert_eq!(none.findings.len(), 1);
        let mapped = report.map(
            |s| s.to_uppercase(),
            |c| format!("[{c}]"),
            |(a, b)| (a > 5).then_some((a, b)),
        );
        assert_eq!(
            mapped.findings[1],
            Finding::Gaps {
                check: 1,
                group: None,
                missing: vec![(7, 9)],
            }
        );
        assert_eq!(mapped.header.cut, 1);
        assert_eq!(mapped.columns, ["ORDER-API", "IRKKT-SENDER"]);
        let row = &mapped.rows[0];
        assert_eq!(row.values["seq"], "418");
        assert_eq!(row.start, start);
        assert_eq!(row.cells, [seen, Cell::Absent]);
        assert_eq!(
            row.events[0].label,
            [
                Part::Text("[receipt ]".to_string()),
                Part::Value("SEQ".to_string())
            ]
        );
        assert_eq!(row.events[0].category.as_deref(), Some("[warning]"));
        assert!(row.events[0].ambiguous);
        assert_eq!(
            mapped.unattached[0].label[1],
            Part::Value("LOST".to_string())
        );
        assert_eq!(
            mapped.findings[0],
            Finding::Duplicate {
                check: 0,
                group: Some("TILL 7".to_string()),
                value: "SEQ".to_string(),
                rows: vec![0, 1],
                differ: vec!["[total]".to_string()],
            }
        );
        assert_eq!(mapped.links[0].value, "P-1");
        assert_eq!(mapped.links[0].profile, "[payments]");
        assert_eq!(mapped.services[0].service, "ORDER-API");
    }
}
