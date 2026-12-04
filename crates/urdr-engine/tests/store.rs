//! The store profile over its synthetic fixture (profiles/store): a golden
//! snapshot of the raw report, plus properties a snapshot would not state.

use std::collections::BTreeSet;
use std::path::Path;

use urdr_config::profile::Profile;
use urdr_config::text::ConfigText;
use urdr_engine::Engine;
use urdr_model::id::ExternalId;
use urdr_model::message::Message;
use urdr_model::raw::{Gap, Origin, Raw};
use urdr_model::report::{Cell, Event, Finding, Header, Link, Part, Report, Row, ServiceCount};

fn read(path: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    std::fs::read_to_string(root.join(path)).unwrap()
}

fn profile() -> Profile {
    Profile::from_toml(&read("profiles/store/profile.toml")).unwrap()
}

fn fixture() -> Vec<Message> {
    read("profiles/store/fixture.jsonl")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn report(messages: Vec<Message>) -> Report<Raw, ConfigText, Gap> {
    let profile = profile();
    Engine::new(&profile, "1042").unwrap().run(messages)
}

#[test]
fn profile_file_is_the_docs_example() {
    let docs = read("docs/profiles.md");
    let section = &docs[docs.find("## Example: orders of one store").unwrap()..];
    let start = section.find("```toml\n").unwrap() + "```toml\n".len();
    let end = start + section[start..].find("\n```").unwrap();
    assert_eq!(
        &section[start..end],
        read("profiles/store/profile.toml").trim_end()
    );
}

#[test]
fn store_report() {
    insta::assert_snapshot!(describe(&report(fixture())));
}

/// Every field of the report, one line per item. Destructured without `..`:
/// a new field does not compile until it shows up here.
fn describe(report: &Report<Raw, ConfigText, Gap>) -> String {
    let Report {
        header,
        columns,
        rows,
        unattached,
        findings,
        links,
        services,
    } = report;
    let Header { messages, cut } = header;
    let mut out = vec![format!("header: {messages} messages, {cut} cut")];
    let columns: Vec<String> = columns.iter().map(raw_text).collect();
    out.push(format!("columns {}", columns.join(" | ")));
    for (i, row) in rows.iter().enumerate() {
        let Row {
            values,
            start,
            messages,
            events,
            cells,
        } = row;
        let values: Vec<String> = values
            .iter()
            .map(|(group, raw)| format!("{group}={}", raw_text(raw)))
            .collect();
        out.push(format!("r{} {start} {}", i + 1, values.join(" ")));
        out.push(format!("  messages {}", ids(messages)));
        let cells: Vec<String> = cells.iter().map(cell).collect();
        out.push(format!("  cells {}", cells.join(" | ")));
        out.extend(events.iter().map(|e| format!("  {}", event(e))));
    }
    out.extend(
        unattached
            .iter()
            .map(|e| format!("unattached {}", event(e))),
    );
    out.extend(findings.iter().map(finding));
    for Link {
        profile,
        value,
        rows,
    } in links
    {
        out.push(format!("link {profile} {} rows {rows:?}", raw_text(value)));
    }
    for ServiceCount { service, messages } in services {
        out.push(format!("service {} {messages}", raw_text(service)));
    }
    out.join("\n")
}

/// The text, and its origin unless it is the group the line already names.
fn raw_text(raw: &Raw) -> String {
    let Raw { text, origin } = raw;
    match origin {
        Origin::Group(group) | Origin::Field { group, .. } => format!("{text:?}<{group}>"),
        Origin::Service => format!("{text:?}<service>"),
        Origin::Key => format!("{text:?}<key>"),
    }
}

fn ids(ids: &[ExternalId]) -> String {
    ids.iter()
        .map(|id| id.to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

fn cell(cell: &Cell) -> String {
    match cell {
        Cell::Absent => "-".into(),
        Cell::Start => "start".into(),
        Cell::Seen { delay, rejected } => {
            let rejected = if *rejected { " rejected" } else { "" };
            format!("{:+}ms{rejected}", delay.as_millis())
        }
    }
}

fn event(event: &Event<Raw, ConfigText>) -> String {
    let Event {
        message,
        outcome,
        label,
        category,
        ambiguous,
    } = event;
    let label: String = label
        .iter()
        .map(|part| match part {
            Part::Text(text) => text.to_string(),
            Part::Value(raw) => format!("[{}]", raw_text(raw)),
        })
        .collect();
    let category = category
        .as_ref()
        .map(|c| format!(" category {c}"))
        .unwrap_or_default();
    let ambiguous = if *ambiguous { " (ambiguous)" } else { "" };
    format!("{message} {outcome:?} {label:?}{category}{ambiguous}")
}

fn finding(finding: &Finding<Raw, ConfigText, Gap>) -> String {
    match finding {
        Finding::Duplicate {
            check,
            group,
            value,
            rows,
            differ,
        } => format!(
            "check {check} duplicate {} in {} rows {rows:?} differ {differ:?}",
            raw_text(value),
            group.as_ref().map(raw_text).unwrap_or_default()
        ),
        Finding::Gaps {
            check,
            group,
            missing,
        } => {
            // The fields the bounds were read from are another test's.
            let missing: Vec<(i128, i128)> = missing
                .iter()
                .map(
                    |Gap {
                         first,
                         last,
                         reads: _,
                     }| (*first, *last),
                )
                .collect();
            format!(
                "check {check} gaps in {} missing {missing:?}",
                group.as_ref().map(raw_text).unwrap_or_default()
            )
        }
        Finding::Category { check, events } => format!("check {check} category {events:?}"),
        Finding::Missing { check, rows } => format!("check {check} missing rows {rows:?}"),
        Finding::Latency { check, row, delay } => {
            format!("check {check} latency row {row} {}ms", delay.as_millis())
        }
        Finding::Rejected { events } => format!("rejected {events:?}"),
        Finding::Levels { errors, warnings } => {
            format!("levels errors {} warnings {}", ids(errors), ids(warnings))
        }
    }
}

#[test]
fn shuffled_fixture_gives_the_same_report() {
    let mut shuffled = fixture();
    shuffled.reverse();
    shuffled.rotate_left(7);
    assert_eq!(report(shuffled), report(fixture()));
}

#[test]
fn the_fixture_exercises_every_mechanism() {
    let report = report(fixture());
    let kinds: BTreeSet<&str> = report
        .findings
        .iter()
        .map(|finding| match finding {
            Finding::Duplicate { .. } => "duplicate",
            Finding::Gaps { .. } => "gaps",
            Finding::Category { .. } => "category",
            Finding::Missing { .. } => "missing",
            Finding::Latency { .. } => "latency",
            Finding::Rejected { .. } => "rejected",
            Finding::Levels { .. } => "levels",
        })
        .collect();
    assert_eq!(
        kinds,
        BTreeSet::from([
            "category",
            "duplicate",
            "gaps",
            "latency",
            "levels",
            "missing",
            "rejected"
        ])
    );
    let events = || report.rows.iter().flat_map(|r| &r.events);
    assert!(events().any(|e| e.ambiguous), "an ambiguous binding");
    assert!(events().any(|e| e.label.len() > 1), "an each item label");
    assert!(!report.unattached.is_empty(), "an unattached event");
    assert!(!report.links.is_empty(), "a follow-up link");
    let skew = report
        .rows
        .iter()
        .flat_map(|r| &r.cells)
        .any(|cell| matches!(cell, Cell::Seen { delay, .. } if delay.is_negative()));
    assert!(skew, "a negative delay");
    let backfilled = report.rows.iter().any(|r| {
        r.values.get("kind").is_some_and(|k| k.text == "REFUND") && r.values.contains_key("till")
    });
    assert!(backfilled, "till backfilled from a mention");
}
