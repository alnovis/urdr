//! `cargo xtask parity` (docs/parity.md): the engine against the prototype on
//! the prototype's fixtures. It prints counts and paths only; values stay in
//! the files a person reads. This module defines the parity JSON schema.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use jiff::tz::TimeZone;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use urdr_config::profile::{Check, Profile};
use urdr_engine::Engine;
use urdr_model::id::{ExternalId, identify};
use urdr_model::message::Message;
use urdr_model::raw::Raw;
use urdr_model::report::{Cell, Event, EventRef, Finding, Outcome, Part, Report, Row};
use urdr_source::level::level;
use urdr_source::time::parse_time;

#[derive(clap::Args)]
pub struct Args {
    /// The ported profile.
    #[arg(long)]
    profile: PathBuf,
    /// The key; by default the one a --save-raw file was saved for.
    #[arg(long)]
    key: Option<String>,
    /// A --save-raw file of the prototype, or normalized JSONL (*.jsonl).
    #[arg(long)]
    fixture: PathBuf,
    /// The prototype's --dump-json output for the same fixture.
    #[arg(long)]
    prototype: Option<PathBuf>,
    /// Explained differences (docs/parity.md, "Divergence file").
    #[arg(long)]
    divergences: Option<PathBuf>,
    /// Write urdr's parity JSON here, for a person to read.
    #[arg(long)]
    dump: Option<PathBuf>,
    /// Print profile names (groups, services) in paths as numbers.
    #[arg(long)]
    hide_names: bool,
    #[arg(long, default_value = "timestamp")]
    time_field: String,
    #[arg(long = "service-field", default_values = ["application", "facility", "source"])]
    service_fields: Vec<String>,
    #[arg(long = "text-field", default_values = ["full_message", "message"])]
    text_fields: Vec<String>,
    #[arg(long, default_value = "level")]
    level_field: String,
    /// Removed from the start of service names, if present.
    #[arg(long)]
    strip_service_prefix: Option<String>,
}

/// How the fields of a saved message map to a normalized one.
pub struct Mapping {
    pub time: String,
    pub service: Vec<String>,
    pub text: Vec<String>,
    pub level: String,
    pub strip_prefix: Option<String>,
}

pub fn run(args: &Args) -> Result<ExitCode, String> {
    let mapping = Mapping {
        time: args.time_field.clone(),
        service: args.service_fields.clone(),
        text: args.text_fields.clone(),
        level: args.level_field.clone(),
        strip_prefix: args.strip_service_prefix.clone(),
    };
    let profile_text = std::fs::read_to_string(&args.profile)
        .map_err(|e| format!("{}: {e}", args.profile.display()))?;
    let profile = Profile::from_toml(&profile_text)
        .map_err(|_| "the profile is invalid: run urd profile check on it".to_string())?;
    let (messages, saved_key) = load(&args.fixture, &mapping)?;
    let key = args
        .key
        .clone()
        .or(saved_key)
        .ok_or("no --key, and the fixture names none")?;
    let ours = parity_json(&profile, &key, messages)?;
    let fixture_name = file_name(&args.fixture);
    let shown = if args.hide_names {
        "fixture"
    } else {
        fixture_name.as_str()
    };
    if let Some(dump) = &args.dump {
        let text = serde_json::to_string_pretty(&ours).expect("JSON values serialize");
        std::fs::write(dump, text + "\n").map_err(|e| format!("{}: {e}", dump.display()))?;
    }
    let Some(prototype_path) = &args.prototype else {
        println!("parity: {shown}: {} rows, urdr JSON only", rows(&ours));
        return Ok(ExitCode::SUCCESS);
    };
    let mut prototype: Value = serde_json::from_str(
        &std::fs::read_to_string(prototype_path)
            .map_err(|e| format!("{}: {e}", prototype_path.display()))?,
    )
    .map_err(|_| format!("{}: not JSON", prototype_path.display()))?;
    sort_checks(&mut prototype);
    let divergences = match &args.divergences {
        Some(path) => load_divergences(path)?,
        None => Vec::new(),
    };
    let result = judge(
        &compare(&prototype, &ours),
        &divergences,
        &fixture_name,
        args.hide_names,
    );
    println!(
        "parity: {shown}: rows urdr {}, prototype {}; differences {}, explained {}, unexplained {}, stale {}",
        rows(&ours),
        rows(&prototype),
        result.differences,
        result.differences - result.unexplained.len(),
        result.unexplained.len(),
        result.stale.len()
    );
    for path in &result.unexplained {
        println!("unexplained {path}");
    }
    for path in &result.stale {
        println!("stale {path}");
    }
    Ok(
        if result.unexplained.is_empty() && result.stale.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        },
    )
}

fn rows(document: &Value) -> usize {
    document["rows"].as_array().map_or(0, Vec::len)
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Messages from a `--save-raw` file (format 1), with the key it was saved
/// for, or from normalized JSONL. Errors name positions and field names,
/// never values.
pub fn load(path: &Path, mapping: &Mapping) -> Result<(Vec<Message>, Option<String>), String> {
    let shown = path.display();
    let text = std::fs::read_to_string(path).map_err(|e| format!("{shown}: {e}"))?;
    if path.extension().is_some_and(|e| e == "jsonl") {
        let messages = text
            .lines()
            .enumerate()
            .filter(|(_, line)| !line.trim().is_empty())
            .map(|(i, line)| {
                serde_json::from_str(line)
                    .map_err(|_| format!("{shown}: line {}: not a normalized message", i + 1))
            })
            .collect::<Result<_, _>>()?;
        return Ok((messages, None));
    }
    let document: Value = serde_json::from_str(&text).map_err(|_| format!("{shown}: not JSON"))?;
    let messages = convert(&document, mapping).map_err(|e| format!("{shown}: {e}"))?;
    let key = document
        .get("key")
        .and_then(Value::as_str)
        .map(str::to_string);
    Ok((messages, key))
}

pub fn convert(document: &Value, mapping: &Mapping) -> Result<Vec<Message>, String> {
    if document.get("format") != Some(&json!(1)) {
        return Err("not a format-1 --save-raw file".into());
    }
    let messages = document
        .get("messages")
        .and_then(Value::as_array)
        .ok_or("no messages array")?;
    messages
        .iter()
        .enumerate()
        .map(|(i, m)| message(i + 1, m, mapping))
        .collect()
}

fn message(number: usize, raw: &Value, mapping: &Mapping) -> Result<Message, String> {
    let object = raw
        .as_object()
        .ok_or(format!("message {number}: not an object"))?;
    let string = |name: &str| {
        object
            .get(name)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    };
    let time_text = match object.get(&mapping.time) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => return Err(format!("message {number}: no {}", mapping.time)),
    };
    let time = parse_time(&time_text, &TimeZone::UTC)
        .ok_or(format!("message {number}: {} not recognized", mapping.time))?;
    let mut service = mapping
        .service
        .iter()
        .find_map(|f| string(f))
        .unwrap_or("unknown")
        .to_string();
    if let Some(rest) = mapping
        .strip_prefix
        .as_deref()
        .and_then(|prefix| service.strip_prefix(prefix))
    {
        service = rest.to_string();
    }
    let text = mapping
        .text
        .iter()
        .find_map(|f| string(f))
        .unwrap_or("")
        .to_string();
    let message_level = match object.get(&mapping.level) {
        Some(Value::String(s)) => level(s),
        Some(Value::Number(n)) => level(&n.to_string()),
        _ => Default::default(),
    };
    let mapped: BTreeSet<&str> = [mapping.time.as_str(), mapping.level.as_str()]
        .into_iter()
        .chain(mapping.service.iter().map(String::as_str))
        .chain(mapping.text.iter().map(String::as_str))
        .collect();
    Ok(Message {
        time,
        service,
        level: message_level,
        text,
        fields: object
            .iter()
            .filter(|(k, _)| !mapped.contains(k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    })
}

/// The parity JSON of urdr's report (docs/parity.md, "Schema"): rows sorted
/// by start and identity, checks sorted by their JSON text, so that the order
/// in which either side builds them does not matter.
pub fn parity_json(profile: &Profile, key: &str, messages: Vec<Message>) -> Result<Value, String> {
    let engine = Engine::new(profile, key).map_err(|e| e.to_string())?;
    let sorted: Vec<Message> = identify(messages.clone())
        .into_iter()
        .map(|(_, m)| m)
        .collect();
    let report = engine.run(messages);
    Ok(to_json(profile, &report, &sorted))
}

fn to_json(profile: &Profile, report: &Report<Raw>, sorted: &[Message]) -> Value {
    let service_of = |id: ExternalId| sorted[id.position()].service.as_str();
    let built: Vec<Value> = report
        .rows
        .iter()
        .map(|row| row_json(profile, &report.columns, row, &service_of))
        .collect();
    let identity = |row: &Row<Raw>| -> Vec<String> {
        profile
            .row
            .identity
            .iter()
            .map(|g| {
                row.values
                    .get(g)
                    .map(|raw| raw.text.clone())
                    .unwrap_or_default()
            })
            .collect()
    };
    let mut order: Vec<usize> = (0..built.len()).collect();
    order.sort_by_key(|&i| (report.rows[i].start, identity(&report.rows[i])));
    let new_index: BTreeMap<usize, usize> = order
        .iter()
        .enumerate()
        .map(|(new, &old)| (old, new))
        .collect();
    let mut document = json!({
        "rows": order.iter().map(|&i| built[i].clone()).collect::<Vec<_>>(),
        "unattached": report
            .unattached
            .iter()
            .map(|e| event_json(e, &service_of))
            .collect::<Vec<_>>(),
        "checks": report
            .findings
            .iter()
            .map(|f| finding_json(profile, f, &new_index))
            .collect::<Vec<_>>(),
    });
    sort_checks(&mut document);
    document
}

/// Checks in a fixed order, by kind and then by their JSON text, and the row
/// lists in them ascending with unattached (null) last, so that neither side
/// has to sort them; applied to both documents before comparing.
fn sort_checks(document: &mut Value) {
    if let Some(checks) = document.get_mut("checks").and_then(Value::as_array_mut) {
        for check in checks.iter_mut() {
            if let Some(rows) = check.get_mut("rows").and_then(Value::as_array_mut) {
                rows.sort_by_key(|r| r.as_u64().unwrap_or(u64::MAX));
            }
        }
        checks.sort_by_key(|c| (c["kind"].to_string(), c.to_string()));
    }
}

fn row_json<'a>(
    profile: &Profile,
    columns: &[Raw],
    row: &Row<Raw>,
    service_of: &impl Fn(ExternalId) -> &'a str,
) -> Value {
    let identity: Map<String, Value> = profile
        .row
        .identity
        .iter()
        .filter_map(|g| row.values.get(g).map(|raw| (g.clone(), json!(raw.text))))
        .collect();
    let values: Map<String, Value> = row
        .values
        .iter()
        .filter(|(g, _)| !profile.row.identity.contains(g))
        .map(|(g, raw)| (g.clone(), json!(raw.text)))
        .collect();
    let cells: Map<String, Value> = columns
        .iter()
        .zip(&row.cells)
        .map(|(column, cell)| {
            let value = match cell {
                Cell::Absent => Value::Null,
                Cell::Seen { delay, rejected } => {
                    json!({"delay_ms": delay.as_millis() as i64, "rejected": rejected})
                }
            };
            (column.text.clone(), value)
        })
        .collect();
    json!({
        "identity": identity,
        "values": values,
        "start": row.start.to_string(),
        "cells": cells,
        "events": row.events.iter().map(|e| event_json(e, service_of)).collect::<Vec<_>>(),
    })
}

fn event_json<'a>(event: &Event<Raw>, service_of: &impl Fn(ExternalId) -> &'a str) -> Value {
    let label: String = event
        .label
        .iter()
        .map(|part| match part {
            Part::Text(text) => text.as_str(),
            Part::Value(raw) => raw.text.as_str(),
        })
        .collect();
    let outcome = match event.outcome {
        Outcome::Passed => "passed",
        Outcome::Rejected => "rejected",
        Outcome::Note => "note",
    };
    json!({"service": service_of(event.message), "outcome": outcome, "label": label})
}

fn finding_json(
    profile: &Profile,
    finding: &Finding<Raw>,
    new_index: &BTreeMap<usize, usize>,
) -> Value {
    let row = |i: &usize| new_index[i];
    let event_rows = |events: &[EventRef]| -> Vec<Value> {
        events
            .iter()
            .map(|e| match e {
                EventRef::Row { row: r, .. } => json!(row(r)),
                EventRef::Unattached(_) => Value::Null,
            })
            .collect()
    };
    let services = |check: usize| match &profile.checks[check] {
        Check::Missing { from, to, .. } | Check::Latency { from, to, .. } => {
            (from.clone(), to.clone())
        }
        _ => (String::new(), String::new()),
    };
    match finding {
        Finding::Duplicate {
            group,
            value,
            rows,
            differ,
            ..
        } => json!({
            "kind": "duplicate",
            "group": group.as_ref().map(|g| g.text.clone()),
            "value": value.text,
            "rows": rows.iter().map(row).collect::<Vec<_>>(),
            "differ": differ,
        }),
        Finding::Gaps { group, missing, .. } => json!({
            "kind": "gaps",
            "group": group.as_ref().map(|g| g.text.clone()),
            "missing": missing.iter().map(|(a, b)| [*a as i64, *b as i64]).collect::<Vec<_>>(),
        }),
        Finding::Category { check, events } => {
            let Check::Category { category, .. } = &profile.checks[*check] else {
                unreachable!("a category finding comes from a category check");
            };
            json!({"kind": "category", "category": category, "rows": event_rows(events)})
        }
        Finding::Missing { check, rows } => {
            let (from, to) = services(*check);
            json!({"kind": "missing", "from": from, "to": to, "rows": rows.iter().map(row).collect::<Vec<_>>()})
        }
        Finding::Latency {
            check,
            row: r,
            delay,
        } => {
            let (from, to) = services(*check);
            json!({"kind": "latency", "from": from, "to": to, "row": row(r), "delay_ms": delay.as_millis() as i64})
        }
        Finding::Rejected { events } => json!({"kind": "rejected", "rows": event_rows(events)}),
        Finding::Levels { errors, warnings } => {
            json!({"kind": "levels", "errors": errors.len(), "warnings": warnings.len()})
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Seg {
    Key { name: String, position: usize },
    Index(usize),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Difference {
    path: Vec<Seg>,
    prototype: Value,
    urdr: Value,
}

/// Every place where the two documents differ; an element present on one
/// side only is one difference against null.
pub fn compare(prototype: &Value, urdr: &Value) -> Vec<Difference> {
    let mut found = Vec::new();
    walk(prototype, urdr, &mut Vec::new(), &mut found);
    found
}

fn walk(a: &Value, b: &Value, path: &mut Vec<Seg>, found: &mut Vec<Difference>) {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let keys: BTreeSet<&String> = x.keys().chain(y.keys()).collect();
            for (position, key) in keys.into_iter().enumerate() {
                path.push(Seg::Key {
                    name: key.clone(),
                    position,
                });
                walk(
                    x.get(key).unwrap_or(&Value::Null),
                    y.get(key).unwrap_or(&Value::Null),
                    path,
                    found,
                );
                path.pop();
            }
        }
        (Value::Array(x), Value::Array(y)) => {
            for i in 0..x.len().max(y.len()) {
                path.push(Seg::Index(i));
                walk(
                    x.get(i).unwrap_or(&Value::Null),
                    y.get(i).unwrap_or(&Value::Null),
                    path,
                    found,
                );
                path.pop();
            }
        }
        _ if a == b => {}
        _ => found.push(Difference {
            path: path.clone(),
            prototype: a.clone(),
            urdr: b.clone(),
        }),
    }
}

/// `rows[1].cells.ledger-etl.delay_ms`; with `hide`, keys under `identity`,
/// `values` and `cells` (names from the profile) become `#<n>`.
fn render(path: &[Seg], hide: bool) -> String {
    let mut out = String::new();
    let mut parent: Option<&str> = None;
    for seg in path {
        match seg {
            Seg::Index(i) => out.push_str(&format!("[{i}]")),
            Seg::Key { name, position } => {
                if !out.is_empty() {
                    out.push('.');
                }
                let private = matches!(parent, Some("identity" | "values" | "cells"));
                if hide && private {
                    out.push_str(&format!("#{position}"));
                } else {
                    out.push_str(name);
                }
                parent = Some(name);
                continue;
            }
        }
        parent = None;
    }
    out
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DivergenceFile {
    #[serde(default)]
    divergence: Vec<Divergence>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Divergence {
    /// The fixture file name; an entry without one applies to every fixture.
    fixture: Option<String>,
    path: String,
    /// The prototype's value and urdr's, as JSON text.
    prototype: String,
    urdr: String,
    #[allow(dead_code, reason = "for the person reading the file")]
    reason: String,
}

fn load_divergences(path: &Path) -> Result<Vec<Divergence>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let file: DivergenceFile = toml::from_str(&text)
        .map_err(|_| format!("{}: not a divergence file (docs/parity.md)", path.display()))?;
    Ok(file.divergence)
}

pub struct Judgement {
    pub differences: usize,
    pub unexplained: Vec<String>,
    pub stale: Vec<String>,
}

/// A difference is explained by an entry with its path and exactly its two
/// values; an entry of this fixture that explains nothing is stale.
fn judge(
    differences: &[Difference],
    divergences: &[Divergence],
    fixture: &str,
    hide: bool,
) -> Judgement {
    let mine: Vec<&Divergence> = divergences
        .iter()
        .filter(|d| d.fixture.as_deref().is_none_or(|f| f == fixture))
        .collect();
    let parsed = |text: &str| serde_json::from_str::<Value>(text).ok();
    let explains = |d: &Divergence, diff: &Difference| {
        d.path == render(&diff.path, false)
            && parsed(&d.prototype).as_ref() == Some(&diff.prototype)
            && parsed(&d.urdr).as_ref() == Some(&diff.urdr)
    };
    let unexplained = differences
        .iter()
        .filter(|diff| !mine.iter().any(|d| explains(d, diff)))
        .map(|diff| render(&diff.path, hide))
        .collect();
    let stale = mine
        .iter()
        .filter(|d| !differences.iter().any(|diff| explains(d, diff)))
        .map(|d| {
            if hide {
                "entry".to_string()
            } else {
                d.path.clone()
            }
        })
        .collect();
    Judgement {
        differences: differences.len(),
        unexplained,
        stale,
    }
}

#[cfg(test)]
mod tests;
