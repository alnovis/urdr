//! `cargo xtask parity`: the engine on the prototype's fixtures, against
//! the prototype's dumps or a baseline of urdr's own output. It prints
//! counts and paths only; values stay in the files a person reads. This
//! module defines the parity JSON schema.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use jiff::tz::TimeZone;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use urdr_config::catalog::Catalog;
use urdr_config::http::{Mapping, TimeUnit};
use urdr_config::profile::{Check, Profile};
use urdr_config::source::Source;
use urdr_config::text::ConfigText;
use urdr_engine::Engine;
use urdr_model::id::{ExternalId, identify};
use urdr_model::message::Message;
use urdr_model::raw::{Gap, Raw};
use urdr_model::report::{Cell, Event, EventRef, Finding, Outcome, Part, Report, Row};
use urdr_source::record::read;
use urdr_source::time::parse_time;

#[derive(clap::Args)]
pub struct Args {
    /// The parity settings, a local TOML file.
    #[arg(long)]
    config: PathBuf,
    /// Print fixture names and profile names in paths as numbers.
    #[arg(long)]
    hide_names: bool,
    /// Write this run's output as the baseline instead of comparing with it.
    #[arg(long)]
    bless: bool,
}

/// The local settings of a parity run; paths are relative to the file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    profile: PathBuf,
    /// `--save-raw` files of the prototype, one per fixture.
    fixtures: PathBuf,
    /// Where `<name>.proto.json` is read and `<name>.urdr.json` written.
    dumps: Option<PathBuf>,
    /// Where urdr's own `<name>.json` is kept to compare with; not with
    /// `dumps`.
    baseline: Option<PathBuf>,
    divergences: Option<PathBuf>,
    /// How saved records are read: the `[mapping]` of a configured source,
    /// or one written here; not both.
    source: Option<String>,
    /// The config directory `source` is looked up in; by default urdr's.
    config_dir: Option<PathBuf>,
    mapping: Option<MappingSettings>,
    /// Prototype column -> urdr column.
    #[serde(default)]
    columns: BTreeMap<String, String>,
}

/// A `[mapping]` written in the settings, with the defaults of saved
/// Graylog records; a part takes one field or a list.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct MappingSettings {
    time: Option<String>,
    service: Option<Names>,
    text: Option<Names>,
    level: Option<Names>,
    strip_service_prefix: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Names {
    One(String),
    Many(Vec<String>),
}

impl Names {
    fn list(self) -> Vec<String> {
        match self {
            Names::One(name) => vec![name],
            Names::Many(names) => names,
        }
    }
}

/// How saved records become messages: a source's mapping and the time
/// settings it reads with, the same reader as the live fetch.
pub struct Reading {
    pub mapping: Mapping,
    pub unit: Option<TimeUnit>,
    pub tz: TimeZone,
    /// A numeric time takes its unit from its size, as the first version
    /// did: for a `[mapping]` of the settings only; a source's
    /// `time_unit` is strict.
    pub guess_unit: bool,
}

impl From<MappingSettings> for Reading {
    /// A mapping of the settings keeps the rule of its first version: the
    /// fields read leave `fields`.
    fn from(m: MappingSettings) -> Self {
        let strings = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let time = m.time.unwrap_or_else(|| "timestamp".into());
        let service = m.service.map_or_else(|| strings(&["source"]), Names::list);
        let text = m
            .text
            .map_or_else(|| strings(&["full_message", "message"]), Names::list);
        let level = m.level.map_or_else(|| strings(&["level"]), Names::list);
        let drop = [time.clone()]
            .into_iter()
            .chain(service.iter().cloned())
            .chain(text.iter().cloned())
            .chain(level.iter().cloned())
            .collect();
        Self {
            mapping: Mapping {
                time,
                service,
                strip_service_prefix: m.strip_service_prefix,
                level,
                text,
                drop,
                drop_prefixes: Vec::new(),
            },
            unit: None,
            tz: TimeZone::UTC,
            guess_unit: true,
        }
    }
}

/// What urdr's output is held against.
enum Against {
    /// The prototype's dumps, its column names and the differences
    /// explained.
    Prototype {
        dumps: PathBuf,
        columns: BTreeMap<String, String>,
        divergences: Vec<Divergence>,
    },
    /// urdr's own output, frozen by an earlier run with `--bless`.
    Baseline(PathBuf),
}

impl Settings {
    /// The prototype's dumps or a baseline, exactly one.
    fn against(&mut self, base: &Path) -> Result<Against, String> {
        match (self.dumps.take(), self.baseline.take()) {
            (Some(dumps), None) => Ok(Against::Prototype {
                dumps: base.join(dumps),
                columns: std::mem::take(&mut self.columns),
                divergences: match &self.divergences {
                    Some(path) => load_divergences(&base.join(path))?,
                    None => Vec::new(),
                },
            }),
            (None, Some(dir)) if self.columns.is_empty() && self.divergences.is_none() => {
                Ok(Against::Baseline(base.join(dir)))
            }
            (None, Some(_)) => Err(
                "columns and divergences are for the prototype's dumps; a baseline is urdr's own output"
                    .into(),
            ),
            (Some(_), Some(_)) => Err("dumps and baseline exclude each other: name one".into()),
            (None, None) => Err("name dumps (the prototype's) or baseline (urdr's own)".into()),
        }
    }

    /// The reading the settings name: a configured source's, or their own
    /// `[mapping]`, or its defaults.
    fn reading(&mut self, base: &Path) -> Result<Reading, String> {
        let Some(name) = self.source.take() else {
            return Ok(Reading::from(self.mapping.take().unwrap_or_default()));
        };
        if self.mapping.is_some() {
            return Err("source and [mapping] exclude each other: name one".into());
        }
        let dir = match &self.config_dir {
            Some(dir) => base.join(dir),
            None => default_config_dir()?,
        };
        let catalog = Catalog::load_sources(&dir, &urdr_source::presets::all())
            .map_err(|problems| format!("{}: {}", dir.display(), problems.join("; ")))?;
        match catalog.sources.get(name.as_str()) {
            None => Err(format!(
                "source {name} is not configured in {}",
                dir.display()
            )),
            Some(Source::File(_)) => Err(format!(
                "source {name} is a file source; parity reads saved records by an HTTP source's [mapping]"
            )),
            Some(Source::Http(http)) => match &http.mapping {
                None => Err(format!(
                    "source {name} reads its answer by map; parity reads saved records by records and [mapping]: give the source those, or write [mapping] here"
                )),
                Some(mapping) => Ok(Reading {
                    mapping: mapping.clone(),
                    unit: http.time_unit,
                    tz: TimeZone::get(&http.tz)
                        .map_err(|_| format!("source {name}: unknown time zone"))?,
                    guess_unit: false,
                }),
            },
        }
    }
}

/// urdr's config directory, as `urd` finds it without `--config-dir`.
fn default_config_dir() -> Result<PathBuf, String> {
    match std::env::var_os("XDG_CONFIG_HOME") {
        Some(dir) if !dir.is_empty() => Ok(PathBuf::from(dir).join("urdr")),
        _ => std::env::var_os("HOME")
            .map(|home| PathBuf::from(home).join(".config/urdr"))
            .ok_or_else(|| "no HOME: set config_dir".to_string()),
    }
}

/// Every fixture of the settings against its prototype dump or its
/// baseline; one summary line per fixture, then the paths that differ.
pub fn run(args: &Args) -> Result<ExitCode, String> {
    let shown_config = args.config.display();
    let text = std::fs::read_to_string(&args.config).map_err(|e| format!("{shown_config}: {e}"))?;
    let mut settings: Settings =
        toml::from_str(&text).map_err(|e| format!("{shown_config}: {e}"))?;
    let base = args.config.parent().unwrap_or(Path::new("."));
    let reading = settings
        .reading(base)
        .map_err(|e| format!("{shown_config}: {e}"))?;
    let profile_path = base.join(&settings.profile);
    let profile = Profile::from_toml(
        &std::fs::read_to_string(&profile_path)
            .map_err(|e| format!("{}: {e}", profile_path.display()))?,
    )
    .map_err(|_| "the profile is invalid: run urd profile check on it".to_string())?;
    let against = settings
        .against(base)
        .map_err(|e| format!("{shown_config}: {e}"))?;
    if args.bless && !matches!(against, Against::Baseline(_)) {
        return Err(format!(
            "{shown_config}: --bless writes a baseline: name baseline in the settings"
        ));
    }
    let mut fixtures: Vec<PathBuf> = std::fs::read_dir(base.join(&settings.fixtures))
        .map_err(|e| format!("{}: {e}", settings.fixtures.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    fixtures.sort();
    let mut clean = true;
    let mut blessed: Vec<(String, Value)> = Vec::new();
    for (number, fixture) in fixtures.iter().enumerate() {
        let name = fixture
            .file_stem()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let shown = if args.hide_names {
            format!("fixture {}", number + 1)
        } else {
            name.clone()
        };
        let (messages, key) = load(fixture, &reading)?;
        let key = key.ok_or(format!("{shown}: the fixture names no key"))?;
        // The fixture is what the prototype's query fetched: urdr's search
        // terms must take all of it, or rows would go missing live.
        let terms = urdr_source::terms(&profile.search, &key);
        let fetched = messages.len();
        let outside = messages
            .iter()
            .filter(|m| !urdr_source::file::matches(m, &terms))
            .count();
        let ours = parity_json(&profile, &key, messages)?;
        let search = format!("search: {outside} of {fetched} fetched outside urdr's terms");
        let passed = match &against {
            Against::Prototype {
                dumps,
                columns,
                divergences,
            } => {
                write_json(&dumps.join(format!("{name}.urdr.json")), &ours)?;
                let proto_path = dumps.join(format!("{name}.proto.json"));
                let Ok(proto_text) = std::fs::read_to_string(&proto_path) else {
                    println!("parity: {shown}: no prototype dump {name}.proto.json");
                    clean = false;
                    continue;
                };
                let mut prototype: Value = serde_json::from_str(&proto_text)
                    .map_err(|_| format!("{}: not JSON", proto_path.display()))?;
                rename_columns(&mut prototype, columns);
                sort_checks(&mut prototype);
                let file = file_name(fixture);
                let result = judge(
                    &compare(&prototype, &ours),
                    divergences,
                    &file,
                    args.hide_names,
                );
                println!(
                    "parity: {shown}: rows urdr {}, prototype {}; differences {}, explained {}, unexplained {}, stale {}; {search}",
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
                result.unexplained.is_empty() && result.stale.is_empty()
            }
            Against::Baseline(_) if args.bless => {
                println!("parity: {shown}: rows urdr {}; {search}", rows(&ours));
                blessed.push((name, ours));
                true
            }
            Against::Baseline(dir) => {
                let verdict = baseline(dir, &name, &ours, args.hide_names)?;
                println!("parity: {shown}: {}; {search}", verdict.summary);
                for path in &verdict.changed {
                    println!("changed {path}");
                }
                verdict.changed.is_empty() && verdict.found
            }
        };
        clean &= passed && outside == 0;
    }
    if let (true, Against::Baseline(dir)) = (args.bless, &against) {
        if clean {
            bless(dir, &blessed)?;
            println!("parity: baseline written for {} fixtures", blessed.len());
        } else {
            println!("parity: baseline not written: the run did not pass");
        }
    }
    Ok(if clean {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// The prototype's cell keys renamed to urdr's column names.
fn rename_columns(document: &mut Value, columns: &BTreeMap<String, String>) {
    let Some(rows) = document.get_mut("rows").and_then(Value::as_array_mut) else {
        return;
    };
    for row in rows {
        let Some(cells) = row.get_mut("cells").and_then(Value::as_object_mut) else {
            continue;
        };
        for (from, to) in columns {
            if let Some(cell) = cells.remove(from) {
                cells.insert(to.clone(), cell);
            }
        }
    }
}

fn rows(document: &Value) -> usize {
    document["rows"].as_array().map_or(0, Vec::len)
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// One fixture against its baseline.
struct Verdict {
    /// The summary line after the fixture's name.
    summary: String,
    /// Paths where this run differs from the baseline.
    changed: Vec<String>,
    /// Whether there was a baseline to compare with.
    found: bool,
}

/// Where a run that differs from the baseline of `name` leaves its output:
/// a directory of its own, so that it is never the baseline of another
/// fixture.
fn changed_output(dir: &Path, name: &str) -> PathBuf {
    dir.join("new").join(format!("{name}.json"))
}

/// `ours` against `<dir>/<name>.json`; a run that differs leaves its output
/// in `<dir>/new/<name>.json` for a person to compare, a run that does not
/// removes it.
fn baseline(dir: &Path, name: &str, ours: &Value, hide: bool) -> Result<Verdict, String> {
    let path = dir.join(format!("{name}.json"));
    let new = changed_output(dir, name);
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Ok(Verdict {
            summary: "no baseline; --bless writes it".into(),
            changed: Vec::new(),
            found: false,
        });
    };
    let frozen: Value =
        serde_json::from_str(&text).map_err(|_| format!("{}: not JSON", path.display()))?;
    let differences = compare(&frozen, ours);
    if differences.is_empty() {
        remove_if_present(&new)?;
    } else {
        let parent = dir.join("new");
        std::fs::create_dir_all(&parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        write_json(&new, ours)?;
    }
    Ok(Verdict {
        summary: format!(
            "rows urdr {}, baseline {}; differences {}",
            rows(ours),
            rows(&frozen),
            differences.len()
        ),
        changed: differences.iter().map(|d| render(&d.path, hide)).collect(),
        found: true,
    })
}

/// Every output of a run as its fixture's baseline, written only after the
/// whole run passed: a run that fails its checks leaves every baseline as
/// it was. A write that fails here may leave some baselines updated.
fn bless(dir: &Path, outputs: &[(String, Value)]) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for (name, ours) in outputs {
        write_json(&dir.join(format!("{name}.json")), ours)?;
        remove_if_present(&changed_output(dir, name))?;
    }
    Ok(())
}

fn write_json(path: &Path, value: &Value) -> Result<(), String> {
    let pretty = serde_json::to_string_pretty(value).expect("JSON values serialize");
    std::fs::write(path, pretty + "\n").map_err(|e| format!("{}: {e}", path.display()))
}

fn remove_if_present(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("{}: {e}", path.display()))
        }
        _ => Ok(()),
    }
}

/// Messages from a `--save-raw` file (format 1), with the key it was saved
/// for, or from normalized JSONL. Errors name positions and field names,
/// never values.
pub fn load(path: &Path, reading: &Reading) -> Result<(Vec<Message>, Option<String>), String> {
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
    let messages = convert(&document, reading).map_err(|e| format!("{shown}: {e}"))?;
    let key = document
        .get("key")
        .and_then(Value::as_str)
        .map(str::to_string);
    Ok((messages, key))
}

/// Each record of a `--save-raw` file read as the live fetch reads one
/// (`urdr_source::record`); a problem names the record's number.
pub fn convert(document: &Value, reading: &Reading) -> Result<Vec<Message>, String> {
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
        .map(|(i, record)| {
            guessed(record, reading)
                .and_then(|record| read(&record, &reading.mapping, reading.unit, &reading.tz))
                .map_err(|problem| format!("message {}: {problem}", i + 1))
        })
        .collect()
}

/// The record with a numeric time made RFC 3339 by its size, when the
/// reading guesses units; otherwise as it is.
fn guessed(record: &Value, reading: &Reading) -> Result<Value, &'static str> {
    if !reading.guess_unit {
        return Ok(record.clone());
    }
    let field = &reading.mapping.time;
    let digits = match record.get(field) {
        Some(Value::Number(n)) => n.to_string(),
        // Spaces around, as parse_time takes them.
        Some(Value::String(s))
            if !s.trim().is_empty() && s.trim().bytes().all(|b| b.is_ascii_digit()) =>
        {
            s.trim().to_string()
        }
        _ => return Ok(record.clone()),
    };
    let time = parse_time(&digits, &reading.tz).ok_or("time is not a timestamp")?;
    let mut record = record.clone();
    record[field] = Value::String(time.to_string());
    Ok(record)
}

/// The parity JSON of urdr's report: rows sorted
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

fn to_json(profile: &Profile, report: &Report<Raw, ConfigText, Gap>, sorted: &[Message]) -> Value {
    let service_of = |id: ExternalId| sorted[id.position()].service.as_str();
    let built: Vec<Value> = report
        .rows
        .iter()
        .map(|row| row_json(profile, &report.columns, row, &service_of))
        .collect();
    let identity = |row: &Row<Raw, ConfigText>| -> Vec<String> {
        profile
            .row
            .identity
            .iter()
            .map(|g| {
                row.values
                    .get(g)
                    .map(|raw| raw.text.to_string())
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
    row: &Row<Raw, ConfigText>,
    service_of: &impl Fn(ExternalId) -> &'a str,
) -> Value {
    let identity: Map<String, Value> = profile
        .row
        .identity
        .iter()
        .filter_map(|g| {
            row.values
                .get(g)
                .map(|raw| (g.clone(), json!(raw.text.as_str())))
        })
        .collect();
    let values: Map<String, Value> = row
        .values
        .iter()
        .filter(|(g, _)| !profile.row.identity.contains(g))
        .map(|(g, raw)| (g.clone(), json!(raw.text.as_str())))
        .collect();
    let cells: Map<String, Value> = columns
        .iter()
        .zip(&row.cells)
        .map(|(column, cell)| {
            let value = match cell {
                Cell::Absent => Value::Null,
                Cell::Start => json!("start"),
                Cell::Seen { delay, rejected } => {
                    json!({"delay_ms": delay.as_millis() as i64, "rejected": rejected})
                }
            };
            (column.text.to_string(), value)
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

fn event_json<'a>(
    event: &Event<Raw, ConfigText>,
    service_of: &impl Fn(ExternalId) -> &'a str,
) -> Value {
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
    finding: &Finding<Raw, ConfigText, Gap>,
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
            (from.to_string(), to.to_string())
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
            "group": group.as_ref().map(|g| g.text.as_str()),
            "value": value.text.as_str(),
            "rows": rows.iter().map(row).collect::<Vec<_>>(),
            "differ": differ.iter().map(ConfigText::as_str).collect::<Vec<_>>(),
        }),
        Finding::Gaps { group, missing, .. } => json!({
            "kind": "gaps",
            "group": group.as_ref().map(|g| g.text.as_str()),
            "missing": missing
                .iter()
                .map(|gap| [gap.first as i64, gap.last as i64])
                .collect::<Vec<_>>(),
        }),
        // The schema the prototype writes keeps its name for the kind.
        Finding::Tag { check, events } => {
            let Check::Tag { tag, .. } = &profile.checks[*check] else {
                unreachable!("a tag finding comes from a tag check");
            };
            json!({"kind": "category", "category": tag.as_str(), "rows": event_rows(events)})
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
    let file: DivergenceFile =
        toml::from_str(&text).map_err(|_| format!("{}: not a divergence file", path.display()))?;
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
