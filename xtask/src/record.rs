//! `cargo xtask record`: the messages a timeline of one key would analyze,
//! fetched from a configured HTTP source the way `timeline` fetches them
//! (the key's terms, then the expansion), written as a golden scenario: a
//! normalized JSONL fixture and scenario.toml with the profile, the key and
//! the window. The fixture is raw data: record only from a source of
//! synthetic logs, such as the demo in demo/. The node of every UUID v1,
//! which names the host that made it, is replaced by a synthetic one, the
//! same in the fixture and the key. Prints counts only.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Args as ClapArgs;
use jiff::Timestamp;
use regex::{Captures, Regex};
use serde::Serialize;
use serde_json::Value;
use urdr_config::catalog::Catalog;
use urdr_config::http::Filter;
use urdr_config::scenario::Scenario;
use urdr_config::source::Source as SourceConfig;
use urdr_config::text::ConfigText;
use urdr_engine::Engine;
use urdr_model::id::{Content, InternalId, Scope, sort};
use urdr_model::message::{Level, Message};
use urdr_source::file::{matches, passes};
use urdr_source::http::{Compiled, HttpFetch};
use urdr_source::{Budget, FetchError, Fetched, Request, Source, Term};

#[derive(ClapArgs)]
pub struct Args {
    /// The config directory with sources/ and profiles/, such as demo.
    #[arg(long)]
    config: PathBuf,
    #[arg(long)]
    source: String,
    #[arg(long)]
    profile: String,
    #[arg(long)]
    key: String,
    /// The start of the window, an RFC 3339 time.
    #[arg(long)]
    from: Timestamp,
    /// The end of the window, not included.
    #[arg(long)]
    to: Timestamp,
    /// The scenario directory to write fixture.jsonl and scenario.toml to,
    /// such as demo/fixtures/normal.
    #[arg(long)]
    out: PathBuf,
}

/// Expansion values go into a query this many at a time, as in a timeline.
const BATCH: usize = 50;

pub fn run(args: &Args) -> Result<ExitCode, String> {
    let catalog = Catalog::load(&args.config, &urdr_source::presets::all())
        .map_err(|problems| problems.join("\n"))?;
    let (profile_name, profile) = catalog
        .profiles
        .get_key_value(args.profile.as_str())
        .ok_or_else(|| format!("no profile {}", args.profile))?;
    let source = catalog
        .sources
        .get(args.source.as_str())
        .ok_or_else(|| format!("no source {}", args.source))?;
    let SourceConfig::Http(http) = source else {
        return Err(format!("{}: not an HTTP source", args.source));
    };
    // A golden test reads a file source, which declares no fields.
    if !http.fields.is_empty() {
        return Err(format!("{}: declares fields", args.source));
    }
    let engine = Engine::new(profile, &args.key).map_err(|e| e.to_string())?;
    let client = HttpFetch::new(&args.source, http, Arc::new(Compiled::new(http)?), |var| {
        std::env::var(var).ok()
    })
    .map_err(|e| e.to_string())?;
    let max = source.max_messages();
    let budget = Budget::new(http.max_requests());
    let request = |terms: Vec<Term>| Request {
        terms,
        key: args.key.clone(),
        from: args.from,
        to: args.to,
        max_messages: max,
        budget: budget.clone(),
    };
    let filter = http.filter.as_ref();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let mut messages = runtime.block_on(async {
        let terms = urdr_source::terms(&profile.search, &args.key);
        let fetched = client.fetch(&request(terms.clone())).await;
        let mut all = kept(fetched, filter, &terms, &mut Scope::default())?;
        println!("{} messages by the key", all.len());
        let Some(expand) = &profile.expand else {
            return Ok(all);
        };
        if !http.uses_query() {
            println!("no expansion: the source's request has no {{query}}");
            return Ok(all);
        }
        sort(&mut all);
        let values = engine.expansion(&all).values;
        if values.len() > expand.max_values {
            return Err(format!(
                "{} expansion values, max_values {}",
                values.len(),
                expand.max_values
            ));
        }
        let first: HashSet<InternalId> = all.iter().map(|(id, _)| *id).collect();
        // One count of identical messages for all batches.
        let mut scope = Scope::default();
        let mut found = Vec::new();
        for batch in values.chunks(BATCH) {
            let terms: Vec<Term> = batch
                .iter()
                .map(|value| Term::Field {
                    path: expand.field.to_string(),
                    value: value.clone(),
                })
                .collect();
            let fetched = client.fetch(&request(terms.clone())).await;
            found.extend(kept(fetched, filter, &terms, &mut scope)?);
        }
        let before = all.len();
        all.extend(found.into_iter().filter(|(id, _)| !first.contains(id)));
        println!(
            "{} expansion values, {} more messages",
            values.len(),
            all.len() - before
        );
        if all.len() > max {
            return Err(format!("{} messages, max_messages {max}", all.len()));
        }
        Ok(all)
    })?;
    sort(&mut messages);
    let written = Written::of(&messages, profile_name, &args.key, (args.from, args.to))?;
    let write = |name: &str, text: &str| {
        let path = args.out.join(name);
        std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))
    };
    std::fs::create_dir_all(&args.out).map_err(|e| format!("{}: {e}", args.out.display()))?;
    write("fixture.jsonl", &written.fixture)?;
    write("scenario.toml", &written.scenario)?;
    println!(
        "{} lines and the scenario to {}, {} UUID v1 nodes replaced",
        messages.len(),
        args.out.display(),
        written.nodes
    );
    Ok(ExitCode::SUCCESS)
}

/// The texts of a scenario directory, the node of every UUID v1 replaced
/// by one table for both.
struct Written {
    fixture: String,
    scenario: String,
    /// Distinct nodes replaced.
    nodes: usize,
}

impl Written {
    fn of(
        messages: &[(InternalId, Message)],
        profile: &ConfigText,
        key: &str,
        window: (Timestamp, Timestamp),
    ) -> Result<Self, String> {
        let mut nodes = Nodes::default();
        let mut fixture = String::new();
        for (_, message) in messages {
            let line = serde_json::to_string(&Line::of(message)).map_err(|e| e.to_string())?;
            fixture.push_str(&nodes.replaced(&line));
            fixture.push('\n');
        }
        let scenario = Scenario {
            profile: profile.clone(),
            key: nodes.replaced(key),
            window: Some(window),
        };
        Ok(Self {
            fixture,
            scenario: scenario.to_toml(),
            nodes: nodes.table.len(),
        })
    }
}

/// Synthetic nodes for real ones, in the order met: 020000000001 and on,
/// a locally administered unicast address.
struct Nodes {
    uuid: Regex,
    table: HashMap<String, String>,
}

impl Default for Nodes {
    fn default() -> Self {
        Self {
            // Version 1, the RFC 4122 variant; lower case, as the demo
            // writes them.
            uuid: Regex::new(
                r"\b([0-9a-f]{8}-[0-9a-f]{4}-1[0-9a-f]{3}-[89ab][0-9a-f]{3}-)([0-9a-f]{12})\b",
            )
            .expect("a fixed pattern"),
            table: HashMap::new(),
        }
    }
}

impl Nodes {
    fn replaced(&mut self, text: &str) -> String {
        let Self { uuid, table } = self;
        uuid.replace_all(text, |c: &Captures| {
            let next = table.len() + 1;
            let node = table
                .entry(c[2].to_string())
                .or_insert_with(|| format!("02{next:010x}"));
            format!("{}{node}", &c[1])
        })
        .into_owned()
    }
}

/// What a fetch keeps, under the ids of what the source returned: the
/// source's filter, then the exact check of the terms.
fn kept(
    fetched: Result<Fetched, FetchError>,
    filter: Option<&Filter>,
    terms: &[Term],
    scope: &mut Scope,
) -> Result<Vec<(InternalId, Message)>, String> {
    let fetched = fetched.map_err(|e| e.to_string())?;
    for notice in &fetched.notices {
        println!("notice: {notice:?}");
    }
    Ok(fetched
        .messages
        .into_iter()
        .filter(|m| passes(m, filter) && matches(m, terms))
        .map(|m| (scope.id(Content::of(&m)), m))
        .collect())
}

/// One line of a JSONL fixture, as the file source reads it back.
#[derive(Serialize)]
struct Line<'a> {
    time: Timestamp,
    service: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    level: Option<&'static str>,
    text: &'a str,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    fields: &'a BTreeMap<String, Value>,
}

impl<'a> Line<'a> {
    fn of(message: &'a Message) -> Self {
        Self {
            time: message.time,
            service: message.service.as_str(),
            level: match message.level {
                Level::Error => Some("error"),
                Level::Warn => Some("warn"),
                Level::Info => Some("info"),
                Level::Debug => Some("debug"),
                Level::Unknown => None,
            },
            text: message.text.as_str(),
            fields: &message.fields,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Check that a written line reads back as the same message.
    #[test]
    fn a_line_reads_back_as_its_message() {
        for source in [
            r#"{"time":"2026-12-06T10:00:00.123456789Z","service":"checkout","level":"WARN","text":"order placed","fields":{"attributes":{"demo.order.id":"bb4b00d7"},"traceId":"0af7"}}"#,
            r#"{"time":"2026-12-06T10:00:01Z","service":"email","text":"  sent  "}"#,
        ] {
            let message: Message = serde_json::from_str(source).unwrap();
            let line = serde_json::to_string(&Line::of(&message)).unwrap();
            let read: Message = serde_json::from_str(&line).unwrap();
            assert_eq!(read, message, "{line}");
        }
    }

    // Check that a UUID v1 gets one replacement in the text, a field, a JSON
    // string in a field and the scenario's key; that another node gets
    // another; and that a UUID v4 and a trace ID stay as they are.
    #[test]
    fn the_fixture_and_the_key_share_one_table_of_nodes() {
        let order = "00000001-0000-1000-8000-0a0b0c0d0e0f";
        let later = "00000002-0000-1000-8000-0a0b0c0d0e0f";
        let user = "00000003-0000-1000-8000-f0e0d0c0b0a0";
        let tracking = "00000004-0000-4000-8000-000000000004";
        let trace = "0af7651916cd43dd8448eb211c80319c";
        let lines = [
            format!(
                r#"{{"time":"2026-12-05T22:10:50Z","service":"checkout","text":"order placed","fields":{{"attributes":{{"demo.order.id":"{order}"}},"traceId":"{trace}"}}}}"#
            ),
            format!(
                r#"{{"time":"2026-12-05T22:10:51Z","service":"accounting","text":"Order details","fields":{{"attributes":{{"@OrderResult":"{{ \"orderId\": \"{order}\", \"shippingTrackingId\": \"{tracking}\" }}"}}}}}}"#
            ),
            format!(
                r#"{{"time":"2026-12-05T22:10:52Z","service":"fraud-detection","text":"Consumed record with orderId: {order}"}}"#
            ),
            format!(
                r#"{{"time":"2026-12-05T22:10:53Z","service":"load-generator","text":"User {user} then order {later}"}}"#
            ),
        ];
        let messages = urdr_model::id::identify(
            lines
                .iter()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect(),
        );
        let window = (
            "2026-12-05T22:00:00Z".parse().unwrap(),
            "2026-12-05T22:30:00Z".parse().unwrap(),
        );
        let profile = urdr_config::catalog::name("astronomy-shop").unwrap();
        let written = Written::of(&messages, &profile, order, window).unwrap();
        let scenario = Scenario::from_toml(&written.scenario).unwrap();
        assert_eq!(scenario.profile, "astronomy-shop");
        assert_eq!(scenario.window, Some(window));
        assert_eq!(scenario.key, "00000001-0000-1000-8000-020000000001");
        let fixture = &written.fixture;
        assert_eq!(fixture.matches(&scenario.key).count(), 3, "{fixture}");
        assert!(fixture.contains("00000002-0000-1000-8000-020000000001"));
        assert!(fixture.contains("00000003-0000-1000-8000-020000000002"));
        assert!(!fixture.contains("0a0b0c0d0e0f") && !fixture.contains("f0e0d0c0b0a0"));
        assert!(fixture.contains(tracking) && fixture.contains(trace));
        assert_eq!(written.nodes, 2);
        for line in fixture.lines() {
            serde_json::from_str::<Message>(line).unwrap();
        }
    }
}
