//! The portable profile of `profiles/portable` on Graylog, Loki and
//! ClickHouse: the same events in three layouts, one profile in logical
//! names, the same report. The engines as deploy/engines/README.md says.

use std::path::Path;
use std::time::Duration;

use jiff::SignedDuration;
use serde_json::{Map, Value, json};
use urdr_source::http::{Compiled, HttpFetch};
use urdr_source::{Budget, Request, Source, Term};

use super::super::*;
use crate::golden;
use crate::secrets::Secrets;

const GRAYLOG_AUTH: (&str, &str) = ("admin", "test-only-graylog");
/// Where the stand writes and reads ClickHouse: the engines' server, or
/// another one the environment names whole.
fn clickhouse_target() -> urdr_seed::ClickhouseTarget {
    urdr_seed::ClickhouseTarget::from_env(|name| std::env::var(name).ok())
        .unwrap_or_else(|e| panic!("{e}"))
}

/// The secrets of the stand's sources, by the names a source reads them.
fn secret(name: &str) -> Option<String> {
    match name {
        "URDR_SOURCE_GRAYLOG_USER" => Some(GRAYLOG_AUTH.0.into()),
        "URDR_SOURCE_GRAYLOG_PASSWORD" => Some(GRAYLOG_AUTH.1.into()),
        "URDR_SOURCE_CLICKHOUSE_USER" => Some(clickhouse_target().user),
        "URDR_SOURCE_CLICKHOUSE_PASSWORD" => Some(clickhouse_target().password),
        _ => None,
    }
}

fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

fn read(name: &str) -> String {
    std::fs::read_to_string(root().join("profiles/portable").join(name)).unwrap()
}

/// Categories on the collectors' own paths of the operator's code.
const CONFIG: &str =
    "[categories]\n\"operator_code\" = \"opaque\"\n\"meta.operator\" = \"opaque\"\n";

/// The addresses of the stand's engines.
struct Urls<'a> {
    graylog: &'a str,
    loki: &'a str,
    clickhouse: &'a str,
}

/// Addresses no test reaches.
const NOWHERE: Urls<'static> = Urls {
    graylog: "http://192.168.0.1:1",
    loki: "http://192.168.0.1:2",
    clickhouse: "http://192.168.0.1:3",
};

/// Every source of the stand, `{url}` and `{run}` put in and ClickHouse's
/// `{table}`, with the portable profile.
fn catalog(urls: &Urls<'_>, run: &str, table: &str) -> Catalog {
    catalog_of(&read("profile.toml"), urls, run, table)
}

/// `catalog` with `profile` in place of the portable one.
fn catalog_of(profile: &str, urls: &Urls<'_>, run: &str, table: &str) -> Catalog {
    let fill = |text: String, url: &str| text.replace("{url}", url).replace("{run}", run);
    let sources = format!(
        "{}\n{}\n{}",
        fill(read("graylog.toml"), urls.graylog),
        fill(read("loki.toml"), urls.loki),
        fill(read("clickhouse.toml"), urls.clickhouse).replace("{table}", table)
    );
    Catalog::with_presets(
        CONFIG,
        &sources,
        &[("portable", profile)],
        &crate::presets(),
    )
    .unwrap()
}

#[test]
fn the_portable_profile_fits_every_layout_and_names_nothing_protected() {
    let catalog = catalog(&NOWHERE, "r", "otel_logs");
    assert_eq!(catalog.sources.len(), 3);
    let profile = &catalog.profiles["portable"];
    for (name, source) in &catalog.sources {
        let terms = crate::pipeline::Terms::new(&catalog.config, profile, name.as_str(), source);
        assert!(terms.is_ok(), "{name}: {:?}", terms.err());
    }
    // Only the collectors' names say whose value it is.
    let app = golden::app(catalog).unwrap();
    let detectors = &app.shared.detectors;
    for raw in ["payer_full_name", "fullName"] {
        assert!(detectors.is_person_key(raw), "{raw}");
    }
    for logical in ["order.id", "trace.id", "k8s.pod", "op.ref", "party.label"] {
        assert!(!detectors.is_person_key(logical), "{logical}");
        assert!(!urdr_sanitize::detect::is_secret_key(logical), "{logical}");
    }
}

#[test]
fn a_field_no_layout_searches_is_refused_on_every_one_before_any_request() {
    // k8s.pod is declared on every source, with no search: in the search,
    // and as the expansion's field.
    let portable = read("profile.toml");
    let search = r#"search = [{ field = "order.id", equals = "{key}" }]"#;
    let expand = r#"expand = { field = "trace.id","#;
    assert!(portable.contains(search) && portable.contains(expand));
    let cases = [
        portable.replace(
            search,
            r#"search = [{ field = "k8s.pod", equals = "{key}" }]"#,
        ),
        portable.replace(expand, r#"expand = { field = "k8s.pod","#),
    ];
    for profile in &cases {
        let catalog = catalog_of(profile, &NOWHERE, "r", "otel_logs");
        let profile = &catalog.profiles["portable"];
        for (name, source) in &catalog.sources {
            let terms =
                crate::pipeline::Terms::new(&catalog.config, profile, name.as_str(), source);
            let Err(problems) = terms else {
                panic!("{name}: a field with no search was let through");
            };
            assert!(
                problems.iter().any(|p| p.contains("k8s.pod")),
                "{name}: {problems:?}"
            );
        }
    }
}

fn engine_url(engine: &str) -> String {
    let name = format!("URDR_ENGINE_{engine}_URL");
    std::env::var(&name)
        .ok()
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| {
            panic!("{name} is not set; start the engines as deploy/engines/README.md says")
        })
}

/// The events moved to a minute ago, each with its attributes.
fn events() -> Vec<(urdr_seed::Line, Map<String, Value>)> {
    let text = read("events.jsonl");
    let lines = urdr_seed::read_jsonl(&text).unwrap();
    let lines = urdr_seed::shifted(&lines, Timestamp::now() - SignedDuration::from_secs(60));
    let attrs = text.lines().filter(|l| !l.trim().is_empty()).map(|l| {
        let value: Value = serde_json::from_str(l).unwrap();
        value["attrs"].as_object().unwrap().clone()
    });
    lines.into_iter().zip(attrs).collect()
}

/// The event as a row of `otel_logs`: the trace in its column, the pod a
/// resource attribute, the rest log attributes with the run.
fn otel(line: &urdr_seed::Line, attrs: &Map<String, Value>, run: &str) -> Value {
    let mut log = Map::new();
    log.insert("run".into(), json!(run));
    for (attr, key) in [
        ("order", "order.id"),
        ("operator", "operator_code"),
        ("payer", "payer_full_name"),
    ] {
        if let Some(value) = attrs.get(attr) {
            log.insert(key.into(), value.clone());
        }
    }
    let mut resource = Map::new();
    if let Some(pod) = attrs.get("pod") {
        resource.insert("k8s.pod.name".into(), pod.clone());
    }
    json!({
        "Timestamp": urdr_seed::otel_time(line.time),
        "ServiceName": line.service,
        "SeverityText": line.level,
        "Body": line.text,
        "TraceId": attrs.get("trace").cloned().unwrap_or(json!("")),
        "LogAttributes": log,
        "ResourceAttributes": resource,
    })
}

/// The attributes as flat GELF fields, under the collector's names.
fn gelf(attrs: &Map<String, Value>, run: &str) -> Map<String, Value> {
    let mut fields = Map::new();
    fields.insert("run".into(), json!(run));
    for (attr, field) in [
        ("order", "order_id"),
        ("trace", "trace_id"),
        ("pod", "kubernetes_pod_name"),
        ("operator", "operator_code"),
        ("payer", "payer_full_name"),
    ] {
        if let Some(value) = attrs.get(attr) {
            fields.insert(field.into(), value.clone());
        }
    }
    fields
}

/// The event as a JSON line in the style of Fluent Bit.
fn json_line(text: &str, attrs: &Map<String, Value>) -> String {
    let mut line = Map::new();
    line.insert("log".into(), json!(text));
    let mut put = |attr: &str, at: &[&str]| {
        let Some(value) = attrs.get(attr) else {
            return;
        };
        let mut node = &mut line;
        for key in &at[..at.len() - 1] {
            node = node
                .entry(*key)
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .unwrap();
        }
        node.insert(at[at.len() - 1].into(), value.clone());
    };
    put("order", &["order", "id"]);
    put("trace", &["trace"]);
    put("pod", &["kubernetes", "pod_name"]);
    put("operator", &["meta", "operator"]);
    put("payer", &["payer", "fullName"]);
    // The key the profile looks for with a JSON escape wherever the raw
    // line holds it, the text too: a parser reads 1042, a line filter
    // would find it nowhere.
    Value::Object(line).to_string().replace("1042", ESCAPED_KEY)
}

/// 1042 with the 4 written as a JSON escape of code point U+0034.
const ESCAPED_KEY: &str = concat!("10", '\\', "u00342");

#[test]
fn the_line_of_the_order_1042_escapes_it_and_parses_back() {
    let attrs: Map<String, Value> = serde_json::from_str(r#"{"order": "1042"}"#).unwrap();
    let line = json_line("Order 1042 placed", &attrs);
    assert!(
        line.contains(&format!(r#""id":"{ESCAPED_KEY}""#)) && !line.contains("1042"),
        "{line}"
    );
    let parsed: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(parsed["order"]["id"], "1042");
    assert_eq!(parsed["log"], "Order 1042 placed");
}

/// The source `name` of the stand as a bare fetch, for reading what was
/// put in without the profile's search.
fn bare(catalog: &Catalog, name: &str) -> HttpFetch {
    let SourceConfig::Http(config) = &catalog.sources[name] else {
        panic!("{name} is an http source");
    };
    let jq = Arc::new(Compiled::new(config).unwrap());
    HttpFetch::new(name, config, jq, secret).unwrap()
}

/// The times of what `source` returns for `terms` in `window`, in order:
/// the backend's own selection, before any check of the core.
async fn selected(
    source: &HttpFetch,
    window: (Timestamp, Timestamp),
    terms: Vec<Term>,
) -> Vec<Timestamp> {
    let request = Request {
        terms,
        key: String::new(),
        from: window.0,
        to: window.1,
        max_messages: 1000,
        budget: Budget::unlimited(),
    };
    let fetched = source
        .fetch(&request)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let mut times: Vec<Timestamp> = fetched.messages.iter().map(|m| m.time).collect();
    times.sort();
    times
}

/// Every message of this run once the engine shows all `count`, or a
/// failure after a minute: indexing, not the profile, is waited for.
async fn ready(source: &HttpFetch, window: (Timestamp, Timestamp), count: usize) -> Vec<Message> {
    let request = Request {
        terms: Vec::new(),
        key: String::new(),
        from: window.0,
        to: window.1,
        max_messages: 1000,
        budget: Budget::unlimited(),
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        let fetched = source
            .fetch(&request)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        if fetched.messages.len() >= count {
            assert_eq!(fetched.messages.len(), count);
            return fetched.messages;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{} of {count} messages after a minute",
            fetched.messages.len()
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// The timeline page of `source` and the cards of its messages.
async fn timeline(
    app: &App,
    source: &str,
    window: (Timestamp, Timestamp),
) -> (String, Vec<String>) {
    let request = TimelineRequest {
        profile: "portable",
        key: "1042",
        source,
        from: Some(window.0),
        to: Some(window.1),
        now: window.1,
        filter: None,
    };
    let handle = app
        .open(&request)
        .await
        .unwrap_or_else(|e| panic!("{source}: {}", e.text().as_str()));
    let page = app.timeline_page(&handle, 0).unwrap().to_string();
    let count = lock(&app.cache)
        .get(cache::parse(&handle).unwrap())
        .unwrap()
        .messages
        .len();
    let cards = (1..=count)
        .map(|m| app.message(&handle, &format!("m{m}")).unwrap().to_string())
        .collect();
    (page, cards)
}

/// The part of `page` from `## title` to the next section.
fn section<'p>(page: &'p str, title: &str) -> &'p str {
    let start = page
        .find(&format!("## {title}\n"))
        .unwrap_or_else(|| panic!("{title} in {page}"));
    let rest = &page[start..];
    match rest[3..].find("\n## ") {
        Some(end) => &rest[..end + 4],
        None => rest,
    }
}

/// The `fields:` line of a card.
fn fields(card: &str) -> &str {
    card.lines()
        .find(|l| l.starts_with("fields: "))
        .unwrap_or_else(|| panic!("fields in {card}"))
}

/// The token that follows `label` in `text`.
fn token_after<'t>(text: &'t str, label: &str) -> &'t str {
    let start = text
        .find(label)
        .unwrap_or_else(|| panic!("{label} in {text}"))
        + label.len();
    let rest = &text[start..];
    assert!(
        rest.starts_with('<'),
        "{label} is not followed by a token: {rest}"
    );
    &rest[..=rest.find('>').unwrap()]
}

/// The cells of row `row` in the Rows section, without the row id.
fn row_cells<'t>(page: &'t str, row: &str) -> Vec<&'t str> {
    section(page, "Rows")
        .lines()
        .find(|l| l.split_whitespace().next() == Some(row))
        .unwrap_or_else(|| panic!("row {row} in {page}"))
        .split_whitespace()
        .skip(1)
        .collect()
}

#[test]
#[ignore = "needs the engines: deploy/engines/README.md"]
fn the_portable_profile_gives_one_report_on_every_engine() {
    let graylog_url = engine_url("GRAYLOG");
    let gelf_url = engine_url("GRAYLOG_GELF");
    let loki_url = engine_url("LOKI");
    let clickhouse_url = engine_url("CLICKHOUSE");
    let run = format!("{:x}", Timestamp::now().as_nanosecond());
    let events = events();
    let first = events.iter().map(|(l, _)| l.time).min().unwrap();
    let last = events.iter().map(|(l, _)| l.time).max().unwrap();
    let window = (
        first - SignedDuration::from_secs(1),
        last + SignedDuration::from_secs(1),
    );
    let urls = Urls {
        graylog: &graylog_url,
        loki: &loki_url,
        clickhouse: &clickhouse_url,
    };
    // Checked whole before any request.
    let target = clickhouse_target();
    let catalog = catalog(&urls, &run, &target.table("otel_logs"));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        // The same events, each layout as its collector writes it.
        let client = urdr_seed::client();
        urdr_seed::graylog_input(&client, &graylog_url, GRAYLOG_AUTH)
            .await
            .unwrap();
        let flat: Vec<_> = events
            .iter()
            .map(|(line, attrs)| (line.clone(), gelf(attrs, &run)))
            .collect();
        urdr_seed::graylog_send(&client, &gelf_url, &flat)
            .await
            .unwrap();
        let lines: Vec<urdr_seed::Line> = events
            .iter()
            .map(|(line, attrs)| urdr_seed::Line {
                text: json_line(&line.text, attrs),
                ..line.clone()
            })
            .collect();
        // e1 and e2 the order 1042, e1 with the trace; e3 the order 7; e4
        // and e5 the charges of the trace.
        let attr = |i: usize, name: &str| events[i].1.get(name).and_then(Value::as_str);
        assert_eq!(
            (0..5).map(|i| attr(i, "order")).collect::<Vec<_>>(),
            [Some("1042"), Some("1042"), Some("7"), None, None]
        );
        assert_eq!(
            (0..5).map(|i| attr(i, "trace")).collect::<Vec<_>>(),
            [Some("tf3a9c1"), None, None, Some("tf3a9c1"), Some("tf3a9c1")]
        );
        // Streams with the labels the JSON search keeps for itself: taken
        // by other values (e1, the extracted one renamed), equal to the
        // key (e3), none (e2, e4, e5).
        let rival = [("urdr_search_0", "x"), ("urdr_search_0_extracted", "y")];
        let equal = [("urdr_search_0", "1042"), ("urdr_search_0_extracted", "1042")];
        for (labels, at) in [
            (&rival[..], &[0][..]),
            (&equal[..], &[2][..]),
            (&[][..], &[1, 3, 4][..]),
        ] {
            let mut all = vec![("job", "urdr-stand"), ("run", run.as_str())];
            all.extend_from_slice(labels);
            let some: Vec<urdr_seed::Line> = at.iter().map(|&i| lines[i].clone()).collect();
            urdr_seed::loki_push(&client, &loki_url, &all, &some)
                .await
                .unwrap();
        }
        let rows: Vec<Value> = events
            .iter()
            .map(|(line, attrs)| otel(line, attrs, &run))
            .collect();
        let create = target.otel_logs("otel_logs");
        target
            .insert(&client, &clickhouse_url, &create, "otel_logs", &rows)
            .await
            .unwrap();

        // All of the run is there, read by the run alone.
        let on_graylog = ready(&bare(&catalog, "graylog"), window, events.len()).await;
        let clickhouse_fetch = bare(&catalog, "clickhouse");
        let on_clickhouse = ready(&clickhouse_fetch, window, events.len()).await;
        // The map took both attribute maps and a trace that is there.
        for (message, (_, attrs)) in on_clickhouse.iter().zip(&events) {
            assert_eq!(message.fields.get("order.id"), attrs.get("order"));
            assert_eq!(message.fields.get("trace_id"), attrs.get("trace"));
            assert_eq!(message.fields.get("k8s.pod.name"), attrs.get("pod"));
        }
        let loki_fetch = bare(&catalog, "loki");
        let mut on_loki = ready(&loki_fetch, window, events.len()).await;
        // Loki answers stream by stream; every event has a time of its own.
        on_loki.sort_by_key(|m| m.time);
        assert_eq!(on_graylog[0].fields["order_id"], "1042");
        // Loki's map took the line apart: the text is the event's, the
        // values are fields, the escaped order read as 1042.
        for (message, (line, attrs)) in on_loki.iter().zip(&events) {
            assert_eq!(message.text, line.text);
            if let Some(order) = attrs.get("order") {
                assert_eq!(message.fields["order"]["id"], *order);
            }
        }
        // The trace stands in the line as a text search finds it; 1042 is
        // nowhere in the raw line of either order 1042, the text included,
        // so only a JSON parser finds them.
        for (i, line) in lines.iter().enumerate() {
            if let Some(trace) = attr(i, "trace") {
                assert!(line.text.contains(&format!("\"{trace}\"")), "{}", line.text);
            }
            if attr(i, "order") == Some("1042") {
                assert!(
                    line.text.contains(&format!(r#""id":"{ESCAPED_KEY}""#))
                        && !line.text.contains("1042"),
                    "{}",
                    line.text
                );
            }
        }

        // What Loki itself selects, before the core checks anything: the
        // JSON search finds both orders 1042 and leaves out the order 7,
        // whose labels equal the key; the text search of the trace brings
        // e1 again.
        let at = |indices: &[usize]| -> Vec<Timestamp> {
            indices.iter().map(|&i| events[i].0.time).collect()
        };
        let by_json = Term::Json {
            path: "order.id".into(),
            value: "1042".into(),
        };
        assert_eq!(selected(&loki_fetch, window, vec![by_json]).await, at(&[0, 1]));
        let by_text = Term::Contains("tf3a9c1".into());
        assert_eq!(
            selected(&loki_fetch, window, vec![by_text]).await,
            at(&[0, 3, 4])
        );
        // What ClickHouse selects: the order by an entry of LogAttributes,
        // the trace by its column, e1 by both.
        let by_entry = Term::Map {
            column: "LogAttributes".into(),
            entry: "order.id".into(),
            value: "1042".into(),
        };
        assert_eq!(
            selected(&clickhouse_fetch, window, vec![by_entry]).await,
            at(&[0, 1])
        );
        let by_column = Term::Field {
            path: "TraceId".into(),
            value: "tf3a9c1".into(),
        };
        assert_eq!(
            selected(&clickhouse_fetch, window, vec![by_column]).await,
            at(&[0, 3, 4])
        );

        let app = golden::app(catalog.clone())
            .unwrap()
            .with_secrets(Arc::new(Secrets::environment(Box::new(secret))));
        let (graylog, graylog_cards) = timeline(&app, "graylog", window).await;
        let (loki, loki_cards) = timeline(&app, "loki", window).await;
        let (clickhouse, clickhouse_cards) = timeline(&app, "clickhouse", window).await;

        for (page, cards) in [
            (&graylog, &graylog_cards),
            (&loki, &loki_cards),
            (&clickhouse, &clickhouse_cards),
        ] {
            // Two orders placed, two charges by the trace of the first. On
            // Loki and ClickHouse e1 comes by the search and again by the
            // expansion, on Loki with different labels: the stages of each
            // query differ, the record is one.
            assert!(page.contains("| 4 messages"), "{page}");
            assert_eq!(cards.len(), 4, "{page}");
            assert!(
                page.contains("notice: expanded by trace.id: 1 values, 2 messages"),
                "{page}"
            );
            assert_eq!(section(page, "Rows").matches("passed charged").count(), 2, "{page}");
            // The payer's name first: only the collector's key protects it.
            let holder = token_after(&cards[0], "party.label: ");
            assert!(holder.starts_with("<person:"), "{}", cards[0]);
            let code = token_after(&cards[0], "op.ref: ");
            assert!(code.starts_with("<opaque:"), "{}", cards[0]);
            assert_eq!(row_cells(page, "r1"), [code, holder], "{page}");
            // The second order has no payer: the column says so.
            let second = token_after(&cards[1], "op.ref: ");
            assert_eq!(row_cells(page, "r2"), [second, "nobody"], "{page}");
            // Each in the Services line of its own field.
            let services = |label: &str| -> String {
                section(page, "Services")
                    .lines()
                    .filter(|l| l.starts_with(label))
                    .collect()
            };
            assert!(services("shop op.ref: ").contains(code), "{page}");
            assert!(services("shop party.label: ").contains(holder), "{page}");
            for raw in ["Charlie", "Delta", "op-alpha-7", "op-bravo-2"] {
                assert!(!page.contains(raw), "{raw}: {page}");
                assert!(!cards.iter().any(|c| c.contains(raw)), "{raw}: {cards:?}");
            }
        }

        // One report on all three: what was found, bound and protected.
        for title in ["Trace", "Rows", "Services"] {
            assert_eq!(section(&graylog, title), section(&loki, title), "{title}");
            assert_eq!(
                section(&graylog, title),
                section(&clickhouse, title),
                "{title}"
            );
        }
        let card_fields = |cards: &[String]| -> Vec<String> {
            cards.iter().map(|c| fields(c).to_string()).collect()
        };
        assert_eq!(card_fields(&graylog_cards), card_fields(&loki_cards));
        assert_eq!(card_fields(&graylog_cards), card_fields(&clickhouse_cards));

        // What differs, and why: Loki searches the trace as text, the order
        // in the JSON line, so nothing it returns is left to drop.
        let declared = |field: &str| {
            format!(
                "notice: source loki searched field {field} as text, as configured; the core checked the field exactly"
            )
        };
        assert_eq!(loki.matches(&declared("trace.id")).count(), 1, "{loki}");
        assert!(!loki.contains("field order.id as text"), "{loki}");
        for field in ["order.id", "trace.id"] {
            for page in [&graylog, &clickhouse] {
                assert!(!page.contains(&format!("field {field} as text")), "{page}");
            }
        }
        for page in [&graylog, &loki, &clickhouse] {
            assert!(!page.contains("did not match the search exactly"), "{page}");
            assert!(!page.contains("has no field search"), "{page}");
        }
    });
}
