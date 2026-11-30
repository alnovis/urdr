//! Every preset against its real engine (docs/sources.md, "Testing
//! presets"): known messages in through the engine's own API, the same
//! normalized messages out through the preset. The engines run from
//! deploy/engines; their addresses come from `URDR_ENGINE_<ENGINE>_URL`.
//!
//! cargo test -p urdr-source --test engines -- --ignored <engine>

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use urdr_config::http::HttpSource;
use urdr_config::source::{Source as Config, sources_with_presets};
use urdr_model::message::{Level, Message};
use urdr_source::http::{Compiled, HttpFetch};
use urdr_source::{Budget, Fetched, Notice, Request, Source, Term, presets};

/// The engine's address; without it the test fails and says where to look.
fn engine_url(engine: &str) -> String {
    let name = format!("URDR_ENGINE_{engine}_URL");
    std::env::var(&name)
        .ok()
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| {
            panic!("{name} is not set; start the engines as deploy/engines/README.md says")
        })
}

/// A suffix unique to this run: the engines outlive a run.
fn run_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{nanos:x}{:x}", std::process::id())
}

fn loopback(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let host = rest.split(['/', ':']).next().unwrap_or_default();
    host == "localhost" || host.starts_with("127.") || rest.starts_with("[::1]")
}

fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

/// A source of `preset` at `url` with extra lines.
fn source(preset: &str, url: &str, extra: &str) -> HttpSource {
    let text = format!(
        "[source.engine]\npreset = \"{preset}\"\nurl = \"{url}\"\ntransport = \"private-network\"\n{extra}"
    );
    match sources_with_presets(&text, &presets::all()) {
        Ok(mut sources) => match sources.remove("engine") {
            Some(Config::Http(http)) => *http,
            _ => panic!("an http source"),
        },
        Err(e) => panic!("{e}"),
    }
}

fn fetch(config: &HttpSource) -> HttpFetch {
    with_secrets(config, &[])
}

/// A fetch whose secrets (`URDR_SOURCE_ENGINE_<NAME>`) are `secrets`.
fn with_secrets(config: &HttpSource, secrets: &[(&str, &str)]) -> HttpFetch {
    let jq = Arc::new(Compiled::new(config).unwrap());
    let secrets: Vec<(String, String)> = secrets
        .iter()
        .map(|(name, value)| (format!("URDR_SOURCE_ENGINE_{name}"), value.to_string()))
        .collect();
    HttpFetch::new("engine", config, jq, |name| {
        secrets
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    })
    .unwrap()
}

/// The last hour and the next minute.
fn request(terms: Vec<Term>, key: &str) -> Request {
    let now = Timestamp::now();
    Request {
        terms,
        key: key.into(),
        from: now.checked_sub(SignedDuration::from_hours(1)).unwrap(),
        to: now.checked_add(SignedDuration::from_mins(1)).unwrap(),
        max_messages: 10_000,
        budget: Budget::unlimited(),
    }
}

/// The fetch once it holds `expected` messages, or after 30 seconds:
/// engines index what they took in a little later.
async fn settled(source: &HttpFetch, request: &Request, expected: usize) -> Fetched {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let fetched = source
            .fetch(request)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        if fetched.messages.len() >= expected || Instant::now() > deadline {
            return fetched;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// A message to put in: service, level and text.
struct Line {
    service: &'static str,
    level: &'static str,
    text: String,
}

fn line(service: &'static str, level: &'static str, text: String) -> Line {
    Line {
        service,
        level,
        text,
    }
}

/// Time, service, level and text of each message, in time order (the
/// tests give every message its own time).
fn summary(messages: &[Message]) -> Vec<(Timestamp, String, Level, String)> {
    let mut out: Vec<_> = messages
        .iter()
        .map(|m| {
            (
                m.time,
                m.service.as_str().to_string(),
                m.level,
                m.text.as_str().to_string(),
            )
        })
        .collect();
    out.sort_by_key(|m| m.0);
    out
}

/// What `summary` gives for the lines at `picked`.
fn expected(
    lines: &[Line],
    times: &[Timestamp],
    picked: &[usize],
) -> Vec<(Timestamp, String, Level, String)> {
    let mut out: Vec<_> = picked
        .iter()
        .map(|&i| {
            (
                times[i],
                lines[i].service.to_string(),
                Level::from_source(lines[i].level),
                lines[i].text.clone(),
            )
        })
        .collect();
    out.sort_by_key(|m| m.0);
    out
}

/// One time per message, a millisecond apart, ending a minute ago, in
/// whole milliseconds: the precision every engine keeps.
fn times(count: usize) -> Vec<Timestamp> {
    let end = Timestamp::now().as_millisecond() - 60_000;
    (0..count)
        .map(|i| Timestamp::from_millisecond(end - (count - i) as i64).unwrap())
        .collect()
}

fn http() -> reqwest::Client {
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::new()
}

/// The answer's JSON (null when it is not JSON); fails on any status but
/// success, with the engine's words.
async fn sent(request: reqwest::RequestBuilder, what: &str) -> Value {
    let response = request.send().await.unwrap();
    let status = response.status();
    let body = response.text().await.unwrap();
    assert!(status.is_success(), "{what}: {status}: {body}");
    serde_json::from_str(&body).unwrap_or(Value::Null)
}

/// `lines` pushed to Loki in streams labelled `job`, `run`, `service_name`
/// and `level`; their times.
async fn loki_push(url: &str, run: &str, lines: &[Line]) -> Vec<Timestamp> {
    let times = times(lines.len());
    let streams: Vec<Value> = lines
        .iter()
        .zip(&times)
        .map(|(line, time)| {
            json!({
                "stream": {"job": "urdr-test", "run": run, "service_name": line.service, "level": line.level},
                "values": [[time.as_nanosecond().to_string(), line.text]],
            })
        })
        .collect();
    let push = http()
        .post(format!("{url}/loki/api/v1/push"))
        .header("Content-Type", "application/json")
        .body(json!({ "streams": streams }).to_string());
    sent(push, "push").await;
    times
}

fn loki_source(url: &str, run: &str) -> HttpSource {
    source(
        "loki",
        url,
        &format!("selector = '{{job=\"urdr-test\", run=\"{run}\"}}'"),
    )
}

#[test]
#[ignore = "needs the engines: deploy/engines/README.md"]
fn loki_finds_keys_through_three_layers_of_escaping() {
    let url = engine_url("LOKI");
    let run = run_id();
    let quoted = format!(r#"a"b\c 1042-{run}"#);
    let regex = format!("k.1|(2)-{run}");
    let lines = [
        line("checkout", "info", format!("order {quoted} placed")),
        line("payment", "error", format!("charge {quoted}_7 failed")),
        line(
            "checkout",
            "info",
            format!(r#"order a"b\c 1043-{run} placed"#),
        ),
        line("checkout", "info", format!("order kx1|(2)-{run} placed")),
        line("checkout", "info", format!("order 2-{run} placed")),
        line("email", "warn", format!("sent {regex}")),
    ];
    block_on(async {
        let times = loki_push(&url, &run, &lines).await;
        let source = fetch(&loki_source(&url, &run));

        let by_quoted = request(
            vec![
                Term::Contains(quoted.clone()),
                Term::Prefix(format!("{quoted}_")),
            ],
            &quoted,
        );
        let fetched = settled(&source, &by_quoted, 2).await;
        assert_eq!(
            summary(&fetched.messages),
            expected(&lines, &times, &[0, 1])
        );
        assert_eq!(fetched.messages[0].fields["run"], run.as_str());

        let by_regex = request(vec![Term::Contains(regex.clone())], &regex);
        let fetched = settled(&source, &by_regex, 1).await;
        assert_eq!(summary(&fetched.messages), expected(&lines, &times, &[5]));
    });
}

#[test]
#[ignore = "needs the engines: deploy/engines/README.md"]
fn loki_takes_an_expansion_batch_of_50_values_in_the_url() {
    let url = engine_url("LOKI");
    let run = run_id();
    let value = |i: usize| format!("{run}-{i:02}-0f8fad5b-d9cb-469f-a165-70867728950e");
    let span = |i: usize| {
        line(
            "checkout",
            "info",
            format!("span trace_id={} done", value(i)),
        )
    };
    let lines: Vec<Line> = (0..=50).map(span).collect();
    block_on(async {
        loki_push(&url, &run, &lines).await;
        let source = fetch(&loki_source(&url, &run));
        let terms = (0..50)
            .map(|i| Term::Field {
                path: "trace_id".into(),
                value: value(i),
            })
            .collect();
        let batch = request(terms, &run);
        let fetched = settled(&source, &batch, 50).await;
        let mut texts: Vec<_> = fetched
            .messages
            .iter()
            .map(|m| m.text.as_str().to_string())
            .collect();
        texts.sort();
        let mut wanted: Vec<_> = lines[..50].iter().map(|l| l.text.clone()).collect();
        wanted.sort();
        assert_eq!(texts, wanted);
        assert!(
            fetched
                .notices
                .iter()
                .any(|n| matches!(n, Notice::FieldAsText { field, .. } if field == "trace_id"))
        );
    });
}

#[test]
#[ignore = "needs the engines: deploy/engines/README.md"]
fn loki_plain_http_off_localhost_needs_a_private_network() {
    let url = engine_url("LOKI");
    if loopback(&url) {
        eprintln!("skipped: {url} is loopback, where plain http needs no private network");
        return;
    }
    let text = format!("[source.engine]\npreset = \"loki\"\nurl = \"{url}\"\n");
    let error = sources_with_presets(&text, &presets::all())
        .expect_err("a refusal")
        .to_string();
    assert!(
        error.contains(
            "plain http is allowed only to localhost, or with transport = \"private-network\""
        ),
        "{error}"
    );
}

/// `lines` indexed into `index` through `_bulk`, searchable on return, with
/// `service.name`, `log.level`, `message` and `run`; `extra` adds a field
/// to the line at a position. Their times.
async fn opensearch_index(
    url: &str,
    index: &str,
    run: &str,
    lines: &[Line],
    extra: &[(usize, &str, &str)],
) -> Vec<Timestamp> {
    let times = times(lines.len());
    let mut body = String::new();
    for (i, (line, time)) in lines.iter().zip(&times).enumerate() {
        let mut document = json!({
            "@timestamp": time.to_string(),
            "service": {"name": line.service},
            "log": {"level": line.level},
            "message": line.text,
            "run": run,
        });
        for (_, field, value) in extra.iter().filter(|(at, ..)| *at == i) {
            document[*field] = json!(value);
        }
        body.push_str("{\"index\":{}}\n");
        body.push_str(&document.to_string());
        body.push('\n');
    }
    let bulk = http()
        .post(format!("{url}/{index}/_bulk?refresh=wait_for"))
        .header("Content-Type", "application/x-ndjson")
        .body(body);
    let answer = sent(bulk, "bulk").await;
    assert_eq!(answer["errors"], false, "bulk: {answer}");
    times
}

#[test]
#[ignore = "needs the engines: deploy/engines/README.md"]
fn opensearch_finds_phrases_prefixes_and_fields_across_pages() {
    let url = engine_url("OPENSEARCH");
    let run = run_id();
    let number = format!("1042{}", Timestamp::now().subsec_nanosecond());
    let quoted = format!(r#"a"b\c 1042-{run}"#);
    let trace = format!("{run}-0f8fad5b");
    let lines = [
        line("checkout", "info", format!("order {quoted} placed")),
        line("payment", "error", format!("charge {number}_7_3 failed")),
        line(
            "checkout",
            "info",
            format!(r#"order a"b\c 1043-{run} placed"#),
        ),
        line("checkout", "info", format!("order {number}7 placed")),
        line("email", "warn", format!("sent {number} once")),
        line("checkout", "info", "span done".to_string()),
        line("checkout", "info", format!("span {trace} mentioned")),
    ];
    let index = format!("urdr-test-{run}");
    block_on(async {
        let times = opensearch_index(&url, &index, &run, &lines, &[(5, "trace_id", &trace)]).await;
        let source = fetch(&source(
            "opensearch",
            &url,
            &format!("index = \"{index}\"\npage_size = 1"),
        ));

        let by_key = request(
            vec![
                Term::Contains(quoted.clone()),
                Term::Prefix(format!("{number}_")),
            ],
            &number,
        );
        let fetched = settled(&source, &by_key, 2).await;
        assert_eq!(
            summary(&fetched.messages),
            expected(&lines, &times, &[0, 1])
        );
        assert_eq!(fetched.messages[0].fields["run"], run.as_str());

        let by_field = request(
            vec![Term::Field {
                path: "trace_id".into(),
                value: trace.clone(),
            }],
            &trace,
        );
        let fetched = settled(&source, &by_field, 1).await;
        assert_eq!(summary(&fetched.messages), expected(&lines, &times, &[5]));
        assert!(
            !fetched
                .notices
                .iter()
                .any(|n| matches!(n, Notice::FieldAsText { .. })),
            "lucene searches fields itself"
        );
    });
}

const CLICKHOUSE_USER: &str = "urdr";
const CLICKHOUSE_PASSWORD: &str = "test-only-clickhouse";

/// The OpenTelemetry exporter's `otel_logs` columns, without its indexes
/// and TTL.
const OTEL_LOGS: &str = "CREATE TABLE IF NOT EXISTS otel_logs (
    Timestamp DateTime64(9),
    TimestampTime DateTime DEFAULT toDateTime(Timestamp),
    TraceId String,
    SpanId String,
    TraceFlags UInt8,
    SeverityText LowCardinality(String),
    SeverityNumber UInt8,
    ServiceName LowCardinality(String),
    Body String,
    ResourceSchemaUrl LowCardinality(String),
    ResourceAttributes Map(LowCardinality(String), String),
    ScopeSchemaUrl LowCardinality(String),
    ScopeName String,
    ScopeVersion LowCardinality(String),
    ScopeAttributes Map(LowCardinality(String), String),
    LogAttributes Map(LowCardinality(String), String)
) ENGINE = MergeTree
PARTITION BY toDate(TimestampTime)
ORDER BY (ServiceName, TimestampTime, Timestamp)";

/// `query` with `data` for it, or alone in the body: ClickHouse refuses a
/// POST without a body length, which an empty body does not get.
async fn clickhouse(url: &str, query: &str, data: Option<String>, what: &str) {
    let request = http()
        .post(format!("{url}/"))
        .basic_auth(CLICKHOUSE_USER, Some(CLICKHOUSE_PASSWORD));
    let request = match data {
        Some(data) => request.query(&[("query", query)]).body(data),
        None => request.body(query.to_string()),
    };
    sent(request, what).await;
}

/// `lines` inserted into `otel_logs` (created when missing) with `run` in
/// `LogAttributes`; their times.
async fn clickhouse_insert(url: &str, run: &str, lines: &[Line]) -> Vec<Timestamp> {
    clickhouse(url, OTEL_LOGS, None, "create").await;
    let times = times(lines.len());
    let rows: String = lines
        .iter()
        .zip(&times)
        .map(|(line, time)| {
            json!({
                "Timestamp": time.strftime("%Y-%m-%d %H:%M:%S%.3f").to_string(),
                "ServiceName": line.service,
                "SeverityText": line.level,
                "Body": line.text,
                "LogAttributes": {"run": run},
            })
            .to_string()
                + "\n"
        })
        .collect();
    clickhouse(
        url,
        "INSERT INTO otel_logs (Timestamp, ServiceName, SeverityText, Body, LogAttributes) FORMAT JSONEachRow",
        Some(rows),
        "insert",
    )
    .await;
    times
}

#[test]
#[ignore = "needs the engines: deploy/engines/README.md"]
fn clickhouse_takes_the_key_as_a_parameter_across_pages() {
    let url = engine_url("CLICKHOUSE");
    let run = run_id();
    let key = format!(r#"a"b\c 1042'%_-{run}"#);
    let lines = [
        line("checkout", "INFO", format!("order {key} placed")),
        line("payment", "ERROR", format!("charge {key}_7 failed")),
        line(
            "checkout",
            "INFO",
            format!(r#"order a"b\c 1043'%_-{run} placed"#),
        ),
        line(
            "checkout",
            "INFO",
            format!(r#"order a"b\\c 1042'%_-{run} placed"#),
        ),
        line(
            "checkout",
            "INFO",
            format!(r#"order a"b\c 1042'xy-{run} placed"#),
        ),
    ];
    block_on(async {
        let times = clickhouse_insert(&url, &run, &lines).await;
        let config = source("clickhouse", &url, "page_size = 1");
        let source = with_secrets(
            &config,
            &[("USER", CLICKHOUSE_USER), ("PASSWORD", CLICKHOUSE_PASSWORD)],
        );
        let by_key = request(
            vec![Term::Contains(key.clone()), Term::Prefix(format!("{key}_"))],
            &key,
        );
        let fetched = settled(&source, &by_key, 2).await;
        assert_eq!(
            summary(&fetched.messages),
            expected(&lines, &times, &[0, 1])
        );
        assert_eq!(fetched.messages[0].fields["run"], run.as_str());
    });
}

const GRAFANA_ADMIN: &str = "admin";
const GRAFANA_PASSWORD: &str = "test-only-grafana";

fn grafana(request: reqwest::RequestBuilder, body: Option<Value>) -> reqwest::RequestBuilder {
    let request = request.basic_auth(GRAFANA_ADMIN, Some(GRAFANA_PASSWORD));
    match body {
        Some(body) => request
            .header("Content-Type", "application/json")
            .body(body.to_string()),
        None => request,
    }
}

/// A Viewer service account named after the run, with one token: its id
/// and the token.
async fn grafana_token(url: &str, run: &str) -> (u64, String) {
    let account = json!({"name": format!("urdr-test-{run}"), "role": "Viewer"});
    let made = grafana(
        http().post(format!("{url}/api/serviceaccounts")),
        Some(account),
    );
    let id = sent(made, "service account").await["id"]
        .as_u64()
        .expect("an account id");
    let token = grafana(
        http().post(format!("{url}/api/serviceaccounts/{id}/tokens")),
        Some(json!({"name": format!("urdr-test-{run}")})),
    );
    let key = sent(token, "token").await["key"]
        .as_str()
        .expect("a token")
        .to_string();
    (id, key)
}

#[test]
#[ignore = "needs the engines: deploy/engines/README.md"]
fn grafana_loki_reads_data_frames_with_string_times() {
    let loki = engine_url("LOKI");
    let url = engine_url("GRAFANA");
    let run = run_id();
    let quoted = format!(r#"a"b\c 1042-{run}"#);
    let lines = [
        line("checkout", "info", format!("order {quoted} placed")),
        line("payment", "error", format!("charge {quoted}_7 failed")),
        line(
            "checkout",
            "info",
            format!(r#"order a"b\c 1043-{run} placed"#),
        ),
        line("email", "warn", format!("sent {quoted} twice")),
    ];
    block_on(async {
        let times = loki_push(&loki, &run, &lines).await;
        let (account, token) = grafana_token(&url, &run).await;
        let config = source(
            "grafana-loki",
            &url,
            &format!(
                "datasource = \"urdr-loki\"\nselector = '{{job=\"urdr-test\", run=\"{run}\"}}'\npage_size = 2"
            ),
        );
        let source = with_secrets(&config, &[("TOKEN", &token)]);
        let by_quoted = request(
            vec![
                Term::Contains(quoted.clone()),
                Term::Prefix(format!("{quoted}_")),
            ],
            &quoted,
        );
        let fetched = settled(&source, &by_quoted, 3).await;
        let removed = grafana(
            http().delete(format!("{url}/api/serviceaccounts/{account}")),
            None,
        );
        sent(removed, "remove the service account").await;
        assert_eq!(
            summary(&fetched.messages),
            expected(&lines, &times, &[0, 1, 3])
        );
        assert_eq!(fetched.messages[0].fields["run"], run.as_str());
    });
}

const GRAYLOG_ADMIN: &str = "admin";
const GRAYLOG_PASSWORD: &str = "test-only-graylog";
const GRAYLOG_INPUT: &str = "urdr-test gelf";

fn graylog(request: reqwest::RequestBuilder, body: Option<Value>) -> reqwest::RequestBuilder {
    let request = request
        .basic_auth(GRAYLOG_ADMIN, Some(GRAYLOG_PASSWORD))
        .header("X-Requested-By", "urdr-test");
    match body {
        Some(body) => request
            .header("Content-Type", "application/json")
            .body(body.to_string()),
        None => request,
    }
}

/// The Graylog tests run in parallel; one input on the port, not two.
static GRAYLOG_INPUT_MADE: Mutex<()> = Mutex::new(());

/// The GELF HTTP input, made by one test at a time.
fn graylog_input_once(url: &str) {
    let _one = GRAYLOG_INPUT_MADE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    block_on(graylog_input(url));
}

/// The GELF HTTP input on port 12201, made unless it is there.
async fn graylog_input(url: &str) {
    let inputs = sent(
        graylog(http().get(format!("{url}/api/system/inputs")), None),
        "inputs",
    )
    .await;
    let present = inputs["inputs"]
        .as_array()
        .is_some_and(|all| all.iter().any(|i| i["title"] == GRAYLOG_INPUT));
    if present {
        return;
    }
    let input = json!({
        "title": GRAYLOG_INPUT,
        "type": "org.graylog2.inputs.gelf.http.GELFHttpInput",
        "global": true,
        "configuration": {
            "bind_address": "0.0.0.0",
            "port": 12201,
            "recv_buffer_size": 1048576,
            "number_worker_threads": 2,
            "enable_cors": true,
            "max_chunk_size": 65536,
            "idle_writer_timeout": 60,
            "decompress_size_limit": 8388608,
            "tls_enable": false,
        },
    });
    let made = graylog(http().post(format!("{url}/api/system/inputs")), Some(input));
    sent(made, "make the input").await;
}

/// The GELF level of a level name.
fn syslog(level: &str) -> u8 {
    match level {
        "error" => 3,
        "warn" => 4,
        _ => 6,
    }
}

/// `lines` sent to the GELF HTTP input with `host` as the service and
/// `_run`; `extra` adds a field to the line at a position. The first send
/// waits up to 30 seconds for the input to start. Their times.
async fn graylog_send(
    gelf: &str,
    run: &str,
    lines: &[Line],
    extra: &[(usize, &str, &str)],
) -> Vec<Timestamp> {
    let times = times(lines.len());
    let deadline = Instant::now() + Duration::from_secs(30);
    for (i, (line, time)) in lines.iter().zip(&times).enumerate() {
        let mut message = json!({
            "version": "1.1",
            "host": line.service,
            "short_message": line.text,
            "timestamp": time.as_millisecond() as f64 / 1000.0,
            "level": syslog(line.level),
            "_run": run,
        });
        for (_, field, value) in extra.iter().filter(|(at, ..)| *at == i) {
            message[format!("_{field}")] = json!(value);
        }
        loop {
            let send = http()
                .post(format!("{gelf}/gelf"))
                .header("Content-Type", "application/json")
                .body(message.to_string())
                .send()
                .await;
            match send {
                Ok(response) if response.status().is_success() => break,
                Ok(response) => panic!("gelf: {}", response.status()),
                Err(_) if i == 0 && Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                Err(e) => panic!("gelf: {e}"),
            }
        }
    }
    times
}

fn graylog_source(url: &str, extra: &str) -> HttpFetch {
    with_secrets(
        &source("graylog", url, extra),
        &[("USER", GRAYLOG_ADMIN), ("PASSWORD", GRAYLOG_PASSWORD)],
    )
}

#[test]
#[ignore = "needs the engines: deploy/engines/README.md"]
fn graylog_finds_phrases_prefixes_and_fields_across_pages() {
    let url = engine_url("GRAYLOG");
    let gelf = engine_url("GRAYLOG_GELF");
    let run = run_id();
    let number = format!("1042{}", Timestamp::now().subsec_nanosecond());
    let quoted = format!(r#"a"b\c 1042-{run}"#);
    let trace = format!("{run}-0f8fad5b");
    let lines = [
        line("checkout", "info", format!("order {quoted} placed")),
        line("payment", "error", format!("charge {number}_7_3 failed")),
        line(
            "checkout",
            "info",
            format!(r#"order a"b\c 1043-{run} placed"#),
        ),
        line("checkout", "info", format!("order {number}7 placed")),
        line("email", "warn", format!("sent {number} once")),
        line("checkout", "info", "span done".to_string()),
        line("checkout", "info", format!("span {trace} mentioned")),
    ];
    graylog_input_once(&url);
    block_on(async {
        let times = graylog_send(&gelf, &run, &lines, &[(5, "trace_id", &trace)]).await;
        let source = graylog_source(&url, "page_size = 1");

        let by_key = request(
            vec![
                Term::Contains(quoted.clone()),
                Term::Prefix(format!("{number}_")),
            ],
            &number,
        );
        let fetched = settled(&source, &by_key, 2).await;
        assert_eq!(
            summary(&fetched.messages),
            expected(&lines, &times, &[0, 1])
        );
        assert_eq!(fetched.messages[0].fields["run"], run.as_str());

        let by_field = request(
            vec![Term::Field {
                path: "trace_id".into(),
                value: trace.clone(),
            }],
            &trace,
        );
        let fetched = settled(&source, &by_field, 1).await;
        assert_eq!(summary(&fetched.messages), expected(&lines, &times, &[5]));
    });
}

#[test]
#[ignore = "needs the engines: deploy/engines/README.md"]
fn graylog_takes_an_expansion_batch_of_50_values() {
    let url = engine_url("GRAYLOG");
    let gelf = engine_url("GRAYLOG_GELF");
    let run = run_id();
    let value = |i: usize| format!("{run}-{i:02}-0f8fad5b-d9cb-469f-a165-70867728950e");
    let lines: Vec<Line> = (0..=50)
        .map(|i| line("checkout", "info", format!("span {i} done")))
        .collect();
    let extra: Vec<(usize, String)> = (0..=50).map(|i| (i, value(i))).collect();
    let extra: Vec<(usize, &str, &str)> = extra
        .iter()
        .map(|(i, v)| (*i, "trace_id", v.as_str()))
        .collect();
    graylog_input_once(&url);
    block_on(async {
        let times = graylog_send(&gelf, &run, &lines, &extra).await;
        let source = graylog_source(&url, "");
        let terms = (0..50)
            .map(|i| Term::Field {
                path: "trace_id".into(),
                value: value(i),
            })
            .collect();
        let batch = request(terms, &run);
        let fetched = settled(&source, &batch, 50).await;
        let picked: Vec<usize> = (0..50).collect();
        assert_eq!(
            summary(&fetched.messages),
            expected(&lines, &times, &picked)
        );
    });
}
