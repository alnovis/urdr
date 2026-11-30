//! Every preset against its real engine (docs/sources.md, "Testing
//! presets"): known messages in through the engine's own API, the same
//! normalized messages out through the preset. The engines run from
//! deploy/engines; their addresses come from `URDR_ENGINE_<ENGINE>_URL`.
//!
//! cargo test -p urdr-source --test engines -- --ignored <engine>

use std::sync::Arc;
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
    let jq = Arc::new(Compiled::new(config).unwrap());
    HttpFetch::new("engine", config, jq, |_| None).unwrap()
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

/// The fetch once it holds `expected` messages, or after 15 seconds:
/// engines index what they took in a little later.
async fn settled(source: &HttpFetch, request: &Request, expected: usize) -> Fetched {
    let deadline = Instant::now() + Duration::from_secs(15);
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
