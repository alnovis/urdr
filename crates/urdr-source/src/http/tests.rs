//! The client against a server in the test: what it sends, what it refuses
//! to do, and what it never prints.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use urdr_config::source::{Source, sources_from_toml};

use super::*;
use crate::Source as _;

/// What the server saw of one request.
#[derive(Debug)]
pub(crate) struct Seen {
    pub(crate) line: String,
    pub(crate) headers: BTreeMap<String, String>,
    pub(crate) body: Vec<u8>,
}

async fn read_request(stream: &mut (impl AsyncRead + Unpin)) -> Option<Seen> {
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        data.extend_from_slice(&buf[..n]);
        if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break at;
        }
    };
    let head = String::from_utf8_lossy(&data[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let line = lines.next()?.to_string();
    let headers: BTreeMap<String, String> = lines
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
        .collect();
    let length: usize = headers
        .get("content-length")
        .and_then(|l| l.parse().ok())
        .unwrap_or(0);
    let mut body = data[head_end + 4..].to_vec();
    while body.len() < length {
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    Some(Seen {
        line,
        headers,
        body,
    })
}

async fn answer(stream: &mut (impl AsyncWrite + Unpin), response: &[u8]) {
    let _ = stream.write_all(response).await;
    let _ = stream.shutdown().await;
}

/// A plain HTTP server for one request; the task yields what it saw.
async fn serve(response: Vec<u8>) -> (u16, tokio::task::JoinHandle<Option<Seen>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.ok()?;
        let seen = read_request(&mut stream).await;
        answer(&mut stream, &response).await;
        seen
    });
    (port, task)
}

pub(crate) fn ok(body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

pub(crate) fn run<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

/// An http source named `qa` on `url` with extra lines of config.
fn source(url: &str, extra: &str) -> HttpSource {
    let text = format!(
        r#"
[source.qa]
type = "http"
url = "{url}"
query = "lucene"
auth = {{ kind = "bearer" }}
map = ".messages[]"
{extra}

[source.qa.request]
method = "POST"
path = "/api/search"
params = {{ fields = "message", q = "{{query}}" }}
headers = {{ "X-Requested-By" = "urdr" }}

[source.qa.request.body]
query = {{ query_string = "{{query}}" }}
timerange = {{ from = "{{from}}", to = "{{to}}" }}
"#
    );
    let sources = sources_from_toml(&text).unwrap();
    match sources.into_iter().next().unwrap().1 {
        Source::Http(http) => *http,
        Source::File(_) => panic!("an http source"),
    }
}

const TOKEN: &str = "tok-SECRET-4711";

fn client(config: &HttpSource) -> HttpClient {
    HttpClient::new("qa", config, |name| {
        (name == "URDR_SOURCE_QA_TOKEN").then(|| TOKEN.to_string())
    })
    .unwrap()
}

fn fill(terms: &[Term]) -> Fill<'_> {
    Fill {
        terms,
        key: "1042",
        from: "2026-11-25T10:00:00Z".parse().unwrap(),
        to: "2026-11-25T10:30:00Z".parse().unwrap(),
        offset: 0,
        cursor: None,
        budget: Budget::unlimited(),
    }
}

#[test]
fn the_request_carries_the_query_in_the_body_and_the_parameters() {
    run(async {
        let (port, seen) = serve(ok(b"{}")).await;
        let config = source(&format!("http://127.0.0.1:{port}"), "");
        let terms = [Term::Contains(r#"10"42"#.into())];
        let page = client(&config).page(&fill(&terms)).await.unwrap();
        assert_eq!(page.body, b"{}");
        let seen = seen.await.unwrap().unwrap();
        // The parameter is URL-encoded, the body a JSON string: two layers
        // over the Lucene escape of the quote.
        assert_eq!(
            seen.line,
            "POST /api/search?fields=message&q=%2210%5C%2242%22 HTTP/1.1"
        );
        let body: Value = serde_json::from_slice(&seen.body).unwrap();
        assert_eq!(body["query"]["query_string"], r#""10\"42""#);
        assert_eq!(body["timerange"]["from"], "2026-11-25T10:00:00.000Z");
        assert_eq!(seen.headers["authorization"], format!("Bearer {TOKEN}"));
        assert_eq!(seen.headers["x-requested-by"], "urdr");
    });
}

#[test]
fn a_time_leaf_becomes_a_number_in_a_numeric_format() {
    run(async {
        let (port, seen) = serve(ok(b"{}")).await;
        let config = source(
            &format!("http://127.0.0.1:{port}"),
            "time_format = \"epoch_ms\"",
        );
        client(&config)
            .page(&fill(&[Term::Contains("1042".into())]))
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&seen.await.unwrap().unwrap().body).unwrap();
        assert_eq!(body["timerange"]["from"], 1_795_600_800_000_i64);
    });
}

#[test]
fn a_redirect_is_refused_and_never_followed_with_credentials() {
    run(async {
        let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other_port = other.local_addr().unwrap().port();
        let redirect = format!(
            "HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:{other_port}/steal\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        );
        let (port, _seen) = serve(redirect.into_bytes()).await;
        let config = source(&format!("http://127.0.0.1:{port}"), "");
        let error = client(&config)
            .page(&fill(&[Term::Contains("1042".into())]))
            .await
            .unwrap_err();
        assert_eq!(error, HttpError::Redirect { status: 302 });
        let second = tokio::time::timeout(Duration::from_millis(300), other.accept()).await;
        assert!(second.is_err(), "the other host got a connection");
    });
}

#[test]
fn a_large_body_is_cut_counted_after_decompression() {
    run(async {
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gzip.write_all(&vec![b'a'; 64 * 1024]).unwrap();
        let packed = gzip.finish().unwrap();
        assert!(packed.len() < 1024);
        let mut response = format!(
            "HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            packed.len()
        )
        .into_bytes();
        response.extend_from_slice(&packed);
        let (port, _seen) = serve(response).await;
        let config = source(&format!("http://127.0.0.1:{port}"), "max_page_bytes = 4096");
        let error = client(&config)
            .page(&fill(&[Term::Contains("1042".into())]))
            .await
            .unwrap_err();
        assert_eq!(error, HttpError::TooLarge { max: 4096 });
    });
}

#[test]
fn errors_say_what_failed_and_nothing_the_backend_said() {
    run(async {
        let body = b"secret log line for 1042";
        let response = format!(
            "HTTP/1.1 500 Internal Server Error\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        );
        let mut response = response.into_bytes();
        response.extend_from_slice(body);
        let (port, _seen) = serve(response).await;
        let config = source(&format!("http://127.0.0.1:{port}"), "");
        let error = client(&config)
            .page(&fill(&[Term::Contains("1042".into())]))
            .await
            .unwrap_err();
        assert_eq!(error, HttpError::Status { status: 500 });
        assert_eq!(error.to_string(), "the backend answered 500");
    });
}

#[test]
fn a_silent_backend_times_out() {
    run(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let _hold = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(stream);
        });
        let config = source(&format!("http://127.0.0.1:{port}"), "timeout = \"300ms\"");
        let error = client(&config)
            .page(&fill(&[Term::Contains("1042".into())]))
            .await
            .unwrap_err();
        assert_eq!(error, HttpError::Timeout);
    });
}

#[test]
fn a_missing_secret_names_its_variable() {
    let config = source("https://graylog.example", "");
    let error = HttpClient::new("qa", &config, |_| None).err().unwrap();
    assert_eq!(error.to_string(), "URDR_SOURCE_QA_TOKEN not set");
    // Every missing variable at once; an empty one counts as missing.
    let mut basic = source("https://graylog.example", "");
    basic.auth = Some(Auth::Basic);
    let error = HttpClient::new("qa", &basic, |name| {
        (name == "URDR_SOURCE_QA_USER").then(String::new)
    })
    .err()
    .unwrap();
    assert_eq!(
        error.to_string(),
        "URDR_SOURCE_QA_USER not set, URDR_SOURCE_QA_PASSWORD not set"
    );
    // A source on a set of credentials reads the set's, not its own.
    let mut on_set = source("https://graylog.example", "");
    on_set.credentials = Some("team-logs".into());
    let error = HttpClient::new("qa", &on_set, |name| {
        (name == "URDR_SOURCE_QA_TOKEN").then(|| "own".to_string())
    })
    .err()
    .unwrap();
    assert_eq!(
        error.to_string(),
        "URDR_CREDENTIALS_TEAM_LOGS_TOKEN not set"
    );
    assert!(
        HttpClient::new("qa", &on_set, |name| {
            (name == "URDR_CREDENTIALS_TEAM_LOGS_TOKEN").then(|| "shared".to_string())
        })
        .is_ok()
    );
}

#[test]
fn the_password_of_basic_auth_alone_may_be_set_empty() {
    run(async {
        let (port, seen) = serve(ok(b"{}")).await;
        let mut basic = source(&format!("http://127.0.0.1:{port}"), "");
        basic.auth = Some(Auth::Basic);
        let client = HttpClient::new("qa", &basic, |name| match name {
            "URDR_SOURCE_QA_USER" => Some("default".into()),
            "URDR_SOURCE_QA_PASSWORD" => Some(String::new()),
            _ => None,
        })
        .unwrap();
        client
            .page(&fill(&[Term::Contains("1042".into())]))
            .await
            .unwrap();
        let header = &seen.await.unwrap().unwrap().headers["authorization"];
        let encoded = header.strip_prefix("Basic ").unwrap();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap();
        assert_eq!(decoded, b"default:");
    });
    // Set empty, the user and a token are missing; a password not set is.
    let mut basic = source("https://graylog.example", "");
    basic.auth = Some(Auth::Basic);
    let error = HttpClient::new("qa", &basic, |name| match name {
        "URDR_SOURCE_QA_USER" => Some(String::new()),
        "URDR_SOURCE_QA_PASSWORD" => Some(String::new()),
        _ => None,
    })
    .err()
    .unwrap();
    assert_eq!(error.to_string(), "URDR_SOURCE_QA_USER not set");
    let error = HttpClient::new("qa", &basic, |name| {
        (name == "URDR_SOURCE_QA_USER").then(|| "default".to_string())
    })
    .err()
    .unwrap();
    assert_eq!(error.to_string(), "URDR_SOURCE_QA_PASSWORD not set");
    let bearer = source("https://graylog.example", "");
    let error = HttpClient::new("qa", &bearer, |_| Some(String::new()))
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "URDR_SOURCE_QA_TOKEN not set");
}

/// A Loki-like source on `port`: LogQL, nanosecond times, a page size.
fn streams(port: u16) -> HttpSource {
    let text = format!(
        r#"
[source.streams]
type = "http"
url = "http://127.0.0.1:{port}"
query = "logql"
time_format = "epoch_ns"
time_unit = "ns"
page_size = 3
map = '.data.result[] | .stream as $s | .values[] | {{time: .[0], service: $s.app, text: .[1]}}'

[source.streams.request]
path = "/query_range"
params = {{ query = '{{{{app=~".+"}}}} {{query}}', start = "{{from}}", end = "{{to}}", limit = "{{limit}}" }}
"#
    );
    match sources_from_toml(&text)
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .1
    {
        Source::Http(http) => *http,
        Source::File(_) => panic!("an http source"),
    }
}

#[test]
fn a_fetch_maps_cuts_to_the_window_and_says_what_it_did() {
    run(async {
        // 10:00:01 and 10:29:59 inside; 10:30:00 at the edge; 07:00:00
        // three hours before the window.
        let body = br#"{"data": {"result": [{"stream": {"app": "orders"}, "values": [
            ["1795600801000000000", "order 1042 placed"],
            ["1795602599000000000", "order 1042 paid"],
            ["1795602600000000000", "order 1042 shipped"],
            ["1795590000000000000", "order 1042 old"]
        ]}]}}"#;
        let (port, seen) = serve(ok(body)).await;
        let config = streams(port);
        let fetch = fetcher(&config);
        let request = Request {
            terms: vec![
                Term::Contains("1042".into()),
                Term::Field {
                    path: "store.id".into(),
                    value: "1042".into(),
                },
            ],
            ..window_request(100)
        };
        let fetched = fetch.fetch(&request).await.unwrap();
        let texts: Vec<_> = fetched.messages.iter().map(|m| m.text.as_str()).collect();
        assert_eq!(texts, ["order 1042 placed", "order 1042 paid"]);
        assert_eq!(
            fetched.notices,
            [
                Notice::FieldAsText {
                    field: "store.id".into(),
                    language: urdr_config::http::QueryLanguage::Logql,
                },
                Notice::PageFull { page_size: 3 },
                Notice::OutsideWindow {
                    count: 2,
                    by: jiff::SignedDuration::from_hours(3),
                },
            ]
        );
        let line = seen.await.unwrap().unwrap().line;
        assert!(line.contains("&limit=3&"), "{line}");
        assert!(line.contains("start=1795600800000000000"), "{line}");
    });
}

/// A SQL source on `port` whose query parameter is `sql`, with `params`
/// besides.
fn sql_on(port: u16, sql: &str, params: &str) -> HttpSource {
    let text = format!(
        r#"
[source.ch]
type = "http"
url = "http://127.0.0.1:{port}"
query = "sql"
time_format = "epoch_ms"
map = '.data[] | {{time: .t, service: "s", text: .b}}'
request = {{ path = "/", params = {{ query = "{sql}", param_key = "{{key}}"{params} }} }}
"#
    );
    match sources_from_toml(&text).unwrap().remove("ch") {
        Some(Source::Http(http)) => *http,
        _ => panic!("an http source"),
    }
}

/// The query parameters of a request line, decoded.
fn query_pairs(line: &str) -> Vec<(String, String)> {
    let target = line.split(' ').nth(1).unwrap();
    reqwest::Url::parse(&format!("http://x{target}"))
        .unwrap()
        .query_pairs()
        .map(|(n, v)| (n.into_owned(), v.into_owned()))
        .collect()
}

fn sql_request() -> Request {
    Request {
        terms: vec![
            Term::Contains("1042".into()),
            Term::Field {
                path: "TraceId".into(),
                value: "t'1".into(),
            },
        ],
        key: "1042".into(),
        ..window_request(100)
    }
}

#[test]
fn a_sql_template_with_query_gets_the_terms_with_their_values_bound() {
    run(async {
        let (port, seen) = serve(ok(br#"{"data": []}"#)).await;
        let config = sql_on(
            port,
            "SELECT b, t FROM logs WHERE t > 0 AND {query} FORMAT JSON",
            "",
        );
        let fetched = fetcher(&config).fetch(&sql_request()).await.unwrap();
        assert!(fetched.notices.is_empty(), "{:?}", fetched.notices);
        let pairs = query_pairs(&seen.await.unwrap().unwrap().line);
        let get = |name: &str| {
            pairs
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(
            get("query"),
            Some(
                "SELECT b, t FROM logs WHERE t > 0 AND (position(Body, {urdr_q0:String}) > 0 OR toString(TraceId) = {urdr_q1:String}) FORMAT JSON"
            )
        );
        assert_eq!(get("param_urdr_q0"), Some("1042"));
        assert_eq!(get("param_urdr_q1"), Some("t'1"));
        assert_eq!(get("param_key"), Some("1042"));
    });
}

#[test]
fn a_bound_value_goes_in_the_escaped_format_clickhouse_reads_it_in() {
    run(async {
        let (port, seen) = serve(ok(br#"{"data": []}"#)).await;
        let config = sql_on(port, "SELECT b, t FROM logs WHERE {query} FORMAT JSON", "");
        let request = Request {
            terms: vec![
                Term::Contains(r"a\b".into()),
                Term::Contains(r"a\\b".into()),
                Term::Contains("a\tb".into()),
                Term::Map {
                    column: "LogAttributes".into(),
                    entry: r"k\1".into(),
                    value: "v\nx\ry\0z".into(),
                },
            ],
            key: "1042".into(),
            ..window_request(100)
        };
        fetcher(&config).fetch(&request).await.unwrap();
        let pairs = query_pairs(&seen.await.unwrap().unwrap().line);
        let bound: Vec<(&str, &str)> = pairs
            .iter()
            .filter(|(n, _)| n.starts_with("param_urdr_q"))
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            bound,
            [
                ("param_urdr_q0", r"a\\b"),
                ("param_urdr_q1", r"a\\\\b"),
                ("param_urdr_q2", r"a\tb"),
                ("param_urdr_q3", r"k\\1"),
                ("param_urdr_q4", r"v\nx\ry\0z"),
            ]
        );
        // The key of a template keeps its own way.
        assert!(pairs.contains(&("param_key".into(), "1042".into())));
    });
}

#[test]
fn a_sql_template_without_query_sends_the_key_alone_as_it_did() {
    run(async {
        let (port, seen) = serve(ok(br#"{"data": []}"#)).await;
        let config = sql_on(
            port,
            "SELECT b, t FROM logs WHERE position(b, {{key:String}}) > 0 FORMAT JSON",
            ", param_urdr_q0 = \"mine\"",
        );
        let fetched = fetcher(&config).fetch(&sql_request()).await.unwrap();
        assert_eq!(
            fetched.notices,
            [Notice::FieldAsText {
                field: "TraceId".into(),
                language: QueryLanguage::Sql,
            }]
        );
        let pairs = query_pairs(&seen.await.unwrap().unwrap().line);
        let names: Vec<&str> = pairs.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["param_key", "param_urdr_q0", "query"]);
        assert!(pairs.contains(&("param_key".into(), "1042".into())));
        // A parameter of its own goes as it is.
        assert!(pairs.contains(&("param_urdr_q0".into(), "mine".into())));
    });
}

/// The messages of a source in `query` whose `map` reads `body` as it is
/// served.
async fn labelled(query: &str, map: &str, body: &'static [u8]) -> Vec<Message> {
    let (port, _seen) = serve(ok(body)).await;
    let text = format!(
        r#"
[source.labelled]
type = "http"
url = "http://127.0.0.1:{port}"
query = "{query}"
time_format = "epoch_ns"
time_unit = "ns"
map = '{map}'
request = {{ path = "/query_range", params = {{ q = "{{query}}" }} }}
"#
    );
    let config = match sources_from_toml(&text).unwrap().remove("labelled") {
        Some(Source::Http(http)) => *http,
        _ => panic!("an http source"),
    };
    fetcher(&config)
        .fetch(&Request {
            terms: vec![Term::Contains("1042".into())],
            ..window_request(100)
        })
        .await
        .unwrap()
        .messages
}

/// Reads a label into a field of its own and carries all labels deeper.
const BY_LABELS: &str = ".data.result[] | .stream as $s | .values[] | {time: .[0], service: $s.app, text: .[1], fields: {owner: $s.urdr_search_0, nested: {labels: $s}}}";

#[test]
fn a_logql_answer_loses_the_labels_of_the_json_search_before_the_map() {
    run(async {
        let body = br#"{"data": {"result": [{"stream": {"app": "orders", "urdr_search_0": "x",
            "urdr_search_12_extracted": "y", "urdr_search_x": "z", "urdr_search_": "w"},
            "values": [["1795600801000000000", "order 1042 urdr_search_0"]]}]}}"#;
        let logql = labelled("logql", BY_LABELS, body).await;
        assert_eq!(
            Value::Object(logql[0].fields.clone().into_iter().collect()),
            serde_json::json!({"owner": null, "nested": {"labels":
                {"app": "orders", "urdr_search_x": "z", "urdr_search_": "w"}}})
        );
        // A string keeps the name: the line is not a key.
        assert_eq!(logql[0].text, "order 1042 urdr_search_0");
        let lucene = labelled("lucene", BY_LABELS, body).await;
        assert_eq!(lucene[0].fields["owner"], "x");
        assert_eq!(
            lucene[0].fields["nested"]["labels"]["urdr_search_12_extracted"],
            "y"
        );
        // Labels as a column of a Grafana frame.
        let frames = br#"{"results": {"A": {"frames": [{"data": {"values": [
            [{"app": "orders", "urdr_search_0": "x"}], ["order 1042 placed"], ["1795600801000000000"]]}}]}}}"#;
        let by_frame = ".results.A.frames[] | .data.values as $v | {time: $v[2][0], service: $v[0][0].app, text: $v[1][0], fields: $v[0][0]}";
        let framed = labelled("logql", by_frame, frames).await;
        assert_eq!(framed[0].fields.keys().collect::<Vec<_>>(), ["app"]);
    });
}

#[test]
fn a_record_has_one_id_whatever_labels_of_the_json_search_came_with_it() {
    run(async {
        let first = br#"{"data": {"result": [{"stream": {"app": "orders", "urdr_search_0": "x"},
            "values": [["1795600801000000000", "order 1042 placed"]]}]}}"#;
        let second = br#"{"data": {"result": [{"stream": {"app": "orders",
            "urdr_search_0_extracted": "1042", "urdr_search_3": "y"},
            "values": [["1795600801000000000", "order 1042 placed"]]}]}}"#;
        let ids = |messages: Vec<Message>| -> Vec<InternalId> {
            identify(messages).into_iter().map(|(id, _)| id).collect()
        };
        let one = ids(labelled("logql", BY_LABELS, first).await);
        let other = ids(labelled("logql", BY_LABELS, second).await);
        assert_eq!(one.len(), 1);
        assert_eq!(one, other);
    });
}

#[test]
fn map_errors_come_back_as_fetch_errors() {
    run(async {
        let (port, _seen) = serve(ok(
            br#"{"data": {"result": [{"stream": {}, "values": [["1", 2]]}]}}"#,
        ))
        .await;
        let config = streams(port);
        let error = fetcher(&config)
            .fetch(&window_request(100))
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "map output 1: no service");
    });
}

/// The fetch of a source, without secrets.
pub(crate) fn fetcher(config: &HttpSource) -> HttpFetch {
    let jq = Arc::new(Compiled::new(config).unwrap());
    HttpFetch::new("paged", config, jq, |_| None).unwrap()
}

/// Key 1042 over 10:00..10:30 with at most `max_messages`.
pub(crate) fn window_request(max_messages: usize) -> Request {
    Request {
        terms: vec![Term::Contains("1042".into())],
        key: "1042".into(),
        from: "2026-11-25T10:00:00Z".parse().unwrap(),
        to: "2026-11-25T10:30:00Z".parse().unwrap(),
        max_messages,
        budget: Budget::unlimited(),
    }
}

/// A plain HTTP server for a sequence of requests, one connection each;
/// the task yields what it saw.
pub(crate) async fn serve_all(
    responses: Vec<Vec<u8>>,
) -> (u16, tokio::task::JoinHandle<Vec<Seen>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let mut seen = Vec::new();
        for response in responses {
            let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(Duration::from_secs(5), listener.accept()).await
            else {
                break;
            };
            if let Some(request) = read_request(&mut stream).await {
                seen.push(request);
            }
            answer(&mut stream, &response).await;
        }
        seen
    });
    (port, task)
}

/// `{"hits": [...]}` of messages at `HH:MM:SS` on 2026-11-25.
fn hits(messages: &[(&str, &str)]) -> Vec<u8> {
    let hits: Vec<String> = messages
        .iter()
        .map(|(time, text)| format!(r#"{{"time": "2026-11-25T{time}Z", "text": "1042 {text}"}}"#))
        .collect();
    ok(format!("{{\"hits\": [{}]}}", hits.join(", ")).as_bytes())
}

fn status(code: u16, headers: &str) -> Vec<u8> {
    format!("HTTP/1.1 {code} Busy\r\n{headers}content-length: 0\r\nconnection: close\r\n\r\n")
        .into_bytes()
}

/// A source over `{"hits": [...]}` with extra lines and parameters.
fn paged(port: u16, lines: &str, params: &str) -> HttpSource {
    paged_request(port, lines, params, "")
}

/// The same with lines at the end of the request table.
fn paged_request(port: u16, lines: &str, params: &str, request: &str) -> HttpSource {
    let text = format!(
        r#"
[source.paged]
type = "http"
url = "http://127.0.0.1:{port}"
query = "lucene"
map = '.hits[] | {{time, service: "s", text}}'
{lines}

[source.paged.request]
path = "/search"
params = {{ q = "{{query}}", limit = "{{limit}}"{params} }}
{request}
"#
    );
    match sources_from_toml(&text)
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .1
    {
        Source::Http(http) => *http,
        Source::File(_) => panic!("an http source"),
    }
}

fn texts(fetched: &Fetched) -> Vec<&str> {
    fetched.messages.iter().map(|m| m.text.as_str()).collect()
}

pub(crate) fn param<'a>(seen: &'a Seen, name: &str) -> Option<&'a str> {
    let query = seen.line.split(' ').nth(1)?.split_once('?')?.1;
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
}

#[test]
fn offset_paging_goes_on_until_a_short_page() {
    run(async {
        let (port, seen) = serve_all(vec![
            hits(&[("10:01:00", "a"), ("10:02:00", "b")]),
            hits(&[("10:03:00", "c"), ("10:04:00", "d")]),
            hits(&[("10:05:00", "e")]),
        ])
        .await;
        let config = paged(
            port,
            "page_size = 2\npaging = { kind = \"offset\" }",
            r#", offset = "{offset}""#,
        );
        let fetched = fetcher(&config).fetch(&window_request(100)).await.unwrap();
        assert_eq!(
            texts(&fetched),
            ["1042 a", "1042 b", "1042 c", "1042 d", "1042 e"]
        );
        assert!(fetched.notices.is_empty());
        let offsets: Vec<_> = seen
            .await
            .unwrap()
            .iter()
            .map(|s| param(s, "offset").unwrap().to_string())
            .collect();
        assert_eq!(offsets, ["0", "2", "4"]);
    });
}

#[test]
fn cursor_paging_leaves_the_cursor_out_of_the_first_page() {
    run(async {
        let page = |hits: &str, next: &str| {
            ok(format!(r#"{{"hits": [{hits}], "next": {next}}}"#).as_bytes())
        };
        let hit = |time: &str| format!(r#"{{"time": "2026-11-25T{time}Z", "text": "1042"}}"#);
        let (port, seen) = serve_all(vec![
            page(
                &format!("{}, {}", hit("10:01:00"), hit("10:02:00")),
                r#"[17, "x"]"#,
            ),
            page(&format!("{}, {}", hit("10:03:00"), hit("10:04:00")), "null"),
        ])
        .await;
        let config = paged_request(
            port,
            "page_size = 2\npaging = { kind = \"cursor\", cursor = \".next\" }",
            "",
            "method = \"POST\"\n\n[source.paged.request.body]\nsearch_after = \"{cursor}\"\nsize = \"{limit}\"",
        );
        let fetched = fetcher(&config).fetch(&window_request(100)).await.unwrap();
        assert_eq!(fetched.messages.len(), 4);
        let seen = seen.await.unwrap();
        assert_eq!(seen.len(), 2, "a null cursor ends the paging");
        let first: Value = serde_json::from_slice(&seen[0].body).unwrap();
        assert_eq!(first, serde_json::json!({"size": 2}));
        let second: Value = serde_json::from_slice(&seen[1].body).unwrap();
        assert_eq!(
            second,
            serde_json::json!({"search_after": [17, "x"], "size": 2})
        );
    });
}

#[test]
fn time_paging_drops_the_boundary_it_saw_and_keeps_new_twins() {
    run(async {
        let (port, seen) = serve_all(vec![
            hits(&[
                ("10:01:00", "a"),
                ("10:01:00", "a2"),
                ("10:02:00", "b"),
                ("10:02:00", "b"),
            ]),
            // Two of the three identical messages were on the page before.
            hits(&[
                ("10:02:00", "b"),
                ("10:02:00", "b"),
                ("10:02:00", "b"),
                ("10:03:00", "c"),
            ]),
            hits(&[("10:03:00", "c"), ("10:04:00", "d")]),
        ])
        .await;
        let config = paged(
            port,
            "page_size = 4\npaging = { kind = \"time\" }",
            r#", start = "{from}""#,
        );
        let fetched = fetcher(&config).fetch(&window_request(100)).await.unwrap();
        let mut found = texts(&fetched);
        found.sort();
        assert_eq!(
            found,
            [
                "1042 a", "1042 a2", "1042 b", "1042 b", "1042 b", "1042 c", "1042 d"
            ]
        );
        let starts: Vec<_> = seen
            .await
            .unwrap()
            .iter()
            .map(|s| param(s, "start").unwrap().to_string())
            .collect();
        assert_eq!(
            starts,
            [
                "2026-11-25T10%3A00%3A00.000Z",
                "2026-11-25T10%3A02%3A00.000Z",
                "2026-11-25T10%3A03%3A00.000Z"
            ]
        );
    });
}

#[test]
fn paging_that_does_not_advance_is_refused() {
    run(async {
        let (port, _seen) = serve_all(vec![hits(&[("10:00:00", "x"), ("10:00:00", "y")])]).await;
        let config = paged(
            port,
            "page_size = 2\npaging = { kind = \"time\" }",
            r#", start = "{from}""#,
        );
        let error = fetcher(&config)
            .fetch(&window_request(100))
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "page_size 2 messages or more share one timestamp; raise page_size (up to the server limit) or narrow the window"
        );

        let same = hits(&[("10:01:00", "a"), ("10:02:00", "b")]);
        let (port, _seen) = serve_all(vec![same.clone(), same]).await;
        let config = paged(
            port,
            "page_size = 2\npaging = { kind = \"offset\" }",
            r#", offset = "{offset}""#,
        );
        let error = fetcher(&config)
            .fetch(&window_request(100))
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "a page brought no new messages; the source's paging does not advance"
        );
    });
}

#[test]
fn limits_hold_across_pages() {
    run(async {
        let full = |a: &str, b: &str| hits(&[("10:01:00", a), ("10:02:00", b)]);
        let offset = "page_size = 2\npaging = { kind = \"offset\" }";
        let (port, _seen) = serve_all(vec![full("a", "b"), full("c", "d")]).await;
        let config = paged(port, offset, r#", offset = "{offset}""#);
        let error = fetcher(&config)
            .fetch(&window_request(3))
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "fetch refused: more than max_messages 3 messages; narrow the window"
        );

        // Two answers only: a third request would fail to connect.
        let (port, seen) = serve_all(vec![full("a", "b"), full("c", "d")]).await;
        let config = paged(port, offset, r#", offset = "{offset}""#);
        let request = Request {
            budget: Budget::new(2),
            ..window_request(100)
        };
        let error = fetcher(&config).fetch(&request).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "request budget max_requests 2 spent; narrow the window or raise page_size"
        );
        assert_eq!(seen.await.unwrap().len(), 2);
    });
}

#[test]
fn a_busy_backend_is_asked_again_within_limits() {
    run(async {
        let one = hits(&[("10:01:00", "a")]);
        let (port, seen) = serve_all(vec![status(429, "retry-after: 0\r\n"), one.clone()]).await;
        let fetched = fetcher(&paged(port, "page_size = 10", ""))
            .fetch(&window_request(100))
            .await;
        assert_eq!(texts(&fetched.unwrap()), ["1042 a"]);
        assert_eq!(seen.await.unwrap().len(), 2);

        // A date is not read: the default pause of a second applies.
        let date = "retry-after: Wed, 21 Oct 2026 07:28:00 GMT\r\n";
        let (port, _seen) = serve_all(vec![status(503, date), one.clone()]).await;
        let started = std::time::Instant::now();
        let fetched = fetcher(&paged(port, "page_size = 10", ""))
            .fetch(&window_request(100))
            .await;
        assert_eq!(texts(&fetched.unwrap()), ["1042 a"]);
        assert!(started.elapsed() >= Duration::from_secs(1));

        let busy = status(503, "retry-after: 0\r\n");
        let (port, seen) = serve_all(vec![busy.clone(), busy.clone(), busy]).await;
        let error = fetcher(&paged(port, "page_size = 10", ""))
            .fetch(&window_request(100))
            .await;
        assert_eq!(error.unwrap_err().to_string(), "the backend answered 503");
        assert_eq!(seen.await.unwrap().len(), 3);

        let (port, seen) = serve_all(vec![status(500, "")]).await;
        let error = fetcher(&paged(port, "page_size = 10", ""))
            .fetch(&window_request(100))
            .await;
        assert_eq!(error.unwrap_err().to_string(), "the backend answered 500");
        assert_eq!(seen.await.unwrap().len(), 1);
    });
}

#[test]
fn a_fetch_stops_at_max_fetch_time() {
    run(async {
        let (port, _seen) = serve_all(vec![status(503, "retry-after: 5\r\n")]).await;
        let config = paged(
            port,
            "page_size = 10\ntimeout = \"200ms\"\nmax_fetch_time = \"500ms\"",
            "",
        );
        let error = fetcher(&config)
            .fetch(&window_request(100))
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "the fetch exceeded max_fetch_time 500ms; narrow the window"
        );
    });
}

/// Every `log` record of the process, at trace: reqwest, hyper and rustls
/// log through `log`, which urd does not bridge, so this is what a bridge
/// would ever show.
struct Captured(Mutex<Vec<String>>);

impl log::Log for Captured {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        self.0
            .lock()
            .unwrap()
            .push(format!("{} {}", record.target(), record.args()));
    }

    fn flush(&self) {}
}

static CAPTURED: Captured = Captured(Mutex::new(Vec::new()));

#[test]
fn the_token_never_reaches_the_logs_even_at_trace() {
    let _ = log::set_logger(&CAPTURED);
    log::set_max_level(log::LevelFilter::Trace);
    run(async {
        let (port, _seen) = serve(ok(b"{}")).await;
        let config = source(&format!("http://127.0.0.1:{port}"), "");
        client(&config)
            .page(&fill(&[Term::Contains("1042".into())]))
            .await
            .unwrap();
    });
    let logs = CAPTURED.0.lock().unwrap().join("\n");
    assert!(
        !logs.is_empty(),
        "nothing was logged, so nothing was checked"
    );
    assert!(!logs.contains(TOKEN), "{logs}");
}

/// A TLS server for one request with a self-signed certificate for
/// `localhost`; yields what it saw.
async fn serve_tls(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> (u16, tokio::task::JoinHandle<Option<Seen>>) {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.ok()?;
        let mut stream = acceptor.accept(stream).await.ok()?;
        let seen = read_request(&mut stream).await;
        answer(&mut stream, &ok(b"{}")).await;
        seen
    });
    (port, task)
}

/// A self-signed certificate for localhost, its PEM in a file under target/
/// and its pin.
fn certificate(
    name: &str,
) -> (
    CertificateDer<'static>,
    PrivateKeyDer<'static>,
    std::path::PathBuf,
    String,
) {
    certificate_for(name, "localhost")
}

/// The same for another host name, as an ingress' stand-in certificate is.
fn certificate_for(
    name: &str,
    host: &str,
) -> (
    CertificateDer<'static>,
    PrivateKeyDer<'static>,
    std::path::PathBuf,
    String,
) {
    let generated = rcgen::generate_simple_self_signed(vec![host.into()]).unwrap();
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/urdr-source-tls")
        .join(std::process::id().to_string());
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{name}.pem"));
    std::fs::write(&path, generated.cert.pem()).unwrap();
    let cert = generated.cert.der().clone();
    let pin = spki_pin(&cert).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
    (cert, key, path, pin)
}

#[test]
fn a_matching_pin_passes_and_a_wrong_one_stops_before_any_request() {
    run(async {
        let (cert, key, ca, pin) = certificate("right");
        let (port, seen) = serve_tls(cert, key).await;
        let config = source(
            &format!("https://localhost:{port}"),
            &format!("ca = '{}'\npins = [\"{pin}\"]", ca.display()),
        );
        client(&config)
            .page(&fill(&[Term::Contains("1042".into())]))
            .await
            .unwrap();
        assert!(seen.await.unwrap().is_some());

        let (cert, key, ca, wrong_pin) = certificate("wrong");
        let (_, _, _, other_pin) = certificate("other");
        let (port, seen) = serve_tls(cert, key).await;
        let config = source(
            &format!("https://localhost:{port}"),
            &format!("ca = '{}'\npins = [\"{other_pin}\"]", ca.display()),
        );
        let error = client(&config)
            .page(&fill(&[Term::Contains("1042".into())]))
            .await
            .unwrap_err();
        // The error names the server's own pin, for updating the config.
        assert_eq!(error, HttpError::PinMismatch { server: wrong_pin });
        assert!(
            seen.await.unwrap().is_none(),
            "the server got a request despite the wrong pin"
        );
    });
}

/// An https source on a private network with a weaker check, for a
/// stand-in certificate issued to another name.
fn private_tls(port: u16, lines: &str) -> HttpSource {
    source(
        &format!("https://localhost:{port}"),
        &format!("transport = \"private-network\"\n{lines}"),
    )
}

#[test]
fn a_stand_in_certificate_passes_only_by_pin_or_without_a_check() {
    run(async {
        let (cert, key, _, pin) = certificate_for("ingress", "ingress.local");
        let (port, seen) = serve_tls(cert.clone(), key.clone_key()).await;
        let full = private_tls(port, "");
        let error = client(&full)
            .page(&fill(&[Term::Contains("1042".into())]))
            .await
            .unwrap_err();
        assert_eq!(error, HttpError::Untrusted);
        assert!(seen.await.unwrap().is_none());

        let (port, seen) = serve_tls(cert.clone(), key.clone_key()).await;
        let pinned = private_tls(
            port,
            &format!("tls_verify = \"pin-only\"\npins = [\"{pin}\"]"),
        );
        client(&pinned)
            .page(&fill(&[Term::Contains("1042".into())]))
            .await
            .unwrap();
        assert!(seen.await.unwrap().is_some());

        let (_, _, _, other) = certificate("other");
        let (port, seen) = serve_tls(cert.clone(), key.clone_key()).await;
        let wrong = private_tls(
            port,
            &format!("tls_verify = \"pin-only\"\npins = [\"{other}\"]"),
        );
        let error = client(&wrong)
            .page(&fill(&[Term::Contains("1042".into())]))
            .await
            .unwrap_err();
        assert_eq!(error, HttpError::PinMismatch { server: pin });
        assert!(seen.await.unwrap().is_none());

        let (port, seen) = serve_tls(cert, key).await;
        let none = private_tls(port, "tls_verify = \"none\"");
        client(&none)
            .page(&fill(&[Term::Contains("1042".into())]))
            .await
            .unwrap();
        assert!(seen.await.unwrap().is_some());
    });
}

#[test]
fn a_private_network_refuses_a_name_that_resolves_outside() {
    run(async {
        let (port, seen) = serve(ok(b"{}")).await;
        let config = source(
            &format!("http://localhost:{port}"),
            "transport = \"private-network\"",
        );
        // The real resolver: localhost is private, the request goes out.
        client(&config)
            .page(&fill(&[Term::Contains("1042".into())]))
            .await
            .unwrap();
        assert!(seen.await.unwrap().is_some());

        let config = source(
            "http://logs.internal:9000",
            "transport = \"private-network\"",
        );
        let token = |name: &str| (name == "URDR_SOURCE_QA_TOKEN").then(|| TOKEN.to_string());
        let public: Lookup = |_| {
            Ok(vec![
                "10.1.2.3".parse().unwrap(),
                "203.0.113.5".parse().unwrap(),
            ])
        };
        let error = HttpClient::with_lookup("qa", &config, token, public)
            .unwrap()
            .page(&fill(&[Term::Contains("1042".into())]))
            .await
            .unwrap_err();
        assert_eq!(
            error,
            HttpError::PublicAddress {
                address: "203.0.113.5".parse().unwrap(),
                plain: true,
            }
        );
        assert_eq!(
            error.to_string(),
            "plain http to a public address 203.0.113.5; use https"
        );
    });
}

#[test]
fn a_self_signed_certificate_needs_its_ca() {
    run(async {
        let (cert, key, _, _) = certificate("untrusted");
        let (port, seen) = serve_tls(cert, key).await;
        let config = source(&format!("https://localhost:{port}"), "");
        let error = client(&config)
            .page(&fill(&[Term::Contains("1042".into())]))
            .await
            .unwrap_err();
        assert_eq!(error, HttpError::Untrusted);
        assert!(seen.await.unwrap().is_none());
    });
}
