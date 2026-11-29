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
struct Seen {
    line: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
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

fn ok(body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn run<T>(future: impl Future<Output = T>) -> T {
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
    assert_eq!(
        error.to_string(),
        "environment variable URDR_SOURCE_QA_TOKEN is not set"
    );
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
        let map = Arc::new(Map::compile(&config.map).unwrap());
        let fetch = HttpFetch::new("streams", &config, map, |_| None).unwrap();
        let request = Request {
            terms: vec![
                Term::Contains("1042".into()),
                Term::Field {
                    path: "store.id".into(),
                    value: "1042".into(),
                },
            ],
            key: "1042".into(),
            from: "2026-11-25T10:00:00Z".parse().unwrap(),
            to: "2026-11-25T10:30:00Z".parse().unwrap(),
            max_messages: 100,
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

#[test]
fn map_errors_come_back_as_fetch_errors() {
    run(async {
        let (port, _seen) = serve(ok(
            br#"{"data": {"result": [{"stream": {}, "values": [["1", 2]]}]}}"#,
        ))
        .await;
        let config = streams(port);
        let map = Arc::new(Map::compile(&config.map).unwrap());
        let fetch = HttpFetch::new("streams", &config, map, |_| None).unwrap();
        let request = Request {
            terms: vec![Term::Contains("1042".into())],
            key: "1042".into(),
            from: "2026-11-25T10:00:00Z".parse().unwrap(),
            to: "2026-11-25T10:30:00Z".parse().unwrap(),
            max_messages: 100,
        };
        let error = fetch.fetch(&request).await.unwrap_err();
        assert_eq!(error.to_string(), "map output 1: no service");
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
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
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

        let (cert, key, ca, _) = certificate("wrong");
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
        assert_eq!(error, HttpError::Connect);
        assert!(
            seen.await.unwrap().is_none(),
            "the server got a request despite the wrong pin"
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
        assert_eq!(error, HttpError::Connect);
        assert!(seen.await.unwrap().is_none());
    });
}
