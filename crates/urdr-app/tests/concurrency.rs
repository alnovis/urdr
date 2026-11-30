//! Calls at once, as an MCP client sends them: one fetch at a time per
//! source, the analysis outside it, cached handles readable meanwhile, and
//! a dropped call (a cancelled request) that frees the source and keeps
//! nothing.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use jiff::Timestamp;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use urdr_app::{App, MessagesRequest, TimelineRequest};
use urdr_config::catalog::Catalog;
use urdr_sanitize::token::Tokenizer;

fn root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The store fixture as `{"hits": [...]}`.
fn answer() -> Vec<u8> {
    let fixture = std::fs::read_to_string(root().join("profiles/store/fixture.jsonl")).unwrap();
    let hits: Vec<&str> = fixture.lines().filter(|l| !l.trim().is_empty()).collect();
    let body = format!("{{\"hits\": [{}]}}", hits.join(","));
    let mut out = format!(
        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body.as_bytes());
    out
}

/// Requests in progress now and at most, as the server saw them.
#[derive(Default)]
struct Seen {
    now: AtomicUsize,
    most: AtomicUsize,
    count: AtomicUsize,
}

/// A server that answers its n-th request after `delays[n]` (the last
/// delay for every later one), each connection on its own task.
async fn serve(delays: Vec<Duration>) -> (u16, Arc<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Seen::default());
    let counted = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let n = counted.count.fetch_add(1, Ordering::SeqCst);
            let delay = delays[n.min(delays.len() - 1)];
            let seen = Arc::clone(&counted);
            tokio::spawn(async move {
                let now = seen.now.fetch_add(1, Ordering::SeqCst) + 1;
                seen.most.fetch_max(now, Ordering::SeqCst);
                let mut buf = vec![0u8; 64 * 1024];
                let _ = stream.read(&mut buf).await;
                tokio::time::sleep(delay).await;
                let _ = stream.write_all(&answer()).await;
                let _ = stream.shutdown().await;
                seen.now.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    (port, seen)
}

fn app(port: u16, max_handles: usize) -> App {
    limited_app(port, max_handles, "")
}

/// With extra top-level lines for the source, such as its limits.
fn limited_app(port: u16, max_handles: usize, limits: &str) -> App {
    let store = std::fs::read_to_string(root().join("profiles/store/profile.toml")).unwrap();
    let sources = format!(
        r#"
[source.remote]
type = "http"
url = "http://127.0.0.1:{port}"
query = "logql"
map = ".hits[]"
{limits}

[source.remote.request]
path = "/search"
params = {{ query = "{{query}}", start = "{{from}}", end = "{{to}}" }}
"#
    );
    let catalog = Catalog::from_texts("", &sources, &[("store", &store)]).unwrap();
    App::with_limits(
        catalog,
        Tokenizer::new(b"master", [7; 8]),
        max_handles,
        urdr_app::MAX_BYTES,
    )
    .unwrap()
}

fn request(key: &str) -> TimelineRequest<'_> {
    TimelineRequest {
        profile: "store",
        key,
        source: "remote",
        from: Some("2026-11-25T10:00:00Z".parse::<Timestamp>().unwrap()),
        to: Some("2026-11-25T10:30:00Z".parse().unwrap()),
        now: "2026-11-25T12:00:00Z".parse().unwrap(),
        filter: None,
    }
}

fn messages(handle: &str) -> MessagesRequest<'_> {
    MessagesRequest {
        handle,
        row: None,
        service: None,
        level: None,
        contains: None,
        offset: 0,
        limit: None,
    }
}

fn run<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

const SLOW: Duration = Duration::from_millis(400);

#[test]
fn one_source_serves_one_fetch_at_a_time() {
    run(async {
        let (port, seen) = serve(vec![SLOW]).await;
        let app = app(port, 5);
        let started = Instant::now();
        let asked = request("1042");
        let (one, two) = tokio::join!(app.open(&asked), app.open(&asked));
        assert!(one.is_ok() && two.is_ok());
        assert_eq!(seen.most.load(Ordering::SeqCst), 1);
        assert!(started.elapsed() >= 2 * SLOW, "{:?}", started.elapsed());
    });
}

#[test]
fn a_ready_handle_answers_while_the_source_fetches_for_another_call() {
    run(async {
        let (port, _) = serve(vec![Duration::ZERO, Duration::from_secs(3)]).await;
        let app = app(port, 5);
        let ready = app.open(&request("1042")).await.unwrap();
        let read = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let started = Instant::now();
            let page = app.messages(&messages(&ready));
            (page.is_ok(), started.elapsed())
        };
        let asked = request("1042");
        let slow = tokio::time::timeout(Duration::from_millis(500), app.open(&asked));
        let (_, (ok, took)) = tokio::join!(slow, read);
        assert!(ok);
        assert!(took < Duration::from_millis(100), "{took:?}");
    });
}

#[test]
fn a_dropped_timeline_frees_the_source_and_keeps_no_handle() {
    run(async {
        let (port, _) = serve(vec![Duration::ZERO, Duration::from_secs(5), Duration::ZERO]).await;
        // Two handles fit: a handle kept by the dropped call would push
        // the first one out when the third call keeps its own.
        let app = app(port, 2);
        let first = app.open(&request("1042")).await.unwrap();
        let dropped =
            tokio::time::timeout(Duration::from_millis(200), app.open(&request("1042"))).await;
        assert!(dropped.is_err(), "the call was still fetching");
        tokio::time::timeout(Duration::from_secs(1), app.open(&request("1042")))
            .await
            .expect("the dropped call still held the source")
            .unwrap();
        assert!(app.messages(&messages(&first)).is_ok());
    });
}

/// One request may take 2s; a whole call 3s, its wait included.
const LIMITS: &str = "timeout = \"2s\"\nmax_fetch_time = \"3s\"";

#[test]
fn a_call_left_less_than_one_request_after_the_queue_fetches_nothing() {
    run(async {
        let (port, seen) = serve(vec![Duration::from_millis(1500), Duration::ZERO]).await;
        let app = limited_app(port, 5, LIMITS);
        let asked = request("1042");
        let (first, second) = tokio::join!(app.open(&asked), app.open(&asked));
        assert!(first.is_ok());
        let refused = second.unwrap_err().text();
        let refused = refused.as_str();
        assert!(
            refused.starts_with("source remote was busy with another fetch for 1s; ")
                && refused
                    .ends_with(" of max_fetch_time 3s left is less than one request; try again"),
            "{refused}"
        );
        assert_eq!(
            seen.count.load(Ordering::SeqCst),
            1,
            "the second call asked"
        );
    });
}

#[test]
fn a_call_with_a_request_left_after_the_queue_fetches() {
    run(async {
        let (port, seen) = serve(vec![Duration::from_millis(500), Duration::ZERO]).await;
        let app = limited_app(port, 5, LIMITS);
        let asked = request("1042");
        let (first, second) = tokio::join!(app.open(&asked), app.open(&asked));
        assert!(first.is_ok() && second.is_ok());
        assert_eq!(seen.count.load(Ordering::SeqCst), 2);
    });
}
