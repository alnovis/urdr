//! Expansion as a client sees it: a payment that never mentions the order
//! joins it through the trace, and the header says what the expansion did.

use std::path::PathBuf;

use jiff::Timestamp;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use urdr_app::{App, TimelineRequest};
use urdr_config::catalog::Catalog;
use urdr_sanitize::token::Tokenizer;

const PROFILE: &str = r#"
key = '^\d{1,20}$'
example = "1042"
search = [{ contains = "{key}" }]
expand = { field = "trace", match = '^[0-9a-f]{4}$', max_values = 2 }
stages = ["orders", "payment"]

[row]
identity = ["order"]
create = "origin"

[[rule]]
service = "orders"
match = '^Order (?P<order>\d+) placed'
role = "origin"

[[rule]]
service = "orders"
match = '^Order (?P<order>\d+) (shipped|packed)'
bind = "group"
outcome = "passed"
label = "moved"

[[rule]]
service = "payment"
match = '^Charged'
bind = "expand"
outcome = "passed"
label = "charged"
"#;

/// The window's messages: three of the order, a payment on its trace that
/// never names it, and a payment on another trace.
const LINES: &[&str] = &[
    r#"{"time":"2026-11-25T10:01:00Z","service":"orders","text":"Order 1042 placed","fields":{"trace":"aaaa"}}"#,
    r#"{"time":"2026-11-25T10:02:00Z","service":"orders","text":"Order 1042 shipped","fields":{"trace":"cccc"}}"#,
    r#"{"time":"2026-11-25T10:03:00Z","service":"orders","text":"Order 1042 packed","fields":{"trace":"not-hex"}}"#,
    r#"{"time":"2026-11-25T10:04:00Z","service":"payment","text":"Charged","fields":{"trace":"aaaa"}}"#,
    r#"{"time":"2026-11-25T10:05:00Z","service":"payment","text":"Charged","fields":{"trace":"bbbb"}}"#,
];

/// Written once per process: tests run in parallel, and a rewrite would
/// leave the file empty for a test reading it at that moment.
fn fixture() -> PathBuf {
    static PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    PATH.get_or_init(|| {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/urdr-app-expand")
            .join(std::process::id().to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("logs.jsonl");
        std::fs::write(&path, LINES.join("\n")).unwrap();
        path
    })
    .clone()
}

fn app(source: &str, profile: &str) -> App {
    let catalog = Catalog::from_texts("", source, &[("orders", profile)]).unwrap();
    App::new(catalog, Tokenizer::new(b"master", [7; 8])).unwrap()
}

fn file_app(extra: &str, profile: &str) -> App {
    let source = format!(
        "[source.logs]\ntype = \"file\"\npath = \"{}\"\nformat = \"jsonl\"\n{extra}",
        fixture().display()
    );
    app(&source, profile)
}

fn at(text: &str) -> Timestamp {
    text.parse().unwrap()
}

fn request(source: &str) -> TimelineRequest<'_> {
    TimelineRequest {
        profile: "orders",
        key: "1042",
        source,
        from: Some(at("2026-11-25T10:00:00Z")),
        to: Some(at("2026-11-25T10:30:00Z")),
        now: at("2026-11-25T12:00:00Z"),
        filter: None,
    }
}

fn run<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

#[test]
fn a_payment_on_the_orders_trace_joins_its_row() {
    run(async {
        let app = file_app("", PROFILE);
        let page = app.timeline(&request("logs")).await.unwrap();
        let page = page.as_str();
        assert!(
            page.contains(
                "\nnotice: expanded by trace: 2 values, 1 messages; 1 values skipped (no match)"
            ),
            "{page}"
        );
        assert!(page.contains("| 4 messages"), "{page}");
        assert!(
            page.contains("r1\n  m2 passed moved\n  m3 passed moved\n  m4 passed charged"),
            "{page}"
        );
        assert!(page.contains("r1   10:01:00  +1m 00s  +3m 00s"), "{page}");
    });
}

#[test]
fn inline_messages_counts_the_expansion_too() {
    run(async {
        // The key's fetch has 3 messages, the expansion 1 more.
        let app = file_app("", &format!("inline_messages = 4\n{PROFILE}"));
        let page = app.timeline(&request("logs")).await.unwrap();
        let page = page.as_str();
        assert!(page.contains("| 4 messages"), "{page}");
        assert!(
            page.contains("\n## Messages\n")
                && page.contains("\nm4 10:04:00.000 payment unknown | Charged\n"),
            "{page}"
        );
        let app = file_app("", &format!("inline_messages = 3\n{PROFILE}"));
        let page = app.timeline(&request("logs")).await.unwrap();
        assert!(!page.as_str().contains("## Messages"), "{page}");
    });
}

#[test]
fn too_many_values_stop_the_expansion() {
    run(async {
        let app = file_app("", &PROFILE.replace("max_values = 2", "max_values = 1"));
        let page = app.timeline(&request("logs")).await.unwrap();
        let page = page.as_str();
        assert!(
            page.contains("\nnotice: expansion by trace stopped: 2 values > max_values 1"),
            "{page}"
        );
        assert!(page.contains("| 3 messages"), "{page}");
        assert!(!page.contains("charged"), "{page}");
    });
}

#[test]
fn max_messages_counts_both_fetches() {
    run(async {
        let app = file_app("max_messages = 3\n", PROFILE);
        let error = app.timeline(&request("logs")).await.unwrap_err().text();
        assert_eq!(
            error.as_str(),
            "fetch refused: 4 messages > max_messages 3; narrow the window"
        );
    });
}

/// A server for a sequence of answers, one connection each.
async fn serve(answers: Vec<String>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        for body in answers {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 64 * 1024];
            let _ = stream.read(&mut buf).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    port
}

fn hits(lines: &[&str]) -> String {
    format!("{{\"hits\": [{}]}}", lines.join(","))
}

fn http_source(port: u16, query: &str, params: &str, extra: &str) -> String {
    format!(
        r#"
[source.remote]
type = "http"
url = "http://127.0.0.1:{port}"
query = "{query}"
map = ".hits[]"
{extra}

[source.remote.request]
path = "/search"
params = {{ {params} }}
"#
    )
}

#[test]
fn a_source_without_query_skips_the_expansion() {
    run(async {
        let port = serve(vec![hits(&LINES[..3])]).await;
        let source = http_source(port, "sql", r#"param_key = "{key}""#, "");
        let app = app(&source, PROFILE);
        let page = app.timeline(&request("remote")).await.unwrap();
        assert!(
            page.as_str()
                .contains("\nnotice: expansion by trace skipped: source remote sends no {query}"),
            "{}",
            page.as_str()
        );
    });
}

#[test]
fn a_text_search_says_so_and_finds_what_it_finds() {
    run(async {
        // The backend searched the text: the payment it returns names the
        // trace in its text, not in the field, so the exact check drops it.
        let text_only =
            r#"{"time":"2026-11-25T10:04:00Z","service":"payment","text":"Charged aaaa"}"#;
        let port = serve(vec![hits(&LINES[..3]), hits(&[text_only])]).await;
        let source = http_source(port, "logql", r#"query = "{query}""#, "");
        let app = app(&source, PROFILE);
        let page = app.timeline(&request("remote")).await.unwrap();
        let page = page.as_str();
        assert!(
            page.contains(
                "\nnotice: expansion by trace used text search (source remote has no field search): 2 values, 0 messages found; 1 values skipped (no match)"
            ),
            "{page}"
        );
        assert!(!page.contains("searched as text"), "{page}");
    });
}

/// A server for a sequence of answers, one connection each, giving back
/// the first line of each request.
async fn serve_seen(answers: Vec<String>) -> (u16, tokio::task::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let mut lines = Vec::new();
        for body in answers {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 64 * 1024];
            let n = stream.read(&mut buf).await.unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).to_string();
            lines.push(request.lines().next().unwrap_or_default().to_string());
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
        lines
    });
    (port, task)
}

#[test]
fn a_sources_filter_goes_into_every_query_and_holds_exactly() {
    run(async {
        // The backend ignores the filter: a message of another environment
        // and one without the field come back too, in both fetches.
        let first = [
            r#"{"time":"2026-11-25T10:01:00Z","service":"orders","text":"Order 1042 placed","fields":{"trace":"aaaa","env":"qa"}}"#,
            r#"{"time":"2026-11-25T10:02:00Z","service":"orders","text":"Order 1042 shipped","fields":{"trace":"bbbb","env":"dev"}}"#,
            r#"{"time":"2026-11-25T10:03:00Z","service":"orders","text":"Order 1042 packed","fields":{"trace":"cccc"}}"#,
        ];
        let second = [
            r#"{"time":"2026-11-25T10:04:00Z","service":"payment","text":"Charged","fields":{"trace":"aaaa","env":"qa"}}"#,
            r#"{"time":"2026-11-25T10:05:00Z","service":"payment","text":"Charged","fields":{"trace":"aaaa","env":"dev"}}"#,
        ];
        let (port, seen) = serve_seen(vec![hits(&first), hits(&second)]).await;
        let source = http_source(
            port,
            "lucene",
            r#"q = "{query}""#,
            r#"filter = { field = "env", equals = "qa" }"#,
        );
        let app = app(&source, PROFILE);
        let page = app.timeline(&request("remote")).await.unwrap();
        let page = page.as_str();
        // Only the order placed in qa and its payment in qa stay; the
        // expansion took the trace of the placed order alone.
        assert!(page.contains("| 2 messages"), "{page}");
        assert!(
            page.contains(
                "\nnotice: 2 messages from the source did not meet its filter exactly and were dropped"
            ),
            "{page}"
        );
        assert!(
            page.contains(
                "\nnotice: 1 messages from the source did not meet its filter exactly and were dropped"
            ),
            "{page}"
        );
        assert!(
            page.contains("\nnotice: expanded by trace: 1 values, 1 messages"),
            "{page}"
        );
        let lines = seen.await.unwrap();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines[0].contains("q=%221042%22+AND+env%3A%22qa%22"),
            "{}",
            lines[0]
        );
        assert!(
            lines[1].contains("q=trace%3A%22aaaa%22+AND+env%3A%22qa%22"),
            "{}",
            lines[1]
        );
    });
}

#[test]
fn expansion_batches_spend_the_timelines_budget() {
    run(async {
        let port = serve(vec![hits(&LINES[..3])]).await;
        let source = http_source(port, "lucene", r#"q = "{query}""#, "max_requests = 1");
        let app = app(&source, PROFILE);
        let error = app.timeline(&request("remote")).await.unwrap_err().text();
        assert_eq!(
            error.as_str(),
            "request budget max_requests 1 spent; narrow the window or raise page_size"
        );
    });
}
