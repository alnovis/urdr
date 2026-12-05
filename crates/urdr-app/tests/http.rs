//! A timeline over an HTTP source served in the test: the store fixture as
//! a backend answer, mapped by the source's `map`, with the header saying
//! what the fetch did.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use jiff::Timestamp;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use urdr_app::{App, TimelineRequest};
use urdr_config::catalog::Catalog;
use urdr_sanitize::token::Tokenizer;

fn root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn at(text: &str) -> Timestamp {
    text.parse().unwrap()
}

/// The whole store fixture as `{"hits": [...]}`, as a backend that ignores
/// the query would answer, plus one message three hours before the window,
/// as a source in another zone would place it.
fn answer() -> Vec<u8> {
    answer_with("2026-11-25T07:10:00Z")
}

/// The same with the extra message at `time`.
fn answer_with(time: &str) -> Vec<u8> {
    let fixture = std::fs::read_to_string(root().join("profiles/store/fixture.jsonl")).unwrap();
    let mut hits: Vec<&str> = fixture.lines().filter(|l| !l.trim().is_empty()).collect();
    let extra = format!(
        r#"{{"time":"{time}","service":"order-api","level":"info","text":"Store 1042 opened"}}"#
    );
    hits.push(&extra);
    let body = format!("{{\"hits\": [{}]}}", hits.join(","));
    let mut out = format!(
        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body.as_bytes());
    out
}

/// A server for one request with a fixed answer.
async fn serve(response: Vec<u8>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 64 * 1024];
        let _ = stream.read(&mut buf).await;
        let _ = stream.write_all(&response).await;
        let _ = stream.shutdown().await;
    });
    port
}

/// The store profile with a field search added, which LogQL cannot
/// express.
fn catalog(port: u16, map: &str) -> Catalog {
    let store = std::fs::read_to_string(root().join("profiles/store/profile.toml")).unwrap();
    let search = r#"search = [{ contains = "{key}" }, { prefix = "{key}_" }]"#;
    assert!(store.contains(search));
    let store = store.replacen(
        search,
        r#"search = [{ contains = "{key}" }, { prefix = "{key}_" }, { field = "store.id", equals = "{key}" }]"#,
        1,
    );
    let sources = format!(
        r#"
[source.remote]
type = "http"
url = "http://127.0.0.1:{port}"
query = "logql"
map = '{map}'

[source.remote.request]
path = "/search"
params = {{ query = "{{query}}", start = "{{from}}", end = "{{to}}" }}
"#
    );
    Catalog::from_texts("", &sources, &[("store", &store)]).unwrap()
}

fn request(key: &str) -> TimelineRequest<'_> {
    TimelineRequest {
        profile: "store",
        key,
        source: "remote",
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
fn a_timeline_over_http_says_what_the_fetch_did() {
    run(async {
        let port = serve(answer()).await;
        let app = App::new(catalog(port, ".hits[]"), Tokenizer::new(b"master", [7; 8])).unwrap();
        let page = app.timeline(&request("1042")).await.unwrap();
        let page = page.as_str();
        assert!(page.contains("| source remote |"), "{page}");
        assert!(
            page.contains(
                "\nnotice: source remote has no field search in logql; field store.id was searched as text, the core still matches the field exactly"
            ),
            "{page}"
        );
        assert!(
            page.contains(
                "\nnotice: 1 messages outside the window by up to 2h 50m dropped; check tz of source remote"
            ),
            "{page}"
        );
        assert!(!page.contains("opened"), "{page}");

        // The core drops what the backend returned beyond the reference
        // match, so the report is the file source's.
        let file = format!(
            "[source.remote]\ntype = \"file\"\npath = \"{}\"\nformat = \"jsonl\"\n",
            root().join("profiles/store/fixture.jsonl").display()
        );
        let profile = &catalog(port, ".hits[]").profiles;
        let store = std::fs::read_to_string(root().join("profiles/store/profile.toml")).unwrap();
        let reference = Catalog::from_texts("", &file, &[("store", &store)]).unwrap();
        assert_eq!(reference.profiles.len(), profile.len());
        let app = App::new(reference, Tokenizer::new(b"master", [7; 8])).unwrap();
        let expected = app.timeline(&request("1042")).await.unwrap();
        let report = |page: &str| {
            let handle = page["handle: ".len()..].split(' ').next().unwrap();
            let report = page.split_once("\n\n").unwrap().1;
            report.replace(handle, "h-")
        };
        assert_eq!(report(page), report(expected.as_str()));
    });
}

#[test]
fn the_window_notice_blames_the_zone_only_for_a_long_way_off() {
    run(async {
        for (time, line) in [
            (
                "2026-11-25T10:30:00Z",
                "\nnotice: 1 messages at the window edges dropped\n",
            ),
            (
                "2026-11-25T10:34:10Z",
                "\nnotice: 1 messages outside the window by up to 4m 10s dropped\n",
            ),
            (
                "2026-11-25T13:30:00Z",
                "\nnotice: 1 messages outside the window by up to 3h 00m dropped; check tz of source remote\n",
            ),
        ] {
            let port = serve(answer_with(time)).await;
            let app =
                App::new(catalog(port, ".hits[]"), Tokenizer::new(b"master", [7; 8])).unwrap();
            let page = app.timeline(&request("1042")).await.unwrap();
            assert!(page.as_str().contains(line), "{time}: {}", page.as_str());
        }
    });
}

#[test]
fn messages_the_search_does_not_match_are_counted_in_a_notice() {
    run(async {
        let fixture = std::fs::read_to_string(root().join("profiles/store/fixture.jsonl")).unwrap();
        let mut hits: Vec<&str> = fixture.lines().filter(|l| !l.trim().is_empty()).collect();
        let extra = r#"{"time":"2026-11-25T10:05:00Z","service":"order-api","level":"info","text":"Store 2077 opened"}"#;
        hits.push(extra);
        // 19 messages of store 1042, as in the store golden; the rest of the
        // fixture is other stores, and the extra one too.
        let kept = 19;
        let dropped = hits.len() - kept;
        let body = format!("{{\"hits\": [{}]}}", hits.join(","));
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let port = serve(response.into_bytes()).await;
        let app = App::new(catalog(port, ".hits[]"), Tokenizer::new(b"master", [7; 8])).unwrap();
        let page = app.timeline(&request("1042")).await.unwrap();
        let page = page.as_str();
        assert!(
            page.contains(&format!(
                "| {kept} messages on 2026-11-25 (fetch complete)\n"
            )),
            "{page}"
        );
        assert!(
            page.contains(&format!(
                "\nnotice: {dropped} messages from the source did not match the search exactly and were dropped\n"
            )),
            "{page}"
        );
    });
}

#[test]
fn a_full_page_without_paging_does_not_claim_a_complete_fetch() {
    run(async {
        let port = serve(answer()).await;
        let store = std::fs::read_to_string(root().join("profiles/store/profile.toml")).unwrap();
        let sources = format!(
            r#"
[source.remote]
type = "http"
url = "http://127.0.0.1:{port}"
query = "logql"
map = '.hits[]'
page_size = 3

[source.remote.request]
path = "/search"
params = {{ query = "{{query}}", start = "{{from}}", end = "{{to}}", limit = "{{limit}}" }}
"#
        );
        let catalog = Catalog::from_texts("", &sources, &[("store", &store)]).unwrap();
        let app = App::new(catalog, Tokenizer::new(b"master", [7; 8])).unwrap();
        let page = app.timeline(&request("1042")).await.unwrap();
        let page = page.as_str();
        assert!(
            page.contains("\nnotice: page is full (page_size 3)"),
            "{page}"
        );
        assert!(!page.contains("fetch complete"), "{page}");
    });
}

#[test]
fn backend_and_map_failures_name_the_step_only() {
    run(async {
        let body = "secret 1042";
        let response = format!(
            "HTTP/1.1 502 Bad Gateway\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let port = serve(response.into_bytes()).await;
        let app = App::new(catalog(port, ".hits[]"), Tokenizer::new(b"master", [7; 8])).unwrap();
        let error = app.timeline(&request("1042")).await.unwrap_err().text();
        assert_eq!(
            error.as_str(),
            "source remote failed at the answer: status 502; check its configuration"
        );

        let port = serve(answer()).await;
        let app = App::new(
            catalog(port, ".hits[] | {time, service}"),
            Tokenizer::new(b"master", [7; 8]),
        )
        .unwrap();
        let error = app.timeline(&request("1042")).await.unwrap_err().text();
        assert_eq!(
            error.as_str(),
            "source remote failed at map: output 1: no text; check its configuration"
        );
    });
}

#[test]
fn a_session_keeps_its_client_and_its_connection() {
    run(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let kept = String::from_utf8(answer())
            .unwrap()
            .replace("connection: close\r\n", "");
        let connections = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&connections);
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                counted.fetch_add(1, Ordering::SeqCst);
                let kept = kept.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    // One GET per read: the requests carry no body.
                    while matches!(stream.read(&mut buf).await, Ok(n) if n > 0) {
                        if stream.write_all(kept.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let app = App::new(catalog(port, ".hits[]"), Tokenizer::new(b"master", [7; 8])).unwrap();
        app.timeline(&request("1042")).await.unwrap();
        app.timeline(&request("1042")).await.unwrap();
        assert_eq!(connections.load(Ordering::SeqCst), 1);
    });
}

#[test]
fn a_map_that_does_not_compile_stops_the_app() {
    let error = App::new(
        catalog(1, ".hits[] | nosuch"),
        Tokenizer::new(b"master", [7; 8]),
    )
    .err()
    .unwrap();
    assert_eq!(
        error,
        "source remote: map: undefined filter nosuch at line 1, column 11"
    );
}
