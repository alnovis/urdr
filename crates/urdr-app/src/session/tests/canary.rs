//! A profile with logical names through the whole way of `timeline`: a
//! backend on a local port, the request it gets, and what the page and
//! the card show.

use std::io::ErrorKind;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use urdr_sanitize::token::Tokenizer;

use super::super::*;

/// A Lucene source with its own names for the fields. The buyer's code
/// lies under a path a category of config.toml keeps whole, the payer's
/// name under a key a person's value is known by; neither logical name
/// says so.
fn source(port: u16) -> String {
    format!(
        r#"
[source.logs]
type = "http"
url = "http://127.0.0.1:{port}"
query = "lucene"
map = ".hits[]"
filter = {{ field = "namespace", equals = "qa" }}
request = {{ path = "/search", params = {{ q = "{{query}}" }} }}

[source.logs.fields]
"order.id" = {{ read = "orderId", search = {{ field = "order_id" }} }}
"order.note" = {{ read = "note", search = {{ text = true }} }}
"trace.id" = {{ read = "trace", search = {{ field = "trace_id" }} }}
"buyer.ref" = {{ read = "meta.operator" }}
"party.label" = {{ read = "payerFullName" }}
"#
    )
}

const CONFIG: &str = "[categories]\n\"meta.operator\" = \"opaque\"\n";

/// Allows both values open by their logical names: only the collector's
/// names protect them. `search` and `expand` are put in.
fn profile(search: &str, expand: &str) -> String {
    format!(
        r#"
description = "orders of a shop"
key = '^[0-9]+$'
example = "1042"
field_names = "logical"
search = [{search}]
expand = {{ field = "{expand}", match = '^t[0-9]+$' }}
allow = ["buyer.ref", "party.label"]
service_values = ["buyer.ref", "party.label"]

[row]
identity = ["order"]
create = "origin"

[types]
order = "int"
code = "text"
holder = "text"

[[rule]]
service = "shop"
match = '^Order (?P<order>[0-9]+) placed'
role = "origin"
fields.code = {{ field = "buyer.ref" }}
fields.holder = {{ field = "party.label" }}

[[rule]]
service = "payment"
match = '^Charged'
bind = "expand"
outcome = "passed"
label = "charged"

[[column]]
title = "Code"
value = "{{code}}"

[[column]]
title = "Holder"
value = "{{holder}}"
"#
    )
}

const SEARCH: &str =
    r#"{ field = "order.id", equals = "{key}" }, { field = "order.note", equals = "{key}" }"#;

fn app(port: u16, search: &str, expand: &str) -> App {
    let catalog = Catalog::from_texts(
        CONFIG,
        &source(port),
        &[("orders", &profile(search, expand))],
    )
    .unwrap();
    App::new(catalog, Tokenizer::new(b"master", [7; 8])).unwrap()
}

fn request() -> TimelineRequest<'static> {
    TimelineRequest {
        profile: "orders",
        key: "1042",
        source: "logs",
        from: Some("2026-12-05T09:00:00Z".parse().unwrap()),
        to: Some("2026-12-05T11:00:00Z".parse().unwrap()),
        now: "2026-12-05T12:00:00Z".parse().unwrap(),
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

/// A message as the backend returns it.
fn hit(time: &str, service: &str, text: &str, fields: &str) -> String {
    format!(
        r#"{{"time":"2026-12-05T{time}Z","service":"{service}","level":"info","text":"{text}","fields":{fields}}}"#
    )
}

/// A backend answering one request after another with `answers`,
/// keeping the first line of each request, decoded.
async fn serve(answers: Vec<Vec<String>>) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&seen);
    tokio::spawn(async move {
        for hits in answers {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 64 * 1024];
            let n = stream.read(&mut buf).await.unwrap();
            let head = String::from_utf8_lossy(&buf[..n]);
            let line = head.lines().next().unwrap_or_default();
            kept.lock().unwrap().push(decoded(line));
            let body = format!("{{\"hits\": [{}]}}", hits.join(","));
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            let _ = stream.shutdown().await;
        }
    });
    (port, seen)
}

/// `text` with `%XX` and `+` of a URL query undone.
fn decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap();
                out.push(u8::from_str_radix(hex, 16).unwrap());
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap()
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
    let rows = page.split("## Rows\n").nth(1).expect("a Rows section");
    let line = rows
        .lines()
        .find(|l| l.split_whitespace().next() == Some(row))
        .unwrap_or_else(|| panic!("row {row} in {rows}"));
    line.split_whitespace().skip(1).collect()
}

#[test]
fn a_logical_profile_keeps_the_collectors_protection_through_a_timeline() {
    run(async {
        let canary = hit(
            "10:00:00",
            "shop",
            "Order 1042 placed",
            r#"{"namespace": "qa", "orderId": "1042", "note": "n", "trace": "t1",
                "meta": {"operator": "alpha bravo"}, "payerFullName": "charlie delta"}"#,
        );
        let first = vec![
            canary.clone(),
            // Meets the search, not the source's filter.
            hit(
                "10:00:01",
                "shop",
                "Order 1042 placed",
                r#"{"namespace": "dev", "orderId": "1042"}"#,
            ),
            // Meets the filter, none of the search's terms exactly.
            hit(
                "10:00:02",
                "shop",
                "Order 7 placed",
                r#"{"namespace": "qa", "orderId": "7", "note": "other"}"#,
            ),
        ];
        let batch = vec![
            // The first fetch has it already.
            canary,
            // Alike under the logical names, two messages as returned.
            hit(
                "10:00:05",
                "payment",
                "Charged",
                r#"{"namespace": "qa", "trace": "t1", "attempt": 1}"#,
            ),
            hit(
                "10:00:05",
                "payment",
                "Charged",
                r#"{"namespace": "qa", "trace": "t1", "attempt": 2}"#,
            ),
        ];
        let (port, seen) = serve(vec![first, batch]).await;
        let app = app(port, SEARCH, "trace.id");
        // The collector's key names a person's value; the logical name
        // does not.
        let detectors = &app.shared.detectors;
        assert!(detectors.is_person_key("payerFullName"));
        assert!(!detectors.is_person_key("party.label"));
        let handle = app.open(&request()).await.unwrap();
        let page = app.timeline_page(&handle, 0).unwrap();
        let page = page.as_str();
        let card = app.message(&handle, "m1").unwrap();
        let card = card.as_str();

        // The backend was asked under its own names.
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "{seen:?}");
        // The field term, and the text one the note is searched by.
        assert!(
            seen[0].contains(r#"(order_id:"1042" OR "1042")"#),
            "{seen:?}"
        );
        assert!(seen[1].contains(r#"trace_id:"t1""#), "{seen:?}");
        for logical in ["order.id", "order.note", "trace.id"] {
            assert!(!seen.iter().any(|s| s.contains(logical)), "{seen:?}");
        }
        // Declared, not a fallback: the same query searched order_id as a
        // field.
        assert_eq!(
            page.matches("notice: source logs searched field order.note as text, as configured; the core checked the field exactly")
                .count(),
            1,
            "{page}"
        );
        assert!(!page.contains("has no field search"), "{page}");

        // Each dropped message by its own step.
        assert!(
            page.contains("notice: 1 messages from the source did not meet its filter exactly"),
            "{page}"
        );
        assert!(
            page.contains("notice: 1 messages from the source did not match the search exactly"),
            "{page}"
        );
        // The canary, and the two payments: the batch's copy of the first
        // fetch's message is dropped by the id of what was returned.
        assert!(page.contains("| 3 messages"), "{page}");

        // The rule fired, the row is there, both values are tokens where
        // each is shown.
        // The payer's name first: only the collector's key protects it.
        let holder = token_after(card, "party.label: ");
        assert!(holder.starts_with("<person:"), "{card}");
        let code = token_after(card, "buyer.ref: ");
        assert!(code.starts_with("<opaque:"), "{card}");
        assert_eq!(row_cells(page, "r1"), [code, holder], "{page}");
        assert_eq!(token_after(page, "shop buyer.ref: "), code, "{page}");
        assert_eq!(token_after(page, "shop party.label: "), holder, "{page}");
        for raw in ["alpha", "bravo", "charlie", "delta"] {
            assert!(!page.contains(raw) && !card.contains(raw), "{page}\n{card}");
        }
    });
}

/// A listener nobody serves: a request to it would wait for an answer.
fn silent() -> (u16, std::net::TcpListener) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    (listener.local_addr().unwrap().port(), listener)
}

#[test]
fn a_field_the_source_cannot_search_is_refused_before_any_request() {
    // In the search, and as the field of the expansion, which is checked
    // before the first fetch.
    let cases = [
        (r#"{ field = "buyer.ref", equals = "{key}" }"#, "trace.id"),
        (SEARCH, "buyer.ref"),
    ];
    for (search, expand) in cases {
        run(async {
            let (port, listener) = silent();
            let app = app(port, search, expand);
            let opened = tokio::time::timeout(Duration::from_secs(5), app.open(&request()))
                .await
                .expect("refused without waiting for a backend");
            assert!(
                matches!(opened, Err(AppError::PairRefused { .. })),
                "{search} / {expand}: {:?}",
                opened.map_err(|e| e.text().to_string())
            );
            let accepted = listener.accept().map(|_| ());
            assert_eq!(
                accepted.map_err(|e| e.kind()),
                Err(ErrorKind::WouldBlock),
                "{search} / {expand}"
            );
        });
    }
}

#[test]
fn a_category_the_two_names_disagree_on_is_refused_before_any_request() {
    run(async {
        let (port, listener) = silent();
        let config = format!("{CONFIG}\"buyer.ref\" = \"email\"\n");
        let catalog = Catalog::from_texts(
            &config,
            &source(port),
            &[("orders", &profile(SEARCH, "trace.id"))],
        )
        .unwrap();
        let probed = crate::sources::sources(
            &catalog,
            Some("logs"),
            crate::sources::Probe::Data { profile: "orders" },
            &Secrets::environment(Box::new(|_| None)),
        )
        .await
        .unwrap();
        assert!(!probed.ok, "{}", probed.text);
        assert!(
            probed.text.contains(
                "logs: profile orders does not fit this source: run urd profile check <file> --source logs"
            ),
            "{}",
            probed.text
        );
        let app = App::new(catalog, Tokenizer::new(b"master", [7; 8])).unwrap();
        let opened = tokio::time::timeout(Duration::from_secs(5), app.open(&request()))
            .await
            .expect("refused without waiting for a backend");
        assert_eq!(
            opened.map_err(|e| e.text().to_string()),
            Err(
                "profile orders does not fit source logs: run urd profile check <file> --source logs"
                    .to_string()
            )
        );
        let accepted = listener.accept().map(|_| ());
        assert_eq!(accepted.map_err(|e| e.kind()), Err(ErrorKind::WouldBlock));
    });
}
