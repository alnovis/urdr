//! How times read, as a client sees them: the days of a handle's messages,
//! the expansion's included, decide it once for every page; the window
//! asked for stays the bound of the fetch and is shown as asked.

use std::path::PathBuf;

use jiff::Timestamp;
use urdr_app::{App, MessagesRequest, TimelineRequest};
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
match = '^Order (?P<order>\d+) shipped'
bind = "group"
outcome = "passed"
label = "shipped"

[[rule]]
service = "payment"
match = '^Charged'
bind = "expand"
outcome = "passed"
label = "charged"
"#;

/// `lines` in a file of their own, named after the case: tests run in
/// parallel.
fn fixture(case: &str, lines: &[&str]) -> PathBuf {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/urdr-app-dates")
        .join(std::process::id().to_string());
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{case}.jsonl"));
    std::fs::write(&path, lines.join("\n")).unwrap();
    path
}

fn app(case: &str, lines: &[&str]) -> App {
    let source = format!(
        "[source.logs]\ntype = \"file\"\npath = \"{}\"\nformat = \"jsonl\"\n",
        fixture(case, lines).display()
    );
    let catalog = Catalog::from_texts("", &source, &[("orders", PROFILE)]).unwrap();
    App::new(catalog, Tokenizer::new(b"master", [7; 8])).unwrap()
}

fn at(text: &str) -> Timestamp {
    text.parse().unwrap()
}

fn request<'a>(key: &'a str, from: &str, to: &str) -> TimelineRequest<'a> {
    TimelineRequest {
        profile: "orders",
        key,
        source: "logs",
        from: Some(at(from)),
        to: Some(at(to)),
        now: at("2026-11-27T12:00:00Z"),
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

/// The page of `request` and its handle.
fn timeline(app: &App, request: &TimelineRequest) -> (String, String) {
    let page = run(app.timeline(request)).unwrap().to_string();
    let handle = page
        .lines()
        .next()
        .and_then(|l| l.strip_prefix("handle: "))
        .and_then(|l| l.split(' ').next())
        .unwrap()
        .to_string();
    (page, handle)
}

fn messages(app: &App, handle: &str, service: Option<&str>) -> String {
    app.messages(&MessagesRequest {
        handle,
        service,
        ..MessagesRequest::default()
    })
    .unwrap()
    .to_string()
}

/// The section of `page` from `## title` to the next.
fn section<'p>(page: &'p str, title: &str) -> &'p str {
    let start = page.find(&format!("## {title}")).unwrap();
    let rest = &page[start..];
    let end = rest[3..].find("\n## ").map_or(rest.len(), |i| i + 3);
    &rest[..end]
}

/// The order 1042 placed at `placed`, on trace aaaa.
fn order(placed: &str) -> String {
    format!(
        r#"{{"time":"{placed}","service":"orders","text":"Order 1042 placed","fields":{{"trace":"aaaa"}}}}"#
    )
}

fn line(time: &str, service: &str, text: &str) -> String {
    format!(
        r#"{{"time":"{time}","service":"{service}","text":"{text}","fields":{{"trace":"aaaa"}}}}"#
    )
}

#[test]
fn a_day_asked_midnight_to_midnight_dates_its_messages_once() {
    let lines = [
        order("2026-11-25T10:01:00Z"),
        line("2026-11-25T10:04:00Z", "payment", "Charged"),
    ];
    let app = app(
        "one-day",
        &lines.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    let (page, handle) = timeline(
        &app,
        &request("1042", "2026-11-25T00:00:00Z", "2026-11-26T00:00:00Z"),
    );
    // The window as asked, the day of the messages found beside it.
    assert!(
        page.contains("| 2026-11-25 00:00:00..2026-11-26 00:00:00 UTC | 2 messages on 2026-11-25 (fetch complete)\n"),
        "{page}"
    );
    let trace = section(&page, "Trace");
    assert!(
        trace.contains(" 10:01:00") && !trace.contains("2026-11-25 10:01:00"),
        "{trace}"
    );
    let cards = messages(&app, &handle, None);
    assert!(
        cards.starts_with("messages on 2026-11-25 UTC\n```\nm1 10:01:00.000 orders "),
        "{cards}"
    );
    // A card read alone keeps its date.
    let card = app.message(&handle, "m1").unwrap().to_string();
    assert!(
        card.starts_with("m1 2026-11-25 10:01:00.000 orders "),
        "{card}"
    );
}

#[test]
fn messages_either_side_of_midnight_carry_their_dates() {
    let lines = [
        order("2026-11-25T23:50:00Z"),
        line("2026-11-26T00:10:00Z", "orders", "Order 1042 shipped"),
    ];
    let app = app(
        "both-sides",
        &lines.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    let (page, handle) = timeline(
        &app,
        &request("1042", "2026-11-25T23:00:00Z", "2026-11-26T01:00:00Z"),
    );
    assert!(
        page.contains("| 2 messages (fetch complete)\n") && !page.contains("messages on"),
        "{page}"
    );
    assert!(
        section(&page, "Trace").contains("2026-11-25 23:50:00"),
        "{page}"
    );
    let cards = messages(&app, &handle, None);
    assert!(!cards.contains("messages on"), "{cards}");
    assert!(
        cards.contains("m1 2026-11-25 23:50:00.000 orders ")
            && cards.contains("m2 2026-11-26 00:10:00.000 orders "),
        "{cards}"
    );
}

#[test]
fn a_day_the_expansion_alone_brings_dates_every_page_and_any_filter() {
    // The search finds the order before midnight; its payment, after
    // midnight, never names it and comes by the trace alone.
    let lines = [
        order("2026-11-25T23:50:00Z"),
        line("2026-11-26T00:05:00Z", "payment", "Charged"),
    ];
    let app = app(
        "by-expansion",
        &lines.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    let (page, handle) = timeline(
        &app,
        &request("1042", "2026-11-25T23:00:00Z", "2026-11-26T01:00:00Z"),
    );
    assert!(
        page.contains("notice: expanded by trace: 1 values, 1 messages")
            && page.contains("| 2 messages (fetch complete)\n")
            && !page.contains("messages on"),
        "{page}"
    );
    assert!(
        section(&page, "Trace").contains("2026-11-25 23:50:00"),
        "{page}"
    );
    // A filter that leaves one day keeps the dates of the handle.
    let orders = messages(&app, &handle, Some("orders"));
    assert!(!orders.contains("messages on"), "{orders}");
    assert!(
        orders.contains("m1 2026-11-25 23:50:00.000 orders "),
        "{orders}"
    );
}

#[test]
fn nothing_found_shows_the_window_asked_alone() {
    let app = app("nothing", &[&order("2026-11-25T10:01:00Z")]);
    let (page, _) = timeline(
        &app,
        &request("2077", "2026-11-25T00:00:00Z", "2026-11-26T00:00:00Z"),
    );
    assert!(
        page.contains("| 2026-11-25 00:00:00..2026-11-26 00:00:00 UTC | 0 messages"),
        "{page}"
    );
    assert!(!page.contains(" on 2026"), "{page}");
}
