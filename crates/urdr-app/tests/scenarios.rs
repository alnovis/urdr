//! The use cases over the file source and the store fixture, as a client
//! calls them.

use std::path::Path;

use jiff::Timestamp;
use urdr_app::golden::profile_test;
use urdr_app::{App, AppError, MAX_BYTES, MessagesRequest, TimelineRequest, parse_time};
use urdr_config::catalog::Catalog;
use urdr_sanitize::safe::SafeText;
use urdr_sanitize::token::Tokenizer;

fn block_on<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

/// The fetching use cases run to the end, as the CLI runs them.
trait Blocking {
    fn timeline_now(&mut self, request: &TimelineRequest) -> Result<SafeText, AppError>;
    fn open_now(&mut self, request: &TimelineRequest) -> Result<String, AppError>;
}

impl Blocking for App {
    fn timeline_now(&mut self, request: &TimelineRequest) -> Result<SafeText, AppError> {
        block_on(self.timeline(request))
    }

    fn open_now(&mut self, request: &TimelineRequest) -> Result<String, AppError> {
        block_on(self.open(request))
    }
}

fn root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn at(text: &str) -> Timestamp {
    text.parse().unwrap()
}

/// The store profile of the docs, whole: its search terms apply, as a
/// backend would apply them.
fn catalog(fixture: &Path, extra_profiles: &[(&str, &str)]) -> Catalog {
    let store = std::fs::read_to_string(root().join("profiles/store/profile.toml")).unwrap();
    let sources = format!(
        "[source.app]\ntype = \"file\"\npath = \"{}\"\nformat = \"jsonl\"\n",
        fixture.display()
    );
    let mut profiles = vec![("store", store.as_str())];
    profiles.extend_from_slice(extra_profiles);
    Catalog::from_texts("", &sources, &profiles).unwrap()
}

fn app_with(max_handles: usize) -> App {
    let fixture = root().join("profiles/store/fixture.jsonl");
    App::with_limits(
        catalog(&fixture, &[]),
        Tokenizer::new(b"master", [7; 8]),
        max_handles,
        MAX_BYTES,
    )
    .unwrap()
}

fn request<'a>(profile: &'a str, key: &'a str) -> TimelineRequest<'a> {
    TimelineRequest {
        profile,
        key,
        source: "app",
        from: Some(at("2026-11-25T10:00:00Z")),
        to: Some(at("2026-11-25T10:30:00Z")),
        now: at("2026-11-25T12:00:00Z"),
        filter: None,
    }
}

/// The handle of a timeline page, from its first line.
fn handle(page: &str) -> String {
    page.lines()
        .next()
        .and_then(|l| l.strip_prefix("handle: "))
        .and_then(|l| l.split(' ').next())
        .unwrap()
        .to_string()
}

fn text(result: Result<urdr_sanitize::safe::SafeText, AppError>) -> String {
    match result {
        Ok(text) => text.to_string(),
        Err(e) => format!("error: {}", e.text()),
    }
}

#[test]
fn a_timeline_has_its_header_and_sections() {
    let mut app = app_with(5);
    let page = text(app.timeline_now(&request("store", "1042")));
    let mut lines = page.lines();
    let first = lines.next().unwrap();
    assert!(first.starts_with("handle: h-"), "{page}");
    assert!(
        first.ends_with(" | epoch 0707070707070707 | tokens 2"),
        "{page}"
    );
    assert_eq!(handle(&page).len(), 18);
    assert!(
        lines.next().unwrap().starts_with(
            "key 1042 | profile store | source app | 2026-11-25 10:00:00..10:30:00 UTC | "
        ),
        "{page}"
    );
    for section in ["## Checks", "## Trace", "## Rows", "## Services"] {
        assert!(page.contains(section), "{section}: {page}");
    }
}

#[test]
fn the_same_report_again_from_an_offset() {
    let mut app = app_with(5);
    let page = text(app.timeline_now(&request("store", "1042")));
    let again = text(app.timeline_page(&handle(&page), 2));
    assert!(
        again.contains("\nr3 ") && !again.contains("\nr1 "),
        "{again}"
    );
    assert_eq!(text(app.timeline_page(&handle(&page), 0)), page);
}

#[test]
fn messages_filter_on_sanitized_text() {
    let mut app = app_with(5);
    let page = text(app.timeline_now(&request("store", "1042")));
    let h = handle(&page);
    let all = text(app.messages(&MessagesRequest {
        handle: &h,
        ..MessagesRequest::default()
    }));
    // The day of every message once, then the block of cards.
    assert!(all.starts_with("messages on 2026-11-25 UTC\n```"), "{all}");
    let errors = text(app.messages(&MessagesRequest {
        handle: &h,
        level: Some("warn"),
        ..MessagesRequest::default()
    }));
    assert!(
        errors
            .lines()
            .skip(1)
            .all(|l| l.starts_with("```") || l.contains(" warn | ")),
        "{errors}"
    );
    let dedup = text(app.messages(&MessagesRequest {
        handle: &h,
        service: Some("dedup-worker"),
        ..MessagesRequest::default()
    }));
    assert!(
        dedup.contains(" dedup-worker ") && !dedup.contains(" ledger-etl "),
        "{dedup}"
    );
    let found = text(app.messages(&MessagesRequest {
        handle: &h,
        contains: Some("deduplicated"),
        ..MessagesRequest::default()
    }));
    assert!(
        found.lines().filter(|l| l.starts_with('m')).count() >= 1,
        "{found}"
    );
    let row = text(app.messages(&MessagesRequest {
        handle: &h,
        row: Some("r2"),
        ..MessagesRequest::default()
    }));
    assert!(
        row.lines().filter(|l| l.starts_with('m')).count() >= 2,
        "{row}"
    );
    let first = text(app.messages(&MessagesRequest {
        handle: &h,
        limit: Some(1),
        ..MessagesRequest::default()
    }));
    assert!(
        first.contains(&format!("next: messages({h}, limit=1, offset=1)")),
        "{first}"
    );
}

#[test]
fn the_next_page_of_filtered_messages_keeps_the_filters() {
    let mut app = app_with(5);
    let page = text(app.timeline_now(&request("store", "1042")));
    let h = handle(&page);
    let cards = |offset| {
        text(app.messages(&MessagesRequest {
            handle: &h,
            service: Some("order-api"),
            level: Some("info"),
            contains: Some("Order parsed"),
            offset,
            limit: Some(1),
            ..MessagesRequest::default()
        }))
    };
    let first = cards(0);
    assert!(
        first.ends_with(&format!(
            ", next: messages({h}, service=order-api, level=info, contains=\"Order parsed\", limit=1, offset=1)"
        )),
        "{first}"
    );
    // The hint leads to the next card of the same selection.
    let second = cards(1);
    // Below the day and the fence, the card.
    assert_ne!(first.lines().nth(2), second.lines().nth(2), "{second}");
    assert!(second.contains(" order-api info | "), "{second}");
    // A filter nothing matched is never said back.
    let none = text(app.messages(&MessagesRequest {
        handle: &h,
        contains: Some("ivan@example.com"),
        ..MessagesRequest::default()
    }));
    assert_eq!(none, "no messages match");
}

#[test]
fn one_message_in_full_and_bad_ids() {
    let mut app = app_with(5);
    let page = text(app.timeline_now(&request("store", "1042")));
    let h = handle(&page);
    let one = text(app.message(&h, "m1"));
    assert!(one.starts_with("m1 2026-11-25 "), "{one}");
    assert!(text(app.message(&h, "m999")).starts_with("error: no such message: ids are m1 to m"));
    assert_eq!(
        text(app.message("h-zz", "m1")),
        "error: unknown handle: a handle comes from timeline"
    );
    assert_eq!(
        text(app.messages(&MessagesRequest {
            handle: &h,
            level: Some("fatal"),
            ..MessagesRequest::default()
        })),
        "error: level is one of error, warn, info, debug, unknown"
    );
    assert!(
        text(app.messages(&MessagesRequest {
            handle: &h,
            row: Some("r99"),
            ..MessagesRequest::default()
        }))
        .starts_with("error: no such row: rows are r1 to r")
    );
}

#[test]
fn an_evicted_handle_says_how_to_rebuild_it() {
    let mut app = app_with(1);
    let first = handle(&text(app.timeline_now(&request("store", "1042"))));
    text(app.timeline_now(&request("store", "1042")));
    assert_eq!(
        text(app.timeline_page(&first, 0)),
        format!(
            "error: handle {first} expired: rerun timeline(profile=store, key=1042, source=app, from=2026-11-25T10:00:00Z, to=2026-11-25T10:30:00Z)"
        )
    );
}

#[test]
fn errors_name_only_configured_things() {
    let mut app = app_with(5);
    assert_eq!(
        text(app.timeline_now(&request("orders", "1042"))),
        "error: unknown profile; profiles: store"
    );
    let mut bad_source = request("store", "1042");
    bad_source.source = "remote";
    assert_eq!(
        text(app.timeline_now(&bad_source)),
        "error: unknown source; sources: app"
    );
    assert_eq!(
        text(app.timeline_now(&request("store", "10a2"))),
        "error: key does not match the format of profile store: ^\\d{1,20}$ (example: 1042)"
    );
    let mut empty = request("store", "1042");
    empty.to = empty.from;
    assert_eq!(
        text(app.timeline_now(&empty)),
        "error: the window is empty: from must be before to"
    );
}

#[test]
fn a_sensitive_key_profile_is_refused_until_it_can_ask() {
    let fixture = root().join("profiles/store/fixture.jsonl");
    let customers = "key = '^[+0-9]+$'\nexample = \"+49301234567\"\nkey_category = \"phone\"\n";
    let mut app = App::new(
        catalog(&fixture, &[("customers", customers)]),
        Tokenizer::new(b"master", [7; 8]),
    )
    .unwrap();
    assert!(
        text(app.timeline_now(&request("customers", "+49301234567")))
            .starts_with("error: profile customers has a sensitive key (key_category)")
    );
}

#[test]
fn a_failing_source_names_the_step_not_the_backend() {
    let missing = root().join("target/no-such-fixture.jsonl");
    let mut app = App::new(catalog(&missing, &[]), Tokenizer::new(b"master", [7; 8])).unwrap();
    assert_eq!(
        text(app.timeline_now(&request("store", "1042"))),
        "error: source app failed at reading the file; check its configuration"
    );
}

#[test]
fn no_messages_is_a_result_with_a_hint() {
    let mut app = app_with(5);
    let mut quiet = request("store", "1042");
    quiet.from = Some(at("2026-11-24T10:00:00Z"));
    quiet.to = Some(at("2026-11-24T11:00:00Z"));
    let page = text(app.timeline_now(&quiet));
    assert!(page.contains(" | 0 messages"), "{page}");
    assert!(
        page.ends_with("not the time in the data. The source may not keep messages this old."),
        "{page}"
    );
    assert!(!page.contains("notice: window starts before"), "{page}");
}

#[test]
fn a_group_takes_its_value_from_json_inside_the_text() {
    // The second receipt sits in a JSON string inside the JSON: the engine
    // reaches it only through the trees decoded before it runs.
    let profile = r#"
key = '^[0-9]{1,20}$'
example = "1042"

[row]
identity = ["seq"]
required = ["seq"]
create = "origin"

[types]
seq = "int"

[[rule]]
service = "order-api"
match = '^Order stored for \d+ '
role = "origin"
root = "body"
fields.seq = { field = "body.order.receipt" }

[[column]]
title = "Receipt"
value = "{seq}"
"#;
    let fixture = root().join("crates/urdr-app/tests/json-in-text.jsonl");
    let mut app = App::new(
        catalog(&fixture, &[("stored", profile)]),
        Tokenizer::new(b"master", [7; 8]),
    )
    .unwrap();
    let page = text(app.timeline_now(&request("stored", "1042")));
    let rows = page.split("## Rows\n").nth(1).unwrap_or_default();
    assert!(
        rows.starts_with("row  Receipt\nr1   417\nr2   418\n"),
        "{page}"
    );
}

#[test]
fn a_rule_root_names_the_json_for_the_row_the_card_and_the_services_alike() {
    // Allowed and categorized on one path under the rule's root: every
    // place the value appears shows the one token, never the value.
    let profile = r#"
key = '^[0-9]{1,20}$'
example = "1042"
allow = ["body.holder"]
service_values = ["body.holder"]

[categories]
"body.holder" = "email"

[row]
create = "origin"

[types]
holder = "text"

[[rule]]
service = "order-api"
match = '^Order stored for \d+ '
role = "origin"
root = "body"
fields.holder = { field = "body.holder" }

[[column]]
title = "Holder"
value = "{holder}"
"#;
    let fixture = Path::new(env!("CARGO_TARGET_TMPDIR")).join("rule-root.jsonl");
    std::fs::write(
        &fixture,
        "{\"time\":\"2026-11-25T10:01:00Z\",\"service\":\"order-api\",\"level\":\"info\",\
         \"text\":\"Order stored for 1042 {\\\"holder\\\":\\\"Alice Smith\\\"}\"}\n",
    )
    .unwrap();
    let mut app = App::new(
        catalog(&fixture, &[("held", profile)]),
        Tokenizer::new(b"master", [7; 8]),
    )
    .unwrap();
    let page = text(app.timeline_now(&request("held", "1042")));
    let card = text(app.message(&handle(&page), "m1"));
    let row = page
        .split("## Rows\n")
        .nth(1)
        .and_then(|rows| rows.lines().nth(1))
        .unwrap_or_default()
        .to_string();
    let token = row
        .split_whitespace()
        .nth(1)
        .filter(|t| t.starts_with("<email:"))
        .unwrap_or_else(|| panic!("{page}"))
        .to_string();
    let services = page.split("## Services\n").nth(1).unwrap_or_default();
    assert!(
        services.contains(&format!("body.holder: {token} ")),
        "{page}"
    );
    assert!(card.contains(&format!("holder: {token}")), "{card}");
    for shown in [&page, &card] {
        assert!(!shown.contains("Alice"), "{shown}");
    }
}

/// The store timeline with a `payments` profile of `head` in the catalog.
fn with_payments(head: &str) -> String {
    let payments = format!(
        "{head}\n\n[[rule]]\nservice = \"payment-api\"\nmatch = '^stored'\n\
         bind = \"follows\"\noutcome = \"note\"\nlabel = \"stored\"\n"
    );
    let fixture = root().join("profiles/store/fixture.jsonl");
    let mut app = App::new(
        catalog(&fixture, &[("payments", &payments)]),
        Tokenizer::new(b"master", [7; 8]),
    )
    .unwrap();
    text(app.timeline_now(&request("store", "1042")))
}

#[test]
fn a_link_value_is_printed_as_a_key_of_its_target() {
    let page = with_payments("key = '^pay-[0-9]+$'\nexample = \"pay-71\"");
    assert!(
        page.contains("follow: timeline(profile=payments, key=pay-71) for r1\n"),
        "{page}"
    );
    assert!(!page.contains("links dropped"), "{page}");
}

#[test]
fn a_link_value_that_is_no_key_of_its_target_is_dropped_and_counted() {
    let page = with_payments("key = '^pay-[0-9]$'\nexample = \"pay-7\"");
    assert!(!page.contains("follow: "), "{page}");
    assert!(page.contains("links dropped 2"), "{page}");
}

#[test]
fn a_link_to_a_sensitive_key_is_a_token() {
    let page =
        with_payments("key = '^pay-[0-9]+$'\nexample = \"pay-71\"\nkey_category = \"email\"");
    assert!(
        page.contains("follow: timeline(profile=payments, key=<email:"),
        "{page}"
    );
    assert!(!page.contains("key=pay-71"), "{page}");
}

#[test]
fn search_terms_choose_what_is_fetched() {
    // 22 messages in the window; 19 mention the key, the rest are another
    // store and unrelated noise.
    let mut app = app_with(5);
    let page = text(app.timeline_now(&request("store", "1042")));
    assert!(page.contains(" | 19 messages"), "{page}");
    let lag = text(app.messages(&MessagesRequest {
        handle: &handle(&page),
        contains: Some("queue lag"),
        ..MessagesRequest::default()
    }));
    assert_eq!(lag, "no messages match");
}

#[test]
fn the_default_window_is_the_last_day() {
    let mut app = app_with(5);
    let mut recent = request("store", "1042");
    recent.from = None;
    recent.to = None;
    recent.now = at("2026-11-25T20:00:00Z");
    let page = text(app.timeline_now(&recent));
    assert!(
        page.contains("2026-11-24 20:00:00..2026-11-25 20:00:00 UTC"),
        "{page}"
    );
}

/// The store app over a source with extra lines of config (limits).
fn app_with_source(limits: &str) -> App {
    let fixture = root().join("profiles/store/fixture.jsonl");
    let store = std::fs::read_to_string(root().join("profiles/store/profile.toml")).unwrap();
    let sources = format!(
        "[source.app]\ntype = \"file\"\npath = \"{}\"\nformat = \"jsonl\"\n{limits}",
        fixture.display()
    );
    let catalog = Catalog::from_texts("", &sources, &[("store", &store)]).unwrap();
    App::new(catalog, Tokenizer::new(b"master", [7; 8])).unwrap()
}

#[test]
fn max_window_shortens_the_default_and_refuses_a_wider_one() {
    let mut app = app_with_source("max_window = \"1h\"\n");
    let mut default = request("store", "1042");
    default.from = None;
    default.to = None;
    default.now = at("2026-11-25T10:30:00Z");
    let page = text(app.timeline_now(&default));
    assert!(page.contains("2026-11-25 09:30:00..10:30:00 UTC"), "{page}");
    let mut only_to = request("store", "1042");
    only_to.from = None;
    let page = text(app.timeline_now(&only_to));
    assert!(page.contains("2026-11-25 09:30:00..10:30:00 UTC"), "{page}");

    let mut app = app_with_source("max_window = \"10m\"\n");
    assert_eq!(
        text(app.timeline_now(&request("store", "1042"))),
        "error: window 30m is wider than max_window 10m of source app; narrow it"
    );
}

#[test]
fn a_window_older_than_the_retention_is_fetched_with_a_notice() {
    // The window starts at 10:00, now is 12:00.
    let mut app = app_with_source("retention = \"1h\"\n");
    let page = text(app.timeline_now(&request("store", "1042")));
    assert!(page.contains(" | 19 messages"), "{page}");
    assert!(
        page.contains("\nnotice: window starts before the retention of source app (1h); messages older than 1h may be missing"),
        "{page}"
    );

    let mut app = app_with_source("retention = \"3h\"\n");
    let page = text(app.timeline_now(&request("store", "1042")));
    assert!(!page.contains("retention"), "{page}");

    let mut quiet = request("store", "1042");
    quiet.from = Some(at("2026-11-24T10:00:00Z"));
    quiet.to = Some(at("2026-11-24T11:00:00Z"));
    let page = text(app.timeline_now(&quiet));
    assert!(
        page.contains("(3h); messages older than 3h may be missing"),
        "{page}"
    );
    assert!(
        page.ends_with("not the time in the data."),
        "a known retention needs no general guess: {page}"
    );
}

#[test]
fn max_messages_comes_from_the_source() {
    let mut app = app_with_source("max_messages = 5\n");
    assert_eq!(
        text(app.timeline_now(&request("store", "1042"))),
        "error: fetch refused: 19 messages > max_messages 5; narrow the window or use a filter (filters: till)"
    );
}

#[test]
fn times_are_iso_8601_and_utc_without_a_zone() {
    let ten = at("2026-11-25T10:00:00Z");
    assert_eq!(parse_time("from", "2026-11-25T10:00:00Z"), Ok(ten));
    assert_eq!(parse_time("from", "2026-11-25T10:00:00"), Ok(ten));
    assert_eq!(parse_time("from", "2026-11-25T13:00:00+03:00"), Ok(ten));
    assert_eq!(
        parse_time("from", "2026-11-25"),
        Ok(at("2026-11-25T00:00:00Z"))
    );
    assert_eq!(
        text(parse_time("to", "yesterday").map(|_| Default::default())),
        "error: to: not an ISO-8601 time (example: 2026-11-25T10:00:00Z)"
    );
}

#[test]
fn the_cli_goes_on_with_the_window_explicit_and_the_count_checked() {
    let mut app = app_with(5);
    let mut open = request("store", "1042");
    open.to = None;
    open.now = at("2026-11-25T10:30:00Z");
    let h = app.open_now(&open).unwrap();
    assert_eq!(
        app.continuation(&h).unwrap().to_string(),
        "rerun: urd messages --profile store --key 1042 --source app \
         --from 2026-11-25T10:00:00Z --to 2026-11-25T10:30:00Z --expect-messages 19"
    );
    assert_eq!(app.expect_messages(&h, 19), Ok(()));
    assert_eq!(
        text(app.expect_messages(&h, 18).map(|_| Default::default())),
        "error: the window now holds 19 messages, not 18: numbers changed; rerun timeline"
    );
}

#[test]
fn the_rerun_window_keeps_fractions_of_a_second() {
    let mut app = app_with(5);
    let mut open = request("store", "1042");
    open.from = Some(at("2026-11-25T10:00:00.003Z"));
    open.to = Some(at("2026-11-25T10:07:11.25Z"));
    let h = app.open_now(&open).unwrap();
    assert!(app.continuation(&h).unwrap().to_string().contains(
        " --from 2026-11-25T10:00:00.003Z --to 2026-11-25T10:07:11.25Z --expect-messages "
    ));
}

#[test]
fn service_values_do_not_depend_on_the_order_messages_come_in() {
    const PROFILE: &str = "key = '^[a-z-]+$'\nexample = \"api\"\nlayout = [\"services\"]\n\
                           allow = [\"version\", \"pod\"]\nservice_values = [\"version\", \"pod\"]\n";
    // Two versions at one time: the order between them must not follow
    // the input.
    let lines = [
        r#"{"time":"2026-11-25T10:01:00Z","service":"api","text":"start","fields":{"version":"1.1","pod":"api-7d9f8b6c5d-x7k2p"}}"#,
        r#"{"time":"2026-11-25T10:02:00Z","service":"api","text":"start","fields":{"version":"1.2","pod":"api-7d9f8b6c5d-b4q9z"}}"#,
        r#"{"time":"2026-11-25T10:02:00Z","service":"api","text":"start","fields":{"version":"1.3","pod":"api-7d9f8b6c5d-b4q9z"}}"#,
        r#"{"time":"2026-11-25T10:03:00Z","service":"worker","text":"tick","fields":{"pod":"worker-0"}}"#,
        r#"{"time":"2026-11-25T10:04:00Z","service":"api","text":"stop","fields":{}}"#,
    ];
    let services = |order: &[usize]| {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "service-values-{}.jsonl",
            order.iter().map(usize::to_string).collect::<String>()
        ));
        let fixture: Vec<&str> = order.iter().map(|&i| lines[i]).collect();
        std::fs::write(&path, fixture.join("\n")).unwrap();
        let mut app = App::with_limits(
            catalog(&path, &[("deploy", PROFILE)]),
            Tokenizer::new(b"master", [7; 8]),
            5,
            MAX_BYTES,
        )
        .unwrap();
        let page = text(app.timeline_now(&request("deploy", "api")));
        page[page.find("## Services").unwrap()..].to_string()
    };
    let forward = services(&[0, 1, 2, 3, 4]);
    assert_eq!(services(&[4, 2, 3, 1, 0]), forward);
    assert_eq!(services(&[3, 1, 4, 0, 2]), forward);
    assert!(
        forward.contains("\napi version: \"1.1\" 10:01:00 (1) | "),
        "{forward}"
    );
    assert!(forward.contains(" | no field 1\n"), "{forward}");
    assert!(
        forward.contains("\nworker version: no field 1\n"),
        "{forward}"
    );
}

#[test]
fn golden_output_is_the_same_on_every_run() {
    let dir = root().join("profiles/store");
    let first = block_on(profile_test(&dir, "")).unwrap().to_string();
    assert_eq!(block_on(profile_test(&dir, "")).unwrap().to_string(), first);
    assert!(
        first.starts_with("handle: h-0000000000000001 | epoch 0000000000000000 | tokens 2\n"),
        "{first}"
    );
}
