//! A profile keyed by a phrase: the header shows the phrase scanned, the
//! hints never repeat it, and a fetch needs both ends of its window.

use std::path::PathBuf;

use jiff::Timestamp;
use urdr_app::{App, AppError, MAX_BYTES, MessagesRequest, SafeText, TimelineRequest};
use urdr_config::catalog::Catalog;
use urdr_sanitize::token::Tokenizer;

const PHRASE: &str = r#"
key = '^\S.{1,198}\S$'
example = "send failed"
search = [{ contains = "{key}" }]
key_shown = "scanned"
window = "explicit"
layout = ["checks", "services"]
"#;

const LINES: &[&str] = &[
    r#"{"time":"2026-11-25T10:01:00Z","service":"mailer","level":"error","text":"send failed for bob@example.com: timeout"}"#,
    r#"{"time":"2026-11-25T10:02:00Z","service":"mailer","level":"info","text":"send ok for ann@example.com"}"#,
];

/// Written once per process: tests run in parallel.
fn fixture() -> PathBuf {
    static PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    PATH.get_or_init(|| {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/urdr-app-phrase")
            .join(std::process::id().to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("logs.jsonl");
        std::fs::write(&path, LINES.join("\n")).unwrap();
        path
    })
    .clone()
}

/// A profile whose rows link the address of a failed send to `target`.
fn linking(target: &str) -> String {
    format!(
        "key = '^[a-z]+$'\nexample = \"failed\"\nsearch = [{{ contains = \"{{key}}\" }}]\n\
         links = [{{ group = \"who\", profile = \"{target}\" }}]\n\
         [row]\ncreate = \"origin\"\n\
         [[rule]]\nmatch = '^send failed for (?P<who>\\S+): '\nrole = \"origin\"\n"
    )
}

fn app(max_handles: usize) -> App {
    let source = format!(
        "[source.app]\ntype = \"file\"\npath = \"{}\"\nformat = \"jsonl\"\n",
        fixture().display()
    );
    let plain = "key = '^[a-z]+$'\nexample = \"mailer\"\nsearch = [{ field = \"service\", equals = \"{key}\" }]\n";
    // The phrase profile with its key as written, for the links as before.
    let written = PHRASE.replace("key_shown = \"scanned\"\n", "");
    let to_scanned = linking("text");
    let to_written = linking("written");
    let catalog = Catalog::from_texts(
        "",
        &source,
        &[
            ("text", PHRASE),
            ("plain", plain),
            ("written", &written),
            ("to_scanned", &to_scanned),
            ("to_written", &to_written),
        ],
    )
    .unwrap();
    App::with_limits(
        catalog,
        Tokenizer::new(b"master", [7; 8]),
        max_handles,
        MAX_BYTES,
    )
    .unwrap()
}

fn at(text: &str) -> Timestamp {
    text.parse().unwrap()
}

fn request<'a>(key: &'a str, from: Option<&str>, to: Option<&str>) -> TimelineRequest<'a> {
    TimelineRequest {
        profile: "text",
        key,
        source: "app",
        from: from.map(at),
        to: to.map(at),
        now: at("2026-11-25T12:00:00Z"),
        filter: None,
    }
}

const FROM: Option<&str> = Some("2026-11-25T10:00:00Z");
const TO: Option<&str> = Some("2026-11-25T10:30:00Z");
const KEY: &str = "send failed for bob@example.com";

fn run<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn text(result: Result<SafeText, AppError>) -> String {
    match result {
        Ok(text) => text.to_string(),
        Err(e) => format!("error: {}", e.text()),
    }
}

fn handle(page: &str) -> String {
    page.strip_prefix("handle: ")
        .and_then(|rest| rest.split(' ').next())
        .unwrap()
        .to_string()
}

#[test]
fn the_header_shows_the_phrase_scanned_and_the_source_gets_it_as_written() {
    run(async {
        let app = app(4);
        let page = text(app.timeline(&request(KEY, FROM, TO)).await);
        // The source was searched by the phrase as written: one message.
        assert!(page.contains(" | 1 messages on 2026-11-25"), "{page}");
        assert!(!page.contains("bob@example.com"), "{page}");
        let header = page.lines().nth(1).unwrap();
        let token = header
            .strip_prefix("key send failed for ")
            .and_then(|rest| rest.split(' ').next())
            .unwrap();
        assert!(
            token.starts_with("<email:") && token.ends_with('>'),
            "{header}"
        );
        // The message found carries the same token.
        let cards = text(app.messages(&MessagesRequest {
            handle: &handle(&page),
            ..Default::default()
        }));
        assert!(
            cards.contains(&format!("send failed for {token}: timeout")),
            "{cards}"
        );
    });
}

#[test]
fn the_hints_ask_for_the_phrase_instead_of_repeating_it() {
    run(async {
        let app = app(1);
        let page = text(app.timeline(&request(KEY, FROM, TO)).await);
        let first = handle(&page);
        let next = text(app.continuation(&first));
        assert_eq!(
            next,
            "rerun: urd messages --profile text --source app --from 2026-11-25T10:00:00Z \
             --to 2026-11-25T10:30:00Z --expect-messages 1\n\
             add --key with the phrase as given: the header shows it scanned"
        );
        // An evicted handle names the call to rebuild it, without the phrase.
        text(app.timeline(&request(KEY, FROM, TO)).await);
        assert_eq!(
            text(app.timeline_page(&first, 0)),
            format!(
                "error: handle {first} expired: rerun timeline(profile=text, key=(the phrase as given), \
                 source=app, from=2026-11-25T10:00:00Z, to=2026-11-25T10:30:00Z)"
            )
        );
    });
}

#[test]
fn a_fetch_needs_both_ends_of_the_window_and_a_handle_does_not() {
    run(async {
        let app = app(4);
        for (from, to) in [(None, TO), (FROM, None), (None, None)] {
            assert_eq!(
                text(app.timeline(&request(KEY, from, to)).await),
                "error: profile text requires both from and to"
            );
        }
        let page = text(app.timeline(&request(KEY, FROM, TO)).await);
        let h = handle(&page);
        assert_eq!(text(app.timeline_page(&h, 0)), page);
        assert!(
            text(app.messages(&MessagesRequest {
                handle: &h,
                ..Default::default()
            }))
            .contains("m1 ")
        );
        // A profile without the key keeps its default window: 24 hours
        // before now.
        let plain = TimelineRequest {
            profile: "plain",
            key: "mailer",
            ..request(KEY, None, None)
        };
        let page = text(app.timeline(&plain).await);
        assert!(
            page.contains("| 2026-11-24 12:00:00..2026-11-25 12:00:00 UTC |"),
            "{page}"
        );
    });
}

#[test]
fn a_link_to_a_scanned_key_is_dropped_and_counted() {
    run(async {
        let app = app(4);
        let linked = |profile| TimelineRequest {
            profile,
            key: "failed",
            ..request(KEY, FROM, TO)
        };
        let page = text(app.timeline(&linked("to_scanned")).await);
        assert!(page.contains("links dropped 1"), "{page}");
        assert!(!page.contains("bob@example.com"), "{page}");
        assert!(!page.contains("follow:"), "{page}");
        assert!(!page.contains("<email:"), "{page}");
        // A link to a key shown as written prints as before.
        let page = text(app.timeline(&linked("to_written")).await);
        assert!(
            page.contains("follow: timeline(profile=written, key=bob@example.com) for r1"),
            "{page}"
        );
        assert!(!page.contains("links dropped"), "{page}");
    });
}

#[test]
fn profiles_say_the_window_is_required() {
    let listing = app(4).profiles().to_string();
    let text_block = listing.split_once("text").unwrap().1;
    assert!(
        text_block.contains("\n  window: from and to required"),
        "{listing}"
    );
    let plain_block = listing.split_once("plain").unwrap().1;
    let plain_block = plain_block
        .split_once("\ntext")
        .map_or(plain_block, |p| p.0);
    assert!(!plain_block.contains("window:"), "{listing}");
}
