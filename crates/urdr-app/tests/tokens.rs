//! Tokens as input (mcp.md, "Tokens as input"): a token this session
//! issued stands for its value as the key of a profile with that
//! key_category; nothing else does.

use std::path::Path;

use jiff::Timestamp;
use urdr_app::{App, MessagesRequest, TimelineRequest};
use urdr_config::catalog::Catalog;
use urdr_sanitize::token::Tokenizer;

fn root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

/// A profile keyed by a sensitive value of `category`.
fn sensitive(category: &str) -> String {
    format!(
        "key = '^pay-[0-9]+$'\nexample = \"pay-71\"\nkey_category = \"{category}\"\n\n\
         [[rule]]\nservice = \"payment-api\"\nmatch = '^stored'\n\
         bind = \"follows\"\noutcome = \"note\"\nlabel = \"stored\"\n"
    )
}

/// The store profile, whose payment_id links to `payments` (email), and
/// `customers` keyed by phone, over the store fixture.
fn session(seed: u8) -> App {
    session_over(seed, &root().join("profiles/store/fixture.jsonl"))
}

fn session_over(seed: u8, fixture: &Path) -> App {
    let store = std::fs::read_to_string(root().join("profiles/store/profile.toml")).unwrap();
    let sources = format!(
        "[source.app]\ntype = \"file\"\npath = '{}'\nformat = \"jsonl\"\n",
        fixture.display()
    );
    let payments = sensitive("email");
    let customers = sensitive("phone");
    let catalog = Catalog::from_texts(
        "",
        &sources,
        &[
            ("store", store.as_str()),
            ("payments", &payments),
            ("customers", &customers),
        ],
    )
    .unwrap();
    App::new(catalog, Tokenizer::new(b"master", [seed; 8])).unwrap()
}

fn timeline(app: &App, profile: &str, key: &str) -> String {
    let request = TimelineRequest {
        profile,
        key,
        source: "app",
        from: Some("2026-11-25T10:00:00Z".parse::<Timestamp>().unwrap()),
        to: Some("2026-11-25T10:30:00Z".parse().unwrap()),
        now: "2026-11-25T12:00:00Z".parse().unwrap(),
        filter: None,
    };
    match run(app.timeline(&request)) {
        Ok(page) => page.to_string(),
        Err(e) => format!("error: {}", e.text()),
    }
}

/// The token of the first follow-up link to `payments`.
fn follow_token(page: &str) -> String {
    let start = page
        .find("follow: timeline(profile=payments, key=")
        .unwrap_or_else(|| panic!("no link: {page}"))
        + "follow: timeline(profile=payments, key=".len();
    let rest = &page[start..];
    rest[..rest.find(')').unwrap()].to_string()
}

#[test]
fn a_followed_link_token_is_the_key_and_the_header_shows_it() {
    let app = session(7);
    let token = follow_token(&timeline(&app, "store", "1042"));
    assert!(token.starts_with("<email:"), "{token}");
    let page = timeline(&app, "payments", &token);
    assert!(!page.starts_with("error:"), "{page}");
    let header = page.lines().nth(1).unwrap();
    assert!(
        header.starts_with(&format!("key {token} | profile payments")),
        "{header}"
    );
}

#[test]
fn only_a_token_of_this_session_and_the_right_category_is_a_sensitive_key() {
    let app = session(7);
    let token = follow_token(&timeline(&app, "store", "1042"));
    assert!(
        timeline(&app, "payments", "pay-71")
            .starts_with("error: profile payments has a sensitive key (key_category)")
    );
    assert_eq!(
        timeline(&app, "store", &token),
        "error: profile store takes its key as written, not as a token"
    );
    assert_eq!(
        timeline(&app, "customers", &token),
        "error: profile customers takes a phone token as its key"
    );
    let other = session(8);
    assert_eq!(
        timeline(&other, "payments", &token),
        "error: the token was not issued in this session (another epoch, another session, or a typo); take it from this session's output"
    );
}

#[test]
fn contains_takes_a_token_as_it_is_printed() {
    let dir = root()
        .join("target/tokens-test")
        .join(std::process::id().to_string());
    std::fs::create_dir_all(&dir).unwrap();
    let fixture = dir.join("fixture.jsonl");
    let line = |minute: u32, text: &str| {
        format!(
            "{{\"time\":\"2026-11-25T10:{minute:02}:00Z\",\"service\":\"order-api\",\"level\":\"info\",\"text\":\"{text}\"}}\n"
        )
    };
    let lines = [
        line(1, "Store 1042 order for anna@example.com"),
        line(2, "Store 1042 order for boris@example.com"),
        line(3, "Store 1042 receipt for anna@example.com"),
    ];
    std::fs::write(&fixture, lines.concat()).unwrap();
    let app = session_over(7, &fixture);
    let page = timeline(&app, "store", "1042");
    let handle = page
        .strip_prefix("handle: ")
        .and_then(|rest| rest.split(' ').next())
        .unwrap();
    let all = app
        .messages(&MessagesRequest {
            handle,
            row: None,
            service: None,
            level: None,
            contains: None,
            offset: 0,
            limit: Some(200),
        })
        .unwrap()
        .to_string();
    let start = all.find("<email:").expect("an email token in the cards");
    let token = &all[start..start + all[start..].find('>').unwrap() + 1];
    let found = app
        .messages(&MessagesRequest {
            handle,
            row: None,
            service: None,
            level: None,
            contains: Some(token),
            offset: 0,
            limit: Some(200),
        })
        .unwrap()
        .to_string();
    let cards: Vec<&str> = found
        .lines()
        .filter(|l| l.starts_with('m') && !l.starts_with("messages on "))
        .collect();
    assert_eq!(cards.len(), 2, "{found}");
    assert!(cards.iter().all(|card| card.contains(token)), "{found}");
}
