//! A value a rule reads from a field keeps the field's protection in the
//! report, as it has in the message card: through the engine, the record's
//! id and the app's resolver.

use std::path::{Path, PathBuf};

use jiff::Timestamp;
use urdr_app::{App, TimelineRequest};
use urdr_config::catalog::Catalog;
use urdr_sanitize::token::Tokenizer;

const PROFILE: &str = r#"
description = "orders of a shop"
key = '^[0-9]+$'
example = "1042"
search = [{ contains = "{key}" }]
layout = ["rows"]

[row]
identity = ["order"]
create = "origin"

[types]
order = "int"
code = "text"

[[rule]]
service = "shop"
match = '^Order (?P<order>[0-9]+) placed'
role = "origin"
fields.code = { field = "buyer.code" }

[[column]]
title = "Code"
value = "{code}"
"#;

/// One order whose buyer's code, written as `code`, a category of
/// config.toml protects.
fn fixture(name: &str, code: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/urdr-app-protection")
        .join(std::process::id().to_string());
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{name}.jsonl"));
    std::fs::write(
        &path,
        format!(
            r#"{{"time":"2026-11-25T10:00:00Z","service":"shop","level":"info","text":"Order 1042 placed","fields":{{"buyer":{{"code":"{code}"}}}}}}"#
        ),
    )
    .unwrap();
    path
}

fn at(text: &str) -> Timestamp {
    text.parse().unwrap()
}

fn run<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

/// The tokens of `category` in `text`, in order.
fn tokens<'t>(text: &'t str, category: &str) -> Vec<&'t str> {
    let start = format!("<{category}:");
    text.match_indices(&start)
        .map(|(i, _)| {
            let end = text[i..].find('>').unwrap();
            &text[i..=i + end]
        })
        .collect()
}

#[test]
fn a_protected_field_read_by_a_group_shows_the_cards_token_in_the_row() {
    // As written, and URL-encoded, which the card decodes before its token.
    for (name, code) in [("plain", "alpha bravo"), ("encoded", "alpha%20bravo")] {
        run(async {
            let source = format!(
                "[source.shop]\ntype = \"file\"\npath = \"{}\"\nformat = \"jsonl\"\n",
                fixture(name, code).display()
            );
            let config = "[categories]\n\"buyer.code\" = \"opaque\"\n";
            let catalog = Catalog::from_texts(config, &source, &[("orders", PROFILE)]).unwrap();
            let app = App::new(catalog, Tokenizer::new(b"master", [7; 8])).unwrap();
            let request = TimelineRequest {
                profile: "orders",
                key: "1042",
                source: "shop",
                from: Some(at("2026-11-25T09:00:00Z")),
                to: Some(at("2026-11-25T11:00:00Z")),
                now: at("2026-11-25T12:00:00Z"),
                filter: None,
            };
            let handle = app.open(&request).await.unwrap();
            let page = app.timeline_page(&handle, 0).unwrap();
            let page = page.as_str();
            let card = app.message(&handle, "m1").unwrap();
            let card = card.as_str();
            // The rule fired: the row is there, with the code in its column.
            assert!(page.contains("Code"), "{page}");
            let in_row = tokens(page, "opaque");
            let in_card = tokens(card, "opaque");
            assert_eq!(in_row.len(), 1, "{name}: {page}");
            assert_eq!(in_row, in_card, "{name}: {page}\n{card}");
            assert!(!page.contains("alpha") && !card.contains("alpha"));
        });
    }
}
