use serde_json::{Value, json};
use urdr_config::config::Config;
use urdr_config::profile::Profile;
use urdr_decode::tree;
use urdr_model::message::{Level, Message};
use urdr_sanitize::detect::{Detectors, Piece};
use urdr_sanitize::sanitize::Sanitizer;
use urdr_sanitize::token::Tokenizer;

use super::*;

/// Sanitizes `messages` (second, service index, text, fields) under a
/// profile of `extra`, then takes their values.
fn values(extra: &str, messages: &[(u32, usize, &str, Value)]) -> Vec<String> {
    let config = Config::from_toml("").unwrap();
    let profile =
        Profile::from_toml(&format!("key = '^[0-9]+$'\nexample = \"1\"\n{extra}")).unwrap();
    let detectors = Detectors::new(&config).unwrap();
    let tokens = Tokenizer::new(b"master", [7; 8]);
    let sanitizer = Sanitizer::new(&config, &profile, &detectors, &tokens, None)
        .unwrap()
        .with_projections(&profile.service_value_paths());
    let safe: Vec<SafeMessage> = messages
        .iter()
        .map(|(second, _, text, fields)| {
            let message = Message {
                time: format!("2026-12-05T10:00:{second:02}Z").parse().unwrap(),
                service: "api".into(),
                level: Level::Info,
                text: (*text).into(),
                fields: serde_json::from_value(fields.clone()).unwrap(),
            };
            sanitizer.message(
                &message,
                &tree::text(&message.text).tree,
                &tree::fields(&message.fields).tree,
                None,
            )
        })
        .collect();
    let services: Vec<usize> = messages.iter().map(|m| m.1).collect();
    service_values(&safe, &services, profile.service_values.len())
        .iter()
        .map(show)
        .collect()
}

fn show(field: &FieldValues) -> String {
    let time = |t: jiff::Timestamp| t.strftime("%S").to_string();
    let mut parts: Vec<String> = field
        .values
        .iter()
        .map(|v| {
            format!(
                "{} {}..{} ({})",
                node(&v.node),
                time(v.first),
                time(v.last),
                v.messages
            )
        })
        .collect();
    if let Some(more) = field.more {
        parts.insert(
            more.after,
            format!(
                "+{} more {}..{}",
                more.values,
                time(more.first),
                time(more.last)
            ),
        );
    }
    if field.no_field > 0 {
        parts.push(format!("no field {}", field.no_field));
    }
    if field.not_scalar > 0 {
        parts.push(format!("not scalar {}", field.not_scalar));
    }
    format!("s{} f{}: {}", field.service, field.field, parts.join(" | "))
}

fn node(node: &SafeNode) -> String {
    match node {
        SafeNode::Text(pieces) => pieces
            .iter()
            .map(|p| match p {
                Piece::Text(text) => text.to_string(),
                Piece::Token(token) => format!("<{}>", token.category()),
                Piece::Key => "<key>".into(),
            })
            .collect(),
        SafeNode::Token(token) => format!("<{}>", token.category()),
        SafeNode::Number(n) => n.to_string(),
        other => format!("{other:?}"),
    }
}

const VERSION: &str = "allow = [\"version\", \"pod\"]\nservice_values = [\"version\", \"pod\"]\n";

#[test]
fn values_come_in_order_of_first_appearance_with_their_span() {
    let found = values(
        "allow = [\"version\"]\nservice_values = [\"version\"]\n",
        &[
            (1, 0, "x", json!({"version": "1.2"})),
            (2, 0, "x", json!({"version": "1.2"})),
            (3, 0, "x", json!({"version": "1.3"})),
            (4, 0, "x", json!({})),
            (5, 0, "x", json!({"version": {"major": 1}})),
            (6, 0, "x", json!({"version": "1.2"})),
        ],
    );
    assert_eq!(
        found,
        ["s0 f0: 1.2 01..06 (3) | 1.3 03..03 (1) | no field 1 | not scalar 1"]
    );
}

#[test]
fn every_service_and_field_apart_in_order() {
    let found = values(
        VERSION,
        &[
            (1, 1, "x", json!({"version": "2.0", "pod": "b-1"})),
            (2, 0, "x", json!({"version": "1.0"})),
        ],
    );
    assert_eq!(
        found,
        [
            "s0 f0: 1.0 02..02 (1)",
            "s0 f1: no field 1",
            "s1 f0: 2.0 01..01 (1)",
            "s1 f1: b-1 01..01 (1)",
        ]
    );
}

#[test]
fn many_values_keep_the_first_and_the_last() {
    let messages = |n: u32| -> Vec<(u32, usize, &'static str, Value)> {
        (1..=n)
            .map(|i| (i, 0, "x", json!({"version": format!("v{i}")})))
            .collect()
    };
    let profile = "allow = [\"version\"]\nservice_values = [\"version\"]\n";
    // One value left out would cost a line as long as the value: all stay.
    let eleven = values(profile, &messages(11));
    assert_eq!(eleven[0].matches(" | ").count(), 10);
    assert!(!eleven[0].contains("more"));
    assert_eq!(
        values(profile, &messages(12)),
        [
            "s0 f0: v1 01..01 (1) | v2 02..02 (1) | v3 03..03 (1) | +2 more 04..05 \
          | v6 06..06 (1) | v7 07..07 (1) | v8 08..08 (1) | v9 09..09 (1) \
          | v10 10..10 (1) | v11 11..11 (1) | v12 12..12 (1)"
        ]
    );
}

#[test]
fn tokens_group_by_value_and_a_message_counts_once() {
    let found = values(
        "allow = [\"owner\", \"body.id\"]\nservice_values = [\"owner\", \"body.id\"]\n\
         [[json_root]]\nservice = \"api\"\nroot = \"body\"\n",
        &[
            (
                1,
                0,
                r#"a {"id":"o-1"} b {"id":"o-1"}"#,
                json!({"owner": "ann@example.com"}),
            ),
            (2, 0, "x", json!({"owner": "ann@example.com"})),
            (3, 0, "x", json!({"owner": "bob@example.com"})),
        ],
    );
    assert_eq!(
        found,
        [
            "s0 f0: <email> 01..02 (2) | <email> 03..03 (1)",
            "s0 f1: o-1 01..01 (1) | no field 2",
        ]
    );
}
