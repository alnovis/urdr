use std::collections::BTreeMap;

use urdr_config::config::Config;
use urdr_config::profile::Profile;
use urdr_config::template;
use urdr_model::id::ExternalId;
use urdr_model::report::{Event, Header, Outcome, Part, Row};

use super::*;
use crate::detect::Detectors;
use crate::token::Tokenizer;

const PROFILE: &str = r#"
key = '^[0-9]{1,20}$'
example = "1042"
stages = ["checkout"]

[types]
seq = "int"
total = "decimal"
note = "text"
buyer = { category = "name" }
order = { category = "opaque" }

[[rule]]
service = "checkout"
match = '^stored (?P<seq>[0-9]+)'
bind = "follows"
outcome = "note"
label = "stored {seq} for {key}"
category = "audit"

[[column]]
title = "Payment"
value = "{seq}"
format.enum = { 1 = "card", 2 = "cash" }
"#;

const CONFIG: &str = "[[category]]\nname = \"name\"\ncanonical = \"lower\"\n";

fn report(
    values: Vec<(&str, Raw)>,
    events: Vec<Event<Raw, ConfigText>>,
) -> Report<Raw, ConfigText, urdr_model::raw::Gap> {
    Report {
        header: Header {
            messages: 1,
            cut: 0,
        },
        columns: Vec::new(),
        rows: vec![Row {
            values: values
                .into_iter()
                .map(|(group, raw)| (group.to_string(), raw))
                .collect::<BTreeMap<_, _>>(),
            start: "2026-11-29T10:00:00Z".parse().unwrap(),
            messages: Vec::new(),
            events,
            cells: Vec::new(),
        }],
        unattached: Vec::new(),
        findings: Vec::new(),
        links: Vec::new(),
        services: Vec::new(),
    }
}

fn raw(text: &str, origin: Origin) -> Raw {
    Raw {
        text: text.into(),
        origin,
    }
}

fn group(text: &str, name: &str) -> Raw {
    raw(text, Origin::Group(name.into()))
}

/// The sanitized value of one raw value, and the counts.
fn one(config: &str, value: Raw) -> (SafeValue, ReportCounts) {
    let config = Config::from_toml(config).unwrap();
    let profile = Profile::from_toml(PROFILE).unwrap();
    let detectors = Detectors::new(&config).unwrap();
    let tokens = Tokenizer::new(b"master", [7; 8]);
    let sanitizer = Sanitizer::new(&config, &profile, &detectors, &tokens, Some("1042")).unwrap();
    let mut safe = sanitizer.report(report(vec![("v", value)], Vec::new()));
    let value = safe.report.rows.remove(0).values.remove("v").unwrap();
    (value, safe.counts)
}

/// Pieces written with tokens as `<category>`.
fn shown(value: &SafeValue) -> String {
    match value {
        SafeValue::Text { pieces, cut, .. } => {
            let text: String = pieces
                .iter()
                .map(|p| match p {
                    Piece::Text(t) => t.to_string(),
                    Piece::Token(t) => format!("<{}>", t.category()),
                    Piece::Key => "<key>".into(),
                })
                .collect();
            if *cut { format!("{text}...") } else { text }
        }
        SafeValue::Token(t) => format!("<{}>", t.category()),
        SafeValue::Key => "<key>".into(),
        SafeValue::Invalid => "<invalid>".into(),
        SafeValue::Omitted => "(omitted)".into(),
        SafeValue::Untyped => "(untyped)".into(),
    }
}

fn show(config: &str, value: Raw) -> (String, ReportCounts) {
    let (value, counts) = one(config, value);
    (shown(&value), counts)
}

#[test]
fn int_is_a_syntax_check_and_still_goes_through_detectors() {
    // Twenty digits: more than i64 holds, still an integer.
    let (out, counts) = show(CONFIG, group("12345678901234567890", "seq"));
    assert_eq!((out.as_str(), counts.invalid), ("12345678901234567890", 0));
    let (out, counts) = show(CONFIG, group("12a", "seq"));
    assert_eq!((out.as_str(), counts.invalid), ("<invalid>", 1));
    // A card number is an integer too.
    assert_eq!(show(CONFIG, group("4111111111111111", "seq")).0, "<card>");
    assert_eq!(show(CONFIG, group("-42", "seq")).0, "-42");
}

#[test]
fn decimal_takes_a_point_not_a_comma() {
    assert_eq!(show(CONFIG, group("12.50", "total")).0, "12.50");
    let (out, counts) = show(CONFIG, group("123,45", "total"));
    assert_eq!((out.as_str(), counts.invalid), ("<invalid>", 1));
}

#[test]
fn text_goes_through_detectors_and_is_cut_without_cutting_a_token() {
    assert_eq!(
        show(CONFIG, group("mail bob@example.com", "note")).0,
        "mail <email>"
    );
    // 71 characters, then a token counted at 5 + 19 = 24: it does not fit
    // and goes whole.
    let long = format!("{} bob@example.com", "a".repeat(70));
    let (out, counts) = show(CONFIG, group(&long, "note"));
    assert_eq!(out, format!("{} ...", "a".repeat(70)));
    assert_eq!(counts.cut, 1);
    let (out, _) = show(CONFIG, group(&"b".repeat(100), "note"));
    assert_eq!(out, format!("{}...", "b".repeat(80)));
}

#[test]
fn a_category_type_gives_a_token_or_the_key() {
    assert_eq!(show(CONFIG, group("Ivan Petrov", "buyer")).0, "<name>");
    assert_eq!(show(CONFIG, group("1042", "order")).0, "<key>");
}

#[test]
fn a_group_without_a_type_is_omitted() {
    assert_eq!(show(CONFIG, group("anything", "till")).0, "(untyped)");
}

#[test]
fn the_requested_key_and_services() {
    assert_eq!(show(CONFIG, raw("1042", Origin::Key)).0, "<key>");
    assert_eq!(show(CONFIG, raw("checkout", Origin::Service)).0, "checkout");
    assert_eq!(
        show(CONFIG, raw("worker-1a2b3c4d5e6f7a8b9c0d", Origin::Service)).0,
        "<opaque>"
    );
}

#[test]
fn rules_only_omits_text_values_and_keeps_typed_ones() {
    let strict = format!("text = \"rules-only\"\n{CONFIG}");
    assert_eq!(show(&strict, group("mail", "note")).0, "(omitted)");
    assert_eq!(show(&strict, group("418", "seq")).0, "418");
}

#[test]
fn money_pads_with_zeros_and_keeps_the_sign() {
    let amount = |text: &str, places: u8| shown(&one(CONFIG, group(text, "seq")).0.money(places));
    assert_eq!(amount("1250", 2), "12.50");
    assert_eq!(amount("5", 2), "0.05");
    assert_eq!(amount("-1250", 2), "-12.50");
    assert_eq!(amount("+7", 3), "0.007");
    assert_eq!(amount("1250", 0), "1250");
    // Text that is no integer is invalid; a token stays a token.
    assert_eq!(
        shown(&one(CONFIG, group("abc", "note")).0.money(2)),
        "<invalid>"
    );
    assert_eq!(amount("4111111111111111", 2), "<card>");
}

#[test]
fn enum_labels_replace_known_integers() {
    let profile = Profile::from_toml(PROFILE).unwrap();
    let Some(urdr_config::profile::Format::Enum(labels)) = &profile.columns[0].format else {
        panic!("enum format expected");
    };
    let label = |text: &str| shown(&one(CONFIG, group(text, "seq")).0.map_enum(labels));
    assert_eq!(label("1"), "card");
    assert_eq!(label("3"), "3");
    assert_eq!(shown(&SafeValue::Invalid.map_enum(labels)), "<invalid>");
}

#[test]
fn profile_strings_pass_as_written() {
    let config = Config::from_toml(CONFIG).unwrap();
    let profile = Profile::from_toml(PROFILE).unwrap();
    let detectors = Detectors::new(&config).unwrap();
    let tokens = Tokenizer::new(b"master", [7; 8]);
    let sanitizer = Sanitizer::new(&config, &profile, &detectors, &tokens, Some("1042")).unwrap();
    let rule = &profile.rules[0];
    let label = template::parts(rule.label.as_ref().unwrap())
        .into_iter()
        .map(|part| match part {
            template::Part::Text(text) => Part::Text(text),
            template::Part::Name(name) if name == "key" => Part::Value(raw("1042", Origin::Key)),
            template::Part::Name(name) => Part::Value(group("418", &name)),
        })
        .collect();
    let event = Event {
        message: ExternalId::from_position(0),
        outcome: Outcome::Note,
        label,
        category: rule.category.clone(),
        ambiguous: false,
    };
    let safe = sanitizer.report(report(Vec::new(), vec![event]));
    let event = &safe.report.rows[0].events[0];
    let label: String = event
        .label
        .iter()
        .map(|part| match part {
            Part::Text(text) => text.to_string(),
            Part::Value(value) => shown(value),
        })
        .collect();
    assert_eq!(label, "stored 418 for <key>");
    assert_eq!(event.category.as_ref().map(SafeText::as_str), Some("audit"));
}
