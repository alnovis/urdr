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
    let mut safe = sanitizer.report(report(vec![("v", value)], Vec::new()), no_field);
    let value = safe.report.rows.remove(0).values.remove("v").unwrap();
    (value, safe.counts)
}

/// A resolver for reports whose values come from no field.
fn no_field(read: &FieldRef) -> Option<FieldDecision> {
    panic!("no field read is expected: {}", read.path)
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
        SafeValue::Hidden => "<hidden>".into(),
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
    let safe = sanitizer.report(report(Vec::new(), vec![event]), no_field);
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

mod fields {
    use std::cell::Cell;

    use urdr_model::id::identify;
    use urdr_model::message::{Level, Message};
    use urdr_model::raw::{FieldRef, Gap};
    use urdr_model::report::{Finding, Link};

    use super::*;
    use crate::sanitize::{LinkTarget, Protection, Whole};

    /// Text of the profile, as loading makes it.
    fn written(text: &str) -> ConfigText {
        serde_json::from_value(serde_json::json!(text)).unwrap()
    }

    /// A read of `path` in a record of its own.
    fn read(path: &str) -> FieldRef {
        let message = Message {
            time: "2026-11-29T10:00:00Z".parse().unwrap(),
            service: "checkout".into(),
            level: Level::Info,
            text: path.into(),
            fields: Default::default(),
        };
        FieldRef {
            message: identify(vec![message])[0].0,
            path: path.into(),
            in_text: false,
        }
    }

    /// A value read by the first of `reads`, standing for all of them.
    fn from(text: &str, group: &str, reads: &[&FieldRef]) -> Raw {
        raw(
            text,
            Origin::Field {
                group: group.into(),
                reads: reads.iter().map(|&r| r.clone()).collect(),
                own: reads.first().map(|&r| r.clone()),
            },
        )
    }

    /// The decision on each path, and how many times the app was asked.
    struct Fields {
        known: BTreeMap<String, Option<FieldDecision>>,
        asked: Cell<usize>,
    }

    impl Fields {
        fn new(known: &[(&str, Option<Protection>)]) -> Self {
            Self {
                known: known
                    .iter()
                    .map(|(path, p)| {
                        let decision = p.clone().map(|protection| FieldDecision {
                            protection,
                            whole: None,
                        });
                        (path.to_string(), decision)
                    })
                    .collect(),
                asked: Cell::new(0),
            }
        }

        /// `path`'s field holds `read` whole, which the card tokenizes as
        /// `card`.
        fn whole(mut self, path: &str, read: &str, card: &str) -> Self {
            let decision = self.known.get_mut(path).unwrap().as_mut().unwrap();
            decision.whole = Some(Whole {
                read: read.into(),
                card: card.into(),
            });
            self
        }

        fn resolve(&self) -> impl FnMut(&FieldRef) -> Option<FieldDecision> + '_ {
            |read| {
                self.asked.set(self.asked.get() + 1);
                self.known[&read.path].clone()
            }
        }
    }

    fn sanitize(config: &str, report: Report<Raw, ConfigText, Gap>, fields: &Fields) -> SafeReport {
        let config = Config::from_toml(config).unwrap();
        let profile = Profile::from_toml(PROFILE).unwrap();
        let detectors = Detectors::new(&config).unwrap();
        let tokens = Tokenizer::new(b"master", [7; 8]);
        let targets = BTreeMap::from([
            (
                "plain".to_string(),
                LinkTarget {
                    key: urdr_config::pattern::compile("^[0-9]+$").unwrap(),
                    category: None,
                },
            ),
            (
                "phones".to_string(),
                LinkTarget {
                    key: urdr_config::pattern::compile("^[0-9]+$").unwrap(),
                    category: Some("phone".into()),
                },
            ),
            // Keys of lower-case letters only, as an opaque token.
            (
                "words".to_string(),
                LinkTarget {
                    key: urdr_config::pattern::compile("^[a-z]+$").unwrap(),
                    category: Some("opaque".into()),
                },
            ),
            // One key, written with a combining accent or a composed one.
            (
                "decomposed".to_string(),
                LinkTarget {
                    key: urdr_config::pattern::compile(r"^cafe\x{301}$").unwrap(),
                    category: Some("opaque".into()),
                },
            ),
            (
                "composed".to_string(),
                LinkTarget {
                    key: urdr_config::pattern::compile(r"^caf\x{e9}$").unwrap(),
                    category: Some("opaque".into()),
                },
            ),
        ]);
        let sanitizer = Sanitizer::new(&config, &profile, &detectors, &tokens, Some("1042"))
            .unwrap()
            .with_links(targets);
        sanitizer.report(report, fields.resolve())
    }

    fn values(safe: &SafeReport) -> Vec<String> {
        safe.report.rows[0].values.values().map(shown).collect()
    }

    #[test]
    fn a_field_narrows_what_the_type_shows_and_never_widens_it() {
        let (open, phone, secret) = (read("a"), read("b"), read("c"));
        let fields = Fields::new(&[
            ("a", Some(Protection::Open)),
            ("b", Some(Protection::Category("opaque".into()))),
            ("c", Some(Protection::Secret)),
        ]);
        let report = report(
            vec![
                ("1", from("418", "seq", &[&open])),
                ("2", from("419", "seq", &[&phone])),
                ("3", from("Ivan", "note", &[&secret])),
                // An untyped group stays unshown, whatever its field.
                ("4", from("x", "untyped", &[&phone])),
            ],
            Vec::new(),
        );
        let safe = sanitize(CONFIG, report, &fields);
        assert_eq!(values(&safe), ["418", "<opaque>", "<secret>", "(untyped)"]);
        // rules-only keeps a text group omitted.
        let report = super::report(vec![("1", from("Ivan", "note", &[&secret]))], Vec::new());
        let safe = sanitize("text = \"rules-only\"", report, &fields);
        assert_eq!(values(&safe), ["(omitted)"]);
    }

    #[test]
    fn reads_that_agree_give_a_token_and_others_hide_the_value_once_asked() {
        let (phone, other, gone, open) = (read("a"), read("b"), read("c"), read("d"));
        let fields = Fields::new(&[
            ("a", Some(Protection::Category("opaque".into()))),
            ("b", Some(Protection::Secret)),
            ("c", None),
            ("d", Some(Protection::Open)),
        ]);
        let label = vec![
            Part::Text(written("seen ")),
            Part::Value(from("418", "seq", &[&phone])),
        ];
        let event = Event {
            message: ExternalId::from_position(0),
            outcome: Outcome::Note,
            label,
            category: None,
            ambiguous: false,
        };
        let report = report(
            vec![
                // The same read in a row and in a label.
                ("1", from("418", "seq", &[&phone, &open])),
                ("2", from("418", "seq", &[&phone, &other])),
                ("3", from("418", "seq", &[&gone])),
            ],
            vec![event],
        );
        let safe = sanitize(CONFIG, report, &fields);
        assert_eq!(values(&safe), ["<opaque>", "<hidden>", "<hidden>"]);
        assert_eq!(safe.counts.hidden, 2);
        // Four reads, each asked once though "a" comes three times.
        assert_eq!(fields.asked.get(), 4);
    }

    #[test]
    fn a_gap_range_shows_only_when_no_bound_around_it_is_protected() {
        let (open, secret) = (read("a"), read("b"));
        let fields = Fields::new(&[
            ("a", Some(Protection::Open)),
            ("b", Some(Protection::Secret)),
        ]);
        let gap = |first, last, reads: Vec<FieldRef>| Gap { first, last, reads };
        let mut with = report(Vec::new(), Vec::new());
        with.findings = vec![
            Finding::Gaps {
                check: 0,
                group: None,
                missing: vec![
                    gap(2, 3, Vec::new()),
                    gap(5, 6, vec![open.clone()]),
                    gap(8, 9, vec![open.clone(), secret.clone()]),
                ],
            },
            Finding::Gaps {
                check: 1,
                group: None,
                missing: vec![gap(11, 12, vec![secret.clone()])],
            },
        ];
        let safe = sanitize(CONFIG, with, &fields);
        // The second finding lost its only range and is gone.
        assert_eq!(
            safe.report.findings,
            [Finding::Gaps {
                check: 0,
                group: None,
                missing: vec![(2, 3), (5, 6)],
            }]
        );
    }

    #[test]
    fn a_link_keeps_a_protected_value_only_as_its_targets_token() {
        let phone = read("a");
        let fields = Fields::new(&[("a", Some(Protection::Category("phone".into())))]);
        let link = |profile: &str| Link {
            profile: written(profile),
            value: from("4915112345678", "seq", &[&phone]),
            rows: vec![0],
        };
        let mut with = report(Vec::new(), Vec::new());
        with.links = vec![link("plain"), link("phones")];
        let safe = sanitize(CONFIG, with, &fields);
        assert_eq!(safe.report.links.len(), 1);
        assert_eq!(safe.report.links[0].profile.as_str(), "phones");
        assert_eq!(shown(&safe.report.links[0].value), "<phone>");
        assert_eq!(safe.counts.links_dropped, 1);
    }

    #[test]
    fn a_whole_value_takes_the_cards_token_and_a_part_its_own() {
        // The field holds base64 the card decodes before its token.
        let field = read("a");
        let fields = Fields::new(&[("a", Some(Protection::Category("opaque".into())))])
            .whole("a", "Zm9vYmFy", "foobar");
        let shown_text = raw(
            "Zm9vYmFy",
            Origin::Field {
                group: "seq".into(),
                reads: vec![field.clone()],
                own: None,
            },
        );
        let report = report(
            vec![
                ("whole", from("Zm9vYmFy", "seq", &[&field])),
                ("part", from("Zm9v", "seq", &[&field])),
                // The value shown came from the text, for rows that read
                // the field: its own spelling makes the token.
                ("text", shown_text),
                // What the card tokenizes, as a typed group would.
                ("card", group("foobar", "order")),
                ("written", group("Zm9vYmFy", "order")),
                ("cut", group("Zm9v", "order")),
            ],
            Vec::new(),
        );
        let safe = sanitize(CONFIG, report, &fields);
        let value = |name: &str| safe.report.rows[0].values[name].clone();
        assert!(matches!(value("whole"), SafeValue::Token(_)));
        assert_eq!(value("whole"), value("card"));
        assert_eq!(value("part"), value("cut"));
        assert_eq!(value("text"), value("written"));
        assert_ne!(value("whole"), value("written"));
    }

    #[test]
    fn a_link_checks_and_tokenizes_the_value_the_card_tokenizes() {
        let field = read("a");
        let fields = Fields::new(&[("a", Some(Protection::Category("opaque".into())))])
            .whole("a", "Zm9vYmFy", "foobar");
        let mut with = report(vec![("card", group("foobar", "order"))], Vec::new());
        // As written, the value is no key of the target: decoded, it is.
        with.links = vec![Link {
            profile: written("words"),
            value: from("Zm9vYmFy", "seq", &[&field]),
            rows: vec![0],
        }];
        let safe = sanitize(CONFIG, with, &fields);
        assert_eq!(safe.counts.links_dropped, 0);
        assert_eq!(
            safe.report.links[0].value,
            safe.report.rows[0].values["card"]
        );
    }

    #[test]
    fn a_link_is_kept_only_when_following_it_finds_a_key() {
        // The card tokenizes "cafe" and a combining accent (U+0301) as they
        // are; following the link normalizes the key to a composed U+00E9.
        let field = read("a");
        let fields = Fields::new(&[("a", Some(Protection::Category("opaque".into())))]).whole(
            "a",
            "cafe%CC%81",
            "cafe\u{301}",
        );
        let value = from("cafe%CC%81", "seq", &[&field]);
        let mut with = report(vec![("card", value.clone())], Vec::new());
        with.links = ["decomposed", "composed"]
            .into_iter()
            .map(|profile| Link {
                profile: written(profile),
                value: value.clone(),
                rows: vec![0],
            })
            .collect();
        let safe = sanitize(CONFIG, with, &fields);
        // Only the target whose format takes the key it would get is kept,
        // with the card's token.
        assert_eq!(safe.counts.links_dropped, 1);
        assert_eq!(safe.report.links.len(), 1);
        assert_eq!(safe.report.links[0].profile.as_str(), "composed");
        assert_eq!(
            safe.report.links[0].value,
            safe.report.rows[0].values["card"]
        );
    }
}
