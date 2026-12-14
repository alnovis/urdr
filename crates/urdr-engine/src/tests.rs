use super::*;
use urdr_config::profile::Check;
use urdr_model::report::{Cell, EventRef, Finding};

const PROFILE: &str = r#"
key = '^[0-9.]{1,20}$'
example = "1042"
stages = ["order-api", "dedup-worker", "ledger-etl"]
links = [{ group = "payment_id", profile = "payments" }]

[entity]
pattern = '{key}_(?P<till>\d+)_(?P<seq>\d+)'
boundary = '[0-9_]'

[row]
identity = ["till", "seq"]
required = ["seq"]
create = "origin"
backfill = ["till"]

[types]
seq = "int"
till = "int"
tag = "int"
code = "int"
detail = "text"

[[rule]]
service = "order-api"
match = '^Order parsed\. Order: (?P<kind>\w+) \{'
role = "origin"
fields.seq = '(?m)^receiptNumber: "?(\d+)'
fields.till = '(?m)^tillId: "?(\d+)'
fields.total = '(?m)^total: "?(\d+)'
fields.payment_id = '(?m)^paymentId: "?([A-Za-z0-9-]+)'

[[rule]]
service = "order-api"
match = '^Store state not found'
bind = "follows"
outcome = "note"
label = "store state not found"

[[rule]]
service = "order-api"
match = '(?s)^Validation warning, .*warning: \[(?P<list>.*)\]'
each = { group = "list", match = '\{(?P<tag>\d+):(?P<code>\d+):(?P<detail>[^}]*)\}' }
bind = "follows"
outcome = "note"
tag = "warning"
label = "warning {tag}:{code} {detail}"

[[rule]]
service = "dedup-worker"
match = 'order is deduplicated'
bind = "entity"
outcome = "rejected"
label = "order is deduplicated"

[[rule]]
service = "ledger-etl"
match = '^Ignoring message from \d+ receipt (?P<seq>\d+) is already processed'
bind = "group"
outcome = "rejected"
label = "receipt {seq} is already processed"

[[rule]]
service = "ledger-etl"
match = '^Stored receipt (?P<seq>\d+)'
bind = "group"
outcome = "passed"
label = "stored for {key}"

[[check]]
kind = "duplicate"
value = "seq"
group_by = "till"
compare = ["kind", "total"]

[[check]]
kind = "gaps"
value = "seq"
group_by = "till"

[[check]]
kind = "tag"
tag = "warning"

[[check]]
kind = "missing"
from = "order-api"
to = "ledger-etl"

[[check]]
kind = "latency"
from = "order-api"
to = "ledger-etl"
max = "5s"
"#;

fn profile(create: &str) -> Profile {
    Profile::from_toml(&with_create(create)).unwrap()
}

/// PROFILE with `create`; under `mention` its origin rule is a plain one,
/// as an origin role makes no row there.
fn with_create(create: &str) -> String {
    let text = PROFILE.replace("create = \"origin\"", create);
    if create.contains("mention") {
        text.replacen("role = \"origin\"\n", "", 1)
    } else {
        text
    }
}

fn origin_profile() -> Profile {
    profile("create = \"origin\"")
}

fn message(time: &str, service: &str, text: &str) -> Message {
    Message {
        time: format!("2026-11-28T10:00:{time}Z").parse().unwrap(),
        service: service.into(),
        level: Default::default(),
        text: text.into(),
        fields: BTreeMap::new(),
    }
}

fn order(time: &str, till: Option<&str>, seq: &str) -> Message {
    let till = till.map(|t| format!("tillId: {t}\n")).unwrap_or_default();
    message(
        time,
        "order-api",
        &format!("Order parsed. Order: SALE {{\n{till}receiptNumber: \"{seq}\"\n}}"),
    )
}

fn run(profile: &Profile, messages: Vec<Message>) -> Report<Raw, ConfigText, Gap> {
    Engine::new(profile, "1042").unwrap().run(messages)
}

fn values(report: &Report<Raw, ConfigText, Gap>) -> Vec<BTreeMap<&str, &str>> {
    report
        .rows
        .iter()
        .map(|r| {
            r.values
                .iter()
                .map(|(k, v)| (k.as_str(), v.text.as_str()))
                .collect()
        })
        .collect()
}

fn describe(event: &Event<Raw, ConfigText>) -> String {
    let label: String = event
        .label
        .iter()
        .map(|part| match part {
            Part::Text(text) => text.to_string(),
            Part::Value(raw) => format!("[{}]", raw.text),
        })
        .collect();
    let outcome = match event.outcome {
        Outcome::Passed => "passed",
        Outcome::Rejected => "rejected",
        Outcome::Note => "note",
    };
    let ambiguous = if event.ambiguous { " (ambiguous)" } else { "" };
    format!("{} {outcome} {label}{ambiguous}", event.message)
}

fn events(report: &Report<Raw, ConfigText, Gap>) -> Vec<Vec<String>> {
    report
        .rows
        .iter()
        .map(|r| r.events.iter().map(describe).collect())
        .collect()
}

fn batch() -> Vec<Message> {
    vec![
        order("01", Some("7"), "418"),
        message("02", "dedup-worker", "order is deduplicated: 1042_7_418"),
        order("03", Some("7"), "418"),
        order("04", Some("8"), "419"),
        message("05", "ledger-etl", "Stored receipt 419"),
        message(
            "06",
            "order-api",
            "Order parsed. Order: SALE {\ntillId: 9\n}",
        ),
    ]
}

#[test]
fn every_origin_message_starts_a_row() {
    let report = run(&origin_profile(), batch());
    assert_eq!(
        values(&report),
        [
            BTreeMap::from([("kind", "SALE"), ("seq", "418"), ("till", "7")]),
            BTreeMap::from([("kind", "SALE"), ("seq", "418"), ("till", "7")]),
            BTreeMap::from([("kind", "SALE"), ("seq", "419"), ("till", "8")]),
        ]
    );
    let firsts: Vec<_> = report
        .rows
        .iter()
        .map(|r| r.messages[0].to_string())
        .collect();
    assert_eq!(firsts, ["m1", "m3", "m4"]);
}

#[test]
fn rows_from_the_first_mention_only() {
    let report = run(
        &profile("create = \"mention\""),
        vec![
            message("01", "a", "got 1042_7_418"),
            message("02", "b", "1042_07_0418 again, and 1042_7_419"),
            message("03", "c", "11042_7_420 is another store"),
        ],
    );
    assert_eq!(
        values(&report),
        [
            BTreeMap::from([("seq", "418"), ("till", "7")]),
            BTreeMap::from([("seq", "419"), ("till", "7")]),
        ]
    );
}

#[test]
fn rejection_goes_to_the_last_row_started_before_it() {
    let report = run(&origin_profile(), batch());
    assert_eq!(
        events(&report),
        [
            vec!["m2 rejected order is deduplicated (ambiguous)".to_string()],
            vec![],
            vec!["m5 passed stored for [1042]".to_string()],
        ]
    );
    assert_eq!(
        report.rows[0].messages,
        [ExternalId::from_position(0), ExternalId::from_position(1)]
    );
}

#[test]
fn passed_goes_to_the_first_row_and_rejected_after_both_to_the_last() {
    let report = run(
        &origin_profile(),
        vec![
            order("01", Some("7"), "418"),
            order("03", Some("7"), "418"),
            message("05", "ledger-etl", "Stored receipt 418"),
            message(
                "06",
                "ledger-etl",
                "Ignoring message from 7 receipt 418 is already processed",
            ),
        ],
    );
    assert_eq!(
        events(&report),
        [
            vec!["m3 passed stored for [1042] (ambiguous)".to_string()],
            vec!["m4 rejected receipt [418] is already processed (ambiguous)".to_string()],
        ]
    );
}

#[test]
fn an_event_before_its_row_still_finds_it() {
    let report = run(
        &origin_profile(),
        vec![
            message("01", "ledger-etl", "Stored receipt 418"),
            order("02", Some("7"), "418"),
        ],
    );
    assert_eq!(
        events(&report),
        [vec!["m1 passed stored for [1042]".to_string()]]
    );
}

#[test]
fn follows_takes_the_last_row_and_marks_ties() {
    let report = run(
        &origin_profile(),
        vec![
            message("00", "order-api", "Store state not found"),
            order("01", Some("7"), "418"),
            message("02", "order-api", "Store state not found"),
            order("03", Some("7"), "419"),
            message("03", "order-api", "Store state not found"),
        ],
    );
    let found = events(&report);
    assert_eq!(found[0], ["m3 note store state not found"]);
    // The note and the second order share a timestamp; which sorts first
    // depends on their hashes, and either way the note is ambiguous.
    assert_eq!(found[1].len(), 1);
    assert!(
        found[1][0].ends_with(" note store state not found (ambiguous)"),
        "{found:?}"
    );
    assert_eq!(
        report.unattached.iter().map(describe).collect::<Vec<_>>(),
        ["m1 note store state not found"]
    );
}

#[test]
fn each_item_is_an_event() {
    let report = run(
        &origin_profile(),
        vec![
            order("01", Some("7"), "418"),
            message(
                "02",
                "order-api",
                "Validation warning, order 1042_7_418\nwarning: [{12:3:sum mismatch}, {14:1:no vat}]",
            ),
        ],
    );
    assert_eq!(
        events(&report),
        [vec![
            "m2 note warning [12]:[3] [sum mismatch]".to_string(),
            "m2 note warning [14]:[1] [no vat]".to_string(),
        ]]
    );
    assert_eq!(report.rows[0].events[0].tag.as_deref(), Some("warning"));
}

#[test]
fn entity_binding_backfills_missing_identity() {
    let report = run(
        &origin_profile(),
        vec![
            order("01", None, "418"),
            message("02", "dedup-worker", "order is deduplicated: 1042_7_418"),
            message("03", "ledger-etl", "Stored receipt 418"),
        ],
    );
    assert_eq!(values(&report)[0]["till"], "7");
    assert_eq!(
        events(&report),
        [vec![
            "m2 rejected order is deduplicated".to_string(),
            "m3 passed stored for [1042]".to_string(),
        ]]
    );
}

#[test]
fn an_event_without_a_row_is_kept() {
    let report = run(
        &origin_profile(),
        vec![
            message(
                "01",
                "ledger-etl",
                "Ignoring message from 7 receipt 500 is already processed",
            ),
            message("02", "dedup-worker", "order is deduplicated, no id"),
        ],
    );
    assert!(report.rows.is_empty());
    assert_eq!(
        report.unattached.iter().map(describe).collect::<Vec<_>>(),
        [
            "m1 rejected receipt [500] is already processed",
            "m2 rejected order is deduplicated",
        ]
    );
}

#[test]
fn label_parts_keep_their_origin() {
    let report = run(&origin_profile(), batch());
    let label = &report.rows[2].events[0].label;
    assert_eq!(
        label[1],
        Part::Value(Raw {
            text: "1042".into(),
            origin: Origin::Key
        })
    );
    let report = run(
        &origin_profile(),
        vec![
            order("01", Some("7"), "418"),
            message(
                "02",
                "ledger-etl",
                "Ignoring message from 7 receipt 418 is already processed",
            ),
        ],
    );
    assert_eq!(
        report.rows[0].events[0].label[1],
        Part::Value(Raw {
            text: "418".into(),
            origin: Origin::Group("seq".into())
        })
    );
}

#[test]
fn a_value_read_from_a_field_keeps_where_it_was_read() {
    let profile = Profile::from_toml(
        r#"
key = '^[0-9]{1,20}$'
example = "1042"
links = [{ group = "card", profile = "cards" }]

[row]
identity = ["seq"]
create = "origin"

[types]
seq = "int"
till = "int"
card = "text"
code = "int"

[[rule]]
service = "order-api"
match = '^Order (?P<kind>\w+) stored'
role = "origin"
root = "body"
fields.seq = { field = "body.order.receipt" }
fields.till = { field = "terminal", match = '^till-(\d+)$' }
fields.card = { field = "payment.card" }

[[rule]]
service = "order-api"
match = '^Codes (?P<list>[0-9,]+)'
fields.code = { field = "codes" }
each = { group = "list", match = '(?P<code>\d+)' }
bind = "follows"
outcome = "note"
label = "code {code}"
"#,
    )
    .unwrap();
    let mut stored = message(
        "01",
        "order-api",
        r#"Order SALE stored {"order":{"receipt":417}}"#,
    );
    stored
        .fields
        .insert("terminal".into(), serde_json::json!("till-7"));
    stored
        .fields
        .insert("payment".into(), serde_json::json!({"card": "4242"}));
    let mut codes = message("02", "order-api", "Codes 11,12");
    codes.fields.insert("codes".into(), serde_json::json!("99"));
    // The ids the engine gives them, in the same order whatever the input.
    let id = identify(vec![stored.clone(), codes.clone()])[0].0;
    let report = run(&profile, vec![codes, stored]);
    let read = |path: &str, in_text: bool| FieldRef {
        message: id,
        path: path.into(),
        in_text,
    };
    let field = |group: &str, read: FieldRef| Origin::Field {
        group: group.into(),
        reads: vec![read.clone()],
        own: Some(read),
    };
    let row = &report.rows[0].values;
    // Into the JSON of the text, under the rule's root.
    assert_eq!(
        row["seq"].origin,
        field("seq", read("body.order.receipt", true))
    );
    // Cut by match: the part keeps the field it was cut from.
    assert_eq!(row["till"].text.as_str(), "7");
    assert_eq!(row["till"].origin, field("till", read("terminal", false)));
    // A group of the match has no field.
    assert_eq!(row["kind"].origin, Origin::Group("kind".into()));
    // A link carries it too.
    assert_eq!(
        report.links[0].value.origin,
        field("card", read("payment.card", false))
    );
    // An item of each comes from the value each parsed, a group of the
    // text: it replaces the group read from a field, and its field too.
    let labels: Vec<&Part<Raw, ConfigText>> = report.rows[0]
        .events
        .iter()
        .map(|event| &event.label[1])
        .collect();
    let code = |text: &str| {
        Part::Value(Raw {
            text: text.into(),
            origin: Origin::Group("code".into()),
        })
    };
    assert_eq!(labels, [&code("11"), &code("12")]);
}

#[test]
fn a_value_standing_for_several_rows_names_every_field_they_read() {
    let profile = Profile::from_toml(
        r#"
key = '^[0-9]{1,20}$'
example = "1042"
links = [{ group = "card", profile = "cards" }]

[row]
identity = ["seq"]
create = "origin"

[types]
seq = "int"
card = "text"

[[check]]
kind = "duplicate"
value = "card"

[[check]]
kind = "gaps"
value = "seq"

[[rule]]
service = "pay"
match = '^Paid (?P<seq>\d+) card (?P<card>\d+)'
role = "origin"

[[rule]]
service = "pay"
match = '^Charged'
role = "origin"
fields.seq = { field = "order.seq" }
fields.card = { field = "payment.card" }
"#,
    )
    .unwrap();
    let charged = |time: &str| {
        let mut m = message(time, "pay", "Charged");
        m.fields
            .insert("order".into(), serde_json::json!({"seq": 6}));
        m.fields
            .insert("payment".into(), serde_json::json!({"card": "4242"}));
        m
    };
    // The same card and the same number from the text of one row and a
    // field of another, the field's row first or last.
    for (text_at, field_at) in [("01", "02"), ("02", "01")] {
        let paid = message(text_at, "pay", "Paid 1 card 4242");
        let charged = charged(field_at);
        let middle = message("03", "pay", "Paid 3 card 5555");
        let other = message("04", "pay", "Paid 6 card 6666");
        let id = identify(vec![charged.clone()])[0].0;
        let read = |path: &str| FieldRef {
            message: id,
            path: path.into(),
            in_text: false,
        };
        let report = run(&profile, vec![paid, charged, middle, other]);
        let link = report
            .links
            .iter()
            .find(|link| link.value.text.as_str() == "4242")
            .unwrap();
        // Every read decides; the first row's own read is the value shown.
        let own = (field_at < text_at).then(|| read("payment.card"));
        let card = Origin::Field {
            group: "card".into(),
            reads: vec![read("payment.card")],
            own,
        };
        assert_eq!(link.value.origin, card, "text row at {text_at}");
        assert_eq!(link.rows.len(), 2);
        let Some(Finding::Duplicate { value, .. }) = report
            .findings
            .iter()
            .find(|f| matches!(f, Finding::Duplicate { .. }))
        else {
            panic!("a duplicate");
        };
        assert_eq!((value.text.as_str(), &value.origin), ("4242", &card));
        // Each range names only the two numbers around it: 1 and 3 come
        // from the text; 6 from a field of one row and the text of another.
        let Some(Finding::Gaps { missing, .. }) = report
            .findings
            .iter()
            .find(|f| matches!(f, Finding::Gaps { .. }))
        else {
            panic!("gaps");
        };
        let gap = |first, last, reads| Gap { first, last, reads };
        assert_eq!(
            missing,
            &[gap(2, 2, Vec::new()), gap(4, 5, vec![read("order.seq")])]
        );
    }
}

#[test]
fn reads_keep_the_order_they_first_come_in() {
    let read = |path: &str| FieldRef {
        message: identify(vec![message("01", "s", "t")])[0].0,
        path: path.into(),
        in_text: false,
    };
    let (a, b, c) = (read("a"), read("b"), read("c"));
    let input = [&b, &a, &b, &c, &a];
    assert_eq!(unique_reads(input.into_iter()), [b, a, c]);
}

#[test]
fn input_order_does_not_change_the_report() {
    let profile = origin_profile();
    let engine = Engine::new(&profile, "1042").unwrap();
    let mut shuffled = batch();
    shuffled.reverse();
    shuffled.swap(1, 4);
    assert_eq!(engine.run(shuffled), engine.run(batch()));
}

#[test]
fn services_are_counted_most_first() {
    let report = run(&origin_profile(), batch());
    let counts: Vec<_> = report
        .services
        .iter()
        .map(|s| (s.service.text.as_str(), s.messages))
        .collect();
    assert_eq!(
        counts,
        [("order-api", 4), ("dedup-worker", 1), ("ledger-etl", 1)]
    );
}

#[test]
fn field_values_come_from_paths_and_match_cuts_them() {
    let profile = Profile::from_toml(
        r#"
key = '^[0-9]{1,20}$'
example = "1042"

[row]
identity = ["seq"]
create = "origin"

[types]
seq = "int"
till = "int"

[[rule]]
service = "order-api"
match = '^Order stored'
role = "origin"
root = "body"
fields.seq = { field = "body.order.receipt" }
fields.till = { field = "terminal", match = '^till-(\d+)$' }
"#,
    )
    .unwrap();
    let mut m = message(
        "01",
        "order-api",
        r#"Order stored {"order":{"receipt":417}}"#,
    );
    m.fields
        .insert("terminal".into(), serde_json::json!("till-7"));
    let report = run(&profile, vec![m]);
    assert_eq!(
        values(&report),
        [BTreeMap::from([("seq", "417"), ("till", "7")])]
    );
}

#[test]
fn a_field_path_does_not_reach_into_a_jwt() {
    let profile = Profile::from_toml(
        r#"
key = '^[0-9]{1,20}$'
example = "1042"

[row]
identity = ["seq"]
create = "origin"

[types]
seq = "int"

[[rule]]
service = "order-api"
match = '^Order stored'
role = "origin"
fields.seq = { field = "auth.payload.sub" }
"#,
    )
    .unwrap();
    let stored = |auth: serde_json::Value| {
        let mut m = message("01", "order-api", "Order stored");
        m.fields.insert("auth".into(), auth);
        m
    };
    let plain = run(
        &profile,
        vec![stored(serde_json::json!({"payload": {"sub": "41"}}))],
    );
    assert_eq!(values(&plain), [BTreeMap::from([("seq", "41")])]);
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI0MSJ9.c2lnbmF0dXJl";
    fn has_jwt(tree: &urdr_model::tree::Tree<urdr_model::norm::NormText>) -> bool {
        use urdr_model::tree::{Layer, Tree};
        match tree {
            Tree::Decoded {
                layer: Layer::Jwt, ..
            } => true,
            Tree::Decoded { decoded, .. } => has_jwt(decoded),
            Tree::Object(entries) => entries.iter().any(|(_, v)| has_jwt(v)),
            Tree::Join(parts) | Tree::Array(parts) => parts.iter().any(has_jwt),
            _ => false,
        }
    }
    let fields = stored(serde_json::json!(jwt)).fields;
    assert!(has_jwt(&urdr_decode::tree::fields(&fields).tree));
    let report = run(&profile, vec![stored(serde_json::json!(jwt))]);
    assert!(
        values(&report).iter().all(|row| !row.contains_key("seq")),
        "{:?}",
        values(&report)
    );
}

fn sale(time: &str, till: &str, seq: &str, extra: &str) -> Message {
    message(
        time,
        "order-api",
        &format!("Order parsed. Order: SALE {{\ntillId: {till}\nreceiptNumber: {seq}\n{extra}}}"),
    )
}

fn seen(seconds: i64, rejected: bool) -> Cell {
    Cell::Seen {
        delay: jiff::SignedDuration::from_secs(seconds),
        rejected,
    }
}

#[test]
fn trace_cells_with_plain_mentions_rejections_and_skew() {
    let report = run(
        &origin_profile(),
        vec![
            sale("01", "7", "418", ""),
            message("02", "dedup-worker", "checking 1042_7_418"),
            message(
                "03",
                "ledger-etl",
                "Ignoring message from 7 receipt 419 is already processed",
            ),
            message("04", "ledger-etl", "Stored receipt 418"),
            sale("05", "7", "419", ""),
        ],
    );
    let ids = |row: usize| -> Vec<String> {
        report.rows[row]
            .messages
            .iter()
            .map(|m| m.to_string())
            .collect()
    };
    assert_eq!(ids(0), ["m1", "m2", "m4"]);
    assert_eq!(ids(1), ["m3", "m5"]);
    // order-api only created the rows: no trace point, so no column.
    let columns: Vec<&str> = report.columns.iter().map(|c| c.text.as_str()).collect();
    assert_eq!(columns, ["dedup-worker", "ledger-etl"]);
    assert_eq!(report.rows[0].cells, [seen(1, false), seen(3, false)]);
    assert_eq!(report.rows[1].cells, [Cell::Absent, seen(-2, true)]);
}

#[test]
fn duplicates_gaps_missing_and_latency() {
    let profile = origin_profile();
    // Config text comes only from a loaded profile: the duplicate check's
    // compare list is ["kind", "total"].
    let Check::Duplicate { compare, .. } = &profile.checks[0] else {
        panic!("the first check is duplicate");
    };
    let total = compare[1].clone();
    let report = run(
        &profile,
        vec![
            sale("01", "7", "418", "total: 100\n"),
            sale("02", "7", "0418", "total: 120\n"),
            sale("03", "7", "421", ""),
            sale("04", "8", "5", ""),
            message("09", "ledger-etl", "Stored receipt 418"),
        ],
    );
    let raw = |text: &str, group: &str| Raw {
        text: text.into(),
        origin: Origin::Group(group.into()),
    };
    assert_eq!(
        report.findings,
        [
            Finding::Duplicate {
                check: 0,
                group: Some(raw("7", "till")),
                value: raw("418", "seq"),
                rows: vec![0, 1],
                differ: vec![total],
            },
            Finding::Gaps {
                check: 1,
                group: Some(raw("7", "till")),
                missing: vec![Gap {
                    first: 419,
                    last: 420,
                    reads: Vec::new(),
                }],
            },
            Finding::Missing {
                check: 3,
                rows: vec![1, 2, 3],
            },
            Finding::Latency {
                check: 4,
                row: 0,
                delay: jiff::SignedDuration::from_secs(8),
            },
        ]
    );
}

#[test]
fn categories_rejections_levels_and_unattached_events() {
    let mut failing = message("05", "ledger-etl", "disk full");
    failing.level = urdr_model::message::Level::Error;
    let mut slow = message("06", "dedup-worker", "slow");
    slow.level = urdr_model::message::Level::Warn;
    let report = run(
        &origin_profile(),
        vec![
            sale("01", "7", "418", ""),
            message(
                "02",
                "order-api",
                "Validation warning, order 1042_7_418\nwarning: [{12:3:sum mismatch}]",
            ),
            message("03", "dedup-worker", "order is deduplicated: 1042_7_418"),
            message("04", "dedup-worker", "order is deduplicated, no id"),
            failing,
            slow,
        ],
    );
    let wanted = [
        Finding::Tag {
            check: 2,
            events: vec![EventRef::Row { row: 0, event: 0 }],
        },
        Finding::Rejected {
            events: vec![EventRef::Row { row: 0, event: 1 }, EventRef::Unattached(0)],
        },
        Finding::Levels {
            errors: vec![ExternalId::from_position(4)],
            warnings: vec![ExternalId::from_position(5)],
        },
    ];
    for finding in wanted {
        assert!(
            report.findings.contains(&finding),
            "{finding:?} not in {:?}",
            report.findings
        );
    }
}

#[test]
fn follow_up_links_per_distinct_value() {
    let report = run(
        &origin_profile(),
        vec![
            sale("01", "7", "418", "paymentId: p-1\n"),
            sale("02", "7", "419", "paymentId: p-1\n"),
            sale("03", "7", "420", "paymentId: p-2\n"),
            sale("04", "7", "421", ""),
        ],
    );
    let links: Vec<_> = report
        .links
        .iter()
        .map(|l| (l.profile.as_str(), l.value.text.as_str(), l.rows.clone()))
        .collect();
    assert_eq!(
        links,
        [
            ("payments", "p-1", vec![0, 1]),
            ("payments", "p-2", vec![2])
        ]
    );
}

#[test]
fn text_beyond_the_limit_is_not_matched_and_counted() {
    let long = format!(
        "Order parsed. Order: SALE {{\n{}\nreceiptNumber: 5\n}}",
        "a".repeat(MATCH_LIMIT)
    );
    let report = run(
        &origin_profile(),
        vec![message("01", "order-api", &long), sale("02", "7", "6", "")],
    );
    assert_eq!(
        report.header,
        Header {
            messages: 2,
            cut: 1
        }
    );
    assert_eq!(values(&report).len(), 1);
}

#[test]
fn origin_stage_shows_its_next_point_and_other_services_get_columns() {
    let report = run(
        &origin_profile(),
        vec![
            sale("01", "7", "418", ""),
            message("02", "order-api", "Store state not found"),
            message("03", "order-api", "response sent for 1042_7_418"),
            message("05", "email-svc", "mail for 1042_7_418"),
            message("04", "crpt-sender", "sent 1042_7_418"),
            sale("10", "7", "419", ""),
            message("12", "email-svc", "mail for 1042_7_419"),
        ],
    );
    // Stages without a trace point in any row have no column; the two extra
    // services have a median of 3 s each, and the tie goes by name.
    let columns: Vec<&str> = report.columns.iter().map(|c| c.text.as_str()).collect();
    assert_eq!(columns, ["order-api", "crpt-sender", "email-svc"]);
    // The note at 02 is not a trace point; the response at 03 is.
    assert_eq!(
        report.rows[0].cells,
        [seen(2, false), seen(3, false), seen(4, false)]
    );
    // Created at order-api and nothing else there: start, not "-".
    assert_eq!(
        report.rows[1].cells,
        [Cell::Start, Cell::Absent, seen(2, false)]
    );
}

#[test]
fn a_rule_can_name_its_stage() {
    let profile = Profile::from_toml(
        &PROFILE
            .replace(
                "label = \"stored for {key}\"",
                "label = \"stored for {key}\"\nstage = \"ledger stored\"",
            )
            .replace(
                "to = \"ledger-etl\"\nmax = \"5s\"",
                "to = \"ledger stored\"\nmax = \"5s\"",
            ),
    )
    .unwrap();
    let report = run(
        &profile,
        vec![
            sale("01", "7", "418", ""),
            message("02", "ledger-etl", "ledger got 1042_7_418"),
            message("09", "ledger-etl", "Stored receipt 418"),
        ],
    );
    let columns: Vec<&str> = report.columns.iter().map(|c| c.text.as_str()).collect();
    assert_eq!(columns, ["ledger-etl", "ledger stored"]);
    assert_eq!(report.rows[0].cells, [seen(1, false), seen(8, false)]);
    // Latency from the creation stage to the named stage counts from the start.
    assert!(report.findings.contains(&Finding::Latency {
        check: 4,
        row: 0,
        delay: jiff::SignedDuration::from_secs(8),
    }));
}

#[test]
fn rules_see_text_after_the_unicode_step() {
    // Full-width digits and a zero-width space inside the receipt number.
    let report = run(
        &origin_profile(),
        vec![message(
            "01",
            "order-api",
            "Order parsed. Order: SALE {\ntillId: \u{FF17}\nreceiptNumber: 41\u{200B}8\n}",
        )],
    );
    assert_eq!(values(&report)[0]["seq"], "418");
    assert_eq!(values(&report)[0]["till"], "7");
}

#[test]
fn rules_see_the_source_text_not_decoded_payloads() {
    // The rule matches the escaped quotes as they are written in the log;
    // the same payload written unescaped must not match it.
    let profile = Profile::from_toml(&format!(
        "{PROFILE}{}",
        r#"
[[rule]]
service = "audit-svc"
match = '^Audit receipt (?P<seq>\d+) payload=\{\\"seq\\":'
bind = "group"
outcome = "passed"
label = "audited"
"#
    ))
    .unwrap();
    let report = run(
        &profile,
        vec![
            order("01", Some("8"), "419"),
            message(
                "02",
                "audit-svc",
                r#"Audit receipt 419 payload={\"seq\":\"419\"}"#,
            ),
            message(
                "03",
                "audit-svc",
                r#"Audit receipt 419 payload={"seq":"419"}"#,
            ),
        ],
    );
    assert_eq!(events(&report), [vec!["m2 passed audited".to_string()]]);
}

#[test]
fn a_key_outside_the_profile_format_is_refused_without_echo() {
    let profile = origin_profile();
    let error = Engine::new(&profile, "10a42").err().unwrap();
    assert_eq!(
        error.to_string(),
        "key does not match the format of the profile"
    );
}

#[test]
fn a_filter_keeps_its_rows_and_those_without_the_group() {
    let profile = origin_profile();
    let batch = || {
        vec![
            order("01", Some("7"), "418"),
            order("02", Some("8"), "419"),
            order("03", None, "420"),
            // Unattached: one names till 8, one names no till.
            message("04", "dedup-worker", "order is deduplicated: 1042_8_777"),
            message(
                "05",
                "ledger-etl",
                "Ignoring message from 1042 receipt 999 is already processed",
            ),
        ]
    };
    for value in ["7", "007"] {
        let report = Engine::new(&profile, "1042")
            .unwrap()
            .filtered(Filter {
                group: "till".into(),
                value: value.into(),
            })
            .run(batch());
        let seqs: Vec<&str> = values(&report).iter().map(|v| v["seq"]).collect();
        assert_eq!(seqs, ["418", "420"], "till = {value}");
        let unattached: Vec<String> = report.unattached.iter().map(describe).collect();
        assert_eq!(
            unattached,
            ["m5 rejected receipt [999] is already processed"]
        );
        // Services count what was fetched, not what the filter kept.
        assert_eq!(report.header.messages, 5);
    }
}

/// The test profile with an expansion by the `trace` field and a payment
/// rule bound by it.
fn expand_profile(create: &str) -> Profile {
    let text = with_create(create).replacen(
        "[entity]",
        "expand = { field = \"trace\", match = '^[0-9a-f]{4}$' }\n\n[entity]",
        1,
    );
    Profile::from_toml(&format!(
        "{text}{}",
        r#"
[[rule]]
service = "payment"
match = '^Charged'
bind = "expand"
outcome = "passed"
label = "charged"
"#
    ))
    .unwrap()
}

fn traced(mut message: Message, trace: &str) -> Message {
    message.fields.insert("trace".into(), trace.into());
    message
}

#[test]
fn expansion_values_come_from_row_messages_and_must_match() {
    let profile = expand_profile("create = \"origin\"");
    let engine = Engine::new(&profile, "1042").unwrap();
    let expansion = engine.expansion(&identify(vec![
        traced(order("01", Some("7"), "418"), "aaaa"),
        traced(order("02", Some("8"), "419"), "bbbb"),
        traced(message("03", "ledger-etl", "Stored receipt 418"), "XYZ!"),
        // In no row: its value is not taken.
        traced(message("04", "payment", "Charged"), "cccc"),
    ]));
    assert_eq!(
        expansion,
        Expansion {
            values: vec!["aaaa".into(), "bbbb".into()],
            skipped: 1,
        }
    );
}

#[test]
fn expansion_takes_the_order_it_is_given() {
    // The first of two deduplications at one time fills the row's till;
    // the other then names another till and stays out of the row, and so
    // does its trace.
    let profile = expand_profile("create = \"origin\"");
    let engine = Engine::new(&profile, "1042").unwrap();
    let deduplicated = |till: &str, trace: &str, pad: usize| {
        let text = format!("order is deduplicated: 1042_{till}_418");
        let mut m = traced(message("02", "dedup-worker", &text), trace);
        m.fields.insert("pad".into(), pad.into());
        m
    };
    // The order identify gives, with the ids of messages that still have
    // a field the engine never reads, as a logical profile's records
    // keep the ids of what the source returned.
    let given = |pad: usize| {
        let mut sorted = identify(vec![
            order("01", None, "418"),
            deduplicated("7", "aaaa", pad),
            deduplicated("8", "bbbb", pad),
        ]);
        let seven_first = sorted[1].1.text.contains("_7_");
        for (_, m) in &mut sorted {
            m.fields.remove("pad");
        }
        (seven_first, sorted)
    };
    let found = |seven_first: bool| {
        (0..64)
            .map(given)
            .find(|(first, _)| *first == seven_first)
            .map(|(_, sorted)| sorted)
            .expect("a pad within 64 values puts either till first")
    };
    let (seven, eight) = (found(true), found(false));
    // The same messages, ordered only by the ids they came with.
    let messages = |sorted: &[(InternalId, Message)]| {
        let mut m: Vec<Message> = sorted.iter().map(|(_, m)| m.clone()).collect();
        m.sort_by(|a, b| a.text.cmp(&b.text));
        m
    };
    assert_eq!(messages(&seven), messages(&eight));
    assert_eq!(engine.expansion(&seven).values, ["aaaa"]);
    assert_eq!(engine.expansion(&eight).values, ["bbbb"]);
}

#[test]
fn an_expand_event_joins_the_row_that_carries_its_value() {
    let profile = expand_profile("create = \"origin\"");
    let report = run(
        &profile,
        vec![
            traced(order("01", Some("7"), "418"), "aaaa"),
            traced(order("02", Some("8"), "419"), "bbbb"),
            traced(message("03", "payment", "Charged"), "bbbb"),
            traced(message("04", "payment", "Charged"), "dddd"),
        ],
    );
    assert_eq!(
        events(&report),
        [Vec::<String>::new(), vec!["m3 passed charged".to_string()]]
    );
    let unattached: Vec<String> = report.unattached.iter().map(describe).collect();
    assert_eq!(unattached, ["m4 passed charged"]);
}

#[test]
fn a_shared_or_doubtful_value_makes_the_event_ambiguous() {
    let profile = expand_profile("create = \"origin\"");
    let shared = run(
        &profile,
        vec![
            traced(order("01", Some("7"), "418"), "aaaa"),
            traced(order("02", Some("8"), "419"), "aaaa"),
            traced(message("03", "payment", "Charged"), "aaaa"),
        ],
    );
    assert_eq!(events(&shared)[0], ["m3 passed charged (ambiguous)"]);

    // The value is carried only by a rejection that two rows of the same
    // receipt made ambiguous: the payment it brings is doubtful too.
    let doubtful = run(
        &profile,
        vec![
            order("01", Some("7"), "418"),
            order("02", Some("7"), "418"),
            traced(
                message("03", "dedup-worker", "order is deduplicated: 1042_7_418"),
                "eeee",
            ),
            traced(message("04", "payment", "Charged"), "eeee"),
        ],
    );
    let all: Vec<String> = events(&doubtful).concat();
    assert!(
        all.contains(&"m4 passed charged (ambiguous)".to_string()),
        "{all:?}"
    );
}

#[test]
fn expanded_messages_only_join_as_expand_events() {
    let profile = expand_profile("create = \"mention\"");
    let engine = Engine::new(&profile, "1042").unwrap();
    let first = traced(message("01", "order-api", "accepted 1042_7_418"), "aaaa");
    // From the expansion fetch: it mentions another receipt, which would
    // make a row of its own if it came from the first fetch.
    let other = traced(message("02", "order-api", "accepted 1042_9_500"), "aaaa");
    let payment = traced(message("03", "payment", "Charged"), "aaaa");
    let from_expansion = [other.clone(), payment.clone()];
    let sorted = identify(vec![first, other, payment]);
    let messages: Vec<&Message> = sorted.iter().map(|(_, m)| m).collect();
    let ids: Vec<InternalId> = sorted.iter().map(|(id, _)| *id).collect();
    let expanded: Vec<bool> = messages
        .iter()
        .map(|m| from_expansion.contains(m))
        .collect();
    let inputs: Vec<Input> = messages.iter().map(|m| Input::new(m, None)).collect();
    let report = engine.analyze(messages, &ids, inputs, &expanded).report;
    assert_eq!(values(&report).len(), 1, "no row from an expanded message");
    assert_eq!(events(&report), [vec!["m3 passed charged".to_string()]]);
    assert_eq!(report.rows[0].messages.len(), 2);
}

#[test]
fn a_mention_without_a_rule_can_carry_the_expansion_value() {
    let profile = expand_profile("create = \"origin\"");
    let engine = Engine::new(&profile, "1042").unwrap();
    // The row's only message with the trace is one no rule classifies; it
    // joins the row by its mention before expand events are bound.
    let origin = order("01", Some("7"), "418");
    let mention = traced(message("02", "audit", "seen 1042_7_418"), "aaaa");
    let payment = traced(message("03", "payment", "Charged"), "aaaa");
    let sorted = identify(vec![origin, mention, payment.clone()]);
    let messages: Vec<&Message> = sorted.iter().map(|(_, m)| m).collect();
    let ids: Vec<InternalId> = sorted.iter().map(|(id, _)| *id).collect();
    let expanded: Vec<bool> = messages.iter().map(|m| **m == payment).collect();
    let inputs: Vec<Input> = messages.iter().map(|m| Input::new(m, None)).collect();
    let report = engine.analyze(messages, &ids, inputs, &expanded).report;
    assert_eq!(events(&report), [vec!["m3 passed charged".to_string()]]);
    assert!(report.unattached.is_empty());
    assert_eq!(report.rows[0].messages.len(), 3);
}

#[test]
fn the_rule_that_applies_names_the_json_of_its_message() {
    let profile = Profile::from_toml(
        r#"
key = '^\d+$'
example = "1042"
expand = { field = "trace", match = '^[0-9a-f]{4}$' }

[row]
create = "origin"

[[rule]]
service = "order-api"
match = '^accepted (?P<seq>\d+)'
role = "origin"
root = "body"

[[rule]]
service = "order-api"
match = '^accepted'
root = "second"

[[rule]]
service = "payment"
match = '^Charged'
bind = "expand"
outcome = "passed"
label = "charged"
root = "pay"

[[rule]]
service = "payment"
match = '^Refused'
bind = "follows"
outcome = "note"
label = "refused"
root = "refusal"
"#,
    )
    .unwrap();
    let engine = Engine::new(&profile, "1042").unwrap();
    let refused = message("00", "payment", "Refused");
    let charged = traced(message("03", "payment", "Charged"), "aaaa");
    let refused_later = traced(message("04", "payment", "Refused"), "aaaa");
    let from_expansion = [charged.clone(), refused_later.clone()];
    let sorted = identify(vec![
        refused,
        message("01", "order-api", "accepted 7"),
        message("02", "order-api", "noise"),
        charged,
        refused_later,
    ]);
    let messages: Vec<&Message> = sorted.iter().map(|(_, m)| m).collect();
    let ids: Vec<InternalId> = sorted.iter().map(|(id, _)| *id).collect();
    let expanded: Vec<bool> = messages
        .iter()
        .map(|m| from_expansion.contains(m))
        .collect();
    let inputs: Vec<Input> = messages.iter().map(|m| Input::new(m, None)).collect();
    let analyzed = engine.analyze(messages, &ids, inputs, &expanded);
    // A note before any row finds none and keeps its rule's root.
    let unattached: Vec<String> = analyzed.report.unattached.iter().map(describe).collect();
    assert!(
        unattached.contains(&"m1 note refused".to_string()),
        "{unattached:?}"
    );
    assert_eq!(
        analyzed.roots,
        [
            Some("refusal".to_string()),
            // The first rule that applies, not a later one that also does.
            Some("body".to_string()),
            // No rule: the service's [[json_root]] names it.
            None,
            // From the expansion: an expansion rule applies.
            Some("pay".to_string()),
            // From the expansion, first matched by a rule that does not
            // apply there: no rule's root.
            None,
        ]
    );
}
