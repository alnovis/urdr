use super::*;

fn mapping(strip: Option<&str>) -> Mapping {
    Mapping {
        time: "timestamp".into(),
        service: vec!["service_name".into(), "source".into()],
        text: vec!["full_message".into(), "message".into()],
        level: "level".into(),
        strip_prefix: strip.map(str::to_string),
    }
}

#[test]
fn save_raw_messages_become_normalized() {
    let document = json!({"format": 1, "key": "1042", "messages": [
        {"timestamp": "2026-11-25T10:00:00.000Z", "service_name": "env-order-api",
         "message": "short", "full_message": "Order parsed", "level": 3, "till": 7},
        {"timestamp": "2026-11-25T10:00:01.000Z", "source": "ledger-etl",
         "message": "stored", "level": "6"},
    ]});
    let messages = convert(&document, &mapping(Some("env-"))).unwrap();
    assert_eq!(messages[0].service, "order-api");
    assert_eq!(messages[0].text, "Order parsed");
    assert_eq!(messages[0].level, urdr_model::message::Level::Error);
    assert_eq!(messages[0].fields.keys().collect::<Vec<_>>(), ["till"]);
    assert_eq!(messages[1].service, "ledger-etl");
    assert_eq!(messages[1].text, "stored");
    assert_eq!(messages[1].level, urdr_model::message::Level::Info);
}

#[test]
fn conversion_errors_carry_no_values() {
    let document = json!({"format": 1, "messages": [
        {"timestamp": "PLANTED-TIME", "service_name": "a", "message": "PLANTED-TEXT"},
    ]});
    let error = convert(&document, &mapping(None)).unwrap_err();
    assert_eq!(error, "message 1: timestamp not recognized");
    let error = convert(&json!({"format": 2}), &mapping(None)).unwrap_err();
    assert_eq!(error, "not a format-1 --save-raw file");
}

fn store() -> Value {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let profile = Profile::from_toml(
        &std::fs::read_to_string(root.join("profiles/store/profile.toml")).unwrap(),
    )
    .unwrap();
    let (messages, _) = load(&root.join("profiles/store/fixture.jsonl"), &mapping(None)).unwrap();
    parity_json(&profile, "1042", messages).unwrap()
}

#[test]
fn the_schema_on_the_store_fixture() {
    let ours = store();
    assert_eq!(rows(&ours), 6);
    let r2 = &ours["rows"][1];
    assert_eq!(r2["identity"], json!({"till": "7", "seq": "418"}));
    assert_eq!(r2["values"]["total"], "1500");
    assert_eq!(
        r2["cells"]["dedup-worker"],
        json!({"delay_ms": 1200, "rejected": true})
    );
    assert_eq!(ours["rows"][4]["cells"]["ledger-etl"], Value::Null);
    assert_eq!(
        r2["events"][0],
        json!({"service": "dedup-worker", "outcome": "rejected", "label": "order is deduplicated"})
    );
    let kinds: Vec<&str> = ours["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        [
            "category",
            "duplicate",
            "gaps",
            "latency",
            "levels",
            "missing",
            "rejected"
        ]
    );
}

/// The store JSON with three deliberate differences, and its checks in
/// another order, as a prototype might produce it.
fn prototype() -> Value {
    let mut theirs = store();
    theirs["rows"][1]["cells"]["ledger-etl"]["delay_ms"] = json!(3000);
    theirs["rows"][0]["values"]["total"] = json!("1201");
    let checks = theirs["checks"].as_array_mut().unwrap();
    checks.pop();
    checks.reverse();
    sort_checks(&mut theirs);
    theirs
}

fn divergence(path: &str, prototype: &str, urdr: &str) -> Divergence {
    Divergence {
        fixture: None,
        path: path.into(),
        prototype: prototype.into(),
        urdr: urdr.into(),
        reason: "test".into(),
    }
}

#[test]
fn prototype_columns_are_renamed_before_comparing() {
    let mut theirs = json!({"rows": [{"cells": {"pay-api": {"delay_ms": 95}, "other": null}}]});
    let columns = BTreeMap::from([("pay-api".to_string(), "pay-api response".to_string())]);
    rename_columns(&mut theirs, &columns);
    assert_eq!(
        theirs["rows"][0]["cells"],
        json!({"pay-api response": {"delay_ms": 95}, "other": null})
    );
}

#[test]
fn settings_parse_with_defaults() {
    let settings: Settings = toml::from_str(
        "profile = \"ported.toml\"\nfixtures = \"fixtures\"\ndumps = \"out\"\n\
         [mapping]\nlevel = \"severity\"\n[columns]\n\"pay-api\" = \"pay-api response\"\n",
    )
    .unwrap();
    let mapping = Mapping::from(settings.mapping);
    assert_eq!(mapping.level, "severity");
    assert_eq!(mapping.service, ["source"]);
    assert_eq!(mapping.text, ["full_message", "message"]);
    assert_eq!(settings.columns["pay-api"], "pay-api response");
    assert!(
        toml::from_str::<Settings>("profile = \"p\"\nfixtures = \"f\"\ndumps = \"d\"\nextra = 1\n")
            .is_err()
    );
}

#[test]
fn identical_documents_have_no_differences() {
    assert!(compare(&store(), &store()).is_empty());
}

#[test]
fn differences_are_found_explained_and_stale_entries_reported() {
    let differences = compare(&prototype(), &store());
    let paths: Vec<String> = differences.iter().map(|d| render(&d.path, false)).collect();
    assert_eq!(
        paths,
        [
            "checks[6]",
            "rows[0].values.total",
            "rows[1].cells.ledger-etl.delay_ms",
        ]
    );
    let entries = [
        divergence("rows[1].cells.ledger-etl.delay_ms", "3000", "2900"),
        divergence("rows[0].values.total", "\"1201\"", "\"9999\""),
        divergence("rows[9].start", "null", "null"),
    ];
    let judged = judge(&differences, &entries, "f1.json", false);
    assert_eq!(judged.differences, 3);
    assert_eq!(judged.unexplained, ["checks[6]", "rows[0].values.total"]);
    assert_eq!(judged.stale, ["rows[0].values.total", "rows[9].start"]);
}

#[test]
fn an_entry_for_another_fixture_does_not_apply() {
    let differences = compare(&prototype(), &store());
    let mut entry = divergence("rows[1].cells.ledger-etl.delay_ms", "3000", "2900");
    entry.fixture = Some("other.json".into());
    let judged = judge(&differences, &[entry], "f1.json", false);
    assert_eq!(judged.unexplained.len(), 3);
    assert!(judged.stale.is_empty());
}

#[test]
fn hidden_names_keep_the_schema_and_hide_the_profile() {
    let differences = compare(&prototype(), &store());
    let paths: Vec<String> = differences.iter().map(|d| render(&d.path, true)).collect();
    // Cells sort as dedup-worker, ledger-etl, order-api: ledger-etl is #1.
    assert_eq!(
        paths,
        [
            "checks[6]",
            "rows[0].values.#3",
            "rows[1].cells.#1.delay_ms"
        ]
    );
}
