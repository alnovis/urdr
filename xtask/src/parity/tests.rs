use super::*;

/// A `[mapping]` of the settings, read with its first rule: the fields
/// read leave `fields`.
fn mapping(strip: Option<&str>) -> Reading {
    Reading::from(MappingSettings {
        service: Some(Names::Many(vec!["service_name".into(), "source".into()])),
        strip_service_prefix: strip.map(str::to_string),
        ..MappingSettings::default()
    })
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
    assert_eq!(error, "message 1: time is not a timestamp");
    // A [mapping] of the settings takes a numeric time's unit from its
    // size, as before; a source's time_unit is strict.
    let numeric = json!({"format": 1, "messages": [
        {"timestamp": 1_764_064_800_000_i64, "message": "ms"},
        {"timestamp": "1764064800", "message": "s"},
        {"timestamp": " 1764064800 ", "message": "spaced"},
    ]});
    let messages = convert(&numeric, &mapping(None)).unwrap();
    assert_eq!(messages[0].time, messages[1].time);
    assert_eq!(messages[2].time, messages[1].time);
    assert_eq!(messages[0].time.as_second(), 1_764_064_800);
    let strict = Reading {
        guess_unit: false,
        ..mapping(None)
    };
    assert_eq!(
        convert(&numeric, &strict).unwrap_err(),
        "message 1: numeric time needs time_unit"
    );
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
    assert_eq!(settings.columns["pay-api"], "pay-api response");
    let mapping = Reading::from(settings.mapping.unwrap()).mapping;
    assert_eq!(mapping.level, ["severity"]);
    assert_eq!(mapping.service, ["source"]);
    assert_eq!(mapping.text, ["full_message", "message"]);
    assert_eq!(
        mapping.drop,
        ["timestamp", "source", "full_message", "message", "severity"]
    );
    assert!(
        toml::from_str::<Settings>("profile = \"p\"\nfixtures = \"f\"\ndumps = \"d\"\nextra = 1\n")
            .is_err()
    );
}

/// Settings over a config directory of the test `test` with three
/// sources; each test has its own, since tests run in parallel.
fn source_settings(test: &str, extra: &str) -> (Settings, PathBuf) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../target/xtask-parity")
        .join(std::process::id().to_string())
        .join(test);
    std::fs::create_dir_all(dir.join("urdr/sources")).unwrap();
    std::fs::write(
        dir.join("urdr/sources/all.toml"),
        r#"
[source.qa]
type = "http"
url = "https://logs.example"
query = "lucene"
time_unit = "ms"
tz = "Europe/Berlin"
records = ".hits[]"
request = { path = "/search", params = { q = "{query}" } }
[source.qa.mapping]
time = "t"
service = ["app", "source"]
level = ["app_level", "log_level"]
text = "msg"
drop = ["t", "msg"]

[source.jq]
type = "http"
url = "https://logs.example"
query = "lucene"
map = ".hits[]"
request = { path = "/search", params = { q = "{query}" } }

[source.file]
type = "file"
path = "a.jsonl"
format = "jsonl"
"#,
    )
    .unwrap();
    // A broken profile does not stop a run that reads only sources.
    std::fs::create_dir_all(dir.join("urdr/profiles")).unwrap();
    std::fs::write(dir.join("urdr/profiles/broken.toml"), "key = 1\n").unwrap();
    let text =
        format!("profile = \"p\"\nfixtures = \"f\"\ndumps = \"d\"\nconfig_dir = \"urdr\"\n{extra}");
    (toml::from_str(&text).unwrap(), dir)
}

#[test]
fn a_source_gives_its_mapping_and_its_time_settings() {
    let (mut settings, base) = source_settings("gives", "source = \"qa\"\n");
    let reading = settings.reading(&base).unwrap();
    assert_eq!(reading.mapping.service, ["app", "source"]);
    assert_eq!(reading.mapping.drop, ["t", "msg"]);
    assert_eq!(reading.unit, Some(TimeUnit::Ms));
    assert_eq!(reading.tz, TimeZone::get("Europe/Berlin").unwrap());
    // The record reader of the live fetch, read fields kept but dropped.
    let document = json!({"format": 1, "key": "1042", "messages": [
        {"t": 1_796_000_000_000_i64, "app": "", "source": "orders", "app_level": "",
         "log_level": "WARN", "msg": "placed", "till": 7},
    ]});
    let messages = convert(&document, &reading).unwrap();
    assert_eq!(messages[0].service.as_str(), "orders");
    assert_eq!(messages[0].level, urdr_model::message::Level::Warn);
    assert_eq!(messages[0].time.as_millisecond(), 1_796_000_000_000);
    let keys: Vec<&str> = messages[0].fields.keys().map(String::as_str).collect();
    assert_eq!(keys, ["app", "app_level", "log_level", "source", "till"]);
}

#[test]
fn a_source_that_cannot_give_a_mapping_is_named() {
    let error = |extra: &str| {
        let (mut settings, base) = source_settings("refused", extra);
        settings.reading(&base).err().unwrap()
    };
    assert_eq!(
        error("source = \"qa\"\n[mapping]\nlevel = \"x\"\n"),
        "source and [mapping] exclude each other: name one"
    );
    assert!(
        error("source = \"jq\"\n").starts_with("source jq reads its answer by map;"),
        "{}",
        error("source = \"jq\"\n")
    );
    assert!(error("source = \"file\"\n").starts_with("source file is a file source;"));
    assert!(error("source = \"nope\"\n").starts_with("source nope is not configured in "));
}

#[test]
fn settings_name_the_prototype_or_a_baseline() {
    let against = |extra: &str| {
        let mut settings: Settings =
            toml::from_str(&format!("profile = \"p\"\nfixtures = \"f\"\n{extra}")).unwrap();
        settings.against(Path::new("/base"))
    };
    match against("dumps = \"out\"\n[columns]\n\"a\" = \"b\"\n").unwrap() {
        Against::Prototype { dumps, columns, .. } => {
            assert_eq!(dumps, Path::new("/base/out"));
            assert_eq!(columns["a"], "b");
        }
        Against::Baseline(_) => panic!("dumps name the prototype"),
    }
    match against("baseline = \"frozen\"\n").unwrap() {
        Against::Baseline(dir) => assert_eq!(dir, Path::new("/base/frozen")),
        Against::Prototype { .. } => panic!("baseline names a baseline"),
    }
    let refused = |extra: &str| against(extra).err().unwrap();
    assert_eq!(
        refused("dumps = \"out\"\nbaseline = \"frozen\"\n"),
        "dumps and baseline exclude each other: name one"
    );
    assert_eq!(
        refused(""),
        "name dumps (the prototype's) or baseline (urdr's own)"
    );
    let prototype_only =
        "columns and divergences are for the prototype's dumps; a baseline is urdr's own output";
    assert_eq!(
        refused("baseline = \"frozen\"\n[columns]\n\"a\" = \"b\"\n"),
        prototype_only
    );
    assert_eq!(
        refused("baseline = \"frozen\"\ndivergences = \"d.toml\"\n"),
        prototype_only
    );
}

/// An empty directory of the test `test` under target/.
fn scratch(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../target/xtask-parity")
        .join(std::process::id().to_string())
        .join(test);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn a_baseline_is_written_compared_and_a_changed_run_left_beside_it() {
    let dir = scratch("baseline");
    let new = dir.join("new/f1.json");
    let ours = store();
    let none = baseline(&dir, "f1", &ours, false).unwrap();
    assert!(!none.found);
    assert_eq!(none.summary, "no baseline; --bless writes it");
    // --bless makes the directory and the baseline.
    bless(&dir.join("made"), &[("f1".into(), ours.clone())]).unwrap();
    assert!(dir.join("made/f1.json").exists());
    bless(&dir, &[("f1".into(), ours.clone())]).unwrap();
    // The baseline of a fixture named f1.new is not the changed output of
    // f1.
    std::fs::write(dir.join("f1.new.json"), "{}\n").unwrap();
    let same = baseline(&dir, "f1", &ours, false).unwrap();
    assert_eq!(same.summary, "rows urdr 6, baseline 6; differences 0");
    assert!(same.changed.is_empty() && same.found);
    assert!(!new.exists());
    // A changed run is named by its paths and left in new/<name>.json.
    let changed = baseline(&dir, "f1", &prototype(), false).unwrap();
    assert_eq!(
        changed.changed,
        [
            "checks[6]",
            "rows[0].values.total",
            "rows[1].cells.ledger-etl.delay_ms"
        ]
    );
    assert_eq!(
        serde_json::from_str::<Value>(&std::fs::read_to_string(&new).unwrap()).unwrap(),
        prototype()
    );
    let hidden = baseline(&dir, "f1", &prototype(), true).unwrap();
    assert_eq!(hidden.changed[2], "rows[1].cells.#1.delay_ms");
    // The same run again removes it, and the other fixture's baseline
    // stays.
    let again = baseline(&dir, "f1", &ours, false).unwrap();
    assert!(again.changed.is_empty());
    assert!(!new.exists());
    assert_eq!(
        std::fs::read_to_string(dir.join("f1.new.json")).unwrap(),
        "{}\n"
    );
}

/// A `--save-raw` file of the store profile's key with one message per
/// text.
fn save_raw(texts: &[&str]) -> String {
    let messages: Vec<Value> = texts
        .iter()
        .map(|text| json!({"timestamp": "2026-11-25T10:00:00Z", "source": "order-api", "message": text, "level": "info"}))
        .collect();
    json!({"format": 1, "key": "1042", "messages": messages}).to_string()
}

#[test]
fn a_failed_bless_leaves_every_baseline_as_it_was() {
    let dir = scratch("bless");
    std::fs::create_dir_all(dir.join("fixtures")).unwrap();
    let profile = Path::new(env!("CARGO_MANIFEST_DIR")).join("../profiles/store/profile.toml");
    let config = dir.join("parity.toml");
    std::fs::write(
        &config,
        format!(
            "profile = {:?}\nfixtures = \"fixtures\"\nbaseline = \"baseline\"\n",
            profile.to_str().unwrap()
        ),
    )
    .unwrap();
    let fixture = |name: &str, text: &str| {
        std::fs::write(dir.join("fixtures").join(name), text).unwrap();
    };
    let frozen = || std::fs::read_to_string(dir.join("baseline/f1.json")).unwrap();
    let args = |bless: bool| Args {
        config: config.clone(),
        hide_names: false,
        bless,
    };
    let note = "Store state not found for store 1042";
    let accepted = "accepted 1042_7_417";
    fixture("f1.json", &save_raw(&[note]));
    fixture("f2.json", &save_raw(&[accepted]));
    assert_eq!(run(&args(true)).unwrap(), ExitCode::SUCCESS);
    let first = frozen();
    // f1 changes; f2 has a message urdr's terms would not fetch.
    fixture("f1.json", &save_raw(&[note, note]));
    fixture("f2.json", &save_raw(&[accepted, "unrelated"]));
    assert_eq!(run(&args(true)).unwrap(), ExitCode::FAILURE);
    assert_eq!(frozen(), first);
    // f2 no longer reads at all.
    fixture("f2.json", "not json");
    assert!(run(&args(true)).is_err());
    assert_eq!(frozen(), first);
    // The change of f1 is real: a run without --bless sees it.
    fixture("f2.json", &save_raw(&[accepted]));
    assert_eq!(run(&args(false)).unwrap(), ExitCode::FAILURE);
    // With f2 fixed --bless passes, and f1's baseline moves.
    assert_eq!(run(&args(true)).unwrap(), ExitCode::SUCCESS);
    assert_ne!(frozen(), first);
    assert_eq!(run(&args(false)).unwrap(), ExitCode::SUCCESS);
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
