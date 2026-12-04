//! `map` on the three shapes backends answer in, and what it refuses.

use jiff::Timestamp;
use urdr_model::message::Level;

use super::*;

fn utc() -> TimeZone {
    TimeZone::UTC
}

fn run(code: &str, body: &str, unit: Option<TimeUnit>) -> Result<Vec<Message>, MapError> {
    let tz = utc();
    Map::compile(code)
        .unwrap()
        .run(body.as_bytes(), 100, &Times { unit, tz: &tz })
}

fn at(time: &str) -> Timestamp {
    time.parse().unwrap()
}

const ROWS: &str = r#"{"messages": [
  {"message": {"timestamp": "2026-11-25T10:00:01.000Z", "source": "orders",
               "level": 3, "message": "order 1042 failed", "store_id": 1042}},
  {"message": {"timestamp": "2026-11-25 10:00:02", "source": "orders",
               "level": "INFO", "message": "order 1042 retried", "store_id": 1042}}
]}"#;

#[test]
fn rows_map_with_fields() {
    let messages = run(
        ".messages[].message | {time: .timestamp, service: .source, level, text: .message, fields: {store_id}}",
        ROWS,
        None,
    )
    .unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0].time, at("2026-11-25T10:00:01Z"));
    assert_eq!(messages[0].level, Level::Error);
    assert_eq!(messages[0].text.as_str(), "order 1042 failed");
    assert_eq!(messages[0].fields["store_id"], 1042);
    assert_eq!(messages[1].time, at("2026-11-25T10:00:02Z"));
    assert_eq!(messages[1].level, Level::Info);
}

#[test]
fn streams_map_with_nanoseconds_as_digit_strings() {
    let body = r#"{"data": {"result": [
      {"stream": {"app": "orders", "level": "warn"},
       "values": [["1795600801000000000", "order 1042 slow"],
                  ["1795600802500000000", "order 1042 done"]]}
    ]}}"#;
    let messages = run(
        ".data.result[] | .stream as $s | .values[] | {time: .[0], service: $s.app, level: $s.level, text: .[1]}",
        body,
        Some(TimeUnit::Ns),
    )
    .unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[1].time, at("2026-11-25T10:00:02.5Z"));
    assert_eq!(messages[1].service.as_str(), "orders");
    assert_eq!(messages[0].level, Level::Warn);
}

#[test]
fn columnar_frames_turn_into_rows() {
    let body = r#"{"results": {"A": {"frames": [
      {"schema": {"fields": [{"name": "time"}, {"name": "line"}, {"name": "app"}]},
       "data": {"values": [[1795600801000, 1795600802000],
                           ["order 1042 paid", "order 1042 shipped"],
                           ["billing", "delivery"]]}}
    ]}}}"#;
    let messages = run(
        ".results[].frames[] | .data.values | transpose[] | {time: .[0], text: .[1], service: .[2]}",
        body,
        Some(TimeUnit::Ms),
    )
    .unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0].time, at("2026-11-25T10:00:01Z"));
    assert_eq!(messages[1].service.as_str(), "delivery");
    assert_eq!(messages[1].level, Level::Unknown);
}

#[test]
fn numeric_time_needs_its_unit_and_takes_fractions() {
    let code = "{time: .t, service: \"s\", text: \"x\"}";
    assert_eq!(
        run(code, r#"{"t": 1795600801}"#, None).unwrap_err(),
        MapError::Output {
            output: 1,
            problem: "numeric time needs time_unit"
        }
    );
    assert_eq!(
        run(code, r#"{"t": "1795600801"}"#, None)
            .unwrap_err()
            .to_string(),
        "map output 1: numeric time needs time_unit"
    );
    let half = run(code, r#"{"t": "1795600801.5"}"#, Some(TimeUnit::S)).unwrap();
    assert_eq!(half[0].time, at("2026-11-25T10:00:01.5Z"));
    let float = run(code, r#"{"t": 1.7956008015e9}"#, Some(TimeUnit::S)).unwrap();
    assert_eq!(float[0].time, at("2026-11-25T10:00:01.5Z"));
    // A unit three orders off is a different time, not a guess.
    let ms = run(code, r#"{"t": 1795600801}"#, Some(TimeUnit::Ms)).unwrap();
    assert_eq!(ms[0].time, at("1970-01-21T18:46:40.801Z"));
}

#[test]
fn outputs_must_be_messages() {
    let problem = |code: &str| match run(code, ROWS, None) {
        Err(MapError::Output { output, problem }) => (output, problem),
        other => panic!("{other:?}"),
    };
    assert_eq!(problem(".messages[] | 1"), (1, "not an object"));
    assert_eq!(
        problem(".messages[].message | {time: .timestamp, service: .source}"),
        (1, "no text")
    );
    assert_eq!(
        problem(".messages[].message | {time: \"yesterday\", service: .source, text: .message}"),
        (1, "time is not a timestamp")
    );
    assert_eq!(
        problem(
            ".messages[].message | {time: .timestamp, service: .source, text: .message, msg: 1}"
        ),
        (1, "a key other than time, service, level, text, fields")
    );
    assert_eq!(
        problem(".messages[].message | {time: .timestamp, service: .source, text: .store_id}"),
        (1, "text is not a string")
    );
}

#[test]
fn runtime_errors_never_quote_the_data() {
    let error = run(".messages[].message | .message + 1", ROWS, None).unwrap_err();
    assert_eq!(error, MapError::Failed { output: 1 });
    assert!(!error.to_string().contains("1042"));
}

#[test]
fn more_outputs_than_max_refuse() {
    let tz = utc();
    let map =
        Map::compile(".messages[].message | {time: .timestamp, service: .source, text: .message}")
            .unwrap();
    let times = Times {
        unit: None,
        tz: &tz,
    };
    assert_eq!(
        map.run(ROWS.as_bytes(), 1, &times).unwrap_err(),
        MapError::TooMany { max: 1 }
    );
    assert_eq!(map.run(ROWS.as_bytes(), 2, &times).unwrap().len(), 2);
    // An endless generator stops at the limit too.
    let endless =
        Map::compile("repeat({time: \"2026-11-25T10:00:00Z\", service: \"s\", text: \"x\"})")
            .unwrap();
    assert_eq!(
        endless.run(b"null", 5, &times).unwrap_err(),
        MapError::TooMany { max: 5 }
    );
}

#[test]
fn a_deeply_nested_response_is_an_error_not_a_crash() {
    let deep = "[".repeat(1_000_000);
    let error = run(".", &deep, None).unwrap_err();
    assert!(matches!(error, MapError::NotJson { .. }), "{error:?}");
    assert_eq!(
        run(".", "{\"a\": tru}", None).unwrap_err(),
        MapError::NotJson { at: 9 }
    );
}

#[test]
fn compile_errors_point_into_the_expression() {
    let error = Map::compile(".a |\n  {time: .b").err().unwrap();
    assert!(error.starts_with("expected "), "{error}");
    assert!(error.contains("at line 2"), "{error}");
    assert_eq!(
        Map::compile(".a | nosuch").err().unwrap(),
        "undefined filter nosuch at line 1, column 6"
    );
}

#[test]
fn the_environment_and_side_effects_are_left_out() {
    for code in [
        "env",
        "$ENV",
        "halt",
        "halt_error",
        "debug",
        "stderr",
        "input",
    ] {
        assert!(Map::compile(code).is_err(), "{code} compiled");
    }
}

#[test]
fn records_are_read_as_the_record_reader_reads_one() {
    let mapping = Mapping {
        time: "timestamp".into(),
        service: vec!["source".into()],
        strip_service_prefix: None,
        level: vec!["level".into()],
        text: vec!["message".into()],
        drop: vec!["timestamp".into(), "message".into()],
        drop_prefixes: Vec::new(),
    };
    let tz = utc();
    let times = Times {
        unit: None,
        tz: &tz,
    };
    let map = Map::records(".messages[].message", mapping.clone()).unwrap();
    let messages = map.run(ROWS.as_bytes(), 100, &times).unwrap();
    let body: Value = serde_json::from_str(ROWS).unwrap();
    let each: Vec<Message> = body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| record::read(&m["message"], &mapping, None, &tz).unwrap())
        .collect();
    assert_eq!(messages, each);
    assert_eq!(messages[0].service.as_str(), "orders");
    assert_eq!(messages[0].level, Level::Error);
    assert!(messages[0].fields.contains_key("source"));
    // A problem of one record names its output, as for map.
    let broken = r#"{"messages": [{"message": {"timestamp": "now"}}]}"#;
    assert_eq!(
        map.run(broken.as_bytes(), 100, &times).unwrap_err(),
        MapError::Output {
            output: 1,
            problem: "time is not a timestamp"
        }
    );
}
