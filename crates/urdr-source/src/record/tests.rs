use serde_json::json;

use super::*;

fn graylog() -> Mapping {
    Mapping {
        time: "timestamp".into(),
        service: vec!["application".into(), "facility".into(), "source".into()],
        strip_service_prefix: Some("default-".into()),
        level: vec!["app_level".into(), "log_level".into(), "level".into()],
        text: vec!["full_message".into(), "message".into()],
        drop: vec!["timestamp".into(), "message".into(), "_id".into()],
        drop_prefixes: vec!["gl2_".into()],
    }
}

fn read_utc(record: Value) -> Result<Message, &'static str> {
    read(&record, &graylog(), None, &TimeZone::UTC)
}

#[test]
fn each_part_takes_its_first_field_with_a_value() {
    let message = read_utc(json!({
        "timestamp": "2026-12-04T07:34:20.776Z",
        "application": "",
        "facility": "default-orders",
        "source": "node-1",
        "app_level": "  ",
        "log_level": "WARN",
        "full_message": "",
        "message": "  started  ",
        "_id": "x",
        "gl2_source_input": "y",
        "kubernetes_pod_name": "orders-7d9f8b6c5d-x7k2p"
    }))
    .unwrap();
    assert_eq!(message.time.to_string(), "2026-12-04T07:34:20.776Z");
    // Blank values are passed over; the value taken keeps its spaces.
    assert_eq!(message.service.as_str(), "orders");
    assert_eq!(message.level, Level::Warn);
    assert_eq!(message.text.as_str(), "  started  ");
    // Fields read stay unless dropped.
    let keys: Vec<&str> = message.fields.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "app_level",
            "application",
            "facility",
            "full_message",
            "kubernetes_pod_name",
            "log_level",
            "source"
        ]
    );
}

#[test]
fn an_unknown_level_is_unknown_without_trying_the_next_field() {
    let message = read_utc(json!({
        "timestamp": "2026-12-04T07:34:20Z",
        "app_level": "NOISY",
        "log_level": "ERROR"
    }))
    .unwrap();
    assert_eq!(message.level, Level::Unknown);
}

#[test]
fn nothing_found_gives_unknown_and_empty_and_numbers_are_text() {
    let message = read_utc(json!({"timestamp": "2026-12-04T07:34:20Z"})).unwrap();
    assert_eq!(message.service.as_str(), "unknown");
    assert_eq!(message.text.as_str(), "");
    assert_eq!(message.level, Level::Unknown);
    let message = read_utc(json!({
        "timestamp": "2026-12-04T07:34:20Z",
        "application": 7,
        "message": 42,
        "level": 3
    }))
    .unwrap();
    assert_eq!(message.service.as_str(), "7");
    assert_eq!(message.text.as_str(), "42");
    assert_eq!(message.level, Level::Error);
}

#[test]
fn time_is_read_as_a_source_writes_it() {
    let numeric = json!({"timestamp": 1_796_000_000_123_i64});
    assert_eq!(
        read_utc(numeric.clone()).unwrap_err(),
        "numeric time needs time_unit"
    );
    let message = read(&numeric, &graylog(), Some(TimeUnit::Ms), &TimeZone::UTC).unwrap();
    assert_eq!(message.time.as_millisecond(), 1_796_000_000_123);
    assert_eq!(read_utc(json!({"message": "x"})).unwrap_err(), "no time");
    assert_eq!(
        read_utc(json!({"timestamp": "yesterday"})).unwrap_err(),
        "time is not a timestamp"
    );
    assert_eq!(read_utc(json!(["x"])).unwrap_err(), "not an object");
}
