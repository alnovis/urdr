//! Every built-in preset against a server in the test: the request it
//! builds, with a key that needs escaping, and the messages its map makes
//! of an answer shaped as the backend's API documents it. The real engines
//! are the integration tests' job.

use std::sync::Arc;

use serde_json::{Value, json};
use urdr_config::http::{HttpSource, QueryLanguage};
use urdr_config::source::{Source, SourceError, sources_with_presets};
use urdr_model::message::Level;

use super::*;
use crate::http::tests::{Seen, ok, param, run, serve_all, window_request};
use crate::http::{Compiled, HttpFetch};
use crate::query;
use crate::{FetchError, Fetched, Request, Source as _, Term};

const NASTY: &str = r#"a"b\c 1042"#;

/// A source of `preset` on a local port, with extra lines.
fn source(preset: &str, port: u16, extra: &str) -> HttpSource {
    let text =
        format!("[source.logs]\npreset = \"{preset}\"\nurl = \"http://127.0.0.1:{port}\"\n{extra}");
    match sources_with_presets(&text, &all()) {
        Ok(mut sources) => match sources.remove("logs") {
            Some(Source::Http(http)) => *http,
            _ => panic!("an http source"),
        },
        Err(e) => panic!("{e}"),
    }
}

fn fetch(config: &HttpSource) -> HttpFetch {
    let jq = Arc::new(Compiled::new(config).unwrap());
    HttpFetch::new("logs", config, jq, |name| {
        let value = match name.rsplit('_').next() {
            Some("USER") => "user",
            Some("PASSWORD") => "token",
            _ => "secret",
        };
        Some(value.to_string())
    })
    .unwrap()
}

fn nasty() -> Request {
    Request {
        terms: vec![Term::Contains(NASTY.into())],
        key: NASTY.into(),
        ..window_request(10_000)
    }
}

/// `{query}` as the language renders it for `nasty()`.
fn rendered(language: QueryLanguage) -> String {
    query::render(language, &nasty().terms, None)
        .unwrap()
        .query
        .unwrap()
}

/// A URL query value, decoded.
fn decoded(seen: &Seen, name: &str) -> String {
    let raw = param(seen, name).unwrap().replace('+', " ");
    let mut out = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            out.push(u8::from_str_radix(&raw[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

fn body(seen: &Seen) -> Value {
    serde_json::from_slice(&seen.body).unwrap()
}

fn texts(fetched: &Fetched) -> Vec<&str> {
    fetched.messages.iter().map(|m| m.text.as_str()).collect()
}

fn answer(value: Value) -> Vec<u8> {
    ok(value.to_string().as_bytes())
}

fn graylog_answer(total: usize, errors: Value) -> Vec<u8> {
    answer(json!({
        "errors": errors,
        "results": { "q1": { "errors": [], "search_types": { "m1": {
            "total_results": total,
            "messages": [
                { "message": { "timestamp": "2026-11-25T10:00:01.000Z", "source": "orders",
                               "level": 3, "message": "order 1042 failed", "store_id": 1042,
                               "gl2_source_node": "n1", "_id": "x" } },
                { "message": { "timestamp": "2026-11-25T10:00:02.000Z", "source": "orders",
                               "level": 6, "message": "order 1042 retried" } }
            ] } } } }
    }))
}

#[test]
fn graylog_searches_through_views_and_counts_first() {
    run(async {
        let (port, seen) = serve_all(vec![graylog_answer(2, json!([]))]).await;
        let config = source("graylog", port, "");
        let fetched = fetch(&config).fetch(&nasty()).await.unwrap();
        assert_eq!(texts(&fetched), ["order 1042 failed", "order 1042 retried"]);
        assert_eq!(fetched.messages[0].service.as_str(), "orders");
        assert_eq!(fetched.messages[0].level, Level::Error);
        // The same fields as the map before it left, and the service's
        // field kept for a field search.
        let fields: Vec<&str> = fetched.messages[0]
            .fields
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(fields, ["source", "store_id"]);
        let seen = seen.await.unwrap();
        assert!(
            seen[0].line.starts_with("POST /api/views/search/sync "),
            "{}",
            seen[0].line
        );
        assert_eq!(seen[0].headers["x-requested-by"], "urdr");
        assert!(seen[0].headers["authorization"].starts_with("Basic "));
        let query = &body(&seen[0])["queries"][0];
        assert_eq!(
            query["query"]["query_string"],
            rendered(QueryLanguage::Lucene)
        );
        assert_eq!(query["timerange"]["from"], "2026-11-25T10:00:00.000Z");
        assert_eq!(query["search_types"][0]["limit"], 500);
        assert_eq!(query["search_types"][0]["offset"], 0);
    });
}

#[test]
fn graylog_refuses_a_large_total_and_reported_errors() {
    run(async {
        let (port, _seen) = serve_all(vec![graylog_answer(48_210, json!([]))]).await;
        let error = fetch(&source("graylog", port, ""))
            .fetch(&nasty())
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            FetchError::TooMany {
                count: 48_210,
                max: 10_000
            }
        ));
        let (port, _seen) =
            serve_all(vec![graylog_answer(2, json!([{"description": "bad"}]))]).await;
        let error = fetch(&source("graylog", port, ""))
            .fetch(&nasty())
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "the backend reported 1 errors in its answer"
        );
    });
}

#[test]
fn graylog_takes_the_service_from_a_configured_field() {
    run(async {
        let (port, _seen) = serve_all(vec![graylog_answer(2, json!([]))]).await;
        let config = source("graylog", port, "service_field = \"store_id\"\n");
        let fetched = fetch(&config).fetch(&nasty()).await.unwrap();
        // A number is a name written as text; without the field, unknown.
        assert_eq!(fetched.messages[0].service.as_str(), "1042");
        assert_eq!(fetched.messages[1].service.as_str(), "unknown");
    });
}

#[test]
fn graylog_reads_blank_and_numeric_values_as_the_mapping_does() {
    run(async {
        let answer = answer(json!({
            "errors": [],
            "results": { "q1": { "errors": [], "search_types": { "m1": {
                "total_results": 2,
                "messages": [
                    { "message": { "timestamp": "2026-11-25T10:00:01.000Z", "source": "",
                                   "level": "NOISY", "message": 42 } },
                    { "message": { "timestamp": "2026-11-25T10:00:02.000Z", "source": "orders",
                                   "message": "   " } }
                ] } } } }
        }));
        let (port, _seen) = serve_all(vec![answer]).await;
        let fetched = fetch(&source("graylog", port, ""))
            .fetch(&nasty())
            .await
            .unwrap();
        // The map before took "" as the service and refused a number as
        // text; a blank text is passed over and the text is empty.
        assert_eq!(fetched.messages[0].service.as_str(), "unknown");
        assert_eq!(fetched.messages[0].level, Level::Unknown);
        assert_eq!(texts(&fetched), ["42", ""]);
    });
}

#[test]
fn a_map_of_its_own_still_works_over_graylog() {
    run(async {
        let (port, _seen) = serve_all(vec![graylog_answer(2, json!([]))]).await;
        let own = "map = '''\n.results.q1.search_types.m1.messages[].message\n\
                   | { time: .timestamp, service: \"own\", text: .message }\n'''\n";
        let config = source("graylog", port, own);
        assert!(config.records.is_none() && config.mapping.is_none());
        let fetched = fetch(&config).fetch(&nasty()).await.unwrap();
        assert_eq!(fetched.messages[0].service.as_str(), "own");
        assert!(fetched.messages[0].fields.is_empty());
    });
}

#[test]
fn a_mapping_over_graylog_replaces_its_lists_whole() {
    run(async {
        let (port, _seen) = serve_all(vec![graylog_answer(2, json!([]))]).await;
        let config = source(
            "graylog",
            port,
            "[source.logs.mapping]\nservice = [\"application\", \"source\"]\n\
             drop = [\"timestamp\", \"level\", \"message\", \"_id\", \"streams\", \"store_id\"]\n",
        );
        let fetched = fetch(&config).fetch(&nasty()).await.unwrap();
        assert_eq!(fetched.messages[0].service.as_str(), "orders");
        let fields: Vec<&str> = fetched.messages[0]
            .fields
            .keys()
            .map(String::as_str)
            .collect();
        // drop_prefixes is inherited apart from drop.
        assert_eq!(fields, ["source"]);
    });
}

#[test]
fn loki_pages_forward_by_time_with_its_selector() {
    run(async {
        let streams = answer(json!({ "data": { "result": [
            { "stream": { "service_name": "orders", "level": "warn", "detected_level": "warn", "pod": "orders-1" },
              "values": [["1795600801000000000", "order 1042 slow"]] }
        ] } }));
        let (port, seen) = serve_all(vec![streams]).await;
        let config = source("loki", port, "selector = '{app=\"shop\"}'\n");
        let fetched = fetch(&config).fetch(&nasty()).await.unwrap();
        assert_eq!(texts(&fetched), ["order 1042 slow"]);
        assert_eq!(fetched.messages[0].level, Level::Warn);
        // Labels read as service and level are not fields again.
        let fields: Vec<&str> = fetched.messages[0]
            .fields
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(fields, ["pod"]);
        let seen = seen.await.unwrap();
        assert!(seen[0].line.starts_with("GET /loki/api/v1/query_range?"));
        assert_eq!(
            decoded(&seen[0], "query"),
            format!("{{app=\"shop\"}} {}", rendered(QueryLanguage::Logql))
        );
        assert_eq!(decoded(&seen[0], "start"), "1795600800000000000");
        assert_eq!(decoded(&seen[0], "direction"), "forward");
        assert_eq!(decoded(&seen[0], "limit"), "1000");
    });
}

#[test]
fn opensearch_sorts_with_a_tie_breaker_and_counts_shard_failures() {
    run(async {
        let hits = |failed: u64| {
            answer(json!({ "_shards": { "failed": failed }, "hits": { "hits": [
                { "_source": { "@timestamp": "2026-11-25T10:00:01Z",
                               "service": { "name": "orders", "version": "1.4" },
                               "log": { "level": "error" }, "message": "order 1042 failed",
                               "host": "web-1" },
                  "sort": [1795600801000_u64, 7] }
            ] } }))
        };
        let (port, seen) = serve_all(vec![hits(0)]).await;
        let config = source("opensearch", port, "index = \"logs-*\"\n");
        let fetched = fetch(&config).fetch(&nasty()).await.unwrap();
        assert_eq!(texts(&fetched), ["order 1042 failed"]);
        assert_eq!(fetched.messages[0].service.as_str(), "orders");
        assert_eq!(fetched.messages[0].level, Level::Error);
        // What was read as time, service, level and text is not a field
        // again; an emptied object goes too.
        assert_eq!(
            json!(fetched.messages[0].fields),
            json!({ "host": "web-1", "service": { "version": "1.4" } })
        );
        let seen = seen.await.unwrap();
        assert!(
            seen[0].line.starts_with("POST /logs-*/_search "),
            "{}",
            seen[0].line
        );
        let sent = body(&seen[0]);
        assert_eq!(sent["size"], 1000);
        assert_eq!(
            sent["sort"],
            json!([{ "@timestamp": "asc" }, { "_doc": "asc" }])
        );
        assert!(
            sent.get("search_after").is_none(),
            "no cursor on the first page"
        );
        assert_eq!(
            sent["query"]["bool"]["filter"][1]["query_string"]["query"],
            rendered(QueryLanguage::Lucene)
        );

        let (port, _seen) = serve_all(vec![hits(2)]).await;
        let error = fetch(&source("opensearch", port, "index = \"logs-*\"\n"))
            .fetch(&nasty())
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "the backend reported 2 errors in its answer"
        );
    });
}

#[test]
fn clickhouse_binds_the_terms_as_query_parameters() {
    run(async {
        // Nanoseconds as ClickHouse quotes a 64-bit integer, and as a
        // number; a row of a query of a source's own, with Timestamp only.
        let rows = answer(json!({ "data": [
            { "TimestampNs": "1795600801000123456", "ServiceName": "orders",
              "SeverityText": "INFO", "Body": "order 1042 placed",
              "LogAttributes": { "store.id": "1042" } },
            { "TimestampNs": 1795600802000000789_u64, "ServiceName": "orders",
              "SeverityText": "INFO", "Body": "order 1042 paid" },
            { "Timestamp": "2026-11-25 10:00:03.000000000", "ServiceName": "orders",
              "SeverityText": "INFO", "Body": "order 1042 sent" }
        ] }));
        let (port, seen) = serve_all(vec![rows]).await;
        let config = source("clickhouse", port, "table = \"app_logs\"\n");
        let fetched = fetch(&config).fetch(&nasty()).await.unwrap();
        assert_eq!(
            texts(&fetched),
            ["order 1042 placed", "order 1042 paid", "order 1042 sent"]
        );
        let times: Vec<String> = fetched
            .messages
            .iter()
            .map(|m| m.time.to_string())
            .collect();
        assert_eq!(
            times,
            [
                "2026-11-25T10:00:01.000123456Z",
                "2026-11-25T10:00:02.000000789Z",
                "2026-11-25T10:00:03Z"
            ]
        );
        let seen = seen.await.unwrap();
        let sql = decoded(&seen[0], "query");
        assert!(sql.contains("FROM app_logs "), "{sql}");
        assert!(
            sql.starts_with("SELECT toUnixTimestamp64Nano(Timestamp) AS TimestampNs, "),
            "{sql}"
        );
        assert!(
            sql.contains(") AND (position(Body, {urdr_q0:String}) > 0) ORDER BY "),
            "{sql}"
        );
        assert!(!sql.contains(NASTY), "the key never enters the SQL: {sql}");
        // In ClickHouse's escaped format: the backslash doubled.
        assert_eq!(
            decoded(&seen[0], "param_urdr_q0"),
            NASTY.replace('\\', "\\\\")
        );
        assert_eq!(decoded(&seen[0], "param_key"), NASTY);
        assert_eq!(decoded(&seen[0], "param_from"), "1795600800000");
        assert_eq!(decoded(&seen[0], "param_offset"), "0");
    });
}

#[test]
fn grafana_loki_turns_frames_into_rows() {
    run(async {
        let frames = answer(json!({ "results": { "A": { "frames": [ {
            "schema": { "fields": [
                { "name": "labels" }, { "name": "Time" }, { "name": "Line" },
                { "name": "tsNs" }, { "name": "id" } ] },
            "data": { "values": [
                [ { "app": "orders" }, { "app": "orders", "level": "error" } ],
                [ 1795600801000_u64, 1795600802000_u64 ],
                [ "order 1042 paid", "order 1042 failed" ],
                [ "1795600801000000000", "1795600802000000000" ],
                [ "a", "b" ] ] } } ] } } }));
        let (port, seen) = serve_all(vec![frames]).await;
        let config = source("grafana-loki", port, "datasource = \"loki-uid\"\n");
        let fetched = fetch(&config).fetch(&nasty()).await.unwrap();
        assert_eq!(texts(&fetched), ["order 1042 paid", "order 1042 failed"]);
        assert_eq!(fetched.messages[1].level, Level::Error);
        assert_eq!(fetched.messages[1].fields["app"], "orders");
        // The level label was read as the level, not kept as a field.
        assert!(!fetched.messages[1].fields.contains_key("level"));
        let seen = seen.await.unwrap();
        assert!(seen[0].line.starts_with("POST /api/ds/query "));
        assert_eq!(seen[0].headers["authorization"], "Bearer secret");
        let sent = body(&seen[0]);
        // Times as strings of epoch milliseconds, not numbers.
        assert_eq!(sent["from"], "1795600800000");
        let query = &sent["queries"][0];
        assert_eq!(query["datasource"]["uid"], "loki-uid");
        assert_eq!(query["maxLines"], 1000);
        assert_eq!(
            query["expr"],
            format!("{{job=~\".+\"}} {}", rendered(QueryLanguage::Logql))
        );
    });
}

#[test]
fn a_required_parameter_is_asked_for_by_name() {
    let text = "[source.logs]\npreset = \"grafana-loki\"\nurl = \"https://grafana.example\"\n";
    let Err(SourceError::Invalid(problems)) = sources_with_presets(text, &all()) else {
        panic!("refused");
    };
    assert_eq!(
        problems,
        [
            "source logs: preset grafana-loki needs parameter 'datasource' (uid of the Loki data source in Grafana)"
        ]
    );
}

#[test]
fn files_needs_only_a_path() {
    let text = "[source.logs]\npreset = \"files\"\npath = \"logs.jsonl\"\n";
    let sources = sources_with_presets(text, &all()).unwrap();
    assert!(matches!(sources["logs"], Source::File(_)));
}

#[test]
fn no_preset_weakens_the_transport() {
    let presets = all();
    for name in presets.names() {
        let preset = presets.get(name).unwrap();
        assert!(
            !preset.contains_key("transport") && !preset.contains_key("tls_verify"),
            "{name} sets the transport or tls_verify; only a source may"
        );
    }
}

#[test]
fn no_preset_sets_a_retention() {
    let presets = all();
    for name in presets.names() {
        assert!(
            !presets.get(name).unwrap().contains_key("retention"),
            "{name} sets a retention; it belongs to an installation, not a backend"
        );
    }
}

#[test]
fn no_parameter_shadows_a_source_field() {
    const FIELDS: &[&str] = &[
        "type",
        "preset",
        "url",
        "request",
        "query",
        "time_format",
        "time_unit",
        "map",
        "tz",
        "timeout",
        "max_page_bytes",
        "max_messages",
        "max_window",
        "retention",
        "auth",
        "ca",
        "pins",
        "page_size",
        "paging",
        "max_fetch_time",
        "max_requests",
        "total",
        "errors",
        "path",
        "format",
        "pattern",
        "transport",
        "tls_verify",
    ];
    let presets = all();
    for name in presets.names() {
        let preset = presets.get(name).unwrap();
        if let Some(toml::Value::Table(parameters)) = preset.get("parameters") {
            for parameter in parameters.keys() {
                assert!(!FIELDS.contains(&parameter.as_str()), "{name}: {parameter}");
            }
        }
    }
}
