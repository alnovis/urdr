use super::*;
use crate::source::{Source, SourceError, sources_from_toml};

const LOGS: &str = r#"
[source.logs-qa]
type = "http"
url = "https://logs.example"
query = "lucene"
time_format = "rfc3339"
timeout = "20s"
max_window = "7d"
map = ".messages[]"
auth = { kind = "bearer" }
pins = ["sha256//YLh1dUR9y6Kja30RrAn7JKnbQG/uEtLMkBgFF2Fuihg="]

[source.logs-qa.request]
method = "POST"
path = "/api/views/search/sync"
headers = { "X-Requested-By" = "urdr" }

[source.logs-qa.request.body]
query = { type = "search", query_string = "{query}" }
timerange = { type = "absolute", from = "{from}", to = "{to}" }
"#;

fn problems(text: &str) -> Vec<String> {
    match sources_from_toml(text) {
        Ok(_) => Vec::new(),
        Err(SourceError::Invalid(problems)) => problems,
        Err(e) => vec![e.to_string()],
    }
}

/// LOGS with one line replaced.
fn with(old: &str, new: &str) -> String {
    assert!(LOGS.contains(old), "{old}");
    LOGS.replacen(old, new, 1)
}

#[test]
fn an_http_source_parses_with_its_defaults() {
    let sources = sources_from_toml(LOGS).unwrap();
    let Source::Http(http) = &sources["logs-qa"] else {
        panic!("an http source");
    };
    assert_eq!(http.request.method, Method::Post);
    assert_eq!(http.query, QueryLanguage::Lucene);
    assert_eq!(http.auth, Some(Auth::Bearer));
    assert_eq!(http.max_page_bytes, MAX_PAGE_BYTES);
    assert_eq!(http.timeout.0.as_secs(), 20);
    assert_eq!(
        Auth::Basic.variables(&env_prefix("logs-qa")),
        ["URDR_SOURCE_LOGS_QA_USER", "URDR_SOURCE_LOGS_QA_PASSWORD"]
    );
}

#[test]
fn templates_take_four_placeholders_and_doubled_braces() {
    assert_eq!(
        template("a {query} b {{x}} {to}").unwrap(),
        [
            Piece::Text("a ".into()),
            Piece::Slot(Slot::Query),
            Piece::Text(" b {x} ".into()),
            Piece::Slot(Slot::To),
        ]
    );
    assert!(
        template("{size}")
            .unwrap_err()
            .contains("unknown placeholder {size}")
    );
    assert_eq!(template("{limit}").unwrap(), [Piece::Slot(Slot::Limit)]);
    assert!(template("{query").unwrap_err().contains("unclosed"));
    assert!(template("a } b").unwrap_err().contains("lone"));
}

#[test]
fn placeholders_stay_out_of_the_path_and_headers() {
    assert_eq!(
        problems(&with(
            r#"path = "/api/views/search/sync""#,
            r#"path = "/api/{key}""#
        )),
        ["source logs-qa: request.path cannot hold placeholders"]
    );
    assert_eq!(
        problems(&with(
            r#"headers = { "X-Requested-By" = "urdr" }"#,
            r#"headers = { "X-Key" = "{key}", "Authorization" = "Bearer x" }"#
        )),
        [
            "source logs-qa: request.headers.Authorization: credentials come from auth",
            "source logs-qa: request.headers.X-Key cannot hold placeholders",
        ]
    );
}

#[test]
fn credentials_need_https_except_to_localhost() {
    let plain = with(
        r#"url = "https://logs.example""#,
        r#"url = "http://logs.example""#,
    );
    assert_eq!(
        problems(&plain),
        ["source logs-qa: auth over plain http is allowed only to localhost; use https"]
    );
    let local = with(
        r#"url = "https://logs.example""#,
        r#"url = "http://127.0.0.1:9000""#,
    );
    assert!(problems(&local).is_empty());
}

#[test]
fn the_request_must_carry_the_key_in_its_language() {
    let sql = with(r#"query = "lucene""#, r#"query = "sql""#);
    assert_eq!(
        problems(&sql),
        ["source logs-qa: query = \"sql\" builds no {query}; pass {key} as a parameter"]
    );
    let none = with(r#"query_string = "{query}""#, r#"query_string = "*""#);
    assert_eq!(
        problems(&none),
        [
            "source logs-qa: the request uses neither {query} nor {key}, so it would fetch every message"
        ]
    );
}

#[test]
fn the_limit_comes_from_page_size() {
    let limit = with(
        r#"headers = { "X-Requested-By" = "urdr" }"#,
        r#"params = { limit = "{limit}" }"#,
    );
    assert_eq!(
        problems(&limit),
        ["source logs-qa: {limit} needs page_size"]
    );
    let sized = limit.replacen("map = ", "page_size = 500\nmap = ", 1);
    assert!(problems(&sized).is_empty());
    let zero = limit.replacen("map = ", "page_size = 0\nmap = ", 1);
    assert_eq!(
        problems(&zero),
        ["source logs-qa: page_size must be at least 1"]
    );
}

#[test]
fn time_unit_is_one_of_four() {
    let unit = with(
        r#"map = ".messages[]""#,
        "map = \".messages[]\"\ntime_unit = \"ms\"",
    );
    let Source::Http(http) = &sources_from_toml(&unit).unwrap()["logs-qa"] else {
        panic!("an http source");
    };
    assert_eq!(http.time_unit, Some(TimeUnit::Ms));
    let bad = unit.replace("\"ms\"", "\"min\"");
    assert!(
        problems(&bad)[0].contains("unknown variant `min`"),
        "{:?}",
        problems(&bad)
    );
}

#[test]
fn pins_are_curl_shaped() {
    let bad = with(
        r#"pins = ["sha256//YLh1dUR9y6Kja30RrAn7JKnbQG/uEtLMkBgFF2Fuihg="]"#,
        r#"pins = ["abc"]"#,
    );
    assert_eq!(
        problems(&bad),
        ["source logs-qa: pin 'abc' must be sha256// and 44 characters of base64"]
    );
}

#[test]
fn two_sources_cannot_share_environment_variables() {
    let twin = LOGS.replace("logs-qa", "logs_qa");
    assert_eq!(
        problems(&format!("{LOGS}\n{twin}")),
        [
            "sources logs-qa and logs_qa read the same environment variables URDR_SOURCE_LOGS_QA_*; rename one"
        ]
    );
}
