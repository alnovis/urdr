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
    assert_eq!(template("{from:str}").unwrap(), [Piece::AsText(Slot::From)]);
    // Doubled braces are literal, so another system's own placeholder
    // syntax passes through.
    assert_eq!(
        template("x = {{key:String}} AND y = {key}").unwrap(),
        [
            Piece::Text("x = {key:String} AND y = ".into()),
            Piece::Slot(Slot::Key),
        ]
    );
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
fn plain_http_needs_localhost_or_a_private_network() {
    let plain = with(
        r#"url = "https://logs.example""#,
        r#"url = "http://logs.example""#,
    );
    assert_eq!(
        problems(&plain),
        [
            "source logs-qa: plain http is allowed only to localhost, or with transport = \"private-network\"; use https"
        ]
    );
    let local = with(
        r#"url = "https://logs.example""#,
        r#"url = "http://127.0.0.1:9000""#,
    );
    assert!(problems(&local).is_empty());
    let private = plain.replacen("map = ", "transport = \"private-network\"\nmap = ", 1);
    assert!(problems(&private).is_empty(), "{:?}", problems(&private));
}

#[test]
fn problems_of_several_sections_come_in_section_order() {
    let text = with(
        r#"auth = { kind = "bearer" }"#,
        r#"auth = { kind = "header", name = "x y" }"#,
    )
    .replacen(
        r#"pins = ["sha256//YLh1dUR9y6Kja30RrAn7JKnbQG/uEtLMkBgFF2Fuihg="]"#,
        r#"pins = ["sha256//short="]"#,
        1,
    )
    .replacen(
        r#"path = "/api/views/search/sync""#,
        r#"path = "api/views/search/sync""#,
        1,
    )
    .replacen(r#"to = "{to}""#, r#"to = "{to} }""#, 1)
    .replacen(
        "map = ",
        "tz = \"Mars/Base\"\npage_size = 0\nmax_page_bytes = 10\nmap = ",
        1,
    );
    assert_eq!(
        problems(&text),
        [
            "source logs-qa: auth name 'x y' must be letters, digits, '-' and '_'",
            "source logs-qa: pin 'sha256//short=' must be sha256// and 44 characters of base64",
            "source logs-qa: request.path must start with '/'",
            "source logs-qa: request.body: '{to} }': a lone '}'; write '}}' for a brace",
            "source logs-qa: unknown time zone 'Mars/Base'",
            "source logs-qa: page_size must be at least 1",
            "source logs-qa: max_page_bytes must be at least 1024",
        ]
    );
}

#[test]
fn weaker_tls_and_literal_addresses_follow_the_transport() {
    let line = |text: &str| {
        with(
            r#"map = ".messages[]""#,
            &format!("map = \".messages[]\"\n{text}"),
        )
    };
    assert_eq!(
        problems(&line("tls_verify = \"none\"")),
        ["source logs-qa: tls_verify other than \"full\" needs transport = \"private-network\""]
    );
    let private = "transport = \"private-network\"";
    assert!(problems(&line(&format!("{private}\ntls_verify = \"none\""))).is_empty());
    let no_pins = line(&format!("{private}\ntls_verify = \"pin-only\"")).replace(
        r#"pins = ["sha256//YLh1dUR9y6Kja30RrAn7JKnbQG/uEtLMkBgFF2Fuihg="]"#,
        "",
    );
    assert_eq!(
        problems(&no_pins),
        ["source logs-qa: tls_verify = \"pin-only\" needs pins"]
    );
    let public = line(private).replace("https://logs.example", "http://203.0.113.5:9000");
    assert_eq!(
        problems(&public),
        [
            "source logs-qa: 203.0.113.5 is a public address; transport = \"private-network\" connects only to private ones"
        ]
    );
    let inside = line(private).replace("https://logs.example", "http://10.20.3.7:9000");
    assert!(problems(&inside).is_empty());
}

#[test]
fn private_addresses_are_the_rfc_ranges_without_link_local() {
    for inside in [
        "10.1.2.3",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "100.64.0.1",
        "127.0.0.1",
        "fd00::1",
        "::1",
    ] {
        assert!(private(inside.parse().unwrap()), "{inside}");
    }
    for outside in [
        "8.8.8.8",
        "172.32.0.1",
        "100.128.0.1",
        "169.254.169.254",
        "fe80::1",
        "2001:db8::1",
    ] {
        assert!(!private(outside.parse().unwrap()), "{outside}");
    }
}

#[test]
fn a_url_carries_no_user_query_or_fragment() {
    let problem = "source logs-qa: url takes no user, query or fragment; parameters go in request.params, credentials in auth";
    for url in [
        "https://user:pass@logs.example",
        "https://logs.example?api_key=x",
        "https://logs.example/base?api-version=2",
        "https://logs.example#x",
    ] {
        let text = with(
            r#"url = "https://logs.example""#,
            &format!("url = \"{url}\""),
        );
        assert_eq!(problems(&text), [problem], "{url}");
    }
    let with_path = with(
        r#"url = "https://logs.example""#,
        r#"url = "https://logs.example:9000/base""#,
    );
    assert!(problems(&with_path).is_empty());
}

#[test]
fn the_request_must_carry_the_key_in_its_language() {
    // SQL takes {query} as a predicate with its values bound.
    let sql = with(r#"query = "lucene""#, r#"query = "sql""#);
    assert!(problems(&sql).is_empty());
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

/// LOGS with a page size, `{limit}` and the given paging and request lines.
fn paged(paging: &str, params: &str) -> String {
    with(
        r#"headers = { "X-Requested-By" = "urdr" }"#,
        &format!("params = {{ {params} }}"),
    )
    .replacen("map = ", &format!("page_size = 100\n{paging}\nmap = "), 1)
}

#[test]
fn paging_kinds_need_their_placeholders() {
    let offset = r#"paging = { kind = "offset" }"#;
    assert!(problems(&paged(offset, r#"limit = "{limit}", offset = "{offset}""#)).is_empty());
    assert_eq!(
        problems(&paged(offset, r#"limit = "{limit}""#)),
        ["source logs-qa: {offset} goes with paging kind \"offset\", and that paging needs it"]
    );
    assert_eq!(
        problems(&paged("", r#"limit = "{limit}", offset = "{offset}""#)),
        ["source logs-qa: {offset} goes with paging kind \"offset\", and that paging needs it"]
    );
    assert_eq!(
        problems(&paged(offset, r#"offset = "{offset}""#)),
        ["source logs-qa: paging needs page_size and {limit} in the request"]
    );
    let time = r#"paging = { kind = "time" }"#;
    assert!(problems(&paged(time, r#"limit = "{limit}", start = "{from}""#)).is_empty());
    let no_from = paged(time, r#"limit = "{limit}""#).replace(r#"from = "{from}", "#, "");
    assert_eq!(
        problems(&no_from),
        ["source logs-qa: paging kind \"time\" moves {from}, so the request needs it"]
    );
    let one = paged(time, r#"limit = "{limit}", start = "{from}""#)
        .replace("page_size = 100", "page_size = 1");
    assert_eq!(
        problems(&one),
        [
            "source logs-qa: paging kind \"time\" needs page_size of at least 2: every page repeats the last timestamp of the page before"
        ]
    );
    let offset_one = paged(offset, r#"limit = "{limit}", offset = "{offset}""#)
        .replace("page_size = 100", "page_size = 1");
    assert!(problems(&offset_one).is_empty());
}

#[test]
fn a_cursor_is_a_whole_value() {
    let cursor = r#"paging = { kind = "cursor", cursor = ".hits[-1].sort" }"#;
    let whole = paged(cursor, r#"limit = "{limit}", after = "{cursor}""#);
    assert!(problems(&whole).is_empty(), "{:?}", problems(&whole));
    let member = paged(cursor, r#"limit = "{limit}""#).replacen(
        "timerange = ",
        "search_after = \"{cursor}\"\ntimerange = ",
        1,
    );
    assert!(problems(&member).is_empty(), "{:?}", problems(&member));
    let whole_problem = "source logs-qa: {cursor} must be the whole value of a parameter or of an object member, so the first page can leave it out";
    assert_eq!(
        problems(&paged(
            cursor,
            r#"limit = "{limit}", after = "page {cursor}""#
        )),
        [whole_problem]
    );
    let item = paged(cursor, r#"limit = "{limit}""#).replacen(
        "timerange = ",
        "search_after = [\"{cursor}\"]\ntimerange = ",
        1,
    );
    assert_eq!(problems(&item), [whole_problem]);
}

#[test]
fn the_request_budget_follows_the_page_size() {
    let sources = sources_from_toml(&paged(
        r#"paging = { kind = "offset" }"#,
        r#"limit = "{limit}", offset = "{offset}""#,
    ))
    .unwrap();
    let Source::Http(http) = &sources["logs-qa"] else {
        panic!("an http source");
    };
    // 10 000 messages in pages of 100: 100 pages, twice, and ten.
    assert_eq!(http.max_requests(), 210);
    assert_eq!(http.max_fetch_time.0.as_secs(), 120);
    let single = sources_from_toml(LOGS).unwrap();
    let Source::Http(single) = &single["logs-qa"] else {
        panic!("an http source");
    };
    assert_eq!(single.max_requests(), 12);
    let short = with(
        r#"timeout = "20s""#,
        "timeout = \"20s\"\nmax_fetch_time = \"10s\"",
    );
    assert_eq!(
        problems(&short),
        ["source logs-qa: max_fetch_time must be at least timeout"]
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

#[test]
fn logical_fields_give_each_value_one_name() {
    let fields = |declared: &str| problems(&format!("{LOGS}\n[source.logs-qa.fields]\n{declared}"));
    let ok = fields(
        "\"k8s.pod.name\" = { read = \"kubernetes_pod_name\", search = { field = \"kubernetes_pod_name\" } }\n\
         \"k8s.node.name\" = { read = \"kubernetes.host\", search = { text = true } }\n\
         \"app.version\" = { read = \"version\" }\n",
    );
    assert!(ok.is_empty(), "{ok:?}");
    let source: HttpSource = match sources_from_toml(&format!(
        "{LOGS}\n[source.logs-qa.fields]\n\"k8s.pod.name\" = {{ read = \"pod\", search = {{ text = true }} }}\n"
    ))
    .unwrap()
    .remove("logs-qa")
    {
        Some(Source::Http(http)) => *http,
        _ => panic!("an http source"),
    };
    assert_eq!(
        source.fields["k8s.pod.name"].search,
        Some(FieldSearch::Text)
    );
    assert!(fields("a = { read = \"x\", search = { json = \"order._id2\" } }\n").is_empty());
    assert!(
        fields(
            "a = { read = \"x\", search = { field = \"LogAttributes\", entry = \"order.id\" } }\n"
        )
        .is_empty()
    );
    assert_eq!(
        fields("a = { read = \"x\" }\n\"a.b\" = { read = \"y\" }\n"),
        ["source logs-qa: logical field a.b lies inside a; a value has one name"]
    );
    assert_eq!(
        fields("a = { read = \"x\" }\nb = { read = \"x\" }\n"),
        ["source logs-qa: logical fields a and b both read x; a value has one name"]
    );
    assert_eq!(
        fields("a = { read = \"x.y\" }\nb = { read = \"x\" }\n"),
        ["source logs-qa: logical fields a and b read x and x.y inside it; a value has one name"]
    );
    let bad_path = fields("a = { read = \"x OR y\" }\n");
    assert!(
        bad_path[0].starts_with("source logs-qa: fields.\"a\".read: field 'x OR y' must be"),
        "{bad_path:?}"
    );
    let one_form = "search is { field = \"<backend field>\" } with an optional entry = \"<key>\", { text = true } or { json = \"<path>\" }, one of them";
    for (search, expected) in [
        ("{ field = \"x\", text = true }", one_form),
        ("{ field = \"x\", json = \"x\" }", one_form),
        ("{ json = \"x\", text = true }", one_form),
        ("{ entry = \"order.id\" }", one_form),
        ("{ field = \"x\", entry = \"k\", text = true }", one_form),
        (
            "{ field = \"x\", entry = \"\" }",
            "fields.\"a\".search.entry: empty",
        ),
        (
            "{ json = \"order..id\" }",
            "fields.\"a\".search.json: 'order..id' is not identifiers joined by dots",
        ),
        (
            "{ json = \"order.1x\" }",
            "fields.\"a\".search.json: 'order.1x' is not identifiers joined by dots",
        ),
        (
            "{ json = \"a-b\" }",
            "fields.\"a\".search.json: 'a-b' is not identifiers joined by dots",
        ),
        (
            "{ text = false }",
            "search.text must be true; a field only read takes no search",
        ),
        ("{ }", one_form),
    ] {
        let found = fields(&format!("a = {{ read = \"x\", search = {search} }}\n"));
        assert!(
            found.len() == 1 && found[0].contains(expected),
            "{search}: {found:?}"
        );
    }
}

/// A SQL source whose query is `sql` and parameters `params`.
fn sql_source(sql: &str, params: &str) -> String {
    format!(
        "[source.ch]\ntype = \"http\"\nurl = \"https://ch.example\"\nquery = \"sql\"\n\
         map = \".data[]\"\nrequest = {{ path = \"/\", params = {{ query = \"{sql}\"{params} }} }}\n"
    )
}

#[test]
fn a_sql_search_with_query_keeps_the_names_of_its_bindings() {
    let mine = ", param_urdr_q0 = \"x\", param_urdr_qx = \"y\", param_key = \"{key}\"";
    assert_eq!(
        problems(&sql_source("SELECT 1 WHERE {query}", mine)),
        [
            "source ch: request.params.param_urdr_q0: names param_urdr_q<n> are kept for the values of a SQL search with {query}"
        ]
    );
    // A template without {query} keeps every parameter it has.
    assert!(
        problems(&sql_source(
            "SELECT 1 WHERE position(Body, {{key:String}}) > 0",
            mine
        ))
        .is_empty()
    );
    for name in ["param_urdr_q0", "param_urdr_q17"] {
        assert!(sql_binding(name), "{name}");
    }
    for name in [
        "urdr_q0",
        "param_urdr_q",
        "param_urdr_qx",
        "param_urdr_q1a",
        "param_key",
    ] {
        assert!(!sql_binding(name), "{name}");
    }
}
