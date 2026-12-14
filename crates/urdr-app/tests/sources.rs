//! `urd sources` below the CLI: what it prints of each source, and what its
//! probes send and report, against a server in the test.

use std::path::{Path, PathBuf};

use jiff::{SignedDuration, Timestamp};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use urdr_app::secrets::{Secrets, Store, StoreError};
use urdr_app::sources::{Probe, Report, show, sources};
use urdr_config::catalog::Catalog;
use urdr_config::preset::Presets;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

const PROFILE: &str = r#"
key = '^\d{1,20}$'
example = "1042"
search = [{ contains = "{key}" }]

[row]
identity = ["order"]
create = "origin"

[[rule]]
service = "orders"
match = '^Order (?P<order>\d+) placed'
role = "origin"
"#;

fn catalog_of(sources: &str) -> Catalog {
    let presets = urdr_app::presets();
    Catalog::with_presets("", sources, &[("orders", PROFILE)], &presets).unwrap()
}

fn run<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn report(catalog: &Catalog, only: Option<&str>, probe: Probe<'_>, env: &[(&str, &str)]) -> Report {
    let env: Vec<(String, String)> = env
        .iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect();
    let secrets = Secrets::environment(Box::new(move |name| {
        env.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone())
    }));
    run(sources(catalog, only, probe, &secrets)).unwrap()
}

/// No secret anywhere.
fn none() -> Secrets {
    Secrets::environment(Box::new(|_| None))
}

/// A server for one request; yields the request's first line.
async fn serve(status: &'static str, body: String) -> (u16, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 64 * 1024];
        let n = stream.read(&mut buf).await.unwrap();
        let response = format!(
            "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        let request = String::from_utf8_lossy(&buf[..n]).to_string();
        request.lines().next().unwrap_or_default().to_string()
    });
    (port, task)
}

fn http_source(port: u16, extra: &str) -> String {
    format!(
        r#"
[source.remote]
type = "http"
url = "http://127.0.0.1:{port}"
query = "lucene"
time_format = "epoch_s"
map = ".hits[]"
{extra}

[source.remote.request]
path = "/search"
params = {{ q = "{{query}}", from = "{{from}}", to = "{{to}}" }}
"#
    )
}

/// A preset of the test, under a neutral name.
const SEARCH_API: &str = r#"
type = "http"
query = "lucene"
max_window = "7d"
page_size = 500
paging = { kind = "offset" }
auth = { kind = "basic" }
total = ".total"
errors = ".errors | length"
map = ".hits[]"

[request]
path = "/search"
params = { q = "{query}", limit = "{limit}", offset = "{offset}" }
"#;

#[test]
fn a_description_names_secrets_by_name_and_each_jq_on_its_own() {
    let sources = r#"
[source.qa]
preset = "search-api"
url = "https://logs.example"
retention = "30d"

[source.broken]
type = "http"
url = "https://logs.example"
query = "lucene"
map = ".hits[] | nosuch"
auth = { kind = "bearer" }
request = { path = "/search", params = { q = "{query}" } }
"#;
    let presets = Presets::new(&[("search-api", SEARCH_API)]).unwrap();
    let catalog = Catalog::with_presets("", sources, &[("orders", PROFILE)], &presets).unwrap();
    let shown = report(
        &catalog,
        None,
        Probe::None,
        &[
            ("URDR_SOURCE_QA_USER", "a-token"),
            ("URDR_SOURCE_QA_PASSWORD", ""),
            ("URDR_SOURCE_BROKEN_TOKEN", "secret"),
        ],
    );
    let text = &shown.text;
    assert!(!shown.ok);
    assert!(text.contains("qa: http, preset search-api\n"), "{text}");
    assert!(
        text.contains("  url https://logs.example, tz UTC, query lucene\n"),
        "{text}"
    );
    assert!(text.contains("  paging: offset, page_size 500\n"), "{text}");
    assert!(
        text.contains("  limits: max_messages 10000, max_window 7d, retention 30d, timeout "),
        "{text}"
    );
    assert!(
        text.contains("  limits: max_messages 10000, max_window none, retention not set, timeout "),
        "{text}"
    );
    // The password of basic auth may be set empty, and then is no advice
    // for the key store, which takes no empty value; no value is ever
    // printed.
    assert!(
        text.contains(
            "  auth basic: URDR_SOURCE_QA_USER environment, URDR_SOURCE_QA_PASSWORD environment (empty)\n"
        ),
        "{text}"
    );
    assert!(!text.contains("urd secret set qa password"), "{text}");
    assert!(
        !text.contains("a-token") && !text.contains("secret"),
        "{text}"
    );
    // Any other secret set empty is missing.
    let empty_user = report(
        &catalog,
        Some("qa"),
        Probe::None,
        &[("URDR_SOURCE_QA_USER", ""), ("URDR_SOURCE_QA_PASSWORD", "")],
    );
    assert!(!empty_user.ok, "{}", empty_user.text);
    assert!(
        empty_user.text.contains(
            "  auth basic: URDR_SOURCE_QA_USER missing, URDR_SOURCE_QA_PASSWORD environment (empty)\n"
        ),
        "{}",
        empty_user.text
    );
    assert!(
        text.contains("  jq: map, total, errors compile\n"),
        "{text}"
    );
    // One broken map does not hide the other source.
    assert!(
        text.contains("  jq: map: undefined filter nosuch at line 1, column 11\n"),
        "{text}"
    );
    // The whole output, so a block moved or lost shows too.
    assert_eq!(
        text.as_str(),
        "key store: unavailable (none given)\n\
         broken: http\n\
         \x20 url https://logs.example, tz UTC, query lucene\n\
         \x20 limits: max_messages 10000, max_window none, retention not set, timeout 30s, \
         max_fetch_time 2m, max_requests 12\n\
         \x20 paging: none, page_size none\n\
         \x20 auth bearer: URDR_SOURCE_BROKEN_TOKEN environment\n\
         \x20 transport: public\n\
         \x20 tls: full, no ca, 0 pins\n\
         \x20 jq: map: undefined filter nosuch at line 1, column 11\n\
         qa: http, preset search-api\n\
         \x20 url https://logs.example, tz UTC, query lucene\n\
         \x20 limits: max_messages 10000, max_window 7d, retention 30d, timeout 30s, \
         max_fetch_time 2m, max_requests 50\n\
         \x20 paging: offset, page_size 500\n\
         \x20 auth basic: URDR_SOURCE_QA_USER environment, URDR_SOURCE_QA_PASSWORD environment (empty)\n\
         \x20 transport: public\n\
         \x20 tls: full, no ca, 0 pins\n\
         \x20 jq: map, total, errors compile\n"
    );
}

#[test]
fn a_connection_probe_asks_for_nothing_and_says_what_it_proved() {
    run(async {
        let (port, seen) = serve("200 OK", r#"{"hits": []}"#.into()).await;
        let catalog = catalog_of(&http_source(port, ""));
        let shown = sources(&catalog, Some("remote"), Probe::Connection, &none())
            .await
            .unwrap();
        assert!(shown.ok, "{}", shown.text);
        assert!(
            shown.text.contains(
                ", connected to 127.0.0.1 (private) (connection, auth, response shape); map not exercised on messages\n"
            ),
            "{}",
            shown.text
        );
        assert!(
            shown.text.contains("  transport: public\n"),
            "{}",
            shown.text
        );
        let line = seen.await.unwrap();
        assert!(line.contains("q=%22urdr-check-"), "{line}");
        let param = |name: &str| -> i64 {
            let at = line.find(&format!("{name}=")).unwrap() + name.len() + 1;
            line[at..]
                .split(['&', ' '])
                .next()
                .unwrap()
                .parse()
                .unwrap()
        };
        assert_eq!(param("to") - param("from"), 60, "the last minute");
    });
}

#[test]
fn a_private_network_source_says_what_it_gives_up() {
    let sources = r#"
[source.inside]
type = "http"
url = "http://logs.internal:9000"
transport = "private-network"
query = "lucene"
map = ".hits[]"
request = { path = "/search", params = { q = "{query}" } }

[source.stand-in]
type = "http"
url = "https://logs.internal"
transport = "private-network"
tls_verify = "pin-only"
pins = ["sha256//YLh1dUR9y6Kja30RrAn7JKnbQG/uEtLMkBgFF2Fuihg="]
query = "lucene"
map = ".hits[]"
request = { path = "/search", params = { q = "{query}" } }
"#;
    let shown = report(&catalog_of(sources), None, Probe::None, &[]);
    let text = &shown.text;
    assert!(
        text.contains("inside: http\n  url http://logs.internal:9000, tz UTC, query lucene\n"),
        "{text}"
    );
    assert!(
        text.contains(
            "  transport: plain http, private network only (credentials and logs unencrypted on the wire)\n"
        ),
        "{text}"
    );
    assert!(
        text.contains("  transport: private network only\n  tls: pin-only (no chain or name check), no ca, 1 pins\n"),
        "{text}"
    );
    assert_eq!(
        text.as_str(),
        "key store: unavailable (none given)\n\
         inside: http\n\
         \x20 url http://logs.internal:9000, tz UTC, query lucene\n\
         \x20 limits: max_messages 10000, max_window none, retention not set, timeout 30s, \
         max_fetch_time 2m, max_requests 12\n\
         \x20 paging: none, page_size none\n\
         \x20 auth: none\n\
         \x20 transport: plain http, private network only (credentials and logs unencrypted on the wire)\n\
         \x20 jq: map compile\n\
         stand-in: http\n\
         \x20 url https://logs.internal, tz UTC, query lucene\n\
         \x20 limits: max_messages 10000, max_window none, retention not set, timeout 30s, \
         max_fetch_time 2m, max_requests 12\n\
         \x20 paging: none, page_size none\n\
         \x20 auth: none\n\
         \x20 transport: private network only\n\
         \x20 tls: pin-only (no chain or name check), no ca, 1 pins\n\
         \x20 jq: map compile\n"
    );
}

#[test]
fn a_failing_probe_names_the_step_and_the_status_only() {
    run(async {
        let (port, _seen) = serve("401 Unauthorized", "token xyz expired".into()).await;
        let catalog = catalog_of(&http_source(port, ""));
        let shown = sources(&catalog, Some("remote"), Probe::Connection, &none())
            .await
            .unwrap();
        assert!(!shown.ok);
        assert!(
            shown.text.contains(
                "  check: failed: source remote failed at the answer: status 401; check its configuration\n"
            ),
            "{}",
            shown.text
        );
        assert!(!shown.text.contains("xyz"), "{}", shown.text);
    });
}

#[test]
fn a_data_probe_counts_what_the_map_made_of_real_messages() {
    run(async {
        let at = |ago: i64| (Timestamp::now() - SignedDuration::from_mins(ago)).to_string();
        let hits = format!(
            r#"{{"hits": [
              {{"time": "{}", "service": "orders", "level": "info", "text": "Order 1042 placed", "fields": {{"store": "x", "till": 7}}}},
              {{"time": "{}", "service": "orders", "text": "Order 1042 paid", "fields": {{"till": 7}}}}
            ]}}"#,
            at(10),
            at(5)
        );
        let (port, _seen) = serve("200 OK", hits).await;
        let catalog = catalog_of(&http_source(port, ""));
        let shown = sources(
            &catalog,
            Some("remote"),
            Probe::Data { profile: "orders" },
            &none(),
        )
        .await
        .unwrap();
        let text = &shown.text;
        assert!(text.contains("  data: mapped 2 messages in "), "{text}");
        assert!(
            text.contains(": level set 1, fields 2 distinct keys\n"),
            "{text}"
        );
        assert!(!text.contains("1042") && !text.contains("till"), "{text}");
        assert!(!text.contains("  field "), "{text}");

        // A filtered source counts only what its timeline would keep.
        let hits = format!(
            r#"{{"hits": [
              {{"time": "{}", "service": "orders", "text": "Order 1042 placed", "fields": {{"env": "qa", "till": 7}}}},
              {{"time": "{}", "service": "orders", "level": "info", "text": "Order 1042 paid", "fields": {{"env": "dev"}}}},
              {{"time": "{}", "service": "orders", "level": "info", "text": "Order 1042 sent", "fields": {{"store": "x"}}}}
            ]}}"#,
            at(10),
            at(5),
            at(4)
        );
        let (port, _seen) = serve("200 OK", hits).await;
        let filtered = catalog_of(&http_source(
            port,
            r#"filter = { field = "env", equals = "qa" }"#,
        ));
        let shown = sources(
            &filtered,
            Some("remote"),
            Probe::Data { profile: "orders" },
            &none(),
        )
        .await
        .unwrap();
        let text = &shown.text;
        assert!(text.contains("  data: mapped 1 messages in "), "{text}");
        assert!(
            text.contains(": level set 0, fields 2 distinct keys\n"),
            "{text}"
        );

        let (port, _seen) = serve("200 OK", r#"{"hits": []}"#.into()).await;
        let empty = catalog_of(&http_source(port, ""));
        let shown = sources(
            &empty,
            Some("remote"),
            Probe::Data { profile: "orders" },
            &none(),
        )
        .await
        .unwrap();
        assert!(
            shown
                .text
                .contains("  data: the example key found nothing in the last hour"),
            "{}",
            shown.text
        );
    });
}

#[test]
fn a_data_probe_that_keeps_nothing_says_at_which_step_each_message_went() {
    run(async {
        let at = |ago: i64| (Timestamp::now() - SignedDuration::from_mins(ago)).to_string();
        let hit = |ago: i64, text: &str, env: &str| {
            format!(
                r#"{{"time": "{}", "service": "orders", "text": "{text}", "fields": {{"env": "{env}"}}}}"#,
                at(ago)
            )
        };
        let outside = hit(120, "Order 1042 placed", "qa");
        let filtered = hit(10, "Order 1042 placed", "dev");
        let unmatched = hit(5, "Order 7 placed", "qa");
        let cases = [
            (vec![&outside], "mapped 1", "1 outside the window"),
            (
                vec![&filtered],
                "mapped 1",
                "1 left out by the source's filter",
            ),
            (
                vec![&unmatched],
                "mapped 1",
                "1 did not match the search exactly",
            ),
            (
                vec![&unmatched, &outside, &filtered],
                "mapped 3",
                "1 outside the window, 1 left out by the source's filter, 1 did not match the search exactly",
            ),
        ];
        for (hits, mapped, why) in cases {
            let hits: Vec<&str> = hits.iter().map(|h| h.as_str()).collect();
            let body = format!(r#"{{"hits": [{}]}}"#, hits.join(", "));
            let (port, _seen) = serve("200 OK", body).await;
            let catalog = catalog_of(&http_source(
                port,
                r#"filter = { field = "env", equals = "qa" }"#,
            ));
            let shown = sources(
                &catalog,
                Some("remote"),
                Probe::Data { profile: "orders" },
                &none(),
            )
            .await
            .unwrap();
            let text = &shown.text;
            assert!(shown.ok, "{text}");
            assert!(
                text.contains(&format!("  data: {mapped} messages in "))
                    && text.contains(&format!(", none kept: {why}\n")),
                "{text}"
            );
            assert!(!text.contains("map not exercised"), "{text}");
        }
    });
}

#[test]
fn a_data_probe_of_logical_names_asks_by_the_backends_and_counts_what_matches() {
    run(async {
        let at = |ago: i64| (Timestamp::now() - SignedDuration::from_mins(ago)).to_string();
        // The backend's answer holds a record of another order too.
        let hits = format!(
            r#"{{"hits": [
              {{"time": "{}", "service": "orders", "text": "Order 1042 placed", "fields": {{"order_ref": "1042"}}}},
              {{"time": "{}", "service": "orders", "text": "Order 7 placed", "fields": {{"order_ref": "7", "till": 7}}}}
            ]}}"#,
            at(10),
            at(5)
        );
        let (port, seen) = serve("200 OK", hits).await;
        let shown = probe_logical(port, "").await;
        let text = &shown.text;
        assert!(text.contains("  data: mapped 1 messages in "), "{text}");
        assert!(text.contains(", fields 1 distinct keys\n"), "{text}");
        let asked = seen.await.unwrap();
        assert!(
            asked.contains("order_id") && !asked.contains("order.id"),
            "{asked}"
        );
    });
}

/// The data probe of PROFILE in logical names on a source at `port`
/// declaring `order.id` and `more` fields.
async fn probe_logical(port: u16, more: &str) -> Report {
    let fields = format!(
        "[source.remote.fields]\n\"order.id\" = {{ read = \"order_ref\", search = {{ field = \"order_id\" }} }}\n{more}"
    );
    let logical = PROFILE
        .replacen("key = ", "field_names = \"logical\"\nkey = ", 1)
        .replacen(
            "search = [{ contains = \"{key}\" }]",
            "search = [{ field = \"order.id\", equals = \"{key}\" }]",
            1,
        );
    let catalog = Catalog::with_presets(
        "",
        &http_source(port, &fields),
        &[("orders", &logical)],
        &urdr_app::presets(),
    )
    .unwrap();
    sources(
        &catalog,
        Some("remote"),
        Probe::Data { profile: "orders" },
        &none(),
    )
    .await
    .unwrap()
}

#[test]
fn a_data_probe_of_logical_names_counts_each_declared_field_in_what_it_keeps() {
    run(async {
        let at = |ago: i64| (Timestamp::now() - SignedDuration::from_mins(ago)).to_string();
        // Only the record of another order has `extra`.
        let hits = format!(
            r#"{{"hits": [
              {{"time": "{}", "service": "orders", "text": "Order 1042 placed", "fields": {{"order_ref": "1042", "till": 7, "payload": {{"a": 1}}}}}},
              {{"time": "{}", "service": "orders", "text": "Order 1042 paid", "fields": {{"order_ref": "1042"}}}},
              {{"time": "{}", "service": "orders", "text": "Order 7 placed", "fields": {{"order_ref": "7", "extra": "x"}}}}
            ]}}"#,
            at(10),
            at(5),
            at(4)
        );
        let (port, _seen) = serve("200 OK", hits).await;
        let more = "till = { read = \"till\" }\npayload = { read = \"payload\" }\nextra = { read = \"extra\" }\n";
        let shown = probe_logical(port, more).await;
        let text = &shown.text;
        assert!(shown.ok, "{text}");
        assert!(text.contains("  data: mapped 2 messages in "), "{text}");
        assert!(
            text.ends_with(
                "\n  field extra: 0 of 2\n  field order.id: 2 of 2\n  field payload: 0 of 2; 1 left out (object or array)\n  field till: 1 of 2\n"
            ),
            "{text}"
        );
    });
}

#[test]
fn a_data_probe_of_logical_names_that_keeps_nothing_leaves_presence_unchecked() {
    run(async {
        let at = |ago: i64| (Timestamp::now() - SignedDuration::from_mins(ago)).to_string();
        // An empty page, and a page the exact check leaves empty.
        let other = format!(
            r#"{{"hits": [{{"time": "{}", "service": "orders", "text": "Order 7 placed", "fields": {{"order_ref": "7"}}}}]}}"#,
            at(5)
        );
        let cases = [
            (
                r#"{"hits": []}"#.to_string(),
                "  data: the example key found nothing in the last hour (",
                "); field presence unchecked\n",
            ),
            (
                other,
                "  data: mapped 1 messages in ",
                ", none kept: 1 did not match the search exactly; field presence unchecked\n",
            ),
        ];
        for (hits, start, end) in cases {
            let (port, _seen) = serve("200 OK", hits).await;
            let shown = probe_logical(port, "till = { read = \"till\" }\n").await;
            let text = &shown.text;
            assert!(shown.ok, "{text}");
            assert!(text.contains(start) && text.ends_with(end), "{text}");
            assert!(
                !text.contains("map not exercised") && !text.contains("  field "),
                "{text}"
            );
        }
    });
}

#[test]
fn a_data_probe_refuses_a_profile_that_does_not_fit_the_source() {
    run(async {
        let logical = PROFILE
            .replacen("key = ", "field_names = \"logical\"\nkey = ", 1)
            .replacen(
                "search = [{ contains = \"{key}\" }]",
                "search = [{ field = \"order.id\", equals = \"{key}\" }]",
                1,
            );
        let catalog = Catalog::with_presets(
            "",
            &http_source(9, ""),
            &[("orders", &logical)],
            &urdr_app::presets(),
        )
        .unwrap();
        // The source declares no [fields]; nothing listens on port 9.
        let refused = sources(
            &catalog,
            Some("remote"),
            Probe::Data { profile: "orders" },
            &none(),
        )
        .await
        .unwrap();
        assert!(!refused.ok, "{}", refused.text);
        assert!(
            refused.text.contains(
                "remote: profile orders does not fit this source: run urd profile check <file> --source remote"
            ),
            "{}",
            refused.text
        );
    });
}

/// A key store holding one value for every name it is asked about.
struct Holding(&'static str);

impl Store for Holding {
    fn state(&self) -> Result<(), StoreError> {
        Ok(())
    }

    fn get(&self, name: &str) -> Result<Option<String>, StoreError> {
        Ok(name.ends_with("_USER").then(|| self.0.to_string()))
    }

    fn set(&self, _: &str, _: &str) -> Result<(), StoreError> {
        Ok(())
    }

    fn delete(&self, _: &str) -> Result<bool, StoreError> {
        Ok(false)
    }
}

#[test]
fn a_check_warns_of_a_shadowed_variable_and_one_the_store_could_hold() {
    let catalog = catalog_of(&http_source(9, "auth = { kind = \"basic\" }"));
    let secrets = Secrets::new(
        Box::new(Holding("store-value")),
        None,
        Box::new(|name| Some(format!("env-value-{name}"))),
    );
    let shown = run(sources(
        &catalog,
        Some("remote"),
        Probe::Connection,
        &secrets,
    ))
    .unwrap();
    let text = &shown.text;
    assert!(text.starts_with("key store: available\n"), "{text}");
    assert!(
        text.contains(
            "  auth basic: URDR_SOURCE_REMOTE_USER key store, URDR_SOURCE_REMOTE_PASSWORD environment\n"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "  warning: URDR_SOURCE_REMOTE_USER in the environment is shadowed by the key store; unset it\n"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "  warning: URDR_SOURCE_REMOTE_PASSWORD comes from the environment; put it in the key store: urd secret set remote password\n"
        ),
        "{text}"
    );
    assert!(!text.contains("value"), "{text}");
    // The warnings come after jq and before the check, whose time varies.
    let before = &text[..text.find("  check:").expect("a check line")];
    let described = "key store: available\n\
         remote: http\n\
         \x20 url http://127.0.0.1:9, tz UTC, query lucene\n\
         \x20 limits: max_messages 10000, max_window none, retention not set, timeout 30s, \
         max_fetch_time 2m, max_requests 12\n\
         \x20 paging: none, page_size none\n\
         \x20 auth basic: URDR_SOURCE_REMOTE_USER key store, URDR_SOURCE_REMOTE_PASSWORD environment\n\
         \x20 transport: public\n";
    let warned = "  warning: URDR_SOURCE_REMOTE_USER in the environment is shadowed by the key store; unset it\n\
         \x20 warning: URDR_SOURCE_REMOTE_PASSWORD comes from the environment; put it in the key store: \
         urd secret set remote password\n";
    assert_eq!(before, format!("{described}  jq: map compile\n{warned}"));
    // Without a probe the places show, the warnings do not.
    let listed = run(sources(&catalog, Some("remote"), Probe::None, &secrets)).unwrap();
    assert!(!listed.text.contains("warning"), "{}", listed.text);
    // A map that does not compile: the warnings still come, then the check
    // stops before any request.
    let broken = catalog_of(
        &http_source(9, "auth = { kind = \"basic\" }")
            .replace("map = \".hits[]\"", "map = \".hits[] | nosuch\""),
    );
    let shown = run(sources(
        &broken,
        Some("remote"),
        Probe::Connection,
        &secrets,
    ))
    .unwrap();
    assert!(!shown.text.contains("value"), "{}", shown.text);
    assert_eq!(
        shown.text,
        format!(
            "{described}  jq: map: undefined filter nosuch at line 1, column 11\n{warned}\
             \x20 check: skipped, the jq does not compile\n"
        )
    );
}

#[test]
fn a_timeline_without_credentials_names_where_they_were_looked_for() {
    let source = http_source(9, "auth = { kind = \"basic\" }")
        .replace("[source.remote]", "[source.nocreds-test]")
        .replace("[source.remote.request]", "[source.nocreds-test.request]");
    let app = urdr_app::App::new(
        catalog_of(&source),
        urdr_sanitize::token::Tokenizer::new(b"master", [7; 8]),
    )
    .unwrap();
    let request = urdr_app::TimelineRequest {
        profile: "orders",
        key: "1042",
        source: "nocreds-test",
        from: None,
        to: None,
        now: Timestamp::now(),
        filter: None,
    };
    let error = run(app.timeline(&request)).unwrap_err().text();
    assert_eq!(
        error.as_str(),
        "no credentials for source nocreds-test (URDR_SOURCE_NOCREDS_TEST_USER, URDR_SOURCE_NOCREDS_TEST_PASSWORD not in the key store, systemd credentials or the environment): see urd secret list"
    );
}

#[test]
fn a_file_source_is_read_whole() {
    let fixture = root().join("profiles/store/fixture.jsonl");
    let catalog = catalog_of(&format!(
        "[source.app]\ntype = \"file\"\npath = '{}'\nformat = \"jsonl\"\n",
        fixture.display()
    ));
    let shown = report(&catalog, Some("app"), Probe::Connection, &[]);
    assert!(shown.ok);
    assert!(shown.text.contains(", 22 messages\n"), "{}", shown.text);
    assert!(
        shown
            .text
            .contains("  limits: max_messages 10000, max_window none, retention not set\n"),
        "{}",
        shown.text
    );
    let error = run(sources(&catalog, Some("nope"), Probe::None, &none()))
        .err()
        .unwrap();
    assert_eq!(error.text().as_str(), "unknown source; sources: app");
}

#[test]
fn show_names_where_each_setting_comes_from() {
    let sources = "[source.qa]\npreset = \"search-api\"\nurl = \"https://logs.example:9443\"\n\
                   max_messages = 5000\n\
                   [source.qa.request.params]\ntenant = \"ops\"\n";
    let presets = Presets::new(&[("search-api", SEARCH_API)]).unwrap();
    let catalog = Catalog::with_presets("", sources, &[("orders", PROFILE)], &presets).unwrap();
    let shown = show(&catalog, "qa").unwrap();
    for line in [
        "qa: http, preset search-api, defined in source\n",
        "  connection https://logs.example:9443 (source)\n",
        "  auth basic (preset search-api): secrets URDR_SOURCE_QA_USER, URDR_SOURCE_QA_PASSWORD\n",
        "  request GET (default), path set (preset search-api)\n",
        // One table, its keys from two places.
        "    params: limit (preset search-api), offset (preset search-api), q (preset search-api), tenant (source)\n",
        "    body: none\n",
        "  jq: map (preset search-api), total (preset search-api), errors (preset search-api)\n",
    ] {
        assert!(shown.contains(line), "{line}in\n{shown}");
    }
    // The source, the preset and the default side by side.
    assert!(
        shown.contains("max_messages 5000 (source), max_window 7d (preset search-api), retention none (default), timeout 30s (default)"),
        "{shown}"
    );
    assert!(shown.contains("tls_verify full (default)"), "{shown}");
    assert!(!shown.contains("key store"), "{shown}");
}

#[test]
fn show_follows_a_user_preset_to_its_base() {
    let base = "type = \"http\"\nquery = \"lucene\"\nmap = \".hits[]\"\n\
                [parameters]\nindex = { default = \"logs\" }\n\
                [request]\npath = \"/{param.index}/search\"\nparams = { q = \"{query}\" }\n";
    let team = "preset = \"base\"\nurl = \"https://logs.example\"\n\
                filter = { field = \"env\", equals = \"qa\" }\n\
                [parameters]\nindex = { default = \"team\" }\n";
    let presets = Presets::new(&[("base", base)])
        .unwrap()
        .with_user(&[("team", team)])
        .unwrap();
    let sources = "[source.qa]\npreset = \"team\"\n\
                   [source.dev]\npreset = \"team\"\nindex = \"audit\"\n";
    let catalog = Catalog::with_presets("", sources, &[("orders", PROFILE)], &presets).unwrap();
    let qa = show(&catalog, "qa").unwrap();
    for line in [
        "qa: http, preset team on base, defined in source\n",
        "  connection https://logs.example (preset team)\n",
        "  request GET (default), path set (preset base)\n",
        "  filter field env (preset team)\n",
        "  jq: map (preset base)\n",
        "  parameters: index (preset team)\n",
    ] {
        assert!(qa.contains(line), "{line}in\n{qa}");
    }
    assert!(!qa.contains("\"qa\""), "{qa}");
    assert_eq!(
        qa,
        "qa: http, preset team on base, defined in source\n\
         \x20 connection https://logs.example (preset team)\n\
         \x20 transport public (default), tls_verify full (default), ca none (default), pins 0 (default)\n\
         \x20 auth none (default)\n\
         \x20 request GET (default), path set (preset base)\n\
         \x20   params: q (preset base)\n\
         \x20   headers: none\n\
         \x20   body: none\n\
         \x20 filter field env (preset team)\n\
         \x20 query lucene (preset base), time_format rfc3339 (default), time_unit none (default), tz UTC (default)\n\
         \x20 jq: map (preset base)\n\
         \x20 paging none (default), page_size none (default)\n\
         \x20 limits: max_messages 10000 (default), max_window none (default), retention none (default), \
         timeout 30s (default), max_fetch_time 2m (default), max_requests 12 (derived from page_size), \
         max_page_bytes 8 MiB (default)\n\
         \x20 parameters: index (preset team)\n"
    );
    let dev = show(&catalog, "dev").unwrap();
    assert!(dev.contains("  parameters: index (source)\n"), "{dev}");
}

#[test]
fn show_names_the_way_a_source_reads_its_answer() {
    let declarative = "type = \"http\"\nurl = \"https://logs.example\"\nquery = \"lucene\"\n\
                       records = \".hits[]\"\n\
                       [mapping]\ntime = \"timestamp\"\nservice = [\"app\", \"source\"]\n\
                       strip_service_prefix = \"env-\"\ntext = \"message\"\n\
                       [request]\npath = \"/search\"\nparams = { q = \"{query}\" }\n";
    let presets = Presets::new(&[("declarative", declarative)]).unwrap();
    let sources = "[source.qa]\npreset = \"declarative\"\n\
                   [source.qa.mapping]\nlevel = [\"app_level\", \"log_level\"]\n\
                   [source.own]\npreset = \"declarative\"\n\
                   map = '.hits[] | {time: .t, service: .s, text: .m}'\n";
    let catalog = Catalog::with_presets("", sources, &[("orders", PROFILE)], &presets).unwrap();
    let qa = show(&catalog, "qa").unwrap();
    assert!(qa.contains("  jq: records (preset declarative)\n"), "{qa}");
    assert!(
        qa.contains(
            "  mapping: time timestamp (preset declarative), service app source (preset declarative), \
             level app_level log_level (source), text message (preset declarative), \
             drop none (default), drop_prefixes none (default), \
             strip_service_prefix set (preset declarative)\n"
        ),
        "{qa}"
    );
    assert!(!qa.contains("env-") && !qa.contains(".hits"), "{qa}");
    assert_eq!(
        qa,
        "qa: http, preset declarative, defined in source\n\
         \x20 connection https://logs.example (preset declarative)\n\
         \x20 transport public (default), tls_verify full (default), ca none (default), pins 0 (default)\n\
         \x20 auth none (default)\n\
         \x20 request GET (default), path set (preset declarative)\n\
         \x20   params: q (preset declarative)\n\
         \x20   headers: none\n\
         \x20   body: none\n\
         \x20 query lucene (preset declarative), time_format rfc3339 (default), time_unit none (default), tz UTC (default)\n\
         \x20 jq: records (preset declarative)\n\
         \x20 mapping: time timestamp (preset declarative), service app source (preset declarative), \
         level app_level log_level (source), text message (preset declarative), \
         drop none (default), drop_prefixes none (default), \
         strip_service_prefix set (preset declarative)\n\
         \x20 paging none (default), page_size none (default)\n\
         \x20 limits: max_messages 10000 (default), max_window none (default), retention none (default), \
         timeout 30s (default), max_fetch_time 2m (default), max_requests 12 (derived from page_size), \
         max_page_bytes 8 MiB (default)\n"
    );
    // A map of its own: only the way in force shows.
    let own = show(&catalog, "own").unwrap();
    assert!(own.contains("  jq: map (source)\n"), "{own}");
    assert!(
        !own.contains("mapping") && !own.contains("records"),
        "{own}"
    );
}

#[test]
fn show_names_each_logical_field_with_where_it_comes_from() {
    let catalog = catalog_of(&http_source(
        8080,
        "fields.\"k8s.pod.name\" = { read = \"kubernetes_pod_name\", search = { text = true } }\n\
         fields.\"app.version\" = { read = \"version\" }\n\
         fields.\"order.id\" = { read = \"order_ref\", search = { json = \"order.id\" } }\n\
         fields.\"op.ref\" = { read = \"op\", search = { field = \"LogAttributes\", entry = \"op.ref\" } }",
    ));
    let shown = show(&catalog, "remote").unwrap();
    assert!(
        shown.contains(
            "  field app.version: read version (source), search none (default)\n  \
             field k8s.pod.name: read kubernetes_pod_name (source), search text (source)\n  \
             field op.ref: read op (source), search field LogAttributes entry op.ref (source)\n  \
             field order.id: read order_ref (source), search json order.id (source)\n"
        ),
        "{shown}"
    );
    assert_eq!(
        shown,
        "remote: http, defined in source\n\
         \x20 connection http://127.0.0.1:8080 (source)\n\
         \x20 transport public (default), tls_verify full (default), ca none (default), pins 0 (default)\n\
         \x20 auth none (default)\n\
         \x20 request GET (default), path set (source)\n\
         \x20   params: from (source), q (source), to (source)\n\
         \x20   headers: none\n\
         \x20   body: none\n\
         \x20 field app.version: read version (source), search none (default)\n\
         \x20 field k8s.pod.name: read kubernetes_pod_name (source), search text (source)\n\
         \x20 field op.ref: read op (source), search field LogAttributes entry op.ref (source)\n\
         \x20 field order.id: read order_ref (source), search json order.id (source)\n\
         \x20 query lucene (source), time_format epoch_s (source), time_unit none (default), tz UTC (default)\n\
         \x20 jq: map (source)\n\
         \x20 paging none (default), page_size none (default)\n\
         \x20 limits: max_messages 10000 (default), max_window none (default), retention none (default), \
         timeout 30s (default), max_fetch_time 2m (default), max_requests 12 (derived from page_size), \
         max_page_bytes 8 MiB (default)\n"
    );
}

#[test]
fn show_names_a_set_of_credentials_and_its_secrets() {
    let catalog = catalog_of(&http_source(
        8080,
        "auth = { kind = \"basic\" }\ncredentials = \"team\"",
    ));
    let shown = show(&catalog, "remote").unwrap();
    assert!(
        shown.contains(
            "  auth basic (source), credentials team (source): secrets URDR_CREDENTIALS_TEAM_USER, URDR_CREDENTIALS_TEAM_PASSWORD\n"
        ),
        "{shown}"
    );
}

#[test]
fn show_prints_no_value_of_the_request() {
    let catalog = catalog_of(
        r#"
        [source.raw]
        type = "http"
        url = "https://logs.example/PLANTED-BASE"
        query = "lucene"
        map = '.hits[] | { time: .t, service: .s, text: .m }'
        auth = { kind = "header", name = "X-Api-Key" }
        [source.raw.request]
        method = "POST"
        path = "/api/PLANTED-PATH/search"
        params = { tenant = "PLANTED-PARAM", "api.version" = "PLANTED-VERSION" }
        headers = { "X-Team" = "PLANTED-HEADER" }
        body = { q = "{query}", token = "PLANTED-BODY" }
        "#,
    );
    let shown = show(&catalog, "raw").unwrap();
    assert!(!shown.contains("PLANTED"), "{shown}");
    assert!(
        shown.contains("  connection https://logs.example, base path set (source)\n"),
        "{shown}"
    );
    // A key with a dot is one key.
    assert!(
        shown.contains("    params: api.version (source), tenant (source)\n"),
        "{shown}"
    );
    assert!(shown.contains("    headers: X-Team (source)\n"), "{shown}");
    assert!(
        shown.contains("    body: object: q (source), token (source)\n"),
        "{shown}"
    );
    assert!(
        shown.contains("max_requests 12 (derived from page_size)"),
        "{shown}"
    );
    // The whole output, so a block moved or lost shows too.
    assert_eq!(
        shown,
        "raw: http, defined in source\n\
         \x20 connection https://logs.example, base path set (source)\n\
         \x20 transport public (default), tls_verify full (default), ca none (default), pins 0 (default)\n\
         \x20 auth header (source): secrets URDR_SOURCE_RAW_TOKEN\n\
         \x20 request POST (source), path set (source)\n\
         \x20   params: api.version (source), tenant (source)\n\
         \x20   headers: X-Team (source)\n\
         \x20   body: object: q (source), token (source)\n\
         \x20 query lucene (source), time_format rfc3339 (default), time_unit none (default), tz UTC (default)\n\
         \x20 jq: map (source)\n\
         \x20 paging none (default), page_size none (default)\n\
         \x20 limits: max_messages 10000 (default), max_window none (default), retention none (default), \
         timeout 30s (default), max_fetch_time 2m (default), max_requests 12 (derived from page_size), \
         max_page_bytes 8 MiB (default)\n"
    );
}

#[test]
fn show_a_file_source() {
    let catalog = catalog_of(
        "[source.app]\ntype = \"file\"\npath = 'app.jsonl'\nformat = \"jsonl\"\nmax_window = \"1d\"\n",
    );
    assert_eq!(
        show(&catalog, "app").unwrap(),
        "app: file, defined in source\n\
         \x20 path app.jsonl (source), format jsonl (source), tz UTC (default)\n\
         \x20 limits: max_messages 10000 (default), max_window 1d (source), retention none (default)\n"
    );
    assert_eq!(
        show(&catalog, "nope").unwrap_err().text().as_str(),
        "unknown source; sources: app"
    );
}
