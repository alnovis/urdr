//! Row filters as a client sees them: the core keeps a till's rows, a
//! filter_search (added here; the store profile has none, since its origins
//! do not carry the pattern) narrows the fetch and says what it leaves
//! out, and a filter is checked against the profile before anything is
//! fetched.

use std::path::{Path, PathBuf};

use jiff::Timestamp;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use urdr_app::check::check;
use urdr_app::{App, TimelineRequest};
use urdr_config::catalog::Catalog;
use urdr_config::config::Config;
use urdr_config::profile::Profile;
use urdr_sanitize::token::Tokenizer;

const NARROWING: &str = r#"filter_search = { till = { prefix = "{key}_{till}_" } }"#;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn store() -> String {
    std::fs::read_to_string(root().join("profiles/store/profile.toml")).unwrap()
}

/// The store profile with the till filter pushed into the fetch.
fn narrowing_store() -> String {
    let filters = r#"filters = ["till"]"#;
    let store = store();
    assert!(store.contains(filters) && !store.contains("filter_search"));
    store.replacen(filters, &format!("{filters}\n{NARROWING}"), 1)
}

/// The store fixture and one more order whose till was not logged. Written
/// once per process: tests run in parallel, and a rewrite would leave the
/// file empty for a test reading it at that moment.
fn fixture() -> PathBuf {
    static PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    PATH.get_or_init(|| {
        let fixture =
            std::fs::read_to_string(root().join("profiles/store/fixture.jsonl")).unwrap();
        let no_till = r#"{"time":"2026-11-25T10:07:00Z","service":"order-api","level":"info","text":"Order parsed. Order: SALE {\nstoreId: \"1042\"\nreceiptNumber: \"430\"\npaymentType: 1\ntotal: 100\n}"}"#;
        let dir = root()
            .join("target/urdr-app-filter")
            .join(std::process::id().to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.jsonl");
        std::fs::write(&path, format!("{}\n{no_till}\n", fixture.trim_end())).unwrap();
        path
    })
    .clone()
}

fn app(source: &str, profile: &str) -> App {
    let catalog = Catalog::from_texts("", source, &[("store", profile)]).unwrap();
    App::new(catalog, Tokenizer::new(b"master", [7; 8])).unwrap()
}

fn file_app(profile: &str) -> App {
    let source = format!(
        "[source.app]\ntype = \"file\"\npath = \"{}\"\nformat = \"jsonl\"\n",
        fixture().display()
    );
    app(&source, profile)
}

fn at(text: &str) -> Timestamp {
    text.parse().unwrap()
}

fn request<'a>(source: &'a str, filter: Option<(&'a str, &'a str)>) -> TimelineRequest<'a> {
    TimelineRequest {
        profile: "store",
        key: "1042",
        source,
        from: Some(at("2026-11-25T10:00:00Z")),
        to: Some(at("2026-11-25T10:30:00Z")),
        now: at("2026-11-25T12:00:00Z"),
        filter,
    }
}

fn run<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

/// The report after the header, without the handle.
fn report(page: &str) -> String {
    let handle = page["handle: ".len()..].split(' ').next().unwrap();
    page.split_once("\n\n").unwrap().1.replace(handle, "h-")
}

#[test]
fn the_core_keeps_a_tills_rows_and_those_without_a_till() {
    run(async {
        let app = file_app(&store());
        let seven = app
            .timeline(&request("app", Some(("till", "7"))))
            .await
            .unwrap();
        let seven = seven.as_str();
        assert!(
            seven.contains("\nfilter till = 7; 1 rows without till kept\n"),
            "{seven}"
        );
        assert!(seven.contains("<key>_7_422"), "{seven}");
        assert!(!seven.contains("<key>_8_5"), "{seven}");
        assert!(seven.contains("till unknown"), "{seven}");
        let padded = app
            .timeline(&request("app", Some(("till", "007"))))
            .await
            .unwrap();
        assert!(padded.as_str().contains("\nfilter till = 7;"));
        assert_eq!(report(padded.as_str()), report(seven));
        // The filter goes on with the handle, as the parsed number.
        let handle = app
            .open(&request("app", Some(("till", "007"))))
            .await
            .unwrap();
        let next = app.continuation(&handle).unwrap();
        assert!(
            next.as_str().contains(" --filter till=7 --expect-messages"),
            "{}",
            next.as_str()
        );
    });
}

#[test]
fn a_filter_is_one_of_the_profile_with_a_value_of_its_type() {
    run(async {
        let app = file_app(&store());
        let unknown = app
            .timeline(&request("app", Some(("seq", "418"))))
            .await
            .unwrap_err()
            .text();
        assert_eq!(
            unknown.as_str(),
            "unknown filter for profile store; filters: till"
        );
        let word = app
            .timeline(&request("app", Some(("till", "seven"))))
            .await
            .unwrap_err()
            .text();
        assert_eq!(word.as_str(), "filter till takes an integer");
    });
}

#[test]
fn a_profile_with_logical_field_names_is_refused_before_a_fetch() {
    run(async {
        let store = store();
        assert!(store.contains("\nkey = "));
        let app = file_app(&store.replacen("\nkey = ", "\nfield_names = \"logical\"\nkey = ", 1));
        let refused = app
            .timeline(&request("app", None))
            .await
            .unwrap_err()
            .text();
        assert_eq!(
            refused.as_str(),
            "profile store uses field_names = \"logical\", which this version checks (urd profile check --source) but does not apply to a fetch yet; it is refused rather than searched by the collector's names"
        );
    });
}

#[test]
fn a_narrowed_fetch_asks_for_the_pattern_and_names_what_it_drops() {
    run(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 64 * 1024];
            let n = stream.read(&mut buf).await.unwrap();
            let body = r#"{"hits": []}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            String::from_utf8_lossy(&buf[..n]).to_string()
        });
        let source = format!(
            "[source.remote]\ntype = \"http\"\nurl = \"http://127.0.0.1:{port}\"\nquery = \"lucene\"\nmap = \".hits[]\"\n\n[source.remote.request]\npath = \"/search\"\nparams = {{ q = \"{{query}}\" }}\n"
        );
        let app = app(&source, &narrowing_store());
        let page = app
            .timeline(&request("remote", Some(("till", "7"))))
            .await
            .unwrap();
        assert!(
            page.as_str().contains(
                "\nnotice: fetch narrowed by filter till = 7 to messages containing '1042_7_'; messages without it are not shown, such as rejections logged without till"
            ),
            "{}",
            page.as_str()
        );
        let line = seen.await.unwrap();
        let line = line.lines().next().unwrap();
        // The filter's term replaces the profile's: no "1042" phrase.
        assert!(line.contains("q=1042_7_*"), "{line}");
    });
}

#[test]
fn a_narrowed_fetch_keeps_the_sources_filter() {
    run(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 64 * 1024];
            let n = stream.read(&mut buf).await.unwrap();
            let body = r#"{"hits": []}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            String::from_utf8_lossy(&buf[..n]).to_string()
        });
        let source = format!(
            "[source.remote]\ntype = \"http\"\nurl = \"http://127.0.0.1:{port}\"\nquery = \"lucene\"\nmap = \".hits[]\"\nfilter = {{ field = \"env\", equals = \"qa\" }}\n\n[source.remote.request]\npath = \"/search\"\nparams = {{ q = \"{{query}}\" }}\n"
        );
        let app = app(&source, &narrowing_store());
        app.timeline(&request("remote", Some(("till", "7"))))
            .await
            .unwrap();
        let line = seen.await.unwrap();
        let line = line.lines().next().unwrap();
        assert!(line.contains("q=1042_7_*+AND+env%3A%22qa%22"), "{line}");
    });
}

#[test]
fn profile_check_names_the_rules_narrowing_loses() {
    let profile = Profile::from_toml(&narrowing_store()).unwrap();
    let checked = check(&Config::default(), &profile);
    let lost: Vec<&String> = checked
        .warnings
        .iter()
        .filter(|w| w.starts_with("filter_search on till"))
        .collect();
    assert!(
        lost.contains(&&"filter_search on till drops competing rows; events of rule 5 (ledger-etl), bound without till, may be lost or attached without (ambiguous)".to_string()),
        "{lost:?}"
    );
    assert_eq!(lost.len(), 3, "{lost:?}");
    // The store profile as shipped has no narrowing, so no such warning.
    let shipped = check(&Config::default(), &Profile::from_toml(&store()).unwrap());
    assert!(
        !shipped
            .warnings
            .iter()
            .any(|w| w.starts_with("filter_search")),
        "{:?}",
        shipped.warnings
    );
}
