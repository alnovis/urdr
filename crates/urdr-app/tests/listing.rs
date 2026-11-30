//! What the `sources` and `profiles` tools show the model: names, types,
//! limits and how to call a profile; never a url or auth.

use urdr_app::App;
use urdr_config::catalog::Catalog;
use urdr_sanitize::token::Tokenizer;

const SOURCES: &str = r#"
[source.remote]
type = "http"
url = "https://logs.internal.example:9000"
query = "lucene"
map = ".hits[]"
auth = { kind = "bearer" }
max_window = "7d"
retention = "30d"
request = { path = "/search", params = { q = "{query}" } }

[source.app]
type = "file"
path = "app.jsonl"
format = "jsonl"
"#;

fn store() -> String {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    std::fs::read_to_string(root.join("profiles/store/profile.toml")).unwrap()
}

fn app(profiles: &[(&str, &str)]) -> App {
    let catalog = Catalog::from_texts("", SOURCES, profiles).unwrap();
    App::new(catalog, Tokenizer::new(b"master", [7; 8])).unwrap()
}

#[test]
fn sources_show_names_types_and_limits_but_no_url_or_auth() {
    let shown = app(&[]).sources();
    assert_eq!(
        shown.as_str(),
        "app: file\nremote: http, max_window 7d, retention 30d"
    );
}

#[test]
fn profiles_say_what_each_is_for_and_how_to_call_it() {
    let customers = "key = '^[+0-9]+$'\nexample = \"+49301234567\"\nkey_category = \"phone\"";
    let cards = "key = '^[0-9 ]+$'\nexample = \"4111 1111 1111 1111\"\nkey_category = \"card\"";
    let payments = "key = '^pay-[0-9]+$'\nexample = \"pay-71\"";
    let store = store();
    let shown = app(&[
        ("store", &store),
        ("customers", customers),
        ("cards", cards),
        ("payments", payments),
    ])
    .profiles();
    assert_eq!(
        shown.as_str(),
        "cards\n\
         \x20 key: card, not available in local mode\n\
         customers\n\
         \x20 key: phone, asked from the user by the client; call timeline without key\n\
         payments\n\
         \x20 key: ^pay-[0-9]+$ (example: pay-71)\n\
         store: receipts of one store, from the till through deduplication to the ledger\n\
         \x20 key: ^\\d{1,20}$ (example: 1042)\n\
         \x20 filters: till\n\
         \x20 links to: payments"
    );
    // A sensitive key's example is a value: it is never shown.
    assert!(!shown.as_str().contains("+49301234567"));
    assert!(!shown.as_str().contains("4111"));
}
