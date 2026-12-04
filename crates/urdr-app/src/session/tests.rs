use urdr_model::id::Scope;
use urdr_model::message::Level;
use urdr_sanitize::token::Tokenizer;

use super::*;

mod canary;
mod stand;

/// The operator's code, under a collector path a category of config.toml
/// keeps whole; a note under a secret key name; labels as an object.
const SOURCE: &str = r#"
[source.logs]
type = "http"
url = "https://logs.example"
query = "lucene"
map = ".hits[]"
request = { path = "/search", params = { q = "{query}" } }

[source.logs.fields]
"app.name" = { read = "application", search = { field = "application" } }
"customer.ref" = { read = "meta.operator" }
"pw.note" = { read = "password.note" }
"k8s.labels" = { read = "kubernetes.labels" }
"#;

const CONFIG: &str = "[categories]\n\"meta.operator\" = \"opaque\"\n";

/// Names only logical fields, and allows the code and the note open by
/// their logical names: only the collector's paths protect them.
const PROFILE: &str = r#"
description = "orders of a shop"
key = '^[0-9]+$'
example = "1042"
field_names = "logical"
search = [{ contains = "{key}" }]
allow = ["customer.ref", "pw.note"]
service_values = ["customer.ref"]

[row]
identity = ["order"]
create = "origin"

[types]
order = "int"
code = "text"

[[rule]]
service = "shop"
match = '^Order (?P<order>[0-9]+) placed'
role = "origin"
fields.code = { field = "customer.ref" }

[[column]]
title = "Code"
value = "{code}"
"#;

/// The tokens of `category` in `text`, in order.
fn tokens<'t>(text: &'t str, category: &str) -> Vec<&'t str> {
    let start = format!("<{category}:");
    text.match_indices(&start)
        .map(|(i, _)| {
            let end = text[i..].find('>').unwrap();
            &text[i..=i + end]
        })
        .collect()
}

#[test]
fn a_carried_field_keeps_its_collectors_protection_in_card_services_and_row() {
    let catalog = Catalog::from_texts(CONFIG, SOURCE, &[("orders", PROFILE)]).unwrap();
    let app = App::new(catalog, Tokenizer::new(b"master", [7; 8])).unwrap();
    let returned = Message {
        time: "2026-12-05T10:00:00Z".parse().unwrap(),
        service: "shop".into(),
        level: Level::Info,
        text: "Order 1042 placed".into(),
        fields: serde_json::from_str(
            r#"{"application": "shop", "meta": {"operator": "alpha bravo"},
                "password": {"note": "charlie"}, "kubernetes": {"labels": {"a": "b"}}}"#,
        )
        .unwrap(),
    };
    // A page as a fetch keeps it; timeline still refuses the profile.
    let profile = &app.shared.catalog.profiles["orders"];
    let source = &app.shared.catalog.sources["logs"];
    let terms = Terms::new(profile, "logs", source).unwrap();
    let kept = terms.keep(vec![returned], None, &[], &mut Scope::default());
    let page = Page {
        records: kept.records,
        notices: Vec::new(),
    };
    let window = (
        "2026-12-05T09:00:00Z".parse().unwrap(),
        "2026-12-05T11:00:00Z".parse().unwrap(),
    );
    let analysis = Analysis {
        id: 1,
        name: app.shared.catalog.profiles.keys().next().unwrap().clone(),
        source_name: app.shared.catalog.sources.keys().next().unwrap().clone(),
        key: NormText::new("1042"),
        shown_key: SafeText::from(1042_usize),
        window,
        started: std::time::Instant::now(),
        first: None,
        expansion: None,
        filter: None,
        narrowed: false,
        retention: None,
        before_retention: None,
        audit_unavailable: None,
    };
    let handle = App::analyze(&app.shared, analysis, page).unwrap();
    lock(&app.cache).insert(handle);
    let page = app.timeline_page("h-0000000000000001", 0).unwrap();
    let page = page.as_str();
    let card = app.message("h-0000000000000001", "m1").unwrap();
    let card = card.as_str();
    // One token in the card, the row and the Services line.
    let in_card = tokens(card, "opaque");
    assert_eq!(in_card.len(), 1, "{card}");
    assert_eq!(tokens(page, "opaque"), [in_card[0], in_card[0]], "{page}");
    for raw in ["alpha", "charlie"] {
        assert!(!page.contains(raw) && !card.contains(raw), "{page}\n{card}");
    }
    assert!(page.contains("fields not carried 1"), "{page}");
    assert!(page.contains("fields hidden by source policy 1"), "{page}");
}

/// Selects by `till_id` only in a row filter's search, by `trace_id` only
/// as the expansion's field.
const SELECTING: &str = r#"
description = "orders of a shop"
key = '^[0-9]+$'
example = "1042"
search = [{ contains = "{key}" }]
expand = { field = "trace_id", match = '^t[0-9]+$' }

[row]
identity = ["order"]
create = "origin"
filters = ["till"]
filter_search = { till = { field = "till_id", equals = "{till}" } }

[types]
order = "int"
till = "int"

[[rule]]
service = "shop"
match = '^Order (?P<order>[0-9]+) at till (?P<till>[0-9]+)'
role = "origin"

[[rule]]
service = "payment"
match = '^Charged'
bind = "expand"
outcome = "passed"
label = "charged"
"#;

#[test]
fn a_field_searched_as_text_is_named_wherever_the_profile_selects_by_it() {
    let catalog = Catalog::from_texts("", SOURCE, &[("orders", SELECTING)]).unwrap();
    let (source, _) = catalog.sources.iter().next().unwrap();
    let profile = &catalog.profiles["orders"];
    let shown = |field: &str| {
        let text = Notice::FieldAsText {
            field: field.into(),
            language: QueryLanguage::Logql,
        };
        notice(source, profile, &text).as_str().to_string()
    };
    let declared = |field: &str| {
        let text = Notice::FieldDeclaredText {
            field: field.into(),
        };
        notice(source, profile, &text).as_str().to_string()
    };
    for field in ["till_id", "trace_id"] {
        let fallback = shown(field);
        assert!(
            fallback.contains(&format!("; field {field} was searched as text")),
            "{fallback}"
        );
        // Only the fallback says the source has no field search.
        assert!(
            fallback.contains("has no field search in logql"),
            "{fallback}"
        );
        let declared = declared(field);
        assert_eq!(
            declared,
            format!(
                "notice: source logs searched field {field} as text, as configured; the core checked the field exactly"
            )
        );
    }
    // A name the profile does not write is not repeated.
    assert!(shown("other").contains("; field (a field) was searched"));
    assert!(declared("other").contains(" field (a field) as text"));
}
