use urdr_config::catalog::Catalog;
use urdr_config::http::QueryLanguage;
use urdr_model::message::Level;

use super::*;

/// A Lucene source with one field searched as a field and one in the text.
const SOURCE: &str = r#"
[source.logs]
type = "http"
url = "https://logs.example"
query = "lucene"
map = ".hits[]"
request = { path = "/search", params = { q = "{query}" } }

[source.logs.fields]
"app.name" = { read = "application", search = { field = "application" } }
"k8s.pod.name" = { read = "kubernetes_pod_name", search = { text = true } }
"#;

/// A profile searching `field` for the key; `logical` names the source's
/// fields.
fn profile(field: &str, logical: bool) -> String {
    let names = if logical {
        "field_names = \"logical\"\n"
    } else {
        ""
    };
    format!(
        "key = '^[a-z0-9-]+$'\nexample = \"order-api\"\n{names}\
         search = [{{ field = \"{field}\", equals = \"{{key}}\" }}, {{ contains = \"{{key}}\" }}]\n"
    )
}

fn catalog(profile: &str) -> Catalog {
    catalog_with(SOURCE, profile)
}

fn catalog_with(source: &str, profile: &str) -> Catalog {
    Catalog::from_texts("", source, &[("p", profile)]).unwrap()
}

fn field(path: &str, value: &str) -> Term {
    Term::Field {
        path: path.into(),
        value: value.into(),
    }
}

/// A message of the collector at a fixed time with `fields` as JSON.
fn returned(fields: &str) -> Message {
    Message {
        time: "2026-12-05T10:00:00Z".parse().unwrap(),
        service: "s".into(),
        level: Level::Info,
        text: "t".into(),
        fields: serde_json::from_str(fields).unwrap(),
    }
}

/// The source's filter, on a field no logical name keeps.
fn qa() -> Filter {
    Filter {
        field: "namespace".into(),
        equals: "qa".into(),
    }
}

#[test]
fn a_profile_of_the_collectors_names_sends_what_it_checks() {
    let catalog = catalog(&profile("application", false));
    let terms = Terms::new(
        &catalog.config,
        &catalog.profiles["p"],
        "logs",
        &catalog.sources["logs"],
    )
    .unwrap();
    let asked = vec![field("application", "x"), Term::Contains("x".into())];
    let prepared = terms.prepare(asked.clone()).unwrap();
    assert_eq!(prepared.backend, asked);
    assert_eq!(prepared.local, asked);
    assert!(prepared.as_text.is_empty());
    assert!(terms.notices(&prepared.as_text).is_empty());
}

#[test]
fn logical_names_stay_for_the_check_and_the_backend_gets_its_own() {
    let catalog = catalog(&profile("app.name", true));
    let terms = Terms::new(
        &catalog.config,
        &catalog.profiles["p"],
        "logs",
        &catalog.sources["logs"],
    )
    .unwrap();
    // A field term renamed; a text search instead of a field, named once
    // however many values ask for it, as an expansion batch does.
    let asked = vec![
        field("app.name", "order-api"),
        field("k8s.pod.name", "pod-1"),
        field("k8s.pod.name", "pod-2"),
        Term::Contains("order-api".into()),
    ];
    let prepared = terms.prepare(asked.clone()).unwrap();
    assert_eq!(
        prepared.backend,
        [
            field("application", "order-api"),
            Term::Contains("pod-1".into()),
            Term::Contains("pod-2".into()),
            Term::Contains("order-api".into()),
        ]
    );
    assert_eq!(prepared.local, asked);
    assert_eq!(prepared.as_text, ["k8s.pod.name"]);
    assert_eq!(
        terms.notices(&prepared.as_text),
        [Notice::FieldDeclaredText {
            field: "k8s.pod.name".into(),
        }]
    );
}

#[test]
fn a_pair_that_does_not_fit_is_refused_before_any_term() {
    // The profile searches a name the source does not declare.
    let catalog = catalog(&profile("application", true));
    let refused = Terms::new(
        &catalog.config,
        &catalog.profiles["p"],
        "logs",
        &catalog.sources["logs"],
    );
    let Err(problems) = refused else {
        panic!("a pair that does not fit");
    };
    assert_eq!(
        problems,
        [
            "search 1: application is not a logical field of source logs; declare [fields.\"application\"] there"
        ]
    );
}

#[test]
fn a_term_the_pair_check_did_not_see_is_refused_not_sent() {
    let catalog = catalog(&profile("app.name", true));
    let terms = Terms::new(
        &catalog.config,
        &catalog.profiles["p"],
        "logs",
        &catalog.sources["logs"],
    )
    .unwrap();
    // A field the profile never named, from some other way into a fetch.
    let refused = terms.prepare(vec![field("app.name", "x"), field("trace.id", "7")]);
    assert_eq!(refused, Err(NotSearched("trace.id".into())));
}

#[test]
fn a_text_search_is_named_once_for_the_whole_call() {
    // A fallback of the backend and a declared text search, each its own.
    let text = |field: &str| Notice::FieldAsText {
        field: field.into(),
        language: QueryLanguage::Lucene,
    };
    let declared = |field: &str| Notice::FieldDeclaredText {
        field: field.into(),
    };
    let mut first = vec![
        text("trace"),
        declared("k8s.pod.name"),
        Notice::NotMatched { count: 2 },
    ];
    join_notices(
        &mut first,
        vec![
            text("trace"),
            declared("k8s.pod.name"),
            declared("app.name"),
            declared("trace"),
            Notice::NotMatched { count: 1 },
        ],
    );
    assert_eq!(
        first,
        [
            text("trace"),
            declared("k8s.pod.name"),
            Notice::NotMatched { count: 2 },
            declared("app.name"),
            declared("trace"),
            Notice::NotMatched { count: 1 },
        ]
    );
}

#[test]
fn a_json_field_goes_to_the_backend_by_its_path_and_never_beside_another_term() {
    let source = SOURCE
        .replace("query = \"lucene\"", "query = \"logql\"")
        .replace(
            "search = { field = \"application\" }",
            "search = { json = \"app.name\" }",
        );
    let profile = "key = '^[a-z0-9-]+$'\nexample = \"order-api\"\nfield_names = \"logical\"\n\
                   search = [{ field = \"app.name\", equals = \"{key}\" }]\n";
    let catalog = Catalog::from_texts("", &source, &[("p", profile)]).unwrap();
    let terms = Terms::new(
        &catalog.config,
        &catalog.profiles["p"],
        "logs",
        &catalog.sources["logs"],
    )
    .unwrap();
    let asked = vec![field("app.name", "order-api")];
    let prepared = terms.prepare(asked.clone()).unwrap();
    assert_eq!(
        prepared.backend,
        [Term::Json {
            path: "app.name".into(),
            value: "order-api".into()
        }]
    );
    assert_eq!(prepared.local, asked);
    assert!(prepared.as_text.is_empty());
    // Terms the pair check did not see: beside a text term, or a field
    // searched in the text.
    for other in [Term::Contains("x".into()), field("k8s.pod.name", "p")] {
        assert!(
            terms
                .prepare(vec![field("app.name", "x"), other.clone()])
                .is_err(),
            "{other:?}"
        );
    }
}

#[test]
fn an_entry_of_a_map_goes_to_a_sql_backend_by_its_column_and_key() {
    let source = SOURCE
        .replace("query = \"lucene\"", "query = \"sql\"")
        .replace(
            "search = { field = \"application\" }",
            "search = { field = \"LogAttributes\", entry = \"app\" }",
        );
    let catalog = catalog_with(&source, &profile("app.name", true));
    let terms = Terms::new(
        &catalog.config,
        &catalog.profiles["p"],
        "logs",
        &catalog.sources["logs"],
    )
    .unwrap();
    let asked = vec![field("app.name", "order-api"), Term::Contains("x".into())];
    let prepared = terms.prepare(asked.clone()).unwrap();
    assert_eq!(
        prepared.backend,
        [
            Term::Map {
                column: "LogAttributes".into(),
                entry: "app".into(),
                value: "order-api".into()
            },
            Term::Contains("x".into()),
        ]
    );
    assert_eq!(prepared.local, asked);
}

#[test]
fn a_page_is_filtered_as_returned_and_checked_under_the_logical_names() {
    let catalog = catalog(&profile("app.name", true));
    let terms = Terms::new(
        &catalog.config,
        &catalog.profiles["p"],
        "logs",
        &catalog.sources["logs"],
    )
    .unwrap();
    let local = [field("app.name", "order-api")];
    let kept = terms.keep(
        vec![
            returned(
                r#"{"namespace": "qa", "application": "order-api", "kubernetes_pod_name": "pod-1"}"#,
            ),
            // Left out by the filter, though its logical fields match.
            returned(r#"{"namespace": "dev", "application": "order-api"}"#),
            // Left out by the exact check.
            returned(r#"{"namespace": "qa", "application": "other"}"#),
            // An object is not carried and is counted.
            returned(
                r#"{"namespace": "qa", "application": "order-api", "kubernetes_pod_name": {"a": 1}}"#,
            ),
        ],
        Some(&qa()),
        &local,
        &mut Scope::default(),
    );
    assert_eq!((kept.filtered, kept.unmatched), (1, 1));
    let fields: Vec<_> = kept
        .records
        .iter()
        .map(|r| (r.message.fields.clone(), r.dropped.clone()))
        .collect();
    assert_eq!(
        fields,
        [
            (
                serde_json::from_str(r#"{"app.name": "order-api", "k8s.pod.name": "pod-1"}"#)
                    .unwrap(),
                Vec::new()
            ),
            (
                serde_json::from_str(r#"{"app.name": "order-api"}"#).unwrap(),
                vec!["k8s.pod.name".to_string()]
            ),
        ]
    );
}

#[test]
fn a_record_keeps_the_id_of_what_the_source_returned() {
    let catalog = catalog(&profile("app.name", true));
    let terms = Terms::new(
        &catalog.config,
        &catalog.profiles["p"],
        "logs",
        &catalog.sources["logs"],
    )
    .unwrap();
    let local = [field("app.name", "order-api")];
    // Alike only under the logical names; and one returned twice.
    let a = returned(r#"{"application": "order-api", "trace": "1"}"#);
    let b = returned(r#"{"application": "order-api", "trace": "2"}"#);
    let kept = terms.keep(
        vec![a.clone(), b.clone(), a.clone()],
        None,
        &local,
        &mut Scope::default(),
    );
    assert_eq!(kept.records[0].message, kept.records[1].message);
    let ids: Vec<InternalId> = kept.records.iter().map(|r| r.id).collect();
    assert!(ids[0] != ids[1] && ids[0] != ids[2] && ids[1] != ids[2]);
    // The ids are those of the returned messages, as identify gives them.
    let mut raw: Vec<InternalId> = urdr_model::id::identify(vec![a.clone(), b, a])
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    let mut ids = ids;
    raw.sort();
    ids.sort();
    assert_eq!(ids, raw);
}

#[test]
fn records_sort_by_the_ids_of_what_the_source_returned() {
    let catalog = catalog(&profile("app.name", true));
    let terms = Terms::new(
        &catalog.config,
        &catalog.profiles["p"],
        "logs",
        &catalog.sources["logs"],
    )
    .unwrap();
    let local = [field("app.name", "order-api")];
    // Two messages at one time; `pad`, declared nowhere, changes their
    // order by the content returned, not by the content kept.
    let returned_at = |pad: usize| {
        let pod = |name: &str| {
            returned(&format!(
                r#"{{"application": "order-api", "kubernetes_pod_name": "{name}", "pad": {pad}}}"#
            ))
        };
        vec![pod("pod-1"), pod("pod-2")]
    };
    // The pods in the order identify gives the messages kept, and the
    // messages returned.
    let kept_order = |pad: usize| {
        let kept = terms.keep(returned_at(pad), None, &local, &mut Scope::default());
        let messages = kept.records.into_iter().map(|r| r.message).collect();
        pods(&urdr_model::id::identify(messages), "k8s.pod.name")
    };
    let raw_order = |pad: usize| {
        pods(
            &urdr_model::id::identify(returned_at(pad)),
            "kubernetes_pod_name",
        )
    };
    let pad = (0..64)
        .find(|&pad| raw_order(pad) != kept_order(pad))
        .expect("a pad within 64 values orders the returned messages otherwise");
    let returned = returned_at(pad);
    let mut kept = terms
        .keep(returned.clone(), None, &local, &mut Scope::default())
        .records;
    assert!(kept.iter().all(|r| !r.message.fields.contains_key("pad")));
    sort(&mut kept);
    let sorted = pairs(&kept);
    let raw = urdr_model::id::identify(returned);
    assert_eq!(
        sorted.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        raw.iter().map(|(id, _)| *id).collect::<Vec<_>>()
    );
    assert_eq!(pods(&sorted, "k8s.pod.name"), raw_order(pad));
    assert_ne!(pods(&sorted, "k8s.pod.name"), kept_order(pad));
}

/// The pods of `messages` in their order, from the field `field`.
fn pods(messages: &[(InternalId, Message)], field: &str) -> Vec<String> {
    messages
        .iter()
        .map(|(_, m)| m.fields[field].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn a_copy_left_out_by_one_batch_does_not_move_the_id_another_keeps() {
    let catalog = catalog(&profile("app.name", true));
    let terms = Terms::new(
        &catalog.config,
        &catalog.profiles["p"],
        "logs",
        &catalog.sources["logs"],
    )
    .unwrap();
    let message = returned(r#"{"application": "order-api"}"#);
    // The first fetch keeps it.
    let first = terms.keep(
        vec![message.clone()],
        None,
        &[field("app.name", "order-api")],
        &mut Scope::default(),
    );
    // An expansion: one batch returns it but its terms do not take it, the
    // next takes it; one scope for both.
    let mut scope = Scope::default();
    let left = terms.keep(
        vec![message.clone()],
        None,
        &[field("app.name", "other")],
        &mut scope,
    );
    let taken = terms.keep(
        vec![message],
        None,
        &[field("app.name", "order-api")],
        &mut scope,
    );
    assert_eq!((left.records.len(), left.unmatched), (0, 1));
    assert_eq!(taken.records[0].id, first.records[0].id);
}
