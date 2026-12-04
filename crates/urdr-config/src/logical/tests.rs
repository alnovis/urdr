use super::*;
use crate::source::sources_from_toml;

/// A Lucene source with four logical fields: two searched as fields, one
/// in the text, one only read.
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
"trace.id" = { read = "trace_id", search = { field = "trace_id" } }
"user.email" = { read = "email" }
"#;

/// A portable profile over SOURCE's names and JSON under root `body`.
const PROFILE: &str = r#"
key = '^[a-z-]+$'
example = "order-api"
field_names = "logical"
search = [{ field = "app.name", equals = "{key}" }]
expand = { field = "trace.id", match = '[0-9a-f]{32}' }
allow = ["k8s.pod.name", "body.status", "body.*"]
service_values = ["k8s.pod.name"]

[categories]
"user.email" = "email"

[[json_root]]
service = "order-api"
root = "body"

[[rule]]
match = "started"
fields.pod = { field = "k8s.pod.name" }

[[rule]]
match = "paid"
root = "payload"
fields.payment = { field = "payload.id" }
"#;

fn source(text: &str) -> Source {
    sources_from_toml(text).unwrap().remove("logs").unwrap()
}

/// The problems of profile text `profile` on source text `on`.
fn checked(profile: &str, on: &str) -> Vec<String> {
    check(&Profile::from_toml(profile).unwrap(), "logs", &source(on))
}

/// PROFILE with `old` replaced, checked on `on`.
fn problems_on(on: &str, old: &str, new: &str) -> Vec<String> {
    assert!(PROFILE.contains(old), "{old}");
    checked(&PROFILE.replacen(old, new, 1), on)
}

fn problems(old: &str, new: &str) -> Vec<String> {
    problems_on(SOURCE, old, new)
}

/// The one problem of `found`, which starts with `start`.
fn one(found: &[String], start: &str) {
    assert!(found.len() == 1 && found[0].starts_with(start), "{found:?}");
}

#[test]
fn a_profile_on_the_names_its_source_declares_passes() {
    assert_eq!(problems("", ""), Vec::<String>::new());
    // Without the mode nothing is checked: the collector's names hold.
    let raw = PROFILE
        .replace("field_names = \"logical\"\n", "")
        .replace("{ field = \"app.name\"", "{ field = \"application\"");
    assert!(checked(&raw, SOURCE).is_empty());
}

#[test]
fn a_field_a_fetch_selects_by_needs_a_search_the_source_can_send() {
    assert_eq!(
        problems("{ field = \"app.name\"", "{ field = \"application\""),
        [
            "search 1: application is not a logical field of source logs; declare [fields.\"application\"] there"
        ]
    );
    assert_eq!(
        problems("field = \"trace.id\"", "field = \"user.email\""),
        ["expand: source logs declares no search for user.email, and a fetch selects by it"]
    );
    // LogQL: a field term is not there; the text is.
    let logql = SOURCE.replace("query = \"lucene\"", "query = \"logql\"");
    assert_eq!(
        problems_on(&logql, "", ""),
        [
            "search 1: source logs searches app.name as a field, which needs query = \"lucene\" and {query} in the request",
            "expand: source logs searches trace.id as a field, which needs query = \"lucene\" and {query} in the request",
        ]
    );
    assert!(
        problems_on(
            &logql,
            "search = [{ field = \"app.name\", equals = \"{key}\" }]\nexpand = { field = \"trace.id\", match = '[0-9a-f]{32}' }",
            "search = [{ field = \"k8s.pod.name\", equals = \"{key}\" }]",
        )
        .is_empty()
    );
    // No {query}: neither a field term nor the text goes anywhere.
    let key_only = SOURCE.replace("q = \"{query}\"", "q = \"{key}\"");
    let filtered = PROFILE
        .replace("expand = { field = \"trace.id\", match = '[0-9a-f]{32}' }\n", "")
        .replace(
            "[categories]",
            "[row]\nfilters = [\"pod\"]\nfilter_search.pod = { field = \"k8s.pod.name\", equals = \"{pod}\" }\n\n\
             [types]\npod = \"int\"\n\n[categories]",
        );
    assert_eq!(
        checked(&filtered, &key_only),
        [
            "search 1: source logs searches app.name as a field, which needs query = \"lucene\" and {query} in the request",
            "filter_search.pod: source logs searches k8s.pod.name in the text, which needs query = \"lucene\" or \"logql\" and {query} in the request",
        ]
    );
}

#[test]
fn a_path_read_or_shown_is_a_declared_field_whole_or_json_in_the_text() {
    // service_values must stay in allow, so the wrong paths are added.
    assert_eq!(
        problems("allow = [", "allow = [\"kubernetes_pod_name\", "),
        [
            "allow 'kubernetes_pod_name': not a logical field of source logs; with field_names = \"logical\" a path names a declared field whole, or JSON in the text under a root"
        ]
    );
    // No * or [] over logical fields; under a root they keep their meaning.
    one(
        &problems("allow = [", "allow = [\"k8s.*\", "),
        "allow 'k8s.*': not a logical field",
    );
    one(
        &problems("\"user.email\" = \"email\"", "\"user\" = \"email\""),
        "categories 'user': not a logical field",
    );
    // service_values must be written as in allow, so both name it.
    let profile = PROFILE
        .replace("allow = [", "allow = [\"k8s.pod\", ")
        .replace(
            "service_values = [\"k8s.pod.name\"]",
            "service_values = [\"k8s.pod\"]",
        );
    let found = checked(&profile, SOURCE);
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found[1].starts_with("service_values 'k8s.pod': not a logical field"));
    one(
        &problems("{ field = \"k8s.pod.name\" }", "{ field = \"pod\" }"),
        "rule 1 fields.pod 'pod': not a logical field",
    );
}

#[test]
fn a_rule_keeps_its_root_and_a_path_naming_both_trees_is_refused() {
    // Another rule's root is not this rule's, nor is a [[json_root]]: the
    // engine reads a group only under the rule's own root.
    one(
        &problems("{ field = \"k8s.pod.name\" }", "{ field = \"payload.id\" }"),
        "rule 1 fields.pod 'payload.id': not a logical field",
    );
    one(
        &problems(
            "{ field = \"k8s.pod.name\" }",
            "{ field = \"body.status\" }",
        ),
        "rule 1 fields.pod 'body.status': not a logical field",
    );
    // A logical field whose first name is a root names both trees.
    let email = "\"user.email\" = { read = \"email\" }";
    let both = SOURCE.replace(
        email,
        &format!("{email}\n\"body.status\" = {{ read = \"status\" }}"),
    );
    assert_eq!(
        problems_on(&both, "", ""),
        [
            "allow 'body.status': names both logical field body.status of source logs and JSON in the text under root body; rename one"
        ]
    );
    // A search is always logical, whatever a root is called.
    let searched = SOURCE.replace(
        email,
        &format!("{email}\n\"body.kind\" = {{ read = \"kind\", search = {{ field = \"kind\" }} }}"),
    );
    assert!(problems_on(&searched, "\"app.name\", equals", "\"body.kind\", equals").is_empty());
}

#[test]
fn a_file_source_has_no_logical_fields() {
    let file = "[source.logs]\ntype = \"file\"\npath = \"a.jsonl\"\nformat = \"jsonl\"\n";
    assert_eq!(
        checked(PROFILE, file),
        [
            "source logs is a file source; field_names = \"logical\" needs the [fields] of an HTTP source"
        ]
    );
}
