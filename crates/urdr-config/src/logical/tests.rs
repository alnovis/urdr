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
service = "payment-api"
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
            "search 1: source logs searches app.name as a field, which needs query = \"lucene\" or \"sql\" and {query} in the request",
            "expand: source logs searches trace.id as a field, which needs query = \"lucene\" or \"sql\" and {query} in the request",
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
            "search 1: source logs searches app.name as a field, which needs query = \"lucene\" or \"sql\" and {query} in the request",
            "filter_search.pod: source logs searches k8s.pod.name in the text, which needs {query} in the request",
        ]
    );
}

#[test]
fn a_sql_source_searches_a_column_an_entry_of_a_map_or_the_text_with_query() {
    let entry = "search = { field = \"LogAttributes\", entry = \"app\" }";
    let with_entry = SOURCE.replace("search = { field = \"application\" }", entry);
    // app.name in a map, trace.id in a column, k8s.pod.name in the text.
    let sql = with_entry.replace("query = \"lucene\"", "query = \"sql\"");
    assert_eq!(problems_on(&sql, "", ""), Vec::<String>::new());
    let map_needs_sql = "search 1: source logs searches app.name as an entry of a map, which needs query = \"sql\" and {query} in the request";
    assert_eq!(problems_on(&with_entry, "", ""), [map_needs_sql]);
    let key_only = sql.replace("q = \"{query}\"", "q = \"{key}\"");
    assert_eq!(
        problems_on(&key_only, "", ""),
        [
            map_needs_sql,
            "expand: source logs searches trace.id as a field, which needs query = \"lucene\" or \"sql\" and {query} in the request",
        ]
    );
    let dotted = sql
        .replace(
            "search = { field = \"trace_id\" }",
            "search = { field = \"trace.id\" }",
        )
        .replace(
            entry,
            "search = { field = \"Log-Attributes\", entry = \"app\" }",
        );
    assert_eq!(
        problems_on(&dotted, "", ""),
        [
            "search 1: source logs searches app.name in column 'Log-Attributes', which is not a SQL identifier (a letter or _, then letters, digits or _)",
            "expand: source logs searches trace.id in column 'trace.id', which is not a SQL identifier (a letter or _, then letters, digits or _)",
        ]
    );
}

#[test]
fn a_json_search_goes_to_logql_and_shares_its_query_with_json_fields_only() {
    // app.name in the JSON line, trace.id and k8s.pod.name in the text.
    let json = SOURCE
        .replace(
            "search = { field = \"application\" }",
            "search = { json = \"app.name\" }",
        )
        .replace(
            "search = { field = \"trace_id\" }",
            "search = { text = true }",
        );
    let logql = json.replace("query = \"lucene\"", "query = \"logql\"");
    // An expansion batch is a query of its own.
    assert_eq!(problems_on(&logql, "", ""), Vec::<String>::new());
    assert_eq!(
        problems_on(&json, "", ""),
        [
            "search 1: source logs searches app.name in the JSON line, which needs query = \"logql\" and {query} in the request"
        ]
    );
    let key_only = logql.replace("q = \"{query}\"", "q = \"{key}\"");
    assert_eq!(
        problems_on(&key_only, "", ""),
        [
            "search 1: source logs searches app.name in the JSON line, which needs query = \"logql\" and {query} in the request",
            "expand: source logs searches trace.id in the text, which needs {query} in the request",
        ]
    );
    let mixed = "search: source logs searches some of its terms in the JSON line and some not; one query takes JSON fields only or none";
    for other in [
        "{ contains = \"{key}\" }",
        "{ field = \"k8s.pod.name\", equals = \"{key}\" }",
    ] {
        assert_eq!(
            problems_on(
                &logql,
                "search = [{ field = \"app.name\", equals = \"{key}\" }]",
                &format!("search = [{{ field = \"app.name\", equals = \"{{key}}\" }}, {other}]"),
            ),
            [mixed],
            "{other}"
        );
    }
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

/// A message whose fields are the TOML table `fields`.
fn message(fields: &str) -> Message {
    toml::from_str(&format!(
        "time = \"2026-11-29T10:00:00Z\"\nservice = \"s\"\ntext = \"t\"\n[fields]\n{fields}"
    ))
    .unwrap()
}

fn declared(text: &str) -> BTreeMap<String, LogicalField> {
    toml::from_str(text).unwrap()
}

#[test]
fn a_record_keeps_only_its_declared_fields_under_their_names() {
    let fields = declared(
        "\"k8s.pod.name\" = { read = \"meta.pod\" }\n\
         \"app.version\" = { read = \"version\" }\n\
         \"trace.id\" = { read = \"trace\" }\n\
         labels = { read = \"labels\" }\n",
    );
    // The same read finds a flat key or a nested one, and says which.
    let flat = normalize(
        &fields,
        message("\"meta.pod\" = \"p-1\"\nversion = 3\nnode = \"n-2\"\nlabels = { app = \"x\" }"),
    );
    assert_eq!(
        flat.message.fields.keys().collect::<Vec<_>>(),
        ["app.version", "k8s.pod.name"]
    );
    assert_eq!(
        flat.message.field_text("k8s.pod.name").as_deref(),
        Some("p-1")
    );
    assert_eq!(
        flat.carried.keys("k8s.pod.name"),
        Some(&["meta.pod".to_string()][..])
    );
    assert_eq!(flat.carried.keys("trace.id"), None);
    // An object is not carried: its parts would lose the policy of the
    // whole.
    assert_eq!(flat.dropped, ["labels"]);
    let nested = normalize(&fields, message("meta = { pod = \"p-1\" }"));
    assert_eq!(
        nested.message.field_text("k8s.pod.name").as_deref(),
        Some("p-1")
    );
    assert_eq!(
        nested.carried.keys("k8s.pod.name"),
        Some(&["meta".to_string(), "pod".to_string()][..])
    );
    // An undeclared field named like a logical one never enters.
    let spoofed = normalize(&fields, message("\"k8s.pod.name\" = \"forged\""));
    assert!(spoofed.message.fields.is_empty());
}

#[test]
fn categories_named_on_both_names_must_agree_and_never_cover_the_read() {
    let http = |declared: &str| match source(&format!("{SOURCE}{declared}")) {
        Source::Http(http) => *http,
        Source::File(_) => panic!("an http source"),
    };
    let categories = |pairs: &[(&str, &str)]| -> BTreeMap<Path, String> {
        pairs
            .iter()
            .map(|(path, category)| (Path::parse(path).unwrap(), category.to_string()))
            .collect()
    };
    let source = http("\"buyer.contact\" = { read = \"payment.email\" }\n");
    let conflicts = |pairs: &[(&str, &str)]| -> Vec<String> {
        category_conflicts(&categories(pairs), "logs", &source)
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    assert!(conflicts(&[("payment.email", "email")]).is_empty());
    assert_eq!(
        conflicts(&[("payment.email", "email"), ("buyer.contact", "phone")]),
        [
            "source logs: logical field buyer.contact is category phone, but payment.email is category email; one value takes one category"
        ]
    );
    assert_eq!(
        conflicts(&[("payment", "card")]),
        [
            "source logs: logical field buyer.contact reads inside payment, which category card keeps whole; read the whole field or none of it"
        ]
    );
}

#[test]
fn a_pair_is_refused_on_the_categories_of_the_config_too() {
    let paired = |config: &str, old: &str, new: &str| {
        assert!(PROFILE.contains(old), "{old}");
        let profile = Profile::from_toml(&PROFILE.replacen(old, new, 1)).unwrap();
        let config = Config::from_toml(config).unwrap();
        pair(&config, &profile, "logs", &source(SOURCE))
    };
    assert!(paired("", "", "").is_empty());
    assert_eq!(
        paired("[categories]\n\"email\" = \"phone\"\n", "", ""),
        [
            "source logs: logical field user.email is category email, but email is category phone; one value takes one category"
        ]
    );
    assert_eq!(
        paired(
            "",
            "\"user.email\" = \"email\"",
            "\"user.email\" = \"nosuch\""
        ),
        ["categories: 'user.email': category 'nosuch' is not declared"]
    );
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

#[test]
fn the_same_problem_in_two_rules_has_two_places() {
    use crate::place::Positions;

    let text = PROFILE.replace("k8s.pod.name", "k8s.pod.nmae")
        + "\n[[rule]]\nmatch = \"stopped\"\nfields.pod = { field = \"k8s.pod.nmae\" }\n";
    let found = placed_check(&Profile::from_toml(&text).unwrap(), "logs", &source(SOURCE));
    let positions = Positions::new(&text);
    let line = |needle: &str| text.lines().position(|l| l.contains(needle)).map(|i| i + 1);
    let last = text.lines().count();
    let placed: Vec<(String, Option<usize>)> = found
        .iter()
        .map(|p| (p.to_string(), positions.position(&p.at).map(|(l, _)| l)))
        .collect();
    let error = "'k8s.pod.nmae': not a logical field of source logs; with field_names = \"logical\" a path names a declared field whole, or JSON in the text under a root";
    assert_eq!(
        placed,
        [
            (format!("allow {error}"), line("allow = ")),
            (format!("service_values {error}"), line("service_values = ")),
            (format!("rule 1 fields.pod {error}"), line("fields.pod")),
            (format!("rule 3 fields.pod {error}"), Some(last)),
        ]
    );
}
