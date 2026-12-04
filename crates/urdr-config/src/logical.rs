//! A profile with `field_names = "logical"` against the logical fields of
//! one source (sources.md, "Logical fields"), checked before any request:
//! a name the source does not declare fails here instead of finding
//! nothing.

use std::collections::BTreeSet;

use crate::http::{FieldSearch, HttpSource, QueryLanguage};
use crate::path::{Part, Path};
use crate::profile::{FieldNames, FieldValue, Profile, Search};
use crate::source::Source;

/// The problems of `profile` on source `name`; none for a profile that
/// names the collector's fields.
pub fn check(profile: &Profile, name: &str, source: &Source) -> Vec<String> {
    if profile.field_names != Some(FieldNames::Logical) {
        return Vec::new();
    }
    let Source::Http(http) = source else {
        return vec![format!(
            "source {name} is a file source; field_names = \"logical\" needs the [fields] of an HTTP source"
        )];
    };
    let mut problems = Vec::new();
    // The fields a fetch selects by: always logical, whatever a root is
    // called.
    let mut selected: Vec<(String, &str)> = Vec::new();
    for (i, term) in profile.search.iter().enumerate() {
        if let Search::Field { field, .. } = term {
            selected.push((format!("search {}", i + 1), field.as_str()));
        }
    }
    for (group, term) in &profile.row.filter_search {
        if let Search::Field { field, .. } = term {
            selected.push((format!("filter_search.{group}"), field.as_str()));
        }
    }
    if let Some(expand) = &profile.expand {
        selected.push(("expand".into(), expand.field.as_str()));
    }
    for (at, field) in selected {
        searched(http, name, &at, field, &mut problems);
    }
    // The paths read and shown: a declared field, or JSON in the text. A
    // rule's group sees the roots of [[json_root]] and its own; the paths
    // of the whole profile see every root.
    let json_roots: BTreeSet<&str> = profile
        .json_roots
        .iter()
        .map(|json_root| json_root.root.as_str())
        .collect();
    let roots: BTreeSet<&str> = json_roots
        .iter()
        .copied()
        .chain(profile.rules.iter().filter_map(|rule| rule.root.as_deref()))
        .collect();
    let mut read = |at: &str, path: &Path, roots: &BTreeSet<&str>| {
        named(http, name, at, path, roots, &mut problems);
    };
    for path in &profile.allow {
        read("allow", path, &roots);
    }
    for path in profile.categories.keys() {
        read("categories", path, &roots);
    }
    for path in &profile.service_value_paths() {
        read("service_values", path, &roots);
    }
    for (i, rule) in profile.rules.iter().enumerate() {
        for (group, value) in &rule.fields {
            let FieldValue::Path(value) = value else {
                continue;
            };
            // A rule's own root keeps naming the JSON in its text.
            if rule
                .root
                .as_deref()
                .is_some_and(|root| first_key(&value.field) == Some(root))
            {
                continue;
            }
            read(
                &format!("rule {} fields.{group}", i + 1),
                &value.field,
                &json_roots,
            );
        }
    }
    problems
}

/// A field a fetch selects by: declared, with a search the source can send.
fn searched(http: &HttpSource, name: &str, at: &str, field: &str, problems: &mut Vec<String>) {
    let Some(declared) = http.fields.get(field) else {
        problems.push(format!(
            "{at}: {field} is not a logical field of source {name}; declare [fields.\"{field}\"] there"
        ));
        return;
    };
    let query = http.uses_query();
    match &declared.search {
        None => problems.push(format!(
            "{at}: source {name} declares no search for {field}, and a fetch selects by it"
        )),
        Some(FieldSearch::Field(_)) if !(http.query == QueryLanguage::Lucene && query) => {
            problems.push(format!(
                "{at}: source {name} searches {field} as a field, which needs query = \"lucene\" and {{query}} in the request"
            ));
        }
        Some(FieldSearch::Text)
            if !(matches!(http.query, QueryLanguage::Lucene | QueryLanguage::Logql) && query) =>
        {
            problems.push(format!(
                "{at}: source {name} searches {field} in the text, which needs query = \"lucene\" or \"logql\" and {{query}} in the request"
            ));
        }
        Some(_) => {}
    }
}

/// A path read or shown: a declared logical field, whole, or a path into
/// JSON in the text under a root; never both.
fn named(
    http: &HttpSource,
    name: &str,
    at: &str,
    path: &Path,
    roots: &BTreeSet<&str>,
    problems: &mut Vec<String>,
) {
    let logical = http.fields.contains_key(path.as_str());
    let root = first_key(path).filter(|first| roots.contains(first));
    match (logical, root) {
        (true, Some(root)) => problems.push(format!(
            "{at} '{path}': names both logical field {path} of source {name} and JSON in the text under root {root}; rename one"
        )),
        (false, None) => problems.push(format!(
            "{at} '{path}': not a logical field of source {name}; with field_names = \"logical\" a path names a declared field whole, or JSON in the text under a root"
        )),
        _ => {}
    }
}

fn first_key(path: &Path) -> Option<&str> {
    match path.parts().first() {
        Some(Part::Key { name, .. }) => Some(name),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
