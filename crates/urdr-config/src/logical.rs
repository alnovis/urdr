//! A profile with `field_names = "logical"` against the logical fields of
//! one source (sources.md, "Logical fields"), checked before any request:
//! a name the source does not declare fails here instead of finding
//! nothing.

use std::collections::{BTreeMap, BTreeSet};

use urdr_model::message::Message;

use crate::config::Config;
use crate::http::{FieldSearch, HttpSource, LogicalField, QueryLanguage, sql_identifier};
use crate::path::{Part, Path};
use crate::place::{Place, Problem, Step, item, keys};
use crate::profile::{FieldNames, FieldValue, Profile, Search};
use crate::source::Source;

/// A message under logical names, with what the sanitizer needs to keep
/// the protection its fields had under the collector's names.
#[derive(Debug, Clone, PartialEq)]
pub struct Normalized {
    pub message: Message,
    pub carried: Carried,
    /// Declared fields whose value is an object or an array, left out by
    /// logical name: a part of a tree cannot carry the policy of the whole
    /// yet.
    pub dropped: Vec<String>,
}

/// The keys each logical field was read by in its record, one per level,
/// as the collector named them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Carried(BTreeMap<String, Vec<String>>);

impl Carried {
    pub fn keys(&self, logical: &str) -> Option<&[String]> {
        self.0.get(logical).map(Vec::as_slice)
    }
}

/// `message` with only the declared fields, each under its logical name
/// as one key; text, service, level and time stay.
pub fn normalize(fields: &BTreeMap<String, LogicalField>, mut message: Message) -> Normalized {
    let mut logical = BTreeMap::new();
    let mut carried = BTreeMap::new();
    let mut dropped = Vec::new();
    for (name, field) in fields {
        let Some((value, keys)) = message.field_at(&field.read) else {
            continue;
        };
        if value.is_object() || value.is_array() {
            dropped.push(name.clone());
            continue;
        }
        logical.insert(name.clone(), value.clone());
        carried.insert(name.clone(), keys);
    }
    message.fields = logical;
    Normalized {
        message,
        carried: Carried(carried),
        dropped,
    }
}

/// What the declarations of `http` alone say against `categories`: a
/// field whose collector's path and logical name get different
/// categories, and one read inside a field a category keeps whole. Paths
/// with `*` or `[]`, and keys a record writes otherwise, are checked on
/// every record by the sanitizer.
fn category_conflicts(
    categories: &BTreeMap<Path, String>,
    name: &str,
    http: &HttpSource,
) -> Vec<Problem> {
    let mut problems = Vec::new();
    for (logical, field) in &http.fields {
        let named = |path: &str| {
            categories
                .iter()
                .find(|(p, _)| p.as_str() == path)
                .map(|(_, category)| category)
        };
        // About the source and the config, not a place in the profile.
        if let (Some(raw), Some(own)) = (named(&field.read), named(logical))
            && raw != own
        {
            problems.push(Problem::new(Place::default(), format!(
                "source {name}: logical field {logical} is category {own}, but {} is category {raw}; one value takes one category",
                field.read
            )));
        }
        for (path, category) in categories {
            if field
                .read
                .strip_prefix(path.as_str())
                .is_some_and(|rest| rest.starts_with('.'))
            {
                problems.push(Problem::new(Place::default(), format!(
                    "source {name}: logical field {logical} reads inside {path}, which category {category} keeps whole; read the whole field or none of it"
                )));
            }
        }
    }
    problems
}

/// Every problem of `profile` on source `name` known before a request:
/// those of [`check`], then the categories of the config against the
/// source's declarations. `urd profile check --source`, `timeline` and the
/// data probe refuse the pair on the same list.
pub fn pair(config: &Config, profile: &Profile, name: &str, source: &Source) -> Vec<String> {
    texts(placed_pair(config, profile, name, source))
}

/// [`pair`] with the place of each problem in the profile.
pub fn placed_pair(
    config: &Config,
    profile: &Profile,
    name: &str,
    source: &Source,
) -> Vec<Problem> {
    let mut problems = placed_check(profile, name, source);
    if let (Some(FieldNames::Logical), Source::Http(http)) = (profile.field_names, source) {
        match config.placed_categories_for(profile) {
            Ok(categories) => problems.extend(category_conflicts(&categories, name, http)),
            Err(found) => problems.extend(found),
        }
    }
    problems
}

/// The problems of `profile` on source `name`; none for a profile that
/// names the collector's fields.
pub fn check(profile: &Profile, name: &str, source: &Source) -> Vec<String> {
    texts(placed_check(profile, name, source))
}

fn texts(problems: Vec<Problem>) -> Vec<String> {
    problems.iter().map(ToString::to_string).collect()
}

/// [`check`] with the place of each problem in the profile.
pub fn placed_check(profile: &Profile, name: &str, source: &Source) -> Vec<Problem> {
    if profile.field_names != Some(FieldNames::Logical) {
        return Vec::new();
    }
    let Source::Http(http) = source else {
        return vec![Problem::new(
            Place {
                label: None,
                path: keys(&["field_names"]),
            },
            format!(
                "source {name} is a file source; field_names = \"logical\" needs the [fields] of an HTTP source"
            ),
        )];
    };
    let mut problems = Vec::new();
    // The fields a fetch selects by: always logical, whatever a root is
    // called.
    let mut selected: Vec<(Place, &str)> = Vec::new();
    for (i, term) in profile.search.iter().enumerate() {
        if let Search::Field { field, .. } = term {
            selected.push((
                Place::new(
                    format!("search {}", i + 1),
                    item(&["search"], i, &["field"]),
                ),
                field.as_str(),
            ));
        }
    }
    for (group, term) in &profile.row.filter_search {
        if let Search::Field { field, .. } = term {
            selected.push((
                Place::new(
                    format!("filter_search.{group}"),
                    keys(&["row", "filter_search", group.as_str(), "field"]),
                ),
                field.as_str(),
            ));
        }
    }
    if let Some(expand) = &profile.expand {
        selected.push((
            Place::new("expand", keys(&["expand", "field"])),
            expand.field.as_str(),
        ));
    }
    for (at, field) in selected {
        searched(http, name, at, field, &mut problems);
    }
    // One query, terms joined by OR: LogQL joins a JSON field with another
    // JSON field only. A row filter replaces the search with one term, and
    // an expansion batch is one field.
    let json = |term: &Search| match term {
        Search::Field { field, .. } => http
            .fields
            .get(field.as_str())
            .is_some_and(|f| matches!(f.search, Some(FieldSearch::Json(_)))),
        _ => false,
    };
    if profile.search.iter().any(json) && !profile.search.iter().all(json) {
        problems.push(Problem::new(
            Place::new("search", keys(&["search"])),
            format!(
                "source {name} searches some of its terms in the JSON line and some not; one query takes JSON fields only or none"
            ),
        ));
    }
    // The paths read and shown: a declared field, or JSON in the text. The
    // sanitizer's paths see every root; a rule's group only the rule's own,
    // the one the engine reads it under.
    let roots: BTreeSet<&str> = profile
        .json_roots
        .iter()
        .map(|json_root| json_root.root.as_str())
        .chain(profile.rules.iter().filter_map(|rule| rule.root.as_deref()))
        .collect();
    let mut read = |at: &str, here: Vec<Step>, path: &Path, roots: &BTreeSet<&str>| {
        let place = Place::new(format!("{at} '{path}'"), here);
        named(http, name, place, path, roots, &mut problems);
    };
    for (k, path) in profile.allow.iter().enumerate() {
        read("allow", item(&["allow"], k, &[]), path, &roots);
    }
    for path in profile.categories.keys() {
        let here = keys(&["categories", path.as_str()]);
        read("categories", here, path, &roots);
    }
    for (k, path) in profile.service_value_paths().iter().enumerate() {
        let here = item(&["service_values"], k, &[]);
        read("service_values", here, path, &roots);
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
                item(&["rule"], i, &["fields", group.as_str()]),
                &value.field,
                &BTreeSet::new(),
            );
        }
    }
    problems
}

/// A field a fetch selects by: declared, with a search the source can send.
fn searched(http: &HttpSource, name: &str, at: Place, field: &str, problems: &mut Vec<Problem>) {
    let Some(declared) = http.fields.get(field) else {
        problems.push(Problem::new(
            at,
            format!(
                "{field} is not a logical field of source {name}; declare [fields.\"{field}\"] there"
            ),
        ));
        return;
    };
    let query = http.uses_query();
    let text = match &declared.search {
        None => format!("source {name} declares no search for {field}, and a fetch selects by it"),
        Some(FieldSearch::Field(_))
            if !(matches!(http.query, QueryLanguage::Lucene | QueryLanguage::Sql) && query) =>
        {
            format!(
                "source {name} searches {field} as a field, which needs query = \"lucene\" or \"sql\" and {{query}} in the request"
            )
        }
        Some(FieldSearch::Field(column))
            if http.query == QueryLanguage::Sql && !sql_identifier(column) =>
        {
            format!(
                "source {name} searches {field} in column '{column}', which is not a SQL identifier (a letter or _, then letters, digits or _)"
            )
        }
        Some(FieldSearch::Entry { .. }) if !(http.query == QueryLanguage::Sql && query) => {
            format!(
                "source {name} searches {field} as an entry of a map, which needs query = \"sql\" and {{query}} in the request"
            )
        }
        Some(FieldSearch::Entry { field: column, .. }) if !sql_identifier(column) => {
            format!(
                "source {name} searches {field} in column '{column}', which is not a SQL identifier (a letter or _, then letters, digits or _)"
            )
        }
        Some(FieldSearch::Text) if !query => {
            format!(
                "source {name} searches {field} in the text, which needs {{query}} in the request"
            )
        }
        Some(FieldSearch::Json(_)) if !(http.query == QueryLanguage::Logql && query) => {
            format!(
                "source {name} searches {field} in the JSON line, which needs query = \"logql\" and {{query}} in the request"
            )
        }
        Some(_) => return,
    };
    problems.push(Problem::new(at, text));
}

/// A path read or shown: a declared logical field, whole, or a path into
/// JSON in the text under a root; never both.
fn named(
    http: &HttpSource,
    name: &str,
    at: Place,
    path: &Path,
    roots: &BTreeSet<&str>,
    problems: &mut Vec<Problem>,
) {
    let logical = http.fields.contains_key(path.as_str());
    let root = first_key(path).filter(|first| roots.contains(first));
    match (logical, root) {
        (true, Some(root)) => problems.push(Problem::new(at, format!(
            "names both logical field {path} of source {name} and JSON in the text under root {root}; rename one"
        ))),
        (false, None) => problems.push(Problem::new(at, format!(
            "not a logical field of source {name}; with field_names = \"logical\" a path names a declared field whole, or JSON in the text under a root"
        ))),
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
