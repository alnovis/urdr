//! Profile schema and validation (docs/profiles.md), as far as the store
//! profile needs; mechanisms of other domains are added with their engine
//! code. Error texts quote the profile, never log data.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::Deserialize;

use crate::config::TextMode;
use crate::error::TomlError;
use crate::path::{Part, Path};
use crate::pattern;
use crate::template::{self, placeholders};
use crate::text::{self, ConfigText};

/// The key itself, which every template may use and which never needs a type.
const KEY: &str = "key";
/// A profile's description, in characters: one or two sentences.
pub const MAX_DESCRIPTION: usize = 200;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub key: ConfigText,
    pub example: ConfigText,
    pub key_category: Option<ConfigText>,
    /// One line for the model choosing a profile (the `profiles` tool).
    pub description: Option<ConfigText>,
    #[serde(default)]
    pub search: Vec<Search>,
    pub expand: Option<Expand>,
    #[serde(default)]
    pub stages: Vec<String>,
    #[serde(default)]
    pub correlate: Vec<String>,
    #[serde(default)]
    pub links: Vec<Link>,
    #[serde(default)]
    pub layout: Vec<Section>,
    pub entity: Option<Entity>,
    #[serde(default)]
    pub row: RowConfig,
    #[serde(default)]
    pub types: BTreeMap<String, GroupType>,
    #[serde(default, rename = "rule")]
    pub rules: Vec<Rule>,
    #[serde(default, rename = "check")]
    pub checks: Vec<Check>,
    #[serde(default, rename = "column")]
    pub columns: Vec<Column>,
    /// Structured fields and JSON keys that may reach output.
    #[serde(default)]
    pub allow: Vec<Path>,
    /// Categories of fields, added to those of config.toml.
    #[serde(default)]
    pub categories: BTreeMap<Path, String>,
    /// Fields whose values the services section shows per service, named
    /// in output as written; `service_value_paths` parses them.
    #[serde(default)]
    pub service_values: Vec<ConfigText>,
    /// The text mode; config.toml can make it stricter.
    pub text: Option<TextMode>,
    /// Names of JSON inside the text of a service's messages, for paths.
    #[serde(default, rename = "json_root")]
    pub json_roots: Vec<JsonRoot>,
    /// `"logical"`: structured fields go by the names a source declares in
    /// `[fields]`, not by the collector's.
    pub field_names: Option<FieldNames>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldNames {
    Logical,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JsonRoot {
    pub service: String,
    pub root: String,
}

/// What a source looks for (sources.md): `{ contains }`, `{ prefix }`, or
/// `{ field, equals }` for backends that keep values in fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Search {
    Contains(String),
    Prefix(String),
    Field { field: ConfigText, equals: String },
}

impl Search {
    /// The search as output may name it: the field it compares, if any,
    /// and its template in parts (`{key}` and a filter's group as names).
    pub fn parts(&self) -> (Option<&ConfigText>, Vec<template::Part>) {
        match self {
            Search::Contains(text) | Search::Prefix(text) => {
                (None, template::parts(&ConfigText::new(text)))
            }
            Search::Field { field, equals } => {
                (Some(field), template::parts(&ConfigText::new(equals)))
            }
        }
    }
}

impl<'de> Deserialize<'de> for Search {
    /// By hand, so a wrong key is named instead of "did not match any
    /// variant".
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut table = BTreeMap::<String, String>::deserialize(deserializer)?;
        let keys: Vec<&str> = table.keys().map(String::as_str).collect();
        match keys.as_slice() {
            ["contains"] => Ok(Search::Contains(
                table.remove("contains").unwrap_or_default(),
            )),
            ["prefix"] => Ok(Search::Prefix(table.remove("prefix").unwrap_or_default())),
            ["equals", "field"] => Ok(Search::Field {
                field: ConfigText::new(&table.remove("field").unwrap_or_default()),
                equals: table.remove("equals").unwrap_or_default(),
            }),
            _ => {
                let known = ["contains", "prefix", "field", "equals"];
                let unknown: Vec<&str> = keys
                    .iter()
                    .copied()
                    .filter(|k| !known.contains(k))
                    .collect();
                let shown = if unknown.is_empty() { &keys } else { &unknown };
                let found = shown
                    .iter()
                    .map(|k| format!("'{k}'"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let noun = if shown.len() == 1 { "key" } else { "keys" };
                Err(serde::de::Error::custom(format!(
                    "expected one of {{ contains }}, {{ prefix }}, {{ field, equals }}; found {noun} {found}"
                )))
            }
        }
    }
}

/// A second fetch by values of a field taken from matched messages
/// (sources.md, "Expansion").
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expand {
    pub field: ConfigText,
    /// The whole value must match it; values come from log data and go into
    /// a query.
    #[serde(rename = "match")]
    pub pattern: String,
    #[serde(default = "default_max_values")]
    pub max_values: usize,
}

fn default_max_values() -> usize {
    100
}

/// The most values an expansion may take; each goes into a query.
pub const MAX_EXPAND_VALUES: usize = 1000;

/// A field named in a backend query: dotted names of letters, digits, `_`
/// and `-` only, so no character of the backend's query language gets in.
pub(crate) fn field_path(at: &str, field: &str, problems: &mut Vec<String>) {
    let plain = !field.is_empty()
        && field.split('.').all(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        });
    if !plain {
        problems.push(format!(
            "{at}: field '{field}' must be dotted names of letters, digits, '_' and '-'"
        ));
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub group: String,
    pub profile: ConfigText,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Section {
    Rows,
    Trace,
    RowLinks,
    Checks,
    Services,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entity {
    pub pattern: String,
    pub boundary: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RowConfig {
    #[serde(default)]
    pub identity: Vec<String>,
    #[serde(default)]
    pub required: Vec<String>,
    #[serde(default)]
    pub create: Create,
    #[serde(default)]
    pub backfill: Vec<String>,
    #[serde(default)]
    pub filters: Vec<ConfigText>,
    #[serde(default)]
    pub filter_search: BTreeMap<String, Search>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Create {
    Origin,
    #[default]
    Mention,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum GroupType {
    Simple(SimpleType),
    Category(CategoryType),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SimpleType {
    Int,
    Decimal,
    Text,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CategoryType {
    pub category: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub service: Option<String>,
    #[serde(rename = "match")]
    pub pattern: String,
    pub role: Option<Role>,
    /// Extra values: a regex with one capture group, first match anywhere in
    /// the text; or a field or a path into decoded JSON.
    #[serde(default)]
    pub fields: BTreeMap<String, FieldValue>,
    /// The name of JSON inside the text, for paths of `fields`.
    pub root: Option<String>,
    pub bind: Option<Bind>,
    pub outcome: Option<Outcome>,
    pub label: Option<ConfigText>,
    pub category: Option<ConfigText>,
    pub each: Option<Each>,
    /// The trace stage of the rule's events; by default the service's name.
    pub stage: Option<String>,
}

/// Where a group of a rule takes its value (profiles.md, "Values from
/// fields").
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum FieldValue {
    /// A regex with one capture group over the text.
    Regex(String),
    /// A field of the message, or a path into decoded JSON (into JSON inside
    /// the text when it starts with the rule's `root`).
    Path(FieldPath),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldPath {
    pub field: Path,
    /// A regex with one capture group that cuts the value.
    #[serde(rename = "match")]
    pub pattern: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Origin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Bind {
    Follows,
    Group,
    Entity,
    /// The row whose messages carry the same expansion value.
    Expand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Passed,
    Rejected,
    Note,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Each {
    pub group: String,
    #[serde(rename = "match")]
    pub pattern: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Check {
    Duplicate {
        value: String,
        group_by: Option<String>,
        #[serde(default)]
        compare: Vec<ConfigText>,
        title: Option<ConfigText>,
    },
    Gaps {
        value: String,
        group_by: Option<String>,
        title: Option<ConfigText>,
    },
    Category {
        category: ConfigText,
        title: Option<ConfigText>,
    },
    Missing {
        from: ConfigText,
        to: ConfigText,
        title: Option<ConfigText>,
    },
    Latency {
        from: ConfigText,
        to: ConfigText,
        max: Delay,
        title: Option<ConfigText>,
    },
}

impl Check {
    /// The check's own title, when the profile gives one.
    pub fn title(&self) -> Option<&ConfigText> {
        match self {
            Check::Duplicate { title, .. }
            | Check::Gaps { title, .. }
            | Check::Category { title, .. }
            | Check::Missing { title, .. }
            | Check::Latency { title, .. } => title.as_ref(),
        }
    }
}

/// A duration written as `500ms`, `5s` or `2m`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Delay(pub Duration);

impl TryFrom<String> for Delay {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let split = text
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(text.len());
        let (number, unit) = text.split_at(split);
        let number: u64 = number
            .parse()
            .map_err(|_| format!("delay '{text}': expected a number and ms, s or m"))?;
        let duration = match unit {
            "ms" => Duration::from_millis(number),
            "s" => Duration::from_secs(number),
            "m" => Duration::from_secs(number * 60),
            _ => return Err(format!("delay '{text}': expected a number and ms, s or m")),
        };
        Ok(Self(duration))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Column {
    pub title: ConfigText,
    pub value: ConfigText,
    pub default: Option<ConfigText>,
    pub format: Option<Format>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Enum(BTreeMap<String, ConfigText>),
    Money(u8),
}

#[derive(Debug, thiserror::Error)]
pub enum ProfileError {
    #[error("{0}")]
    Toml(TomlError),
    #[error("{}", .0.join("\n"))]
    Invalid(Vec<String>),
}

impl Profile {
    /// Parses and validates; every problem found is reported at once.
    pub fn from_toml(text: &str) -> Result<Self, ProfileError> {
        let profile: Profile = toml::from_str(text).map_err(|e| ProfileError::Toml(e.into()))?;
        let problems = profile.problems();
        if problems.is_empty() {
            Ok(profile)
        } else {
            Err(ProfileError::Invalid(problems))
        }
    }

    fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        let mut defined: BTreeSet<String> = BTreeSet::from([KEY.to_string()]);

        let mut rooted = BTreeSet::new();
        for (i, json_root) in self.json_roots.iter().enumerate() {
            let at = format!("json_root {}", i + 1);
            if json_root.service.is_empty() {
                problems.push(format!("{at}: service is empty"));
            }
            if !rooted.insert(json_root.service.as_str()) {
                problems.push(format!(
                    "{at}: service '{}' has a root already",
                    json_root.service
                ));
            }
            let plain = matches!(
                Path::parse(&json_root.root).as_ref().map(Path::parts),
                Ok([Part::Key { arrays: 0, .. }])
            );
            if !plain || json_root.root.contains('.') {
                problems.push(format!(
                    "{at}: root '{}' must be one plain name, without '.', '*' or '[]'",
                    json_root.root
                ));
            }
        }

        match pattern::compile(&self.key) {
            Ok(key) if !key.is_match(&self.example) => problems.push(format!(
                "example: '{}' does not match key '{}'",
                self.example, self.key
            )),
            Ok(_) => {}
            Err(e) => problems.push(format!("key: {e}")),
        }
        for (i, search) in self.search.iter().enumerate() {
            if let Search::Field { field, equals } = search {
                let at = format!("search {}", i + 1);
                field_path(&at, field, &mut problems);
                if !equals.contains("{key}") {
                    problems.push(format!(
                        "{at}: equals '{equals}' does not use {{key}}, so it would fetch messages of other keys"
                    ));
                }
            }
        }
        for (group, search) in &self.row.filter_search {
            if let Search::Field { field, equals } = search {
                let at = format!("filter_search.{group}");
                field_path(&at, field, &mut problems);
                if !equals.contains(&format!("{{{group}}}")) {
                    problems.push(format!("{at}: equals '{equals}' does not use {{{group}}}"));
                }
            }
        }
        if let Some(expand) = &self.expand {
            field_path("expand", &expand.field, &mut problems);
            if let Err(e) = pattern::compile(&expand.pattern) {
                problems.push(format!("expand match: {e}"));
            }
            if !(1..=MAX_EXPAND_VALUES).contains(&expand.max_values) {
                problems.push(format!(
                    "expand max_values: {} is not between 1 and {MAX_EXPAND_VALUES}",
                    expand.max_values
                ));
            }
        }
        if let Some(entity) = &self.entity {
            let pattern = entity
                .pattern
                .replace("{key}", &regex::escape(&self.example));
            names_of(&pattern, "entity.pattern", &mut defined, &mut problems);
            if let Some(boundary) = &entity.boundary
                && let Err(e) = pattern::compile(boundary)
            {
                problems.push(format!("entity.boundary: {e}"));
            }
        }
        for (i, rule) in self.rules.iter().enumerate() {
            let at = format!("rule {}", i + 1);
            if rule.bind == Some(Bind::Expand) && self.expand.is_none() {
                problems.push(format!(
                    "{at}: bind = \"expand\" needs expand in the profile"
                ));
            }
            names_of(
                &rule.pattern,
                &format!("{at} match"),
                &mut defined,
                &mut problems,
            );
            for (name, field) in &rule.fields {
                let regex = match field {
                    FieldValue::Regex(text) => Some(text),
                    FieldValue::Path(path) => {
                        let plain = path
                            .field
                            .parts()
                            .iter()
                            .all(|p| matches!(p, Part::Key { arrays: 0, .. }));
                        if !plain {
                            problems.push(format!(
                                "{at} fields.{name}: a field path names one value: no '*' or '[]'"
                            ));
                        }
                        path.pattern.as_ref()
                    }
                };
                if let Some(text) = regex {
                    match pattern::compile(text) {
                        Ok(regex) if regex.captures_len() != 2 => problems.push(format!(
                            "{at} fields.{name}: needs exactly one capture group"
                        )),
                        Ok(_) => {}
                        Err(e) => problems.push(format!("{at} fields.{name}: {e}")),
                    }
                }
                defined.insert(name.clone());
            }
            if let Some(root) = &rule.root {
                let plain = matches!(
                    Path::parse(root).as_ref().map(Path::parts),
                    Ok([Part::Key { arrays: 0, .. }])
                );
                if !plain || root.contains('.') {
                    problems.push(format!(
                        "{at} root: '{root}' must be one plain name, without '.', '*' or '[]'"
                    ));
                }
            }
            if let Some(each) = &rule.each {
                let in_match = pattern::compile(&rule.pattern)
                    .map(|r| r.capture_names().flatten().any(|n| n == each.group))
                    .unwrap_or(true);
                if !in_match {
                    problems.push(format!(
                        "{at} each.group '{}' is not a group of its match",
                        each.group
                    ));
                }
                names_of(
                    &each.pattern,
                    &format!("{at} each.match"),
                    &mut defined,
                    &mut problems,
                );
            }
        }

        for (place, group) in self.groups_in_output() {
            if group == KEY {
                continue;
            }
            if !defined.contains(&group) {
                problems.push(format!(
                    "{place}: group '{group}' is not defined by any pattern"
                ));
            } else if !self.types.contains_key(&group) {
                problems.push(format!(
                    "{place}: group '{group}' reaches output without a type in [types] \
                     (int, decimal, text or {{ category = ... }})"
                ));
            }
        }

        // A filter value comes from the caller and may go into a query: only
        // numbers are taken until a filter has its own regex.
        for group in &self.row.filters {
            if !defined.contains(group.as_str()) {
                problems.push(format!(
                    "row.filters: group '{group}' is not defined by any pattern"
                ));
            } else if !matches!(
                self.types.get(group.as_str()),
                Some(GroupType::Simple(SimpleType::Int | SimpleType::Decimal))
            ) {
                problems.push(format!(
                    "row.filters: group '{group}' needs type int or decimal in [types]"
                ));
            }
        }
        for group in self.row.filter_search.keys() {
            if !self.row.filters.iter().any(|f| f.as_str() == group) {
                problems.push(format!(
                    "row.filter_search.{group}: '{group}' is not in row.filters"
                ));
            }
        }

        let known: BTreeSet<&str> = self
            .rules
            .iter()
            .flat_map(|r| [r.stage.as_deref(), r.service.as_deref()])
            .flatten()
            .collect();
        let mut stage_names: Vec<(String, &str)> = self
            .stages
            .iter()
            .map(|s| ("stages".to_string(), s.as_str()))
            .collect();
        for (i, check) in self.checks.iter().enumerate() {
            if let Check::Missing { from, to, .. } | Check::Latency { from, to, .. } = check {
                let at = format!("check {}", i + 1);
                stage_names.push((at.clone(), from.as_str()));
                stage_names.push((at, to.as_str()));
            }
        }
        for (place, stage) in stage_names {
            if !known.contains(stage) {
                problems.push(format!(
                    "{place}: stage '{stage}' is neither the stage nor the service of any rule"
                ));
            }
        }
        // Values come from what output shows, and a key a `*` takes comes
        // out as a token: a path must be one that output prints by name.
        for text in &self.service_values {
            let path = match Path::parse(text) {
                Ok(path) => path,
                Err(e) => {
                    problems.push(format!("service_values: {e}"));
                    continue;
                }
            };
            let literal = path
                .parts()
                .iter()
                .all(|p| matches!(p, Part::Key { arrays: 0, .. }));
            if !literal {
                problems.push(format!(
                    "service_values: '{path}' names one value: no '*' or '[]'"
                ));
            } else if !self
                .allow
                .iter()
                .chain(self.categories.keys())
                .any(|p| *p == path)
            {
                problems.push(format!(
                    "service_values: '{path}' is not written as it is in allow or [categories]; \
                     output would never show it by this name"
                ));
            }
        }
        for (place, written) in self.printed() {
            if let Some(problem) = text::problem(written) {
                problems.push(format!("{place}: {problem}"));
            }
        }
        // Read at the start of every analysis, once per profile.
        if let Some(description) = &self.description
            && (description.contains('\n') || description.chars().count() > MAX_DESCRIPTION)
        {
            problems.push(format!(
                "description: one line of at most {MAX_DESCRIPTION} characters"
            ));
        }
        problems
    }

    /// The paths of `service_values`, in their order; checked at load.
    pub fn service_value_paths(&self) -> Vec<Path> {
        self.service_values
            .iter()
            .map(|text| Path::parse(text).expect("service_values are checked at load"))
            .collect()
    }

    /// The strings of the profile that output prints as written.
    fn printed(&self) -> Vec<(String, &str)> {
        let mut printed: Vec<(String, &str)> = self
            .stages
            .iter()
            .map(|s| ("stages".to_string(), s.as_str()))
            .collect();
        printed.push(("key".to_string(), self.key.as_str()));
        printed.extend(
            self.service_values
                .iter()
                .map(|p| ("service_values".to_string(), p.as_str())),
        );
        if let Some(description) = &self.description {
            printed.push(("description".to_string(), description.as_str()));
        }
        // A filter's search is named in the header of a narrowed fetch.
        for (group, search) in &self.row.filter_search {
            let at = format!("row.filter_search.{group}");
            match search {
                Search::Contains(text) | Search::Prefix(text) => printed.push((at, text)),
                Search::Field { field, equals } => {
                    printed.push((at.clone(), field.as_str()));
                    printed.push((at, equals.as_str()));
                }
            }
        }
        printed.push(("example".to_string(), self.example.as_str()));
        for (i, rule) in self.rules.iter().enumerate() {
            let at = format!("rule {}", i + 1);
            let fields = [
                ("label", rule.label.as_deref()),
                ("category", rule.category.as_deref()),
                ("stage", rule.stage.as_deref()),
                ("service", rule.service.as_deref()),
            ];
            for (name, value) in fields {
                if let Some(value) = value {
                    printed.push((format!("{at} {name}"), value));
                }
            }
        }
        for (i, check) in self.checks.iter().enumerate() {
            let at = format!("check {}", i + 1);
            match check {
                Check::Duplicate { compare, .. } => {
                    printed.extend(
                        compare
                            .iter()
                            .map(|c| (format!("{at} compare"), c.as_str())),
                    );
                }
                Check::Category { category, .. } => {
                    printed.push((format!("{at} category"), category.as_str()));
                }
                Check::Missing { from, to, .. } | Check::Latency { from, to, .. } => {
                    printed.push((format!("{at} from"), from.as_str()));
                    printed.push((format!("{at} to"), to.as_str()));
                }
                Check::Gaps { .. } => {}
            }
            if let Some(title) = check.title() {
                printed.push((format!("{at} title"), title.as_str()));
            }
        }
        for link in &self.links {
            printed.push(("links".to_string(), link.profile.as_str()));
        }
        for column in &self.columns {
            let at = format!("column '{}'", column.title);
            printed.push((format!("{at} title"), column.title.as_str()));
            printed.push((format!("{at} value"), column.value.as_str()));
            if let Some(default) = &column.default {
                printed.push((format!("{at} default"), default.as_str()));
            }
            if let Some(Format::Enum(labels)) = &column.format {
                printed.extend(labels.values().map(|l| (format!("{at} enum"), l.as_str())));
            }
        }
        printed
    }

    /// Groups whose values reach output: label and column templates and the
    /// values checks print (profiles.md, "Group values in output").
    fn groups_in_output(&self) -> Vec<(String, String)> {
        let mut found = Vec::new();
        for (i, rule) in self.rules.iter().enumerate() {
            if let Some(label) = &rule.label {
                for name in placeholders(label) {
                    found.push((format!("rule {} label", i + 1), name.to_string()));
                }
            }
        }
        for column in &self.columns {
            for name in placeholders(&column.value) {
                found.push((format!("column '{}'", column.title), name.to_string()));
            }
        }
        for (i, check) in self.checks.iter().enumerate() {
            let at = format!("check {}", i + 1);
            let (value, group_by) = match check {
                Check::Duplicate {
                    value, group_by, ..
                }
                | Check::Gaps {
                    value, group_by, ..
                } => (value, group_by),
                _ => continue,
            };
            found.push((at.clone(), value.clone()));
            if let Some(group) = group_by {
                found.push((at, group.clone()));
            }
        }
        found
    }
}

/// Compiles `pattern` and adds its named groups to `defined`.
fn names_of(
    pattern: &str,
    place: &str,
    defined: &mut BTreeSet<String>,
    problems: &mut Vec<String>,
) {
    match pattern::compile(pattern) {
        Ok(regex) => defined.extend(regex.capture_names().flatten().map(str::to_string)),
        Err(e) => problems.push(format!("{place}: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The store profile exactly as docs/profiles.md shows it.
    fn store_profile() -> String {
        let docs = include_str!("../../../docs/profiles.md");
        let section = &docs[docs.find("## Example: orders of one store").unwrap()..];
        let start = section.find("```toml\n").unwrap() + "```toml\n".len();
        let end = start + section[start..].find("\n```").unwrap();
        section[start..end].to_string()
    }

    fn problems(text: &str) -> Vec<String> {
        match Profile::from_toml(text) {
            Ok(_) => Vec::new(),
            Err(ProfileError::Invalid(problems)) => problems,
            Err(e) => vec![e.to_string()],
        }
    }

    #[test]
    fn store_profile_of_the_docs_is_valid() {
        let profile = Profile::from_toml(&store_profile()).unwrap();
        assert_eq!(profile.rules.len(), 5);
        assert_eq!(profile.checks.len(), 5);
        assert_eq!(profile.row.create, Create::Origin);
        assert_eq!(profile.stages, ["order-api", "dedup-worker", "ledger-etl"]);
        assert_eq!(
            profile.layout,
            [
                Section::Rows,
                Section::Trace,
                Section::RowLinks,
                Section::Checks,
                Section::Services
            ]
        );
        let Check::Latency { max, .. } = &profile.checks[4] else {
            panic!("latency check expected");
        };
        assert_eq!(max.0, Duration::from_secs(5));
    }

    #[test]
    fn unknown_field_is_refused() {
        let text = store_profile().replacen("[row]", "[row]\nidentiy = [\"seq\"]", 1);
        let found = problems(&text);
        assert!(found[0].contains("unknown field `identiy`"), "{found:?}");
    }

    #[test]
    fn bad_regex_and_wrong_example_are_reported_together() {
        let text = store_profile()
            .replacen("example = \"1042\"", "example = \"10a2\"", 1)
            .replacen("'^Store state not found'", "'^Store (state'", 1);
        let found = problems(&text);
        assert!(
            found
                .iter()
                .any(|p| p.starts_with("example: '10a2' does not match")),
            "{found:?}"
        );
        assert!(
            found.iter().any(|p| p.starts_with("rule 2 match:")),
            "{found:?}"
        );
    }

    #[test]
    fn untyped_group_in_a_label_is_refused() {
        let text = store_profile().replacen("detail = \"text\"\n", "", 1);
        assert_eq!(
            problems(&text),
            [
                "rule 3 label: group 'detail' reaches output without a type in [types] \
              (int, decimal, text or { category = ... })"
            ]
        );
    }

    #[test]
    fn stage_names_must_come_from_rules() {
        let text = store_profile()
            .replacen("\"ledger-etl\"]", "\"ledger-elt\"]", 1)
            .replacen(
                "to = \"ledger-etl\"\nmax",
                "to = \"ledger response\"\nmax",
                1,
            );
        assert_eq!(
            problems(&text),
            [
                "stages: stage 'ledger-elt' is neither the stage nor the service of any rule",
                "check 5: stage 'ledger response' is neither the stage nor the service of any rule",
            ]
        );
        let named = text
            .replacen("\"ledger-elt\"]", "\"ledger-etl\"]", 1)
            .replacen(
                "label = \"receipt is already processed\"",
                "label = \"receipt is already processed\"\nstage = \"ledger response\"",
                1,
            );
        assert!(problems(&named).is_empty(), "{:?}", problems(&named));
    }

    #[test]
    fn service_values_name_paths_output_prints_by_name() {
        let profile = |values: &str| {
            format!(
                "key = '^[0-9]+$'\nexample = \"1\"\n\
                 allow = [\"version\", \"limits.*.used\", \"items[].sku\"]\n\
                 service_values = [{values}]\n\
                 [categories]\n\"region\" = \"opaque\"\n"
            )
        };
        assert!(problems(&profile("\"version\", \"region\"")).is_empty());
        assert_eq!(
            problems(&profile(
                "\"limits.*.used\", \"items[].sku\", \"limits.cpu.used\", \"host\""
            )),
            [
                "service_values: 'limits.*.used' names one value: no '*' or '[]'",
                "service_values: 'items[].sku' names one value: no '*' or '[]'",
                "service_values: 'limits.cpu.used' is not written as it is in allow or \
                 [categories]; output would never show it by this name",
                "service_values: 'host' is not written as it is in allow or [categories]; \
                 output would never show it by this name",
            ]
        );
    }

    #[test]
    fn undefined_group_in_a_column_is_refused() {
        let text = store_profile().replacen("value = \"{till}\"", "value = \"{tll}\"", 1);
        assert_eq!(
            problems(&text),
            ["column 'Till': group 'tll' is not defined by any pattern"]
        );
    }

    #[test]
    fn field_regex_needs_one_group() {
        let text =
            store_profile().replacen(r#"'(?m)^total: "?(\d+)'"#, r#"'(?m)^total: "?\d+'"#, 1);
        assert_eq!(
            problems(&text),
            ["rule 1 fields.total: needs exactly one capture group"]
        );
    }

    const SEARCH: &str = r#"search = [{ contains = "{key}" }, { prefix = "{key}_" }]"#;

    #[test]
    fn a_search_by_field_parses_and_a_wrong_key_is_named() {
        let text = store_profile().replacen(
            SEARCH,
            r#"search = [{ field = "store.id", equals = "{key}" }, { contains = "{key}" }]"#,
            1,
        );
        let profile = Profile::from_toml(&text).unwrap();
        assert_eq!(
            profile.search[0],
            Search::Field {
                field: ConfigText::new("store.id"),
                equals: "{key}".into()
            }
        );
        let typo = store_profile().replacen(
            SEARCH,
            r#"search = [{ field = "store.id", equal = "{key}" }]"#,
            1,
        );
        let error = problems(&typo).join("\n");
        assert!(
            error.contains(
                "expected one of { contains }, { prefix }, { field, equals }; found key 'equal'"
            ),
            "{error}"
        );
        let both = store_profile().replacen(
            SEARCH,
            r#"search = [{ contains = "{key}", prefix = "{key}" }]"#,
            1,
        );
        assert!(
            problems(&both)
                .join("\n")
                .contains("found keys 'contains', 'prefix'")
        );
    }

    #[test]
    fn a_field_search_names_a_plain_field_and_uses_its_value() {
        let text = store_profile()
            .replacen(
                SEARCH,
                r#"search = [{ field = "store id", equals = "1042" }]"#,
                1,
            )
            .replacen(
                r#"filters = ["till"]"#,
                "filters = [\"till\"]\nfilter_search = { till = { field = \"till.no\", equals = \"{tll}\" } }",
                1,
            );
        assert_eq!(
            problems(&text),
            [
                "search 1: field 'store id' must be dotted names of letters, digits, '_' and '-'",
                "search 1: equals '1042' does not use {key}, so it would fetch messages of other keys",
                "filter_search.till: equals '{tll}' does not use {till}",
            ]
        );
    }

    #[test]
    fn filters_are_defined_numeric_groups() {
        let filters = r#"filters = ["till"]"#;
        assert!(store_profile().contains(filters));
        let with = |text: &str| store_profile().replacen(filters, text, 1);
        assert_eq!(
            problems(&with(r#"filters = ["till", "kind", "tll"]"#)),
            [
                "row.filters: group 'kind' needs type int or decimal in [types]",
                "row.filters: group 'tll' is not defined by any pattern",
            ]
        );
        assert_eq!(
            problems(&with(
                "filters = []\nfilter_search = { till = { prefix = \"{key}_{till}_\" } }"
            )),
            ["row.filter_search.till: 'till' is not in row.filters"]
        );
    }

    #[test]
    fn expand_names_a_plain_field_a_valid_match_and_a_bounded_count() {
        let with =
            |expand: &str| store_profile().replacen(SEARCH, &format!("{SEARCH}\n{expand}"), 1);
        let good = Profile::from_toml(&with(
            r#"expand = { field = "trace_id", match = '^[0-9a-f]{32}$' }"#,
        ))
        .unwrap();
        assert_eq!(good.expand.unwrap().max_values, 100);
        assert_eq!(
            problems(&with(
                r#"expand = { field = "trace:id", match = '(', max_values = 5000 }"#
            ))
            .len(),
            3
        );
        assert_eq!(
            problems(&with(
                r#"expand = { field = "trace_id", match = '^x$', max_values = 0 }"#
            )),
            ["expand max_values: 0 is not between 1 and 1000"]
        );
        let expand_bound = store_profile().replacen("bind = \"group\"", "bind = \"expand\"", 1);
        assert_ne!(expand_bound, store_profile());
        let found = problems(&expand_bound);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].ends_with(": bind = \"expand\" needs expand in the profile"),
            "{found:?}"
        );
    }

    #[test]
    fn field_paths_name_one_value_and_root_one_name() {
        let text = store_profile()
            .replacen(
                r#"fields.total = '(?m)^total: "?(\d+)'"#,
                "root = \"body.order\"\n\
                 fields.total = { field = \"body.items[].total\" }\n\
                 fields.paid = { field = \"payment\", match = 'card' }",
                1,
            )
            .replacen(
                r#"fields.payment_id = '(?m)^paymentId: "?([A-Za-z0-9-]+)'"#,
                r#"fields.payment_id = { field = "body.payment.id", match = '^pay-(\d+)$' }"#,
                1,
            );
        assert_eq!(
            problems(&text),
            [
                "rule 1 fields.paid: needs exactly one capture group",
                "rule 1 fields.total: a field path names one value: no '*' or '[]'",
                "rule 1 root: 'body.order' must be one plain name, without '.', '*' or '[]'",
            ]
        );
    }

    #[test]
    fn delays_parse() {
        assert_eq!(
            Delay::try_from("500ms".to_string()).unwrap().0,
            Duration::from_millis(500)
        );
        assert_eq!(
            Delay::try_from("2m".to_string()).unwrap().0,
            Duration::from_secs(120)
        );
        assert!(Delay::try_from("5".to_string()).is_err());
        assert!(Delay::try_from("s".to_string()).is_err());
        assert!(Delay::try_from("1h".to_string()).is_err());
    }

    #[test]
    fn printed_strings_hold_no_hidden_characters_or_token_shapes() {
        let text = store_profile()
            .replacen(
                "label = \"order is deduplicated\"",
                "label = \"order is <email:3fa91c0e7b2d> deduplicated\"",
                1,
            )
            .replacen(
                "category = \"warning\"",
                "category = \"warn\u{200B}ing\"",
                1,
            );
        let found = problems(&text);
        assert!(
            found.contains(&"rule 4 label: holds text that reads as a token or <key>".to_string()),
            "{found:?}"
        );
        assert!(
            found.contains(
                &"rule 3 category: holds a control, bidi or zero-width character".to_string()
            ),
            "{found:?}"
        );
    }

    #[test]
    fn a_description_is_one_printable_line_of_at_most_200_characters() {
        let without: Vec<String> = store_profile()
            .lines()
            .filter(|line| !line.starts_with("description = "))
            .map(str::to_string)
            .collect();
        let without = without.join("\n");
        let with =
            |description: &str| problems(&format!("description = '''{description}'''\n{without}"));
        assert!(with("receipts of a store, from the till to the ledger").is_empty());
        let long = "x".repeat(MAX_DESCRIPTION + 1);
        let limit = "description: one line of at most 200 characters".to_string();
        assert!(with(&long).contains(&limit), "{:?}", with(&long));
        assert!(with("one\ntwo").contains(&limit));
        assert!(
            with("mentions <phone:3fa91c0e7b2d>")
                .contains(&"description: holds text that reads as a token or <key>".to_string())
        );
        assert!(
            with("tab\u{202E}x").contains(
                &"description: holds a control, bidi or zero-width character".to_string()
            )
        );
    }

    #[test]
    fn json_roots_are_one_plain_name_per_service() {
        let text = format!(
            "{}\n{}",
            store_profile(),
            r#"
[[json_root]]
service = "order-api"
root = "body"

[[json_root]]
service = "order-api"
root = "a.b"

[[json_root]]
service = ""
root = "items[]"
"#
        );
        assert_eq!(
            problems(&text),
            [
                "json_root 2: service 'order-api' has a root already",
                "json_root 2: root 'a.b' must be one plain name, without '.', '*' or '[]'",
                "json_root 3: service is empty",
                "json_root 3: root 'items[]' must be one plain name, without '.', '*' or '[]'",
            ]
        );
    }
}
