//! Profile schema and validation (docs/profiles.md), as far as the store
//! profile needs; mechanisms of other domains are added with their engine
//! code. Error texts quote the profile, never log data.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::Deserialize;

use crate::config::{QuotedValues, TextMode};
use crate::error::TomlError;
use crate::path::{Part, Path};
use crate::pattern;
use crate::place::{Place, Problem, Step, item, keys};
use crate::template::{self, placeholders};
use crate::text::{self, ConfigText};
use crate::text_key;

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
    /// Values `message` prints with runs of stack frames folded.
    #[serde(default, rename = "fold")]
    pub folds: Vec<Fold>,
    /// `timeline` shows the cards of a handle of at most this many messages.
    pub inline_messages: Option<usize>,
    /// The most characters of a card line; 200 by default.
    pub card_width: Option<usize>,
    /// `timeline` shows the first and the last message of the handle after
    /// its header when the cards of `inline_messages` are not all shown.
    #[serde(default)]
    pub edge_messages: bool,
    /// How output shows the key.
    #[serde(default)]
    pub key_shown: KeyShown,
    /// Whether a fetch needs both ends of its window.
    #[serde(default)]
    pub window: WindowMode,
    /// What a quoted value in text shows; config.toml can make it stricter.
    pub quoted_values: Option<QuotedValues>,
    /// Key names in text whose quoted values go to the detectors even when
    /// quoted values are hidden; compared as written.
    #[serde(default)]
    pub text_keys: Vec<String>,
}

/// How output shows the key the model gave.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyShown {
    /// As written: the model sent it.
    #[default]
    AsWritten,
    /// Through the detectors of personal data and secrets, as the audit log
    /// writes it; the source is searched by the key as written.
    Scanned,
}

/// Whether a fetch needs both ends of its window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowMode {
    /// `to` is now and `from` 24 hours before it when not given.
    #[default]
    Default,
    /// Both `from` and `to` are given.
    Explicit,
}

/// The most messages `inline_messages` may name.
pub const MAX_INLINE_MESSAGES: usize = 100;
/// The range of `card_width`.
pub const CARD_WIDTHS: std::ops::RangeInclusive<usize> = 80..=1000;

/// One value whose stack frames `message` folds: a field of the message or
/// its text, never both.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fold {
    /// A string value in the sanitized fields of a message, named in
    /// output as written; `path` parses it.
    pub field: Option<ConfigText>,
    /// `true`: the message text.
    pub text: Option<bool>,
    /// A line that is a stack frame.
    pub frame: String,
    /// A line that starts the next cause; `head` counts anew after it.
    pub cause: Option<String>,
    /// Frames never folded.
    #[serde(default)]
    pub keep: Vec<String>,
    /// Frames kept at the top of each cause.
    #[serde(default = "default_head")]
    pub head: usize,
}

fn default_head() -> usize {
    1
}

impl Fold {
    /// The path of `field`; checked at load.
    pub fn path(&self) -> Option<Path> {
        self.field
            .as_ref()
            .map(|text| Path::parse(text).expect("fold fields are checked at load"))
    }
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
    if let Some(problem) = field_problem(field) {
        problems.push(format!("{at}: {problem}"));
    }
}

fn field_problem(field: &str) -> Option<String> {
    let plain = !field.is_empty()
        && field.split('.').all(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        });
    (!plain)
        .then(|| format!("field '{field}' must be dotted names of letters, digits, '_' and '-'"))
}

/// One plain name, without `.`, `*` or `[]`: what names JSON in a text.
fn plain_name(text: &str) -> bool {
    let one = matches!(
        Path::parse(text).as_ref().map(Path::parts),
        Ok([Part::Key { arrays: 0, .. }])
    );
    one && !text.contains('.')
}

/// A path that names one value: no `*` or `[]`.
fn literal(path: &Path) -> bool {
    path.parts()
        .iter()
        .all(|p| matches!(p, Part::Key { arrays: 0, .. }))
}

/// A rule's field read by a path names one value; its regex, if any, has
/// one capture group.
fn field_value_problems(field: &FieldValue, here: impl Fn() -> Place, problems: &mut Vec<Problem>) {
    let regex = match field {
        FieldValue::Regex(text) => Some(text),
        FieldValue::Path(path) => {
            if !literal(&path.field) {
                problems.push(Problem::new(
                    here(),
                    "a field path names one value: no '*' or '[]'",
                ));
            }
            path.pattern.as_ref()
        }
    };
    if let Some(text) = regex {
        match pattern::compile(text) {
            Ok(regex) if regex.captures_len() != 2 => {
                problems.push(Problem::new(here(), "needs exactly one capture group"));
            }
            Ok(_) => {}
            Err(e) => problems.push(Problem::new(here(), e.to_string())),
        }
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
    /// A tag of the rule's events, for checks of kind `tag`.
    pub tag: Option<ConfigText>,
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
    Tag {
        tag: ConfigText,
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
            | Check::Tag { title, .. }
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
    #[error("{}", .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n"))]
    Invalid(Vec<Problem>),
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

    /// Every problem of the profile, section by section in validation order;
    /// the groups `[entity]` and the rules define are checked against later.
    fn problems(&self) -> Vec<Problem> {
        let mut problems = Vec::new();
        self.json_root_problems(&mut problems);
        self.key_problems(&mut problems);
        self.search_problems(&mut problems);
        self.expand_problems(&mut problems);
        let defined = self.group_problems(&mut problems);
        self.silent(&defined, &mut problems);
        self.output_group_problems(&defined, &mut problems);
        self.filter_problems(&defined, &mut problems);
        self.stage_problems(&mut problems);
        self.service_value_problems(&mut problems);
        self.fold_problems(&mut problems);
        self.card_problems(&mut problems);
        self.text_problems(&mut problems);
        problems
    }

    /// One root per service, each one plain name.
    fn json_root_problems(&self, problems: &mut Vec<Problem>) {
        let mut rooted = BTreeSet::new();
        for (i, json_root) in self.json_roots.iter().enumerate() {
            let at = format!("json_root {}", i + 1);
            let here = |name: &str| Place::new(&at, item(&["json_root"], i, &[name]));
            if json_root.service.is_empty() {
                problems.push(Problem::new(here("service"), "service is empty"));
            }
            if !rooted.insert(json_root.service.as_str()) {
                problems.push(Problem::new(
                    here("service"),
                    format!("service '{}' has a root already", json_root.service),
                ));
            }
            if !plain_name(&json_root.root) {
                problems.push(Problem::new(
                    here("root"),
                    format!(
                        "root '{}' must be one plain name, without '.', '*' or '[]'",
                        json_root.root
                    ),
                ));
            }
        }
    }

    /// The key compiles and the example matches it.
    fn key_problems(&self, problems: &mut Vec<Problem>) {
        match pattern::compile(&self.key) {
            Ok(key) if !key.is_match(&self.example) => problems.push(Problem::new(
                Place::new("example", keys(&["example"])),
                format!("'{}' does not match key '{}'", self.example, self.key),
            )),
            Ok(_) => {}
            Err(e) => problems.push(Problem::new(
                Place::new("key", keys(&["key"])),
                e.to_string(),
            )),
        }
    }

    /// Field terms of the search and of row filters use their placeholder.
    fn search_problems(&self, problems: &mut Vec<Problem>) {
        for (i, search) in self.search.iter().enumerate() {
            if let Search::Field { field, equals } = search {
                let at = format!("search {}", i + 1);
                let here = |name: &str| Place::new(&at, item(&["search"], i, &[name]));
                if let Some(problem) = field_problem(field) {
                    problems.push(Problem::new(here("field"), problem));
                }
                if !equals.contains("{key}") {
                    problems.push(Problem::new(
                        here("equals"),
                        format!(
                            "equals '{equals}' does not use {{key}}, so it would fetch messages of other keys"
                        ),
                    ));
                }
            }
        }
        for (group, search) in &self.row.filter_search {
            if let Search::Field { field, equals } = search {
                let at = format!("filter_search.{group}");
                let here = |name: &str| {
                    Place::new(&at, keys(&["row", "filter_search", group.as_str(), name]))
                };
                if let Some(problem) = field_problem(field) {
                    problems.push(Problem::new(here("field"), problem));
                }
                if !equals.contains(&format!("{{{group}}}")) {
                    problems.push(Problem::new(
                        here("equals"),
                        format!("equals '{equals}' does not use {{{group}}}"),
                    ));
                }
            }
        }
    }

    /// The expansion field, its pattern and how many values it takes.
    fn expand_problems(&self, problems: &mut Vec<Problem>) {
        if let Some(expand) = &self.expand {
            if let Some(problem) = field_problem(&expand.field) {
                problems.push(Problem::new(
                    Place::new("expand", keys(&["expand", "field"])),
                    problem,
                ));
            }
            if let Err(e) = pattern::compile(&expand.pattern) {
                problems.push(Problem::new(
                    Place::new("expand match", keys(&["expand", "match"])),
                    e.to_string(),
                ));
            }
            if !(1..=MAX_EXPAND_VALUES).contains(&expand.max_values) {
                problems.push(Problem::new(
                    Place::new("expand max_values", keys(&["expand", "max_values"])),
                    format!(
                        "{} is not between 1 and {MAX_EXPAND_VALUES}",
                        expand.max_values
                    ),
                ));
            }
        }
    }

    /// `[entity]` and the rules; returns the groups they define, the key
    /// among them.
    fn group_problems(&self, problems: &mut Vec<Problem>) -> BTreeSet<String> {
        let mut defined: BTreeSet<String> = BTreeSet::from([KEY.to_string()]);
        if let Some(entity) = &self.entity {
            let pattern = entity
                .pattern
                .replace("{key}", &regex::escape(&self.example));
            names_of(
                &pattern,
                Place::new("entity.pattern", keys(&["entity", "pattern"])),
                &mut defined,
                problems,
            );
            if let Some(boundary) = &entity.boundary
                && let Err(e) = pattern::compile(boundary)
            {
                problems.push(Problem::new(
                    Place::new("entity.boundary", keys(&["entity", "boundary"])),
                    e.to_string(),
                ));
            }
        }
        for (i, rule) in self.rules.iter().enumerate() {
            self.rule_problems(i, rule, &mut defined, problems);
        }
        defined
    }

    /// One rule: bind, match, fields, root, each, in that order.
    fn rule_problems(
        &self,
        i: usize,
        rule: &Rule,
        defined: &mut BTreeSet<String>,
        problems: &mut Vec<Problem>,
    ) {
        let at = format!("rule {}", i + 1);
        let here = |label: String, names: &[&str]| Place::new(label, item(&["rule"], i, names));
        if rule.bind == Some(Bind::Expand) && self.expand.is_none() {
            problems.push(Problem::new(
                here(at.clone(), &["bind"]),
                "bind = \"expand\" needs expand in the profile",
            ));
        }
        names_of(
            &rule.pattern,
            here(format!("{at} match"), &["match"]),
            defined,
            problems,
        );
        for (name, field) in &rule.fields {
            let field_at = || here(format!("{at} fields.{name}"), &["fields", name.as_str()]);
            field_value_problems(field, field_at, problems);
            // Defined even when the field is wrong, so later checks do not
            // report it again as missing.
            defined.insert(name.clone());
        }
        if let Some(root) = &rule.root {
            self.rule_root_problems(
                root,
                rule,
                || here(format!("{at} root"), &["root"]),
                problems,
            );
        }
        if let Some(each) = &rule.each {
            let in_match = pattern::compile(&rule.pattern)
                .map(|r| r.capture_names().flatten().any(|n| n == each.group))
                .unwrap_or(true);
            if !in_match {
                // The message names its place itself, without a colon.
                problems.push(Problem::new(
                    Place {
                        label: None,
                        path: item(&["rule"], i, &["each", "group"]),
                    },
                    format!(
                        "{at} each.group '{}' is not a group of its match",
                        each.group
                    ),
                ));
            }
            names_of(
                &each.pattern,
                here(format!("{at} each.match"), &["each", "match"]),
                defined,
                problems,
            );
        }
    }

    /// A rule's root is one plain name and the one `[[json_root]]` gives the
    /// services it may match.
    fn rule_root_problems(
        &self,
        root: &str,
        rule: &Rule,
        here: impl Fn() -> Place,
        problems: &mut Vec<Problem>,
    ) {
        if !plain_name(root) {
            problems.push(Problem::new(
                here(),
                format!("'{root}' must be one plain name, without '.', '*' or '[]'"),
            ));
        }
        // One message's JSON has one name: the rule reads under its
        // root, the card and service values under the service's. A
        // rule without a service may match a message of any.
        for json_root in &self.json_roots {
            let applies = rule
                .service
                .as_deref()
                .is_none_or(|service| service == json_root.service);
            if applies && json_root.root != root {
                problems.push(Problem::new(
                    here(),
                    format!(
                        "'{root}' differs from root '{}' of service '{}' in [[json_root]]; JSON in the text of one message has one name",
                        json_root.root, json_root.service
                    ),
                ));
            }
        }
    }

    /// Groups that reach output are defined and typed.
    fn output_group_problems(&self, defined: &BTreeSet<String>, problems: &mut Vec<Problem>) {
        for (place, group) in self.groups_in_output() {
            if group == KEY {
                continue;
            }
            if !defined.contains(&group) {
                problems.push(Problem::new(
                    place,
                    format!("group '{group}' is not defined by any pattern"),
                ));
            } else if !self.types.contains_key(&group) {
                problems.push(Problem::new(
                    place,
                    format!(
                        "group '{group}' reaches output without a type in [types] \
                         (int, decimal, text or {{ category = ... }})"
                    ),
                ));
            }
        }
    }

    /// Row filters name defined number groups; filter_search only those.
    fn filter_problems(&self, defined: &BTreeSet<String>, problems: &mut Vec<Problem>) {
        // A filter value comes from the caller and may go into a query: only
        // numbers are taken until a filter has its own regex.
        for (k, group) in self.row.filters.iter().enumerate() {
            let here = || Place::new("row.filters", item(&["row", "filters"], k, &[]));
            if !defined.contains(group.as_str()) {
                problems.push(Problem::new(
                    here(),
                    format!("group '{group}' is not defined by any pattern"),
                ));
            } else if !matches!(
                self.types.get(group.as_str()),
                Some(GroupType::Simple(SimpleType::Int | SimpleType::Decimal))
            ) {
                problems.push(Problem::new(
                    here(),
                    format!("group '{group}' needs type int or decimal in [types]"),
                ));
            }
        }
        for group in self.row.filter_search.keys() {
            if !self.row.filters.iter().any(|f| f.as_str() == group) {
                problems.push(Problem::new(
                    Place::new(
                        format!("row.filter_search.{group}"),
                        keys(&["row", "filter_search", group.as_str()]),
                    ),
                    format!("'{group}' is not in row.filters"),
                ));
            }
        }
    }

    /// Stages in `stages` and in checks are the stage or service of a rule.
    fn stage_problems(&self, problems: &mut Vec<Problem>) {
        let known: BTreeSet<&str> = self
            .rules
            .iter()
            .flat_map(|r| [r.stage.as_deref(), r.service.as_deref()])
            .flatten()
            .collect();
        let mut stage_names: Vec<(Place, &str)> = self
            .stages
            .iter()
            .enumerate()
            .map(|(k, s)| (Place::new("stages", item(&["stages"], k, &[])), s.as_str()))
            .collect();
        for (i, check) in self.checks.iter().enumerate() {
            if let Check::Missing { from, to, .. } | Check::Latency { from, to, .. } = check {
                let at = format!("check {}", i + 1);
                stage_names.push((
                    Place::new(&at, item(&["check"], i, &["from"])),
                    from.as_str(),
                ));
                stage_names.push((Place::new(at, item(&["check"], i, &["to"])), to.as_str()));
            }
        }
        for (place, stage) in stage_names {
            if !known.contains(stage) {
                problems.push(Problem::new(
                    place,
                    format!("stage '{stage}' is neither the stage nor the service of any rule"),
                ));
            }
        }
    }

    /// Service values name one value output prints by name.
    fn service_value_problems(&self, problems: &mut Vec<Problem>) {
        // Values come from what output shows, and a key a `*` takes comes
        // out as a token: a path must be one that output prints by name.
        for (k, text) in self.service_values.iter().enumerate() {
            let here = || Place::new("service_values", item(&["service_values"], k, &[]));
            let path = match Path::parse(text) {
                Ok(path) => path,
                Err(e) => {
                    problems.push(Problem::new(here(), e.to_string()));
                    continue;
                }
            };
            if !literal(&path) {
                problems.push(Problem::new(
                    here(),
                    format!("'{path}' names one value: no '*' or '[]'"),
                ));
            } else if !self
                .allow
                .iter()
                .chain(self.categories.keys())
                .any(|p| *p == path)
            {
                problems.push(Problem::new(
                    here(),
                    format!(
                        "'{path}' is not written as it is in allow or [categories]; \
                         output would never show it by this name"
                    ),
                ));
            }
        }
    }

    /// How the key is shown, text keys, strings printed as written and the
    /// description.
    fn text_problems(&self, problems: &mut Vec<Problem>) {
        // A sensitive key is shown as its own token already.
        if self.key_shown == KeyShown::Scanned && self.key_category.is_some() {
            problems.push(Problem::new(
                Place::new("key_shown", keys(&["key_shown"])),
                "\"scanned\" goes with a key the model writes; a key_category key is shown as its token",
            ));
        }
        for (i, name) in self.text_keys.iter().enumerate() {
            if !text_key::is_name(name) {
                problems.push(Problem::new(
                    Place::new("text_keys", item(&["text_keys"], i, &[])),
                    format!(
                        "'{name}' is never a key in text: a key starts with a letter or '_', then letters, digits, '_', '.' and '-'"
                    ),
                ));
            }
        }
        for (place, written) in self.printed() {
            if let Some(problem) = text::problem(written) {
                problems.push(Problem::new(place, problem));
            }
        }
        // Read at the start of every analysis, once per profile.
        if let Some(description) = &self.description
            && (description.contains('\n') || description.chars().count() > MAX_DESCRIPTION)
        {
            problems.push(Problem::new(
                Place::new("description", keys(&["description"])),
                format!("one line of at most {MAX_DESCRIPTION} characters"),
            ));
        }
    }

    /// Each fold selects one value once, by a path output prints by name,
    /// with patterns that compile, in a mode where the value goes out.
    fn fold_problems(&self, problems: &mut Vec<Problem>) {
        let mut selected = BTreeSet::new();
        for (i, fold) in self.folds.iter().enumerate() {
            let at = format!("fold {}", i + 1);
            let here = |name: &str| Place::new(&at, item(&["fold"], i, &[name]));
            let selector = match (&fold.field, fold.text) {
                (Some(_), Some(_)) => {
                    problems.push(Problem::new(
                        here("text"),
                        "field and text are both set; a fold takes one",
                    ));
                    None
                }
                (None, Some(false)) => {
                    problems.push(Problem::new(
                        here("text"),
                        "text = false selects nothing; write text = true or field",
                    ));
                    None
                }
                (None, None) => {
                    problems.push(Problem::new(
                        Place::new(&at, item(&["fold"], i, &[])),
                        "one of field or text = true is required",
                    ));
                    None
                }
                (None, Some(true)) => Some(("text", "text".to_string())),
                (Some(text), None) => {
                    let path = match Path::parse(text) {
                        Ok(path) => path,
                        Err(e) => {
                            problems.push(Problem::new(here("field"), e.to_string()));
                            continue;
                        }
                    };
                    let literal = path
                        .parts()
                        .iter()
                        .all(|p| matches!(p, Part::Key { arrays: 0, .. }));
                    if !literal {
                        problems.push(Problem::new(
                            here("field"),
                            format!("'{path}' names one value: no '*' or '[]'"),
                        ));
                    } else if !self.allow.contains(&path) {
                        problems.push(Problem::new(
                            here("field"),
                            format!(
                                "'{path}' is not written as it is in allow; \
                                 output would never show it"
                            ),
                        ));
                    }
                    Some(("field", format!("field '{path}'")))
                }
            };
            if let Some((name, selector)) = selector
                && !selected.insert(selector.clone())
            {
                problems.push(Problem::new(
                    here(name),
                    format!("{selector} is folded already"),
                ));
            }
            let patterns = [("frame", &fold.frame)]
                .into_iter()
                .chain(fold.cause.iter().map(|c| ("cause", c)))
                .chain(fold.keep.iter().map(|k| ("keep", k)));
            for (name, pattern) in patterns {
                if let Err(e) = pattern::compile(pattern) {
                    problems.push(Problem::new(here(name), e.to_string()));
                }
            }
            if self.text == Some(TextMode::RulesOnly) {
                problems.push(Problem::new(
                    Place::new(&at, item(&["fold"], i, &[])),
                    "fold has no effect: text is \"rules-only\", so no text or field reaches output",
                ));
            }
        }
    }

    /// `inline_messages` and `card_width` in their ranges, in a mode where
    /// message text goes out.
    fn card_problems(&self, problems: &mut Vec<Problem>) {
        if let Some(n) = self.inline_messages
            && !(1..=MAX_INLINE_MESSAGES).contains(&n)
        {
            problems.push(Problem::new(
                Place::new("inline_messages", keys(&["inline_messages"])),
                format!("{n} is not from 1 to {MAX_INLINE_MESSAGES}"),
            ));
        }
        if let Some(width) = self.card_width
            && !CARD_WIDTHS.contains(&width)
        {
            problems.push(Problem::new(
                Place::new("card_width", keys(&["card_width"])),
                format!(
                    "{width} is not from {} to {}",
                    CARD_WIDTHS.start(),
                    CARD_WIDTHS.end()
                ),
            ));
        }
        if self.text == Some(TextMode::RulesOnly) {
            for (name, set) in [
                ("inline_messages", self.inline_messages.is_some()),
                ("card_width", self.card_width.is_some()),
                ("edge_messages", self.edge_messages),
            ] {
                if set {
                    // The message names its place itself.
                    let place = Place {
                        label: None,
                        path: keys(&[name]),
                    };
                    problems.push(Problem::new(
                        place,
                        format!(
                            "{name} has no effect: text is \"rules-only\", so cards carry no text"
                        ),
                    ));
                }
            }
        }
    }

    /// What would silently do nothing: an event half declared, settings of
    /// an event the rule never makes, an origin rule under `mention`, a
    /// group no pattern fills where it is needed, a tag no event carries.
    fn silent(&self, defined: &BTreeSet<String>, problems: &mut Vec<Problem>) {
        let mut tags = BTreeSet::new();
        for (i, rule) in self.rules.iter().enumerate() {
            let at = format!("rule {}", i + 1);
            let here = |name: &str| Place::new(format!("{at} {name}"), item(&["rule"], i, &[name]));
            let event = match (rule.bind, rule.outcome) {
                (Some(_), Some(_)) => true,
                (Some(_), None) => {
                    problems.push(Problem::new(
                        here("bind"),
                        "no event without outcome; give both or neither",
                    ));
                    false
                }
                (None, Some(_)) => {
                    problems.push(Problem::new(
                        here("outcome"),
                        "no event without bind; give both or neither",
                    ));
                    false
                }
                (None, None) => false,
            };
            if rule.role == Some(Role::Origin) && self.row.create != Create::Origin {
                problems.push(Problem::new(
                    here("role"),
                    "\"origin\" makes no row: [row] create is \"mention\"",
                ));
            }
            if event {
                tags.extend(rule.tag.as_ref().map(|t| t.as_str().to_string()));
                continue;
            }
            let unused = [
                ("label", rule.label.is_some()),
                ("tag", rule.tag.is_some()),
                ("each", rule.each.is_some()),
            ];
            for (name, set) in unused {
                if set {
                    problems.push(Problem::new(
                        here(name),
                        "belongs to an event, and the rule makes none: it needs bind and outcome",
                    ));
                }
            }
        }

        // What a row holds when it is made: the groups of the origin rules
        // or of the entity; `each` adds groups to events only, later.
        let entity: BTreeSet<String> = self
            .entity
            .as_ref()
            .map(|e| groups(&e.pattern.replace("{key}", &regex::escape(&self.example))))
            .unwrap_or_default();
        let created: BTreeSet<String> = match self.row.create {
            Create::Origin => self
                .rules
                .iter()
                .filter(|r| r.role == Some(Role::Origin))
                .flat_map(|r| {
                    groups(&r.pattern)
                        .into_iter()
                        .chain(r.fields.keys().cloned())
                })
                .collect(),
            Create::Mention => entity.clone(),
        };
        let lists: [(&str, &Vec<String>, &BTreeSet<String>, &str); 3] = [
            (
                "required",
                &self.row.required,
                &created,
                "is not set when a row is made, so no row could be",
            ),
            (
                "identity",
                &self.row.identity,
                defined,
                "is not defined by any pattern",
            ),
            (
                "backfill",
                &self.row.backfill,
                &entity,
                "is not a group of the [entity] pattern, where backfill takes it",
            ),
        ];
        for (name, list, known, why) in lists {
            for (k, group) in list.iter().enumerate() {
                if !known.contains(group) {
                    problems.push(Problem::new(
                        Place::new(format!("row.{name}"), item(&["row", name], k, &[])),
                        format!("group '{group}' {why}"),
                    ));
                }
            }
        }
        for (k, link) in self.links.iter().enumerate() {
            if !defined.contains(&link.group) {
                problems.push(Problem::new(
                    Place::new("links", item(&["links"], k, &["group"])),
                    format!("group '{}' is not defined by any pattern", link.group),
                ));
            }
        }
        for (i, check) in self.checks.iter().enumerate() {
            if let Check::Tag { tag, .. } = check
                && !tags.contains(tag.as_str())
            {
                problems.push(Problem::new(
                    Place::new(
                        format!("check {} tag", i + 1),
                        item(&["check"], i, &["tag"]),
                    ),
                    format!("no rule with bind and outcome has tag '{tag}'"),
                ));
            }
        }
    }

    /// The paths of `service_values`, in their order; checked at load.
    pub fn service_value_paths(&self) -> Vec<Path> {
        self.service_values
            .iter()
            .map(|text| Path::parse(text).expect("service_values are checked at load"))
            .collect()
    }

    /// The strings of the profile that output prints as written.
    fn printed(&self) -> Vec<(Place, &str)> {
        let mut printed: Vec<(Place, &str)> = self
            .stages
            .iter()
            .enumerate()
            .map(|(k, s)| (Place::new("stages", item(&["stages"], k, &[])), s.as_str()))
            .collect();
        printed.push((Place::new("key", keys(&["key"])), self.key.as_str()));
        printed.extend(self.service_values.iter().enumerate().map(|(k, p)| {
            (
                Place::new("service_values", item(&["service_values"], k, &[])),
                p.as_str(),
            )
        }));
        for (i, fold) in self.folds.iter().enumerate() {
            if let Some(field) = &fold.field {
                printed.push((
                    Place::new(format!("fold {}", i + 1), item(&["fold"], i, &["field"])),
                    field.as_str(),
                ));
            }
        }
        if let Some(description) = &self.description {
            printed.push((
                Place::new("description", keys(&["description"])),
                description.as_str(),
            ));
        }
        // A filter's search is named in the header of a narrowed fetch.
        for (group, search) in &self.row.filter_search {
            let at = format!("row.filter_search.{group}");
            let here =
                |name: &str| Place::new(&at, keys(&["row", "filter_search", group.as_str(), name]));
            match search {
                Search::Contains(text) => printed.push((here("contains"), text)),
                Search::Prefix(text) => printed.push((here("prefix"), text)),
                Search::Field { field, equals } => {
                    printed.push((here("field"), field.as_str()));
                    printed.push((here("equals"), equals.as_str()));
                }
            }
        }
        printed.push((
            Place::new("example", keys(&["example"])),
            self.example.as_str(),
        ));
        for (i, rule) in self.rules.iter().enumerate() {
            let at = format!("rule {}", i + 1);
            let fields = [
                ("label", rule.label.as_deref()),
                ("tag", rule.tag.as_deref()),
                ("stage", rule.stage.as_deref()),
                ("service", rule.service.as_deref()),
            ];
            for (name, value) in fields {
                if let Some(value) = value {
                    printed.push((
                        Place::new(format!("{at} {name}"), item(&["rule"], i, &[name])),
                        value,
                    ));
                }
            }
        }
        for (i, check) in self.checks.iter().enumerate() {
            let at = format!("check {}", i + 1);
            let here =
                |name: &str| Place::new(format!("{at} {name}"), item(&["check"], i, &[name]));
            match check {
                Check::Duplicate { compare, .. } => {
                    printed.extend(compare.iter().enumerate().map(|(c, text)| {
                        let mut place = here("compare");
                        place.path.push(Step::Index(c));
                        (place, text.as_str())
                    }));
                }
                Check::Tag { tag, .. } => {
                    printed.push((here("tag"), tag.as_str()));
                }
                Check::Missing { from, to, .. } | Check::Latency { from, to, .. } => {
                    printed.push((here("from"), from.as_str()));
                    printed.push((here("to"), to.as_str()));
                }
                Check::Gaps { .. } => {}
            }
            if let Some(title) = check.title() {
                printed.push((here("title"), title.as_str()));
            }
        }
        for (k, link) in self.links.iter().enumerate() {
            printed.push((
                Place::new("links", item(&["links"], k, &["profile"])),
                link.profile.as_str(),
            ));
        }
        for (j, column) in self.columns.iter().enumerate() {
            let at = format!("column '{}'", column.title);
            let here = |label: &str, names: &[&str]| {
                Place::new(format!("{at} {label}"), item(&["column"], j, names))
            };
            printed.push((here("title", &["title"]), column.title.as_str()));
            printed.push((here("value", &["value"]), column.value.as_str()));
            if let Some(default) = &column.default {
                printed.push((here("default", &["default"]), default.as_str()));
            }
            if let Some(Format::Enum(labels)) = &column.format {
                printed.extend(labels.iter().map(|(name, l)| {
                    (here("enum", &["format", "enum", name.as_str()]), l.as_str())
                }));
            }
        }
        printed
    }

    /// Groups whose values reach output: label and column templates and the
    /// values checks print (profiles.md, "Group values in output").
    fn groups_in_output(&self) -> Vec<(Place, String)> {
        let mut found = Vec::new();
        for (i, rule) in self.rules.iter().enumerate() {
            if let Some(label) = &rule.label {
                for name in placeholders(label) {
                    found.push((
                        Place::new(
                            format!("rule {} label", i + 1),
                            item(&["rule"], i, &["label"]),
                        ),
                        name.to_string(),
                    ));
                }
            }
        }
        for (j, column) in self.columns.iter().enumerate() {
            for name in placeholders(&column.value) {
                found.push((
                    Place::new(
                        format!("column '{}'", column.title),
                        item(&["column"], j, &["value"]),
                    ),
                    name.to_string(),
                ));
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
            found.push((
                Place::new(&at, item(&["check"], i, &["value"])),
                value.clone(),
            ));
            if let Some(group) = group_by {
                found.push((
                    Place::new(at, item(&["check"], i, &["group_by"])),
                    group.clone(),
                ));
            }
        }
        found
    }
}

/// Compiles `pattern` and adds its named groups to `defined`.
fn names_of(
    pattern: &str,
    place: Place,
    defined: &mut BTreeSet<String>,
    problems: &mut Vec<Problem>,
) {
    match pattern::compile(pattern) {
        Ok(regex) => defined.extend(regex.capture_names().flatten().map(str::to_string)),
        Err(e) => problems.push(Problem::new(place, e.to_string())),
    }
}

/// The named groups of `pattern`; none when it does not compile, which
/// `names_of` reports.
fn groups(pattern: &str) -> BTreeSet<String> {
    pattern::compile(pattern)
        .map(|regex| {
            regex
                .capture_names()
                .flatten()
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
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
            Err(ProfileError::Invalid(problems)) => {
                problems.iter().map(ToString::to_string).collect()
            }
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
    fn problems_of_several_sections_come_in_section_order_with_their_places() {
        use crate::place::{Step, key};

        let text = store_profile()
            .replacen("example = \"1042\"", "example = \"10a2\"", 1)
            .replacen(
                "layout = ",
                "expand = { field = \"trace_id\", match = '(\\w+)', max_values = 0 }\nlayout = ",
                1,
            )
            .replacen(r#"'(?m)^total: "?(\d+)'"#, r#"'(?m)^total: "?\d+'"#, 1)
            .replacen("filters = [\"till\"]", "filters = [\"till\", \"kind\"]", 1)
            + "\n[[json_root]]\nservice = \"\"\nroot = \"a.b\"\n";
        let Err(ProfileError::Invalid(found)) = Profile::from_toml(&text) else {
            panic!("problems expected");
        };
        let found: Vec<(String, Vec<Step>)> = found
            .iter()
            .map(|p| (p.to_string(), p.at.path.clone()))
            .collect();
        let path = |steps: &[Step]| steps.to_vec();
        assert_eq!(
            found,
            [
                (
                    "json_root 1: service is empty".to_string(),
                    path(&[key("json_root"), Step::Index(0), key("service")])
                ),
                (
                    "json_root 1: root 'a.b' must be one plain name, without '.', '*' or '[]'"
                        .to_string(),
                    path(&[key("json_root"), Step::Index(0), key("root")])
                ),
                (
                    "example: '10a2' does not match key '^\\d{1,20}$'".to_string(),
                    path(&[key("example")])
                ),
                (
                    "expand max_values: 0 is not between 1 and 1000".to_string(),
                    path(&[key("expand"), key("max_values")])
                ),
                (
                    "rule 1 fields.total: needs exactly one capture group".to_string(),
                    path(&[key("rule"), Step::Index(0), key("fields"), key("total")])
                ),
                (
                    "row.filters: group 'kind' needs type int or decimal in [types]".to_string(),
                    path(&[key("row"), key("filters"), Step::Index(1)])
                ),
            ]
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
    fn fold_selects_one_printed_value_once() {
        let profile = |folds: &str| {
            format!(
                "key = '^[0-9]+$'\nexample = \"1\"\n\
                 allow = [\"stack_trace\", \"error.*\"]\n{folds}"
            )
        };
        let fold = |selector: &str| format!("[[fold]]\n{selector}\nframe = '^\\s+at '\n");
        let valid = profile(&format!(
            "{}{}cause = '^Caused by: '\nkeep = ['^\\s+at o\\.e\\.k\\.']\nhead = 2\n",
            fold("field = \"stack_trace\""),
            fold("text = true")
        ));
        assert!(problems(&valid).is_empty(), "{:?}", problems(&valid));
        let folds = Profile::from_toml(&valid).unwrap().folds;
        assert_eq!((folds[0].head, folds[1].head), (1, 2));
        assert_eq!(
            problems(&profile(
                &[
                    fold("field = \"stack_trace\"\ntext = true"),
                    fold("text = false"),
                    "[[fold]]\nframe = 'at'\n".to_string(),
                    fold("field = \"error.*\""),
                    fold("field = \"trace\""),
                    fold("text = true"),
                    fold("text = true"),
                ]
                .concat()
            )),
            [
                "fold 1: field and text are both set; a fold takes one",
                "fold 2: text = false selects nothing; write text = true or field",
                "fold 3: one of field or text = true is required",
                "fold 4: 'error.*' names one value: no '*' or '[]'",
                "fold 5: 'trace' is not written as it is in allow; output would never show it",
                "fold 7: text is folded already",
            ]
        );
        let broken = problems(&profile(
            "[[fold]]\nfield = \"stack_trace\"\nframe = '('\ncause = ')'\nkeep = ['[']\n",
        ));
        assert_eq!(broken.len(), 3, "{broken:?}");
        assert!(
            broken.iter().all(|p| p.starts_with("fold 1: ")),
            "{broken:?}"
        );
        assert_eq!(
            problems(&format!(
                "text = \"rules-only\"\n{}",
                profile(&fold("field = \"stack_trace\""))
            )),
            [
                "fold 1: fold has no effect: text is \"rules-only\", so no text or field reaches output"
            ]
        );
    }

    #[test]
    fn inline_messages_and_card_width_are_in_range_and_need_text() {
        let profile = |extra: &str| format!("key = '^[0-9]+$'\nexample = \"1\"\n{extra}");
        let valid = profile("inline_messages = 30\ncard_width = 300\n");
        assert!(problems(&valid).is_empty(), "{:?}", problems(&valid));
        for edge in [
            "inline_messages = 1",
            "inline_messages = 100",
            "card_width = 80",
            "card_width = 1000",
        ] {
            assert!(problems(&profile(edge)).is_empty(), "{edge}");
        }
        assert_eq!(
            problems(&profile("inline_messages = 0\ncard_width = 79\n")),
            [
                "inline_messages: 0 is not from 1 to 100",
                "card_width: 79 is not from 80 to 1000",
            ]
        );
        assert_eq!(
            problems(&profile("inline_messages = 101\ncard_width = 1001\n")),
            [
                "inline_messages: 101 is not from 1 to 100",
                "card_width: 1001 is not from 80 to 1000",
            ]
        );
        assert_eq!(
            problems(&profile(
                "text = \"rules-only\"\ninline_messages = 30\ncard_width = 300\nedge_messages = true\n"
            )),
            [
                "inline_messages has no effect: text is \"rules-only\", so cards carry no text",
                "card_width has no effect: text is \"rules-only\", so cards carry no text",
                "edge_messages has no effect: text is \"rules-only\", so cards carry no text",
            ]
        );
        // Off is off in any mode.
        assert!(problems(&profile("text = \"rules-only\"\nedge_messages = false\n")).is_empty());
    }

    #[test]
    fn key_shown_and_window_take_their_values() {
        let profile = |extra: &str| format!("key = '^[0-9]+$'\nexample = \"1\"\n{extra}");
        let plain = Profile::from_toml(&profile("")).unwrap();
        assert_eq!(
            (plain.key_shown, plain.window),
            (KeyShown::AsWritten, WindowMode::Default)
        );
        let set = Profile::from_toml(&profile("key_shown = \"scanned\"\nwindow = \"explicit\"\n"))
            .unwrap();
        assert_eq!(
            (set.key_shown, set.window),
            (KeyShown::Scanned, WindowMode::Explicit)
        );
        assert!(
            problems(&profile(
                "key_shown = \"as_written\"\nwindow = \"default\"\n"
            ))
            .is_empty()
        );
        assert_eq!(problems(&profile("window = \"open\"\n")).len(), 1);
        assert_eq!(
            problems(&profile(
                "key_shown = \"scanned\"\nkey_category = \"phone\"\n"
            )),
            [
                "key_shown: \"scanned\" goes with a key the model writes; a key_category key is shown as its token"
            ]
        );
    }

    #[test]
    fn text_keys_are_keys_of_text() {
        let profile = |extra: &str| format!("key = '^[0-9]+$'\nexample = \"1\"\n{extra}");
        let plain = Profile::from_toml(&profile("")).unwrap();
        assert_eq!(plain.quoted_values, None);
        assert!(plain.text_keys.is_empty());
        let set = Profile::from_toml(&profile(
            "quoted_values = \"hidden\"\ntext_keys = [\"status\", \"order-id\", \"user.name\", \"_x\"]\n",
        ))
        .unwrap();
        assert_eq!(set.quoted_values, Some(QuotedValues::Hidden));
        assert_eq!(set.text_keys, ["status", "order-id", "user.name", "_x"]);
        let never = "is never a key in text: a key starts with a letter or '_', then letters, digits, '_', '.' and '-'";
        assert_eq!(
            problems(&profile("text_keys = [\"2fa\", \"\", \"a b\"]\n")),
            [
                format!("text_keys: '2fa' {never}"),
                format!("text_keys: '' {never}"),
                format!("text_keys: 'a b' {never}"),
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
            .replacen("tag = \"warning\"", "tag = \"warn\u{200B}ing\"", 1);
        let found = problems(&text);
        assert!(
            found.contains(&"rule 4 label: holds text that reads as a token or <key>".to_string()),
            "{found:?}"
        );
        assert!(
            found
                .contains(&"rule 3 tag: holds a control, bidi or zero-width character".to_string()),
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

    #[test]
    fn the_same_problem_in_two_rules_has_two_places() {
        use crate::place::{Positions, key};

        let rule = "\n[[rule]]\nservice = \"order-api\"\nmatch = '(unclosed'\nbind = \"expand\"\n\
                    outcome = \"passed\"\n";
        let text = format!("{}{rule}{rule}", store_profile());
        let Err(ProfileError::Invalid(found)) = Profile::from_toml(&text) else {
            panic!("problems expected");
        };
        let positions = Positions::new(&text);
        let line = |n: usize| text.lines().count() - n + 1;
        let placed: Vec<(String, Option<(usize, usize)>)> = found
            .iter()
            .filter(|p| p.at.path.first() == Some(&key("rule")))
            .map(|p| (p.to_string(), positions.position(&p.at)))
            .collect();
        let error = &placed[1].0["rule 6 match: ".len()..];
        assert_eq!(
            placed,
            [
                (
                    "rule 6: bind = \"expand\" needs expand in the profile".to_string(),
                    Some((line(8), 1))
                ),
                (format!("rule 6 match: {error}"), Some((line(9), 1))),
                (
                    "rule 7: bind = \"expand\" needs expand in the profile".to_string(),
                    Some((line(2), 1))
                ),
                (format!("rule 7 match: {error}"), Some((line(3), 1))),
            ]
        );
    }

    #[test]
    fn a_rule_root_must_be_the_json_root_of_its_service() {
        let rule = |service: &str, root: &str, n: usize| {
            format!("\n[[rule]]\n{service}match = '^probe {n}'\nroot = \"{root}\"\n")
        };
        let text = format!(
            "{}\n[[json_root]]\nservice = \"order-api\"\nroot = \"payload\"\n\
             \n[[json_root]]\nservice = \"ledger-etl\"\nroot = \"body\"\n{}{}{}{}",
            store_profile(),
            rule("service = \"order-api\"\n", "body", 6),
            rule("", "body", 7),
            rule("service = \"ledger-etl\"\n", "body", 8),
            rule("service = \"dedup-worker\"\n", "other", 9),
        );
        let differs = "'body' differs from root 'payload' of service 'order-api' in [[json_root]]; \
                       JSON in the text of one message has one name";
        assert_eq!(
            problems(&text),
            [
                format!("rule 6 root: {differs}"),
                format!("rule 7 root: {differs}"),
            ]
        );
        // The profile of m#972: a category by the service's name, a read by
        // the rule's, the row showing the value open.
        let two_names = r#"
key = '^\d+$'
example = "1042"

[row]
create = "origin"

[types]
holder = "text"

[[json_root]]
service = "svc"
root = "payload"

[categories]
"payload.holder" = "email"

[[rule]]
service = "svc"
match = '^order 1042'
role = "origin"
root = "body"
fields.holder = { field = "body.holder" }

[[column]]
title = "Holder"
value = "{holder}"
"#;
        assert_eq!(
            problems(two_names),
            [
                "rule 1 root: 'body' differs from root 'payload' of service 'svc' in [[json_root]]; \
                 JSON in the text of one message has one name"
            ]
        );
    }

    #[test]
    fn what_would_silently_do_nothing_is_refused() {
        let rules = r#"
[[rule]]
service = "probe"
match = '^half bind'
bind = "follows"

[[rule]]
service = "probe"
match = '^half outcome'
outcome = "note"

[[rule]]
service = "probe"
match = '^(?P<list>no event)'
label = "unused"
tag = "unused"
each = { group = "list", match = '(?P<item>event)' }

[[check]]
kind = "tag"
tag = "absent"
"#;
        let text = format!("{}{rules}", store_profile())
            .replacen("required = [\"seq\"]", "required = [\"seq\", \"item\"]", 1)
            .replacen(
                "identity = [\"till\", \"seq\"]",
                "identity = [\"till\", \"nosuch\"]",
                1,
            )
            .replacen("backfill = [\"till\"]", "backfill = [\"kind\"]", 1)
            .replacen("group = \"payment_id\"", "group = \"nolink\"", 1);
        let found = problems(&text);
        let unused = "belongs to an event, and the rule makes none: it needs bind and outcome";
        for expected in [
            "rule 6 bind: no event without outcome; give both or neither".to_string(),
            "rule 7 outcome: no event without bind; give both or neither".to_string(),
            format!("rule 8 label: {unused}"),
            format!("rule 8 tag: {unused}"),
            format!("rule 8 each: {unused}"),
            "row.required: group 'item' is not set when a row is made, so no row could be"
                .to_string(),
            "row.identity: group 'nosuch' is not defined by any pattern".to_string(),
            "row.backfill: group 'kind' is not a group of the [entity] pattern, where backfill \
             takes it"
                .to_string(),
            "links: group 'nolink' is not defined by any pattern".to_string(),
            "check 6 tag: no rule with bind and outcome has tag 'absent'".to_string(),
        ] {
            assert!(found.contains(&expected), "{expected}\n{found:#?}");
        }
        // An origin role under rows made from mentions makes no row.
        let mention = store_profile().replacen("create = \"origin\"", "create = \"mention\"", 1);
        assert!(
            problems(&mention).contains(
                &"rule 1 role: \"origin\" makes no row: [row] create is \"mention\"".to_string()
            ),
            "{:?}",
            problems(&mention)
        );
    }
}
