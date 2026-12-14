//! `config.toml` (obfuscation.md, "Configuration"): categories of the
//! user's own, categories of fields, built-in categories turned off, the
//! strictest text mode a profile may use, whether quoted values in text
//! are hidden, the region of phone numbers.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer};

use crate::error::TomlError;
use crate::path::Path;
use crate::pattern;
use crate::place::{Place, Problem, item, keys};
use crate::profile::Profile;

/// Categories with a detector built into urdr.
pub const BUILT_IN: &[&str] = &[
    "email",
    "phone",
    "card",
    "iban",
    "jwt",
    "bearer",
    "connection",
    "secret",
    "person",
    "ip",
    "opaque",
];

/// Marks the output writes by itself; no category can have these names.
pub const MARKS: &[&str] = &["key", "invalid", "start", "omitted", "hidden"];

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// ISO 3166 region for phone numbers written without a country code.
    pub phone_region: Option<String>,
    /// Built-in categories turned off.
    #[serde(default)]
    pub disable: Vec<String>,
    /// The strictest of this and a profile's mode applies.
    pub text: Option<TextMode>,
    /// The stricter of this and a profile's setting applies.
    pub quoted_values: Option<QuotedValues>,
    /// Categories of fields, for every profile.
    #[serde(default)]
    pub categories: BTreeMap<Path, String>,
    #[serde(default, rename = "category")]
    pub custom: Vec<Category>,
    /// Key names whose values in text are a person's, on top of the
    /// built-in ones; compared lower-cased, without `_` and `-`.
    #[serde(default)]
    pub person_keys: Vec<String>,
    /// Endings of such key names, on top of the built-in ones.
    #[serde(default)]
    pub person_key_endings: Vec<String>,
    /// The audit log; by default `urdr/audit.jsonl` in the state directory.
    /// A relative path is taken from the config directory.
    pub audit_log: Option<std::path::PathBuf>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TextMode {
    /// Message text goes out sanitized.
    #[default]
    Full,
    /// No message text at all: rule labels, services, levels and times.
    RulesOnly,
}

/// What a quoted value in message text that no detector recognises shows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QuotedValues {
    /// The value as written.
    #[default]
    Shown,
    /// One opaque token.
    Hidden,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Category {
    pub name: String,
    /// The detector; a named group `value`, if any, is the value.
    pub regex: Option<String>,
    pub checksum: Option<Checksum>,
    #[serde(default)]
    pub canonical: Canonical,
    #[serde(default)]
    pub class: Class,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Canonical {
    Lower,
    Digits,
    E164,
    #[default]
    None,
}

/// How a person is asked for a key of this category (mcp.md, "Sensitive
/// keys"); a doubt closes the cheaper path.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    Contact,
    #[default]
    Credential,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum Checksum {
    Named(Named),
    Weighted { weighted: Vec<Step> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Named {
    Luhn,
    Mod97,
}

/// One check position: the weighted sum of the digits from the first,
/// modulo `modulus`, remapped, equals the number at digit `at` (from 0).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub weights: Vec<u32>,
    pub modulus: u32,
    #[serde(default, deserialize_with = "numeric_keys")]
    pub remap: BTreeMap<u32, u32>,
    pub at: usize,
}

impl Step {
    /// Digits of the number at `at`: those of the largest value the step can
    /// give after `remap`.
    pub fn width(&self) -> usize {
        let largest = (0..self.modulus)
            .map(|r| self.remap.get(&r).copied().unwrap_or(r))
            .max()
            .unwrap_or(0);
        largest.to_string().len()
    }
}

/// TOML keys are strings; `remap = { 10 = 0 }` means the number 10.
fn numeric_keys<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<u32, u32>, D::Error> {
    BTreeMap::<String, u32>::deserialize(deserializer)?
        .into_iter()
        .map(|(k, v)| {
            k.parse()
                .map(|k| (k, v))
                .map_err(|_| serde::de::Error::custom(format!("remap key '{k}' is not a number")))
        })
        .collect()
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{0}")]
    Toml(TomlError),
    #[error("{}", .0.join("\n"))]
    Invalid(Vec<String>),
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let config: Config = toml::from_str(text).map_err(|e| ConfigError::Toml(e.into()))?;
        let problems = config.problems();
        if problems.is_empty() {
            Ok(config)
        } else {
            Err(ConfigError::Invalid(problems))
        }
    }

    fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if let Some(region) = &self.phone_region
            && (region.len() != 2 || !region.bytes().all(|b| b.is_ascii_uppercase()))
        {
            problems.push(format!(
                "phone_region: '{region}' is not a two-letter region code"
            ));
        }
        for name in &self.disable {
            match name.as_str() {
                "opaque" => problems.push(
                    "disable: 'opaque' cannot be turned off: it is the last net for values nobody configured".into(),
                ),
                "key" => problems.push("disable: 'key' is a rule, not a detector".into()),
                other if !BUILT_IN.contains(&other) => {
                    problems.push(format!("disable: '{other}' is not a built-in category"));
                }
                _ => {}
            }
        }
        let mut seen = BTreeSet::new();
        for category in &self.custom {
            let at = format!("category '{}'", category.name);
            if let Some(problem) = name_problem(&category.name) {
                problems.push(format!("{at}: {problem}"));
            }
            if !seen.insert(category.name.as_str()) {
                problems.push(format!("{at}: declared twice"));
            }
            problems.extend(
                category
                    .problems()
                    .into_iter()
                    .map(|p| format!("{at}: {p}")),
            );
        }
        for (path, category) in &self.categories {
            if let Some(problem) = self.unknown(category) {
                problems.push(format!("categories: '{path}': {problem}"));
            }
        }
        problems
    }

    /// Why a field cannot have `category`, if it cannot.
    fn unknown(&self, category: &str) -> Option<String> {
        if MARKS.contains(&category) {
            Some(format!("'{category}' is an output mark, not a category"))
        } else if BUILT_IN.contains(&category) || self.custom.iter().any(|c| c.name == category) {
            None
        } else {
            Some(format!("category '{category}' is not declared"))
        }
    }

    /// Names in `profile`'s `correlate` of no declared category. No token
    /// of them can appear, so their row links never would. A built-in
    /// turned off still gives tokens to the fields `[categories]` assigns
    /// it, so it is not refused. Loading the catalog and `urd profile
    /// check` ask this one question.
    pub fn correlate_problems(&self, profile: &Profile) -> Vec<Problem> {
        profile
            .correlate
            .iter()
            .enumerate()
            .filter_map(|(k, name)| {
                Some(Problem::new(
                    Place::new("correlate", item(&["correlate"], k, &[])),
                    self.unknown(name)?,
                ))
            })
            .collect()
    }

    /// The categories of fields for `profile`: the config's and the
    /// profile's together. A profile can add a category, not change one.
    pub fn categories_for(&self, profile: &Profile) -> Result<BTreeMap<Path, String>, Vec<String>> {
        self.placed_categories_for(profile)
            .map_err(|found| found.iter().map(ToString::to_string).collect())
    }

    /// [`Self::categories_for`] with the place of each problem in the
    /// profile.
    pub fn placed_categories_for(
        &self,
        profile: &Profile,
    ) -> Result<BTreeMap<Path, String>, Vec<Problem>> {
        let mut merged = self.categories.clone();
        let mut problems = Vec::new();
        for (path, category) in &profile.categories {
            let here = keys(&["categories", path.as_str()]);
            if let Some(problem) = self.unknown(category) {
                problems.push(Problem::new(
                    Place::new(format!("categories: '{path}'"), here),
                    problem,
                ));
                continue;
            }
            match merged.get(path) {
                Some(theirs) if theirs != category => problems.push(Problem::new(
                    Place::new("categories", here),
                    format!(
                        "'{path}' is '{theirs}' in config.toml and '{category}' in the profile; a profile can add a category, not change one"
                    ),
                )),
                _ => {
                    merged.insert(path.clone(), category.clone());
                }
            }
        }
        if problems.is_empty() {
            Ok(merged)
        } else {
            Err(problems)
        }
    }

    /// The class of a category by name: fixed for built-ins (email, phone,
    /// person and IP address are contact data), declared by config categories.
    pub fn class_of(&self, category: &str) -> Option<Class> {
        match category {
            "email" | "phone" | "ip" | "person" => Some(Class::Contact),
            other if BUILT_IN.contains(&other) => Some(Class::Credential),
            other => self
                .custom
                .iter()
                .find(|c| c.name == other)
                .map(|c| c.class),
        }
    }

    /// Whether a category's canonical form is E.164.
    pub fn is_e164(&self, category: &str) -> bool {
        category == "phone"
            || self
                .custom
                .iter()
                .any(|c| c.name == category && c.canonical == Canonical::E164)
    }

    /// The text mode for `profile`: the stricter of the two.
    pub fn text_for(&self, profile: &Profile) -> TextMode {
        self.text
            .unwrap_or_default()
            .max(profile.text.unwrap_or_default())
    }

    /// Quoted values for `profile`: the stricter of the two.
    pub fn quoted_values_for(&self, profile: &Profile) -> QuotedValues {
        self.quoted_values
            .unwrap_or_default()
            .max(profile.quoted_values.unwrap_or_default())
    }
}

/// Why a category of the config cannot have `name`, if it cannot.
fn name_problem(name: &str) -> Option<String> {
    let mut chars = name.chars();
    let shaped = chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && name.len() <= 32;
    if !shaped {
        Some(
            "a name is a lower-case letter, then up to 31 lower-case letters, digits or '_'".into(),
        )
    } else if BUILT_IN.contains(&name) || MARKS.contains(&name) {
        Some(format!(
            "name '{name}' is reserved by urdr (a built-in category or an output mark); rename the category"
        ))
    } else {
        None
    }
}

/// An upper bound of the characters a match holds, when one can be found.
/// Parsed with Unicode off, a class takes one byte, so bytes bound the
/// characters and the digits among them; a pattern that needs Unicode
/// classes gives none.
fn longest_match(regex: &str) -> Option<usize> {
    regex_syntax::ParserBuilder::new()
        .unicode(false)
        .build()
        .parse(regex)
        .ok()?
        .properties()
        .maximum_len()
}

/// The bound of `longest_match` for the group `value` when the regex has
/// one, else for the whole match.
fn longest_value(regex: &str) -> Option<usize> {
    fn value(hir: &regex_syntax::hir::Hir) -> Option<&regex_syntax::hir::Hir> {
        use regex_syntax::hir::HirKind;
        match hir.kind() {
            HirKind::Capture(c) if c.name.as_deref() == Some("value") => Some(hir),
            HirKind::Capture(c) => value(&c.sub),
            HirKind::Repetition(r) => value(&r.sub),
            HirKind::Concat(subs) | HirKind::Alternation(subs) => subs.iter().find_map(value),
            _ => None,
        }
    }
    let hir = regex_syntax::ParserBuilder::new()
        .unicode(false)
        .build()
        .parse(regex)
        .ok()?;
    value(&hir).unwrap_or(&hir).properties().maximum_len()
}

impl Category {
    /// A checksum over a value with no upper bound on its length (the group
    /// `value`, else the whole match): candidates after a failed check are
    /// cut at a number of groups.
    pub fn unbounded_check(&self) -> bool {
        self.checksum.is_some()
            && self
                .regex
                .as_deref()
                .is_some_and(|regex| longest_value(regex).is_none())
    }

    fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        let longest = self.regex_problems(&mut problems);
        self.checksum_problems(longest, &mut problems);
        problems
    }

    /// The regex compiles and names no group but `value`. Returns the most
    /// characters it matches, when bounded; a wrong group name still has a
    /// length.
    fn regex_problems(&self, problems: &mut Vec<String>) -> Option<usize> {
        let Some(regex) = &self.regex else {
            if self.checksum.is_some() {
                problems.push("a checksum needs a regex: it checks what the regex matched".into());
            }
            return None;
        };
        match pattern::compile(regex) {
            Err(e) => {
                problems.push(format!("regex does not compile: {e}"));
                None
            }
            Ok(compiled) => {
                for name in compiled.capture_names().flatten() {
                    if name != "value" {
                        problems.push(format!(
                            "regex group '{name}': the only named group a category takes is 'value'"
                        ));
                    }
                }
                longest_match(regex)
            }
        }
    }

    /// The steps of a weighted checksum, in order, whatever the regex was.
    fn checksum_problems(&self, longest: Option<usize>, problems: &mut Vec<String>) {
        if let Some(Checksum::Weighted { weighted }) = &self.checksum {
            if weighted.is_empty() {
                problems.push("checksum: 'weighted' has no step".into());
            }
            for (i, step) in weighted.iter().enumerate() {
                step_problems(i, step, longest, problems);
            }
        }
    }
}

/// One step of a weighted checksum: its weights, modulus and remap, and
/// where its check number lies against the regex's longest match.
fn step_problems(i: usize, step: &Step, longest: Option<usize>, problems: &mut Vec<String>) {
    let at = format!("checksum step {}", i + 1);
    if step.weights.is_empty() {
        problems.push(format!("{at}: no weights"));
    }
    if step.modulus < 2 {
        problems.push(format!("{at}: modulus must be 2 or more"));
    }
    if let Some(key) = step.remap.keys().find(|&&k| k >= step.modulus) {
        problems.push(format!(
            "{at}: remap key {key} never occurs: a sum modulo {} is below it",
            step.modulus
        ));
    }
    if step.weights.len() > step.at {
        problems.push(format!(
            "{at}: {} weights reach the check digit at {}",
            step.weights.len(),
            step.at
        ));
    }
    if let Some(longest) = longest
        && step.at + step.width() > longest
    {
        problems.push(format!(
            "{at}: the check number ends at digit {}, but the regex matches at most {longest} characters",
            step.at + step.width()
        ));
    }
}

#[cfg(test)]
mod tests;
