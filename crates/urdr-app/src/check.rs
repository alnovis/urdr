//! What `urd profile check` checks beyond each file's schema: the profile
//! with the config and the detectors (profiles.md, "Tools for profile
//! authors"). Problems make the check fail; warnings do not, unless asked.

use std::collections::BTreeSet;

use urdr_config::config::{Class, Config, MARKS, QuotedValues, TextMode};
use urdr_config::pattern;
use urdr_config::place::{Place, Problem, item, keys};
use urdr_config::profile::{Bind, Profile, Section};
use urdr_model::norm::NormText;
use urdr_sanitize::detect::{Detectors, MAX_GROUPS, Piece};
use urdr_sanitize::token::Tokenizer;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Checked {
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
}

/// [`Checked`] with the place of each problem and warning in the profile;
/// one about config.toml has none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Placed {
    pub problems: Vec<Problem>,
    pub warnings: Vec<Problem>,
}

pub fn check(config: &Config, profile: &Profile) -> Checked {
    let placed = placed_check(config, profile);
    let texts = |found: Vec<Problem>| found.iter().map(ToString::to_string).collect();
    Checked {
        problems: texts(placed.problems),
        warnings: texts(placed.warnings),
    }
}

/// A place with the label a message starts with, at the top-level `name`.
fn at(label: &str, name: &str) -> Place {
    Place::new(label, keys(&[name]))
}

/// A place for a message that names its place itself, at the top-level
/// `name`.
fn bare(name: &str) -> Place {
    Place {
        label: None,
        path: keys(&[name]),
    }
}

pub fn placed_check(config: &Config, profile: &Profile) -> Placed {
    let mut checked = Placed::default();
    if let Err(problems) = config.placed_categories_for(profile) {
        checked.problems.extend(problems);
    }
    checked.problems.extend(config.correlate_problems(profile));
    if profile.expand.is_some() && !profile.rules.iter().any(|r| r.bind == Some(Bind::Expand)) {
        checked.warnings.push(Problem::new(
            at("expand", "expand"),
            "no rule has bind = \"expand\", so no event is bound by an expanded value; \
             the expansion's messages still show in cards and services",
        ));
    }
    let detectors = match Detectors::new(config) {
        Ok(detectors) => detectors,
        Err(problem) => {
            checked
                .problems
                .push(Problem::new(Place::default(), problem));
            return checked;
        }
    };
    let example = NormText::new(&profile.example);
    match &profile.key_category {
        Some(category) => {
            key_category(config, &detectors, category, &example, &mut checked);
            canonical_example(&detectors, profile, category, &example, &mut checked);
        }
        None => {
            // An opaque match says nothing about sensitivity, and opaque is
            // no key category, so it is not suggested.
            let tokens = Tokenizer::new(b"check", [0; 8]);
            let found: BTreeSet<String> = detectors
                .scan(&example, None, &tokens)
                .pieces
                .iter()
                .filter_map(|piece| match piece {
                    Piece::Token(token) if token.category() != "opaque" => {
                        Some(token.category().to_string())
                    }
                    _ => None,
                })
                .collect();
            for category in found {
                checked.warnings.push(Problem::new(
                    at("example", "example"),
                    format!(
                        "'{example}' looks like {category}; a sensitive key declares key_category = \"{category}\""
                    ),
                ));
            }
        }
    }
    // About config.toml, not a place in the profile.
    if !config.disable.is_empty() {
        checked.warnings.push(Problem::new(
            Place::default(),
            format!(
                "categories turned off in config.toml: {}",
                config.disable.join(", ")
            ),
        ));
    }
    for category in config.custom.iter().filter(|c| c.unbounded_check()) {
        checked.warnings.push(Problem::new(
            Place::default(),
            format!(
                "category '{}': its regex has no length limit; after a failed checksum, candidates are tried up to {MAX_GROUPS} groups long",
                category.name
            ),
        ));
    }
    if profile.text == Some(TextMode::Full) && config.text == Some(TextMode::RulesOnly) {
        checked.warnings.push(Problem::new(
            at("text", "text"),
            "\"full\" has no effect: config.toml sets \"rules-only\"",
        ));
    }
    if !profile.service_values.is_empty() {
        if !profile.layout.is_empty() && !profile.layout.contains(&Section::Services) {
            checked.warnings.push(Problem::new(
                bare("service_values"),
                "service_values has no effect: layout has no services",
            ));
        }
        if config.text_for(profile) == TextMode::RulesOnly {
            checked.warnings.push(Problem::new(
                bare("service_values"),
                "service_values has no effect: text is \"rules-only\", so no field reaches output",
            ));
        }
    }
    // The profile's own "rules-only" is refused at load.
    if !profile.folds.is_empty()
        && profile.text != Some(TextMode::RulesOnly)
        && config.text_for(profile) == TextMode::RulesOnly
    {
        checked.warnings.push(Problem::new(
            bare("fold"),
            "fold has no effect: config.toml sets \"rules-only\", so no text or field reaches output",
        ));
    }
    if profile.text != Some(TextMode::RulesOnly) && config.text_for(profile) == TextMode::RulesOnly
    {
        for (name, set) in [
            ("inline_messages", profile.inline_messages.is_some()),
            ("card_width", profile.card_width.is_some()),
            ("edge_messages", profile.edge_messages),
        ] {
            if set {
                checked.warnings.push(Problem::new(
                    bare(name),
                    format!(
                        "{name} has no effect: config.toml sets \"rules-only\"; \
                         timeline shows no message cards and cards keep 200 characters"
                    ),
                ));
            }
        }
    }
    quoted(config, profile, &detectors, &mut checked);
    // A missing key has no place in the file.
    if profile.description.is_none() {
        checked.warnings.push(Problem::new(
            Place::default(),
            "no description; the model chooses profiles by it",
        ));
    }
    narrowing(profile, &mut checked);
    checked
}

/// `quoted_values` and `text_keys` that change nothing, and names of
/// `text_keys` whose values a detector of key names takes anyway.
fn quoted(config: &Config, profile: &Profile, detectors: &Detectors, checked: &mut Placed) {
    if config.text_for(profile) == TextMode::RulesOnly {
        for (name, set) in [
            ("quoted_values", profile.quoted_values.is_some()),
            ("text_keys", !profile.text_keys.is_empty()),
        ] {
            if set {
                checked.warnings.push(Problem::new(
                    bare(name),
                    format!(
                        "{name} has no effect: text is \"rules-only\", so no message text reaches output"
                    ),
                ));
            }
        }
        return;
    }
    if profile.quoted_values == Some(QuotedValues::Shown)
        && config.quoted_values == Some(QuotedValues::Hidden)
    {
        checked.warnings.push(Problem::new(
            at("quoted_values", "quoted_values"),
            "\"shown\" has no effect: config.toml sets \"hidden\"",
        ));
    }
    if config.quoted_values_for(profile) == QuotedValues::Shown {
        if !profile.text_keys.is_empty() {
            checked.warnings.push(Problem::new(
                bare("text_keys"),
                "text_keys has no effect: quoted values are shown",
            ));
        }
        return;
    }
    for (i, name) in profile.text_keys.iter().enumerate() {
        if let Some(category) = detectors.key_name_category(name) {
            checked.warnings.push(Problem::new(
                Place::new("text_keys", item(&["text_keys"], i, &[])),
                format!(
                    "'{name}' is still hidden: the {category} detector takes its value; \
                     text_keys lifts only the hiding of quoted values"
                ),
            ));
        }
    }
}

/// The price of each `filter_search`: it replaces the search and drops the
/// rows of other values, so the events of rules that bind without the
/// filter's group (by other groups, by time or by expansion value) may be
/// lost, or attached to the one row left without the `(ambiguous)` the
/// competing rows would give. Whether a message's text carries the pattern
/// is not seen here.
fn narrowing(profile: &Profile, checked: &mut Placed) {
    let names = |pattern: &str| -> BTreeSet<String> {
        pattern::compile(pattern)
            .map(|regex| {
                regex
                    .capture_names()
                    .flatten()
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };
    let entity: BTreeSet<String> = profile
        .entity
        .as_ref()
        .map(|e| names(&e.pattern.replace("{key}", "key")))
        .unwrap_or_default();
    for group in profile.row.filter_search.keys() {
        for (i, rule) in profile.rules.iter().enumerate() {
            let carries = |groups: &BTreeSet<String>| {
                groups.contains(group) || rule.fields.contains_key(group)
            };
            let lost = match rule.bind {
                Some(Bind::Group) => !carries(&names(&rule.pattern)),
                Some(Bind::Entity) => {
                    let mut groups = names(&rule.pattern);
                    groups.extend(entity.iter().cloned());
                    !carries(&groups)
                }
                Some(Bind::Follows | Bind::Expand) => true,
                None => false,
            };
            if lost {
                let service = rule
                    .service
                    .as_deref()
                    .map(|s| format!(" ({s})"))
                    .unwrap_or_default();
                checked.warnings.push(Problem::new(
                    Place {
                        label: None,
                        path: keys(&["row", "filter_search", group.as_str()]),
                    },
                    format!(
                        "filter_search on {group} drops competing rows; events of rule {}{service}, bound without {group}, may be lost or attached without (ambiguous)",
                        i + 1
                    ),
                ));
            }
        }
    }
}

fn key_category(
    config: &Config,
    detectors: &Detectors,
    category: &str,
    example: &NormText,
    checked: &mut Placed,
) {
    let here = || at("key_category", "key_category");
    let problem = if category == "opaque" {
        Some(
            "opaque is a fallback, not a key category; describe the key with a config category"
                .to_string(),
        )
    } else if MARKS.contains(&category) {
        Some(format!("'{category}' is an output mark, not a category"))
    } else if config.disable.iter().any(|d| d == category) {
        Some(format!(
            "built-in category '{category}' is turned off in config.toml"
        ))
    } else if config.class_of(category).is_none() {
        Some(format!("category '{category}' is not declared"))
    } else {
        None
    };
    if let Some(problem) = problem {
        checked.problems.push(Problem::new(here(), problem));
        return;
    }
    if detectors.detects(category, example) == Some(false) {
        checked.problems.push(Problem::new(
            here(),
            format!("example '{example}' does not pass the {category} detector"),
        ));
    }
    if config.is_e164(category) {
        match &config.phone_region {
            Some(region) if detectors.e164(example).is_none() => checked.problems.push(Problem::new(here(), format!(
                "example '{example}' does not parse as a phone number of region {region}, so the key's token would not match the number in messages"
            ))),
            None if !example.starts_with('+') => checked.warnings.push(Problem::new(here(), format!(
                "example '{example}' has no country code and config.toml sets no phone_region; the key's token is a digit string, not E.164, and differs from the same number written with +"
            ))),
            _ => {}
        }
    }
    if config.class_of(category) == Some(Class::Credential) {
        checked.warnings.push(Problem::new(here(), format!(
            "'{category}' is a credential: the key is asked only on a server page, which local mode gets in v1.x; this profile cannot start locally yet"
        )));
    }
}

/// For a key_category the key describes the canonical form, the one a key
/// the user gives is turned into: the example must match it in that form.
fn canonical_example(
    detectors: &Detectors,
    profile: &Profile,
    category: &str,
    example: &NormText,
    checked: &mut Placed,
) {
    let Ok(format) = pattern::compile(&profile.key) else {
        return;
    };
    let canonical = detectors.canonical_for(category, example);
    let whole = format
        .find(&canonical)
        .is_some_and(|m| m.start() == 0 && m.end() == canonical.len());
    if !whole {
        checked.problems.push(Problem::new(
            Place::new("key_category", keys(&["example"])),
            format!(
                "example '{example}' in canonical form '{canonical}' does not match key {}; for a key_category the key describes the canonical form",
                profile.key
            ),
        ));
    }
}

#[cfg(test)]
mod tests;
