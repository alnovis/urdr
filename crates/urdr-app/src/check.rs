//! What `urd profile check` checks beyond each file's schema: the profile
//! with the config and the detectors (profiles.md, "Tools for profile
//! authors"). Problems make the check fail; warnings do not, unless asked.

use std::collections::{BTreeMap, BTreeSet};

use urdr_config::config::{Class, Config, MARKS, TextMode};
use urdr_config::path::Path;
use urdr_config::pattern;
use urdr_config::profile::{Bind, Check, FieldValue, GroupType, Profile, Section, SimpleType};
use urdr_model::norm::NormText;
use urdr_sanitize::detect::{Detectors, MAX_GROUPS, Piece};
use urdr_sanitize::token::Tokenizer;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Checked {
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
}

pub fn check(config: &Config, profile: &Profile) -> Checked {
    let mut checked = Checked::default();
    match config.categories_for(profile) {
        Ok(categories) => groups_under_categories(profile, &categories, &mut checked),
        Err(problems) => checked.problems.extend(problems),
    }
    let detectors = match Detectors::new(config) {
        Ok(detectors) => detectors,
        Err(problem) => {
            checked.problems.push(problem);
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
                checked.warnings.push(format!(
                    "example: '{example}' looks like {category}; a sensitive key declares key_category = \"{category}\""
                ));
            }
        }
    }
    if !config.disable.is_empty() {
        checked.warnings.push(format!(
            "categories turned off in config.toml: {}",
            config.disable.join(", ")
        ));
    }
    for category in config.custom.iter().filter(|c| c.unbounded_check()) {
        checked.warnings.push(format!(
            "category '{}': its regex has no length limit; after a failed checksum, candidates are tried up to {MAX_GROUPS} groups long",
            category.name
        ));
    }
    if profile.text == Some(TextMode::Full) && config.text == Some(TextMode::RulesOnly) {
        checked
            .warnings
            .push("text: \"full\" has no effect: config.toml sets \"rules-only\"".into());
    }
    if !profile.service_values.is_empty() {
        if !profile.layout.is_empty() && !profile.layout.contains(&Section::Services) {
            checked
                .warnings
                .push("service_values has no effect: layout has no services".into());
        }
        if config.text_for(profile) == TextMode::RulesOnly {
            checked.warnings.push(
                "service_values has no effect: text is \"rules-only\", so no field reaches output"
                    .into(),
            );
        }
    }
    if profile.description.is_none() {
        checked
            .warnings
            .push("no description; the model chooses profiles by it".into());
    }
    narrowing(profile, &mut checked);
    checked
}

/// A rule's group that reads a field a category protects, while the report
/// would print it by the group's type: the card shows a token, the row the
/// value. Only a path written exactly as the category's is seen; a `*`,
/// the keys a record actually holds and a protected key above the field
/// are not, so no warning proves nothing.
fn groups_under_categories(
    profile: &Profile,
    categories: &BTreeMap<Path, String>,
    checked: &mut Checked,
) {
    let links: BTreeSet<&str> = profile.links.iter().map(|l| l.group.as_str()).collect();
    // Checks that print numbers taken from a group whatever its type.
    let gaps: Vec<(usize, &str)> = profile
        .checks
        .iter()
        .enumerate()
        .filter_map(|(i, check)| match check {
            Check::Gaps { value, .. } => Some((i + 1, value.as_str())),
            _ => None,
        })
        .collect();
    for (i, rule) in profile.rules.iter().enumerate() {
        for (group, value) in &rule.fields {
            let FieldValue::Path(value) = value else {
                continue;
            };
            let Some(category) = categories.get(&value.field) else {
                continue;
            };
            let at = format!("rule {} fields.{group}: reads {}", i + 1, value.field);
            if links.contains(group.as_str()) {
                checked.warnings.push(format!(
                    "{at}, which category {category} protects, and group {group} is a link: the link prints its value as a key of the target profile"
                ));
            }
            for (check, _) in gaps.iter().filter(|(_, value)| value == group) {
                checked.warnings.push(format!(
                    "{at}, which category {category} protects, and group {group} is the value of check {check} (gaps): the missing ranges print numbers between its values"
                ));
            }
            let typed = match profile.types.get(group) {
                // Untyped, it reaches no label, column or check (a gaps
                // value must be typed); links are named above.
                None => continue,
                Some(GroupType::Category(own)) if own.category == *category => continue,
                Some(GroupType::Category(own)) => format!("category {}", own.category),
                Some(GroupType::Simple(SimpleType::Int)) => "int".to_string(),
                Some(GroupType::Simple(SimpleType::Decimal)) => "decimal".to_string(),
                Some(GroupType::Simple(SimpleType::Text)) => "text".to_string(),
            };
            checked.warnings.push(format!(
                "{at}, which category {category} protects, but the group is typed {typed}: the report shows it so while the message card shows a token; type it {{ category = \"{category}\" }}"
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
fn narrowing(profile: &Profile, checked: &mut Checked) {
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
                checked.warnings.push(format!(
                    "filter_search on {group} drops competing rows; events of rule {}{service}, bound without {group}, may be lost or attached without (ambiguous)",
                    i + 1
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
    checked: &mut Checked,
) {
    let problem = if category == "opaque" {
        Some("key_category: opaque is a fallback, not a key category; describe the key with a config category".to_string())
    } else if MARKS.contains(&category) {
        Some(format!(
            "key_category: '{category}' is an output mark, not a category"
        ))
    } else if config.disable.iter().any(|d| d == category) {
        Some(format!(
            "key_category: built-in category '{category}' is turned off in config.toml"
        ))
    } else if config.class_of(category).is_none() {
        Some(format!(
            "key_category: category '{category}' is not declared"
        ))
    } else {
        None
    };
    if let Some(problem) = problem {
        checked.problems.push(problem);
        return;
    }
    if detectors.detects(category, example) == Some(false) {
        checked.problems.push(format!(
            "key_category: example '{example}' does not pass the {category} detector"
        ));
    }
    if config.is_e164(category) {
        match &config.phone_region {
            Some(region) if detectors.e164(example).is_none() => checked.problems.push(format!(
                "key_category: example '{example}' does not parse as a phone number of region {region}, so the key's token would not match the number in messages"
            )),
            None if !example.starts_with('+') => checked.warnings.push(format!(
                "key_category: example '{example}' has no country code and config.toml sets no phone_region; the key's token is a digit string, not E.164, and differs from the same number written with +"
            )),
            _ => {}
        }
    }
    if config.class_of(category) == Some(Class::Credential) {
        checked.warnings.push(format!(
            "key_category: '{category}' is a credential: the key is asked only on a server page, which local mode gets in v1.x; this profile cannot start locally yet"
        ));
    }
}

/// For a key_category the key describes the canonical form, the one a key
/// the user gives is turned into: the example must match it in that form.
fn canonical_example(
    detectors: &Detectors,
    profile: &Profile,
    category: &str,
    example: &NormText,
    checked: &mut Checked,
) {
    let Ok(format) = pattern::compile(&profile.key) else {
        return;
    };
    let canonical = detectors.canonical_for(category, example);
    let whole = format
        .find(&canonical)
        .is_some_and(|m| m.start() == 0 && m.end() == canonical.len());
    if !whole {
        checked.problems.push(format!(
            "key_category: example '{example}' in canonical form '{canonical}' does not match key {}; for a key_category the key describes the canonical form",
            profile.key
        ));
    }
}

#[cfg(test)]
mod tests;
