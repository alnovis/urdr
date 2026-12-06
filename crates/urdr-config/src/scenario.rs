//! The inputs of a golden scenario (profiles.md, "Golden tests"):
//! `scenario.toml` beside a fixture names a profile of the config directory,
//! the key and, when the output depends on its bounds, the window.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::catalog::name;
use crate::error::TomlError;
use crate::text::ConfigText;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scenario {
    /// The profile `profiles/<profile>.toml` of the config directory.
    pub profile: ConfigText,
    pub key: String,
    /// From and to, `to` not included; None for the whole fixture.
    pub window: Option<(Timestamp, Timestamp)>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    profile: String,
    key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    from: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    to: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScenarioError {
    #[error("{0}")]
    Toml(TomlError),
    #[error(
        "profile '{0}' is not a profile name: a lower-case letter or digit, then up to 63 of those, '_' or '-'"
    )]
    Profile(String),
    #[error("from and to go together: both or neither")]
    HalfWindow,
    #[error("from must be before to")]
    EmptyWindow,
}

impl Scenario {
    pub fn from_toml(text: &str) -> Result<Self, ScenarioError> {
        let raw: Raw = toml::from_str(text).map_err(|e| ScenarioError::Toml(e.into()))?;
        let profile = name(&raw.profile).ok_or(ScenarioError::Profile(raw.profile))?;
        let window = match (raw.from, raw.to) {
            (None, None) => None,
            (Some(from), Some(to)) if from < to => Some((from, to)),
            (Some(_), Some(_)) => return Err(ScenarioError::EmptyWindow),
            _ => return Err(ScenarioError::HalfWindow),
        };
        Ok(Self {
            profile,
            key: raw.key,
            window,
        })
    }

    /// The text `from_toml` reads back as this scenario.
    pub fn to_toml(&self) -> String {
        let raw = Raw {
            profile: self.profile.to_string(),
            key: self.key.clone(),
            from: self.window.map(|w| w.0),
            to: self.window.map(|w| w.1),
        };
        toml::to_string(&raw).expect("strings and timestamps only")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "profile = \"astronomy-shop\"\nkey = \"k-1\"\n";

    #[test]
    fn a_scenario_reads_with_and_without_a_window() {
        let whole = Scenario::from_toml(HEAD).unwrap();
        assert_eq!(whole.profile, "astronomy-shop");
        assert_eq!(whole.key, "k-1");
        assert_eq!(whole.window, None);
        let bounded = Scenario::from_toml(&format!(
            "{HEAD}from = \"2026-12-05T22:00:00Z\"\nto = \"2026-12-05T22:30:00Z\"\n"
        ))
        .unwrap();
        assert_eq!(
            bounded.window,
            Some((
                "2026-12-05T22:00:00Z".parse().unwrap(),
                "2026-12-05T22:30:00Z".parse().unwrap()
            ))
        );
        for scenario in [whole, bounded] {
            assert_eq!(Scenario::from_toml(&scenario.to_toml()), Ok(scenario));
        }
    }

    #[test]
    fn a_bad_window_profile_or_key_is_refused() {
        let with = |more: &str| Scenario::from_toml(&format!("{HEAD}{more}"));
        assert_eq!(
            with("from = \"2026-12-05T22:00:00Z\"\n"),
            Err(ScenarioError::HalfWindow)
        );
        assert_eq!(
            with("to = \"2026-12-05T22:00:00Z\"\n"),
            Err(ScenarioError::HalfWindow)
        );
        assert_eq!(
            with("from = \"2026-12-05T22:00:00Z\"\nto = \"2026-12-05T22:00:00Z\"\n"),
            Err(ScenarioError::EmptyWindow)
        );
        assert_eq!(
            with("from = \"2026-12-05T23:00:00Z\"\nto = \"2026-12-05T22:00:00Z\"\n"),
            Err(ScenarioError::EmptyWindow)
        );
        assert!(matches!(
            with("from = \"yesterday\"\nto = \"2026-12-05T22:00:00Z\"\n"),
            Err(ScenarioError::Toml(_))
        ));
        assert!(matches!(with("window = 5\n"), Err(ScenarioError::Toml(_))));
        assert_eq!(
            Scenario::from_toml("profile = \"../store\"\nkey = \"k\"\n"),
            Err(ScenarioError::Profile("../store".into()))
        );
        assert!(matches!(
            Scenario::from_toml("profile = \"store\"\n"),
            Err(ScenarioError::Toml(_))
        ));
    }
}
