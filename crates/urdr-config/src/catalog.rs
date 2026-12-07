//! Everything configured, by name: `config.toml`, the sources and the
//! profiles (architecture.md, "Configuration"). Names are printed in
//! headers and errors, so they are `ConfigText` of a fixed shape.

use std::collections::BTreeMap;
use std::path::Path;

use crate::config::{Config, ConfigError};
use crate::preset::Presets;
use crate::profile::{Profile, ProfileError};
use crate::source::{Origins, Source, sources_with_origins};
use crate::text::ConfigText;

#[derive(Debug, Clone, Default)]
pub struct Catalog {
    pub config: Config,
    pub sources: BTreeMap<ConfigText, Source>,
    pub profiles: BTreeMap<ConfigText, Profile>,
    /// Where each source's settings come from.
    pub origins: BTreeMap<ConfigText, Origins>,
}

/// A name of a source or profile: a lower-case letter or digit, then up to
/// 63 of those, `_` or `-`.
pub fn name(text: &str) -> Option<ConfigText> {
    let mut chars = text.chars();
    let shaped = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        && text.len() <= 64;
    shaped.then(|| ConfigText::new(text))
}

impl Catalog {
    /// From texts: `config.toml`, the sources file, and profiles by name;
    /// sources name no presets.
    pub fn from_texts(
        config: &str,
        sources: &str,
        profiles: &[(&str, &str)],
    ) -> Result<Self, Vec<String>> {
        Self::with_presets(config, sources, profiles, &Presets::default())
    }

    /// The same with the presets sources may name.
    pub fn with_presets(
        config: &str,
        sources: &str,
        profiles: &[(&str, &str)],
        presets: &Presets,
    ) -> Result<Self, Vec<String>> {
        let mut problems = Vec::new();
        let config = match Config::from_toml(config) {
            Ok(config) => config,
            Err(ConfigError::Toml(e)) => {
                problems.push(format!("config.toml: {e}"));
                Config::default()
            }
            Err(ConfigError::Invalid(found)) => {
                problems.extend(found.into_iter().map(|p| format!("config.toml: {p}")));
                Config::default()
            }
        };
        let mut catalog = Catalog {
            config,
            ..Catalog::default()
        };
        match sources_with_origins(sources, presets) {
            Ok(found) => {
                for (key, (source, origin)) in found {
                    match name(&key) {
                        Some(name) => {
                            catalog.origins.insert(name.clone(), origin);
                            catalog.sources.insert(name, source);
                        }
                        None => problems.push(format!("source '{key}': {SHAPE}")),
                    }
                }
            }
            Err(e) => problems.push(format!("sources: {e}")),
        }
        for &(key, text) in profiles {
            let Some(name) = name(key) else {
                problems.push(format!("profile '{key}': {SHAPE}"));
                continue;
            };
            match Profile::from_toml(text) {
                Ok(profile) => {
                    problems.extend(
                        catalog
                            .config
                            .correlate_problems(&profile)
                            .into_iter()
                            .map(|p| format!("profile {key}: {p}")),
                    );
                    catalog.profiles.insert(name, profile);
                }
                Err(ProfileError::Toml(e)) => problems.push(format!("profile {key}: {e}")),
                Err(ProfileError::Invalid(found)) => {
                    problems.extend(found.into_iter().map(|p| format!("profile {key}: {p}")));
                }
            }
        }
        if problems.is_empty() {
            Ok(catalog)
        } else {
            Err(problems)
        }
    }

    /// From a directory: `config.toml` (optional), every `presets/<name>.toml`
    /// added to the built-in `presets`, every `sources/*.toml` and every
    /// `profiles/<name>.toml`.
    pub fn load(dir: &Path, presets: &Presets) -> Result<Self, Vec<String>> {
        let config_path = dir.join("config.toml");
        let config = if config_path.exists() {
            read(&config_path)?
        } else {
            String::new()
        };
        let found = SourceFiles::read(dir, presets)?;
        let mut profiles = Vec::new();
        for path in toml_files(&dir.join("profiles")).map_err(|e| vec![e])? {
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_string();
            profiles.push((stem, read(&path)?));
        }
        let profiles: Vec<(&str, &str)> = profiles
            .iter()
            .map(|(name, text)| (name.as_str(), text.as_str()))
            .collect();
        let mut catalog = Self::with_presets(&config, &found.text, &profiles, &found.presets)?;
        found.name_files(&mut catalog);
        Ok(catalog)
    }

    /// The sources of a directory alone, with `presets/` and by the same
    /// merge and checks as `load`: for a tool that reads no profile, so a
    /// broken profile does not stop it. `config` is the default.
    pub fn load_sources(dir: &Path, presets: &Presets) -> Result<Self, Vec<String>> {
        let found = SourceFiles::read(dir, presets)?;
        let mut catalog = Self::with_presets("", &found.text, &[], &found.presets)?;
        found.name_files(&mut catalog);
        Ok(catalog)
    }
}

fn read(path: &Path) -> Result<String, Vec<String>> {
    std::fs::read_to_string(path).map_err(|e| vec![format!("{}: {e}", path.display())])
}

/// `presets/` and `sources/` of a config directory: the presets with those
/// of the directory added, the sources' text joined for parsing, and the
/// file that defines each source.
struct SourceFiles {
    presets: Presets,
    text: String,
    files: BTreeMap<String, String>,
}

impl SourceFiles {
    fn read(dir: &Path, presets: &Presets) -> Result<Self, Vec<String>> {
        let mut user = Vec::new();
        for path in toml_files(&dir.join("presets")).map_err(|e| vec![e])? {
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_string();
            if name(&stem).is_none() {
                return Err(vec![format!("preset '{stem}': {SHAPE}")]);
            }
            user.push((stem, read(&path)?));
        }
        let user: Vec<(&str, &str)> = user
            .iter()
            .map(|(name, text)| (name.as_str(), text.as_str()))
            .collect();
        let presets = presets.clone().with_user(&user)?;
        let mut text = String::new();
        let mut files: BTreeMap<String, String> = BTreeMap::new();
        for path in toml_files(&dir.join("sources")).map_err(|e| vec![e])? {
            let file = read(&path)?;
            let shown = format!(
                "sources/{}",
                path.file_name().unwrap_or_default().to_string_lossy()
            );
            // A file that does not parse is reported by the whole load.
            if let Ok(table) = toml::from_str::<toml::Table>(&file)
                && let Some(toml::Value::Table(defined)) = table.get("source")
            {
                for name in defined.keys() {
                    files.insert(name.clone(), shown.clone());
                }
            }
            text.push_str(&file);
            text.push('\n');
        }
        Ok(Self {
            presets,
            text,
            files,
        })
    }

    fn name_files(&self, catalog: &mut Catalog) {
        for (name, origins) in &mut catalog.origins {
            origins.file = self.files.get(name.as_str()).cloned();
        }
    }
}

const SHAPE: &str =
    "a name is a lower-case letter or digit, then up to 63 lower-case letters, digits, '_' or '-'";

/// The `*.toml` files of a directory in name order; none when it is absent.
fn toml_files(dir: &Path) -> Result<Vec<std::path::PathBuf>, String> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "toml"))
        .collect();
    files.sort();
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILE: &str = "key = '^[0-9]+$'\nexample = \"1\"\n";
    const SOURCES: &str =
        "[source.app]\ntype = \"file\"\npath = \"app.jsonl\"\nformat = \"jsonl\"\n";

    #[test]
    fn names_are_shaped() {
        assert!(name("orders").is_some());
        assert!(name("logs-dev_2").is_some());
        for bad in ["", "Orders", "-x", "a b", "a/b", &"x".repeat(65)] {
            assert!(name(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn a_catalog_from_texts_keys_everything_by_name() {
        let catalog = Catalog::from_texts("", SOURCES, &[("orders", PROFILE)]).unwrap();
        assert!(catalog.profiles.contains_key("orders"));
        assert!(catalog.sources.contains_key("app"));
    }

    #[test]
    fn every_problem_names_its_file() {
        let problems = Catalog::from_texts(
            "phone_region = \"deu\"",
            "[source.App]\ntype = \"file\"\npath = \"a\"\nformat = \"jsonl\"\n",
            &[("Bad", PROFILE), ("broken", "key = 1")],
        )
        .unwrap_err();
        assert_eq!(problems.len(), 4, "{problems:?}");
        assert!(problems[0].starts_with("config.toml: phone_region"));
        assert!(problems[1].starts_with("source 'App': a name is"));
        assert!(problems[2].starts_with("profile 'Bad': a name is"));
        assert!(problems[3].starts_with("profile broken: "));
    }

    #[test]
    fn correlate_names_a_category_the_config_gives() {
        let profile = format!("correlate = [\"email\", \"iban\", \"nosuch\", \"till\"]\n{PROFILE}");
        let config = "disable = [\"iban\"]\n\n[[category]]\nname = \"till\"\nregex = 'T[0-9]{3}'\n";
        let problems = Catalog::from_texts(config, SOURCES, &[("orders", &profile)]).unwrap_err();
        assert_eq!(
            problems,
            ["profile orders: correlate: category 'nosuch' is not declared"]
        );
        // A built-in turned off still tokenizes the fields assigned to it.
        let profile = format!(
            "correlate = [\"iban\"]\n{PROFILE}[categories]\n\"payment.account\" = \"iban\"\n"
        );
        let config = "disable = [\"iban\"]\n";
        assert!(Catalog::from_texts(config, SOURCES, &[("orders", &profile)]).is_ok());
    }
}
