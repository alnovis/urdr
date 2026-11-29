//! Source config (docs/sources.md). The file source only so far; HTTP
//! sources come with phase 4.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;

use crate::pattern;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourcesFile {
    #[serde(default)]
    source: BTreeMap<String, Source>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Source {
    File(FileSource),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSource {
    pub path: PathBuf,
    pub format: FileFormat,
    /// For `lines`: named groups `time`, `service`, `text`, optionally `level`.
    pub pattern: Option<String>,
    /// Zone of timestamps written without one.
    #[serde(default = "utc")]
    pub tz: String,
}

fn utc() -> String {
    "UTC".into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileFormat {
    /// One normalized message per line.
    Jsonl,
    /// Free-form lines parsed with `pattern`.
    Lines,
}

#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    #[error("{0}")]
    Toml(String),
    #[error("{}", .0.join("\n"))]
    Invalid(Vec<String>),
}

/// Parses `[source.<name>]` tables and validates them.
pub fn sources_from_toml(text: &str) -> Result<BTreeMap<String, Source>, SourceError> {
    let file: SourcesFile = toml::from_str(text).map_err(|e| SourceError::Toml(e.to_string()))?;
    let mut problems = Vec::new();
    for (name, source) in &file.source {
        let Source::File(file_source) = source;
        file_source.check(name, &mut problems);
    }
    if problems.is_empty() {
        Ok(file.source)
    } else {
        Err(SourceError::Invalid(problems))
    }
}

impl FileSource {
    fn check(&self, name: &str, problems: &mut Vec<String>) {
        if jiff::tz::TimeZone::get(&self.tz).is_err() {
            problems.push(format!("source {name}: unknown time zone '{}'", self.tz));
        }
        match (self.format, &self.pattern) {
            (FileFormat::Jsonl, Some(_)) => problems.push(format!(
                "source {name}: pattern is only for format = \"lines\""
            )),
            (FileFormat::Lines, None) => {
                problems.push(format!("source {name}: format = \"lines\" needs a pattern"))
            }
            (FileFormat::Lines, Some(text)) => match pattern::compile(text) {
                Ok(regex) => {
                    let names: Vec<&str> = regex.capture_names().flatten().collect();
                    for needed in ["time", "service", "text"] {
                        if !names.contains(&needed) {
                            problems
                                .push(format!("source {name}: pattern has no group '{needed}'"));
                        }
                    }
                }
                Err(e) => problems.push(format!("source {name}: pattern: {e}")),
            },
            (FileFormat::Jsonl, None) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn problems(text: &str) -> Vec<String> {
        match sources_from_toml(text) {
            Ok(_) => Vec::new(),
            Err(SourceError::Invalid(problems)) => problems,
            Err(e) => vec![e.to_string()],
        }
    }

    #[test]
    fn file_sources_parse() {
        let sources = sources_from_toml(
            r#"
            [source.saved]
            type = "file"
            path = "fixtures/store.jsonl"
            format = "jsonl"

            [source.app]
            type = "file"
            path = "/var/log/app.log"
            format = "lines"
            pattern = '^(?P<time>\S+) (?P<service>\S+) (?P<level>\w+) (?P<text>.*)$'
            tz = "Europe/Berlin"
            "#,
        )
        .unwrap();
        let Source::File(saved) = &sources["saved"];
        assert_eq!(saved.tz, "UTC");
        let Source::File(app) = &sources["app"];
        assert_eq!(app.format, FileFormat::Lines);
    }

    #[test]
    fn problems_are_reported_together() {
        let found = problems(
            r#"
            [source.app]
            type = "file"
            path = "app.log"
            format = "lines"
            pattern = '^(?P<time>\S+) (?P<msg>.*)$'
            tz = "Mars/Olympus"
            "#,
        );
        assert_eq!(
            found,
            [
                "source app: unknown time zone 'Mars/Olympus'",
                "source app: pattern has no group 'service'",
                "source app: pattern has no group 'text'",
            ]
        );
    }

    #[test]
    fn unknown_fields_and_types_are_refused() {
        let found =
            problems("[source.a]\ntype = \"file\"\npath = \"x\"\nformat = \"jsonl\"\ncolour = 1\n");
        assert!(found[0].contains("unknown field `colour`"), "{found:?}");
        let found = problems("[source.a]\ntype = \"ftp\"\n");
        assert!(found[0].contains("unknown variant `ftp`"), "{found:?}");
    }
}
