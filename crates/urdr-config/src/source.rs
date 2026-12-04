//! Source config (docs/sources.md): files and declarative HTTP.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;

use crate::http::{HttpSource, env_prefix};
use crate::pattern;
use crate::preset::{self, Presets};
use crate::text::ConfigText;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSources {
    #[serde(default)]
    source: BTreeMap<String, toml::Table>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Source {
    File(FileSource),
    Http(Box<HttpSource>),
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
    /// More messages than this in one fetch refuse it.
    #[serde(default = "default_max_messages")]
    pub max_messages: usize,
    /// The widest window a request may ask for.
    pub max_window: Option<Span>,
    /// How long the source keeps messages, as its administrator says.
    pub retention: Option<Span>,
    /// The preset the source named, set by the loader.
    #[serde(skip)]
    pub preset: Option<ConfigText>,
}

fn utc() -> String {
    "UTC".into()
}

/// The messages one fetch may return unless a source sets its own.
pub const MAX_MESSAGES: usize = 10_000;

pub(crate) fn default_max_messages() -> usize {
    MAX_MESSAGES
}

impl Source {
    pub fn max_messages(&self) -> usize {
        match self {
            Source::File(file) => file.max_messages,
            Source::Http(http) => http.max_messages,
        }
    }

    pub fn max_window(&self) -> Option<Span> {
        match self {
            Source::File(file) => file.max_window,
            Source::Http(http) => http.max_window,
        }
    }

    pub fn retention(&self) -> Option<Span> {
        match self {
            Source::File(file) => file.retention,
            Source::Http(http) => http.retention,
        }
    }
}

/// A window length written as `30m`, `24h` or `7d`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Span(pub Duration);

impl TryFrom<String> for Span {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let split = text
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(text.len());
        let (number, unit) = text.split_at(split);
        let problem = || format!("window '{text}': expected a number and m, h or d");
        let number: u64 = number.parse().map_err(|_| problem())?;
        let seconds = match unit {
            "m" => 60,
            "h" => 3600,
            "d" => 86_400,
            _ => return Err(problem()),
        };
        if number == 0 {
            return Err(format!("window '{text}': must be longer than zero"));
        }
        Ok(Self(Duration::from_secs(number * seconds)))
    }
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

/// Parses `[source.<name>]` tables and validates them, without presets.
pub fn sources_from_toml(text: &str) -> Result<BTreeMap<String, Source>, SourceError> {
    sources_with_presets(text, &Presets::default())
}

/// Parses `[source.<name>]` tables, applies the presets they name, and
/// validates them. Each source is read on its own, so a field error names
/// its source.
pub fn sources_with_presets(
    text: &str,
    presets: &Presets,
) -> Result<BTreeMap<String, Source>, SourceError> {
    let raw: RawSources = toml::from_str(text).map_err(|e| SourceError::Toml(e.to_string()))?;
    let mut problems = Vec::new();
    let mut sources = BTreeMap::new();
    for (name, table) in raw.source {
        let named = table
            .get("preset")
            .and_then(toml::Value::as_str)
            .map(ConfigText::new);
        let table = match preset::apply(&name, table, presets) {
            Ok(table) => table,
            Err(found) => {
                problems.extend(found);
                continue;
            }
        };
        match Source::deserialize(toml::Value::Table(table)) {
            Ok(mut source) => {
                match &mut source {
                    Source::File(file) => file.preset = named,
                    Source::Http(http) => http.preset = named,
                }
                sources.insert(name, source);
            }
            Err(e) => problems.push(format!("source {name}: {}", e.message())),
        }
    }
    // Credentials of one environment must never reach another: two sources
    // whose names give the same environment variables are refused.
    let mut prefixes: BTreeMap<String, &str> = BTreeMap::new();
    for (name, source) in &sources {
        match source {
            Source::File(file_source) => file_source.check(name, &mut problems),
            Source::Http(http) => {
                http.check(name, &mut problems);
                if let Some(other) = prefixes.insert(env_prefix(name), name) {
                    problems.push(format!(
                        "sources {other} and {name} read the same environment variables {}_*; rename one",
                        env_prefix(name)
                    ));
                }
            }
        }
    }
    if problems.is_empty() {
        Ok(sources)
    } else {
        Err(SourceError::Invalid(problems))
    }
}

/// Where the settings of one source come from (`urd sources --show`): its
/// own table, its preset, or the default. Keys are dotted, a table's keys
/// one by one and anything else, arrays included, whole.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Origins {
    /// The file that defines the source, relative to the config directory,
    /// when the catalog was loaded from one.
    pub file: Option<String>,
    pub preset: Option<String>,
    own: BTreeSet<String>,
    from_preset: BTreeSet<String>,
    /// Parameters of the preset the source set itself.
    own_parameters: BTreeSet<String>,
    /// Every parameter the preset declares.
    parameters: Vec<String>,
}

/// Where one setting comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// The source's own table, in this file when known.
    Source(Option<String>),
    Preset(String),
    Default,
}

impl Origins {
    /// The origin of a dotted key: the source wins, then the preset.
    pub fn of(&self, key: &str) -> Origin {
        if self.own.contains(key) {
            Origin::Source(self.file.clone())
        } else if self.from_preset.contains(key) {
            Origin::Preset(self.preset.clone().unwrap_or_default())
        } else {
            Origin::Default
        }
    }

    /// The keys set directly under a table (`request.headers`), each with its
    /// origin, in name order.
    pub fn keys_under(&self, table: &str) -> Vec<(String, Origin)> {
        let prefix = format!("{table}.");
        let names: BTreeSet<&str> = self
            .own
            .iter()
            .chain(&self.from_preset)
            .filter_map(|key| key.strip_prefix(&prefix))
            .map(|rest| rest.split('.').next().unwrap_or(rest))
            .collect();
        names
            .into_iter()
            .map(|name| {
                let key = format!("{prefix}{name}");
                let deeper = format!("{key}.");
                let own = self.own.iter().any(|k| *k == key || k.starts_with(&deeper));
                let origin = if own {
                    Origin::Source(self.file.clone())
                } else {
                    Origin::Preset(self.preset.clone().unwrap_or_default())
                };
                (name.to_string(), origin)
            })
            .collect()
    }

    /// The preset's parameters: set by the source, or the preset's default.
    pub fn parameters(&self) -> Vec<(String, Origin)> {
        self.parameters
            .iter()
            .map(|name| {
                let origin = if self.own_parameters.contains(name) {
                    Origin::Source(self.file.clone())
                } else {
                    Origin::Preset(self.preset.clone().unwrap_or_default())
                };
                (name.clone(), origin)
            })
            .collect()
    }
}

/// The origins of every source of `text` with the presets they name; a
/// source that does not load has none.
pub fn origins(text: &str, presets: &Presets) -> BTreeMap<String, Origins> {
    let Ok(raw) = toml::from_str::<RawSources>(text) else {
        return BTreeMap::new();
    };
    raw.source
        .into_iter()
        .map(|(name, table)| {
            let preset = table
                .get("preset")
                .and_then(toml::Value::as_str)
                .map(str::to_string);
            let declared: Vec<String> = preset
                .as_deref()
                .and_then(|p| presets.get(p))
                .and_then(|p| p.get("parameters"))
                .and_then(toml::Value::as_table)
                .map(|t| t.keys().cloned().collect())
                .unwrap_or_default();
            let mut own = BTreeSet::new();
            let mut own_parameters = BTreeSet::new();
            for (key, value) in &table {
                if declared.contains(key) {
                    own_parameters.insert(key.clone());
                } else if key != "preset" {
                    keys(key, value, &mut own);
                }
            }
            let mut from_preset = BTreeSet::new();
            if let Some(base) = preset.as_deref().and_then(|p| presets.get(p)) {
                for (key, value) in base.iter().filter(|(k, _)| *k != "parameters") {
                    keys(key, value, &mut from_preset);
                }
            }
            let origins = Origins {
                file: None,
                preset,
                own,
                from_preset,
                own_parameters,
                parameters: declared,
            };
            (name, origins)
        })
        .collect()
}

/// `key` and, for a table, the dotted keys under it.
fn keys(key: &str, value: &toml::Value, out: &mut BTreeSet<String>) {
    out.insert(key.to_string());
    if let toml::Value::Table(table) = value {
        for (inner, value) in table {
            keys(&format!("{key}.{inner}"), value, out);
        }
    }
}

impl FileSource {
    fn check(&self, name: &str, problems: &mut Vec<String>) {
        if jiff::tz::TimeZone::get(&self.tz).is_err() {
            problems.push(format!("source {name}: unknown time zone '{}'", self.tz));
        }
        if self.max_messages == 0 {
            problems.push(format!("source {name}: max_messages must be at least 1"));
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
        let Source::File(saved) = &sources["saved"] else {
            panic!("a file source");
        };
        assert_eq!(saved.tz, "UTC");
        let Source::File(app) = &sources["app"] else {
            panic!("a file source");
        };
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

    #[test]
    fn limits_parse_with_defaults() {
        let file = "[source.a]\ntype = \"file\"\npath = \"a.jsonl\"\nformat = \"jsonl\"\n";
        let sources = sources_from_toml(file).unwrap();
        assert_eq!(sources["a"].max_messages(), MAX_MESSAGES);
        assert_eq!(sources["a"].max_window(), None);
        assert_eq!(sources["a"].retention(), None);
        let limited =
            format!("{file}max_messages = 500\nmax_window = \"7d\"\nretention = \"30d\"\n");
        let sources = sources_from_toml(&limited).unwrap();
        assert_eq!(sources["a"].max_messages(), 500);
        assert_eq!(
            sources["a"].max_window(),
            Some(Span(Duration::from_secs(7 * 86_400)))
        );
        assert_eq!(
            sources["a"].retention(),
            Some(Span(Duration::from_secs(30 * 86_400)))
        );
        assert_eq!(
            problems(&format!("{file}max_messages = 0\n")),
            ["source a: max_messages must be at least 1"]
        );
    }

    #[test]
    fn origins_tell_the_source_the_preset_and_the_default_apart() {
        let presets = Presets::new(&[(
            "base",
            "type = \"http\"\ntimeout = \"30s\"\nmap = \".x\"\n\
             [parameters]\nfield = { default = \"source\" }\nselector = { default = \"x\" }\n\
             [request]\nmethod = \"POST\"\npath = \"/search\"\nheaders = { \"X-A\" = \"1\" }\n\
             [request.body]\nqueries = [1]\nlimit = 5\n",
        )])
        .unwrap();
        let text = "[source.qa]\npreset = \"base\"\nfield = \"app\"\nmax_messages = 500\n\
                    [source.qa.request.body]\nqueries = [2]\n";
        let origins = &origins(text, &presets)["qa"];
        assert_eq!(origins.of("max_messages"), Origin::Source(None));
        assert_eq!(origins.of("timeout"), Origin::Preset("base".into()));
        assert_eq!(origins.of("tls_verify"), Origin::Default);
        assert_eq!(origins.of("request.method"), Origin::Preset("base".into()));
        assert_eq!(
            origins.keys_under("request.body"),
            [
                ("limit".to_string(), Origin::Preset("base".into())),
                ("queries".to_string(), Origin::Source(None)),
            ]
        );
        assert_eq!(
            origins.parameters(),
            [
                ("field".to_string(), Origin::Source(None)),
                ("selector".to_string(), Origin::Preset("base".into())),
            ]
        );
    }

    #[test]
    fn spans_take_minutes_hours_and_days() {
        let span = |text: &str| Span::try_from(text.to_string()).map(|s| s.0.as_secs());
        assert_eq!(span("30m"), Ok(1800));
        assert_eq!(span("24h"), Ok(86_400));
        assert_eq!(span("7d"), Ok(604_800));
        for bad in ["7", "d", "1w", "0h", "1.5h"] {
            assert!(span(bad).is_err(), "{bad}");
        }
    }
}
