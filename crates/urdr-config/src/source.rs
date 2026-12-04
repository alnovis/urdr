//! Source config (docs/sources.md): files and declarative HTTP.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;

use crate::http::{HttpSource, credentials_prefix, env_prefix};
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
    sources_with_origins(text, presets)
        .map(|found| found.into_iter().map(|(n, (s, _))| (n, s)).collect())
}

/// The same, each source with where its settings come from, recorded by
/// the pass that applies its preset.
pub fn sources_with_origins(
    text: &str,
    presets: &Presets,
) -> Result<BTreeMap<String, (Source, Origins)>, SourceError> {
    let raw: RawSources = toml::from_str(text).map_err(|e| SourceError::Toml(e.to_string()))?;
    let mut problems = Vec::new();
    let mut sources = BTreeMap::new();
    for (name, table) in raw.source {
        let named = table
            .get("preset")
            .and_then(toml::Value::as_str)
            .map(ConfigText::new);
        let (table, origins) = match preset::apply(&name, table, presets) {
            Ok(applied) => applied,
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
                sources.insert(name, (source, origins));
            }
            Err(e) => problems.push(format!("source {name}: {}", e.message())),
        }
    }
    // Credentials of one environment must never reach another: two sources
    // whose names give the same environment variables are refused, and so
    // are two sets of credentials; one set named by several sources is the
    // point of a set.
    let mut prefixes: BTreeMap<String, &str> = BTreeMap::new();
    let mut sets: BTreeMap<String, &str> = BTreeMap::new();
    for (name, (source, _)) in &sources {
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
                if let Some(set) = &http.credentials {
                    let prefix = credentials_prefix(set);
                    match sets.get(&prefix) {
                        Some(other) if *other != set => problems.push(format!(
                            "credentials {other} and {set} read the same environment variables {prefix}_*; rename one"
                        )),
                        Some(_) => {}
                        None => {
                            sets.insert(prefix, set);
                        }
                    }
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
/// own table, its preset, or the default. Recorded by the merge that
/// applies the preset, so it describes the table the source runs with: a
/// path is a sequence of keys (a key may hold dots), a table's keys are
/// nodes one by one, anything else, arrays included, is one node, and a
/// node the source replaced takes what was under it along.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Origins {
    /// The file that defines the source, relative to the config directory,
    /// when the catalog was loaded from one.
    pub file: Option<String>,
    pub preset: Option<String>,
    /// The built-in preset a preset of the config directory builds on.
    pub base: Option<String>,
    /// Every node of the merged table, by its path.
    pub(crate) nodes: BTreeMap<Vec<String>, Kind>,
    /// The preset's parameters in its order, set by the source or not.
    pub(crate) parameters: Vec<(String, Kind)>,
}

/// Who set a node of the merged table: the source, or a preset by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Kind {
    Source,
    Preset(String),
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
    fn origin(&self, kind: &Kind) -> Origin {
        match kind {
            Kind::Source => Origin::Source(self.file.clone()),
            Kind::Preset(name) => Origin::Preset(name.clone()),
        }
    }

    /// The origin of the node at `path`; a node nobody set is the default.
    pub fn of(&self, path: &[&str]) -> Origin {
        let path: Vec<String> = path.iter().map(|k| k.to_string()).collect();
        self.nodes
            .get(&path)
            .map_or(Origin::Default, |kind| self.origin(kind))
    }

    /// The keys directly under the table at `path` in the merged table,
    /// each with its origin, in name order.
    pub fn keys_under(&self, path: &[&str]) -> Vec<(String, Origin)> {
        self.nodes
            .iter()
            .filter(|(node, _)| {
                node.len() == path.len() + 1 && node.iter().zip(path).all(|(a, b)| a == b)
            })
            .map(|(node, kind)| (node[path.len()].clone(), self.origin(kind)))
            .collect()
    }

    /// The preset's parameters: set by the source, or the default of the
    /// preset that last declared it.
    pub fn parameters(&self) -> Vec<(String, Origin)> {
        self.parameters
            .iter()
            .map(|(name, kind)| (name.clone(), self.origin(kind)))
            .collect()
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

    /// The origins of source `qa` of `text` over the preset `base`.
    fn origins_of(base: &str, text: &str) -> Origins {
        let presets = Presets::new(&[("base", base)]).unwrap();
        let mut found = sources_with_origins(text, &presets).unwrap();
        found.remove("qa").unwrap().1
    }

    const BASE: &str = "type = \"http\"\nquery = \"lucene\"\ntimeout = \"30s\"\nmap = \".x\"\n\
         [parameters]\nfield = { default = \"source\" }\nselector = { default = \"x\" }\n\
         [request]\nmethod = \"POST\"\npath = \"/search\"\nheaders = { \"X-A\" = \"1\" }\n\
         [request.body]\nq = \"{query}\"\nqueries = [1]\nfilter = { old = \"1\" }\n";

    #[test]
    fn origins_tell_the_source_the_preset_and_the_default_apart() {
        let preset = Origin::Preset("base".into());
        let origins = origins_of(
            BASE,
            "[source.qa]\npreset = \"base\"\nurl = \"https://x\"\nfield = \"app\"\n\
             max_messages = 500\n[source.qa.request.body]\nqueries = [2]\n",
        );
        assert_eq!(origins.of(&["max_messages"]), Origin::Source(None));
        assert_eq!(origins.of(&["timeout"]), preset);
        assert_eq!(origins.of(&["tls_verify"]), Origin::Default);
        assert_eq!(origins.of(&["request", "method"]), preset);
        assert_eq!(
            origins.keys_under(&["request", "body"]),
            [
                ("filter".to_string(), preset.clone()),
                ("q".to_string(), preset.clone()),
                ("queries".to_string(), Origin::Source(None)),
            ]
        );
        assert_eq!(
            origins.parameters(),
            [
                ("field".to_string(), Origin::Source(None)),
                ("selector".to_string(), preset),
            ]
        );
    }

    #[test]
    fn origins_describe_the_merged_table() {
        // A key with a dot is one key.
        let origins = origins_of(
            BASE,
            "[source.qa]\npreset = \"base\"\nurl = \"https://x\"\n\
             [source.qa.request.params]\n\"api.version\" = \"v1\"\n",
        );
        assert_eq!(
            origins.keys_under(&["request", "params"]),
            [("api.version".to_string(), Origin::Source(None))]
        );
        // A table replaced by a scalar takes its keys along.
        let origins = origins_of(
            BASE,
            "[source.qa]\npreset = \"base\"\nurl = \"https://x\"\n\
             [source.qa.request.body]\nfilter = \"none\"\n",
        );
        assert_eq!(
            origins.of(&["request", "body", "filter"]),
            Origin::Source(None)
        );
        assert_eq!(
            origins.of(&["request", "body", "filter", "old"]),
            Origin::Default
        );
        assert!(
            origins
                .keys_under(&["request", "body", "filter"])
                .is_empty()
        );
    }

    #[test]
    fn sources_share_a_set_and_sets_that_meet_by_name_are_refused() {
        let http = |name: &str, extra: &str| {
            format!(
                "[source.{name}]\ntype = \"http\"\nurl = \"https://x\"\nquery = \"lucene\"\nmap = \".x\"\n\
                 request = {{ path = \"/s\", params = {{ q = \"{{query}}\" }} }}\n{extra}\n"
            )
        };
        let basic = "auth = { kind = \"basic\" }\n";
        let shared = format!(
            "{}{}",
            http("qa", &format!("{basic}credentials = \"team-logs\"")),
            http("dev", &format!("{basic}credentials = \"team-logs\""))
        );
        assert!(problems(&shared).is_empty(), "{:?}", problems(&shared));
        let clash = format!(
            "{}{}",
            http("qa", &format!("{basic}credentials = \"team-logs\"")),
            http("dev", &format!("{basic}credentials = \"team_logs\""))
        );
        assert_eq!(
            problems(&clash),
            // Sources in name order: dev's set first.
            [
                "credentials team_logs and team-logs read the same environment variables URDR_CREDENTIALS_TEAM_LOGS_*; rename one"
            ]
        );
        assert_eq!(
            problems(&http(
                "qa",
                "credentials = \"Team\"\nauth = { kind = \"bearer\" }"
            )),
            [
                "source qa: credentials 'Team': a name is a lower-case letter or digit, then up to 63 lower-case letters, digits, '_' or '-'"
            ]
        );
        assert_eq!(
            problems(&http("qa", "credentials = \"team\"")),
            ["source qa: credentials needs auth, which says what of them is sent"]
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
