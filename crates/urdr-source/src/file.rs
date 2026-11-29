use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};

use jiff::tz::TimeZone;
use regex::Regex;
use serde_json::Value;
use serde_json::error::Category;

use urdr_config::pattern;
use urdr_config::source::{FileFormat, FileSource as FileConfig};
use urdr_model::message::Message;
use urdr_model::norm::NormText;

use crate::level::level;
use crate::time::parse_time;
use crate::{FetchError, Fetched, Request, Source, Term};

/// Error texts carry positions and kinds only, never content from the file:
/// serde_json messages quote values and field names, which may be sensitive.
#[derive(Debug, thiserror::Error)]
pub enum FileError {
    #[error("{origin}: cannot read: {kind}")]
    Io { origin: String, kind: io::ErrorKind },
    #[error("{origin}:{line}:{column}: {reason}")]
    Line {
        origin: String,
        line: usize,
        column: usize,
        reason: &'static str,
    },
    /// The config was not validated; its own text, not log data.
    #[error("{origin}: {reason}")]
    Config { origin: String, reason: String },
}

/// A log file read whole on every fetch.
#[derive(Clone)]
pub struct FileSource {
    path: PathBuf,
    format: Format,
}

#[derive(Clone)]
enum Format {
    Jsonl,
    Lines { pattern: Regex, tz: TimeZone },
}

impl FileSource {
    pub fn new(config: &FileConfig) -> Result<Self, FileError> {
        let origin = config.path.display().to_string();
        let format = match (config.format, &config.pattern) {
            (FileFormat::Jsonl, _) => Format::Jsonl,
            (FileFormat::Lines, Some(text)) => Format::Lines {
                pattern: pattern::compile(text).map_err(|e| FileError::Config {
                    origin: origin.clone(),
                    reason: format!("pattern: {e}"),
                })?,
                tz: TimeZone::get(&config.tz).map_err(|e| FileError::Config {
                    origin: origin.clone(),
                    reason: format!("time zone: {e}"),
                })?,
            },
            (FileFormat::Lines, None) => {
                return Err(FileError::Config {
                    origin,
                    reason: "format = \"lines\" needs a pattern".into(),
                });
            }
        };
        Ok(Self {
            path: config.path.clone(),
            format,
        })
    }

    fn read(&self) -> Result<Vec<Message>, FileError> {
        let origin = self.path.display().to_string();
        let file = File::open(&self.path).map_err(|e| FileError::Io {
            origin: origin.clone(),
            kind: e.kind(),
        })?;
        let reader = BufReader::new(file);
        match &self.format {
            Format::Jsonl => parse_jsonl(reader, &origin),
            Format::Lines { pattern, tz } => parse_lines(reader, &origin, pattern, tz),
        }
    }
}

impl Source for FileSource {
    /// Reading and parsing are blocking work, done off the runtime's threads.
    async fn fetch(&self, request: &Request) -> Result<Fetched, FetchError> {
        let (source, request) = (self.clone(), request.clone());
        let messages = tokio::task::spawn_blocking(move || select(source.read()?, &request))
            .await
            .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))?;
        Ok(Fetched {
            messages,
            notices: Vec::new(),
        })
    }
}

/// The messages of `request`, or a refusal with their count above
/// `max_messages`: never a silent cut.
fn select(messages: Vec<Message>, request: &Request) -> Result<Vec<Message>, FetchError> {
    let found: Vec<Message> = messages
        .into_iter()
        .filter(|m| m.time >= request.from && m.time < request.to)
        .filter(|m| matches(m, &request.terms))
        .collect();
    if found.len() > request.max_messages {
        return Err(FetchError::TooMany {
            count: found.len(),
            max: request.max_messages,
        });
    }
    Ok(found)
}

/// Whether a message mentions one of `terms`, or any message when there are
/// none: the coarse match a backend makes, which the file source repeats.
pub fn matches(message: &Message, terms: &[Term]) -> bool {
    terms.is_empty() || terms.iter().any(|t| mentions(message, t))
}

/// A coarse match, as a backend would do it: a prefix is looked for
/// anywhere. A field term is exact, the reference for every source: the
/// field's value written as text, as the source gives it, equals the term
/// (the JSON number 1042 equals "1042", "01042" does not).
fn mentions(message: &Message, term: &Term) -> bool {
    match term {
        Term::Contains(needle) | Term::Prefix(needle) => {
            message.text.contains(needle.as_str())
                || message.fields.values().any(|v| value_mentions(v, needle))
        }
        Term::Field { path, value } => {
            let parts: Vec<&str> = path.split('.').collect();
            let top = |key: &str| message.fields.get(key);
            field(&top, &parts).and_then(as_text).as_deref() == Some(value.as_str())
        }
    }
}

/// The value at dotted `parts`, by the longest existing key at every level;
/// `get` looks a key up in the current object.
fn field<'v>(get: &dyn Fn(&str) -> Option<&'v Value>, parts: &[&str]) -> Option<&'v Value> {
    (1..=parts.len()).rev().find_map(|taken| {
        let value = get(&parts[..taken].join("."))?;
        if taken == parts.len() {
            return Some(value);
        }
        match value {
            Value::Object(inner) => field(&|key: &str| inner.get(key), &parts[taken..]),
            _ => None,
        }
    })
}

/// A scalar as it is written: strings as they are, numbers and booleans in
/// their JSON form.
fn as_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Array(_) | Value::Object(_) | Value::Null => None,
    }
}

fn value_mentions(value: &Value, needle: &str) -> bool {
    match value {
        Value::String(s) => s.contains(needle),
        Value::Number(n) => n.to_string().contains(needle),
        Value::Array(items) => items.iter().any(|v| value_mentions(v, needle)),
        Value::Object(object) => object.values().any(|v| value_mentions(v, needle)),
        Value::Bool(_) | Value::Null => false,
    }
}

/// Lines parsed with `pattern` (named groups `time`, `service`, `text`,
/// optionally `level`). A line the pattern does not match continues the
/// message before it, as a stack trace does; blank lines are skipped.
pub fn parse_lines(
    reader: impl BufRead,
    origin: &str,
    pattern: &Regex,
    tz: &TimeZone,
) -> Result<Vec<Message>, FileError> {
    let mut messages: Vec<Message> = Vec::new();
    for (index, line) in reader.lines().enumerate() {
        let line = line.map_err(|e| FileError::Io {
            origin: origin.to_owned(),
            kind: e.kind(),
        })?;
        if line.trim().is_empty() {
            continue;
        }
        let error = |column: usize, reason: &'static str| FileError::Line {
            origin: origin.to_owned(),
            line: index + 1,
            column,
            reason,
        };
        let Some(caps) = pattern.captures(&line) else {
            let Some(last) = messages.last_mut() else {
                return Err(error(
                    1,
                    "does not match the pattern and continues no message",
                ));
            };
            last.text = NormText::new(&format!("{}\n{line}", last.text));
            continue;
        };
        let group = |name: &str| caps.name(name).map(|m| m.as_str()).unwrap_or("");
        let time_column = caps.name("time").map_or(1, |m| m.start() + 1);
        let time = parse_time(group("time"), tz)
            .ok_or_else(|| error(time_column, "time not recognized"))?;
        messages.push(Message {
            time,
            service: NormText::new(group("service")),
            level: caps
                .name("level")
                .map(|m| level(m.as_str()))
                .unwrap_or_default(),
            text: NormText::new(group("text")),
            fields: BTreeMap::new(),
        });
    }
    Ok(messages)
}

/// Reads JSONL in the normalized form, one message per line; blank lines are skipped.
pub fn read_jsonl(path: &Path) -> Result<Vec<Message>, FileError> {
    let origin = path.display().to_string();
    let file = File::open(path).map_err(|e| FileError::Io {
        origin: origin.clone(),
        kind: e.kind(),
    })?;
    parse_jsonl(BufReader::new(file), &origin)
}

pub fn parse_jsonl(reader: impl BufRead, origin: &str) -> Result<Vec<Message>, FileError> {
    let mut messages = Vec::new();
    for (index, line) in reader.lines().enumerate() {
        let line = line.map_err(|e| FileError::Io {
            origin: origin.to_owned(),
            kind: e.kind(),
        })?;
        if line.trim().is_empty() {
            continue;
        }
        let message = serde_json::from_str(&line).map_err(|e| FileError::Line {
            origin: origin.to_owned(),
            line: index + 1,
            column: e.column(),
            reason: match e.classify() {
                Category::Syntax | Category::Eof | Category::Io => "not valid JSON",
                Category::Data => "not a normalized message",
            },
        })?;
        messages.push(message);
    }
    Ok(messages)
}

#[cfg(test)]
mod tests {
    use super::*;
    use urdr_model::message::Level;

    fn parse(input: &str) -> Result<Vec<Message>, FileError> {
        parse_jsonl(input.as_bytes(), "test.jsonl")
    }

    #[test]
    fn reads_messages_and_skips_blank_lines() {
        let input = concat!(
            r#"{"time":"2026-11-28T10:00:00Z","service":"checkout","level":"info","text":"Order placed","fields":{"trace_id":"ab12"}}"#,
            "\n\n",
            r#"{"time":"2026-11-28T13:00:01+03:00","service":"email","text":"sent"}"#,
            "\n",
        );
        let messages = parse(input).unwrap();
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].fields["trace_id"], "ab12");
        assert_eq!(messages[1].level, Level::Unknown);
        assert_eq!(messages[1].time.to_string(), "2026-11-28T10:00:01Z");
    }

    #[test]
    fn rejects_time_without_offset() {
        let input = r#"{"time":"2026-11-28T10:00:00","service":"a","text":"x"}"#;
        assert!(matches!(parse(input), Err(FileError::Line { line: 1, .. })));
    }

    #[test]
    fn error_text_carries_no_content() {
        let cases = [
            r#"{"time":"2026-11-28T10:00:00Z","service":"a","text":"x","level":"PLANTED-1"}"#,
            r#"{"time":"2026-11-28T10:00:00Z","service":"a","text":"x","PLANTED-2":1}"#,
            r#"{"time":"PLANTED-3","service":"a","text":"x"}"#,
            r#"{"time":"2026-11-28T10:00:00Z","service":"a","text":"PLANTED-4"#,
        ];
        for case in cases {
            let text = parse(case).unwrap_err().to_string();
            assert!(!text.contains("PLANTED"), "{text}");
        }
    }

    const LINE: &str = r"^(?P<time>\S+ \S+) (?P<service>\S+) (?P<level>\w+) (?P<text>.*)$";

    fn lines(input: &str) -> Result<Vec<Message>, FileError> {
        let tz = TimeZone::get("Asia/Tokyo").unwrap();
        parse_lines(input.as_bytes(), "app.log", &Regex::new(LINE).unwrap(), &tz)
    }

    #[test]
    fn line_logs_parse_with_the_source_zone_and_continuations() {
        let input = "2026-11-28 13:00:00 checkout INFO Order placed\n\
                     \n\
                     2026-11-28 13:00:01 payment ERR charge failed\n\
                     \tat Charge.run(Charge.java:42)\n\
                     2026-11-28 13:00:02 email loud sent\n";
        let messages = lines(input).unwrap();
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[0].time.to_string(), "2026-11-28T04:00:00Z");
        assert_eq!(messages[0].level, Level::Info);
        assert_eq!(messages[1].level, Level::Error);
        assert_eq!(
            messages[1].text,
            "charge failed\n\tat Charge.run(Charge.java:42)"
        );
        assert_eq!(messages[2].level, Level::Unknown);
    }

    #[test]
    fn line_errors_carry_no_content() {
        for input in [
            "PLANTED-1 without a timestamp\n",
            "PLANTED-2 PLANTED-3 checkout INFO text\n",
        ] {
            let text = lines(input).unwrap_err().to_string();
            assert!(!text.contains("PLANTED"), "{text}");
            assert!(text.starts_with("app.log:1:"), "{text}");
        }
    }

    fn at(time: &str) -> jiff::Timestamp {
        time.parse().unwrap()
    }

    fn sample() -> Vec<Message> {
        parse(concat!(
            r#"{"time":"2026-11-28T09:59:59Z","service":"a","text":"order 1042_7_418 early"}"#,
            "\n",
            r#"{"time":"2026-11-28T10:00:00Z","service":"a","text":"order 1042_7_418 parsed"}"#,
            "\n",
            r#"{"time":"2026-11-28T10:10:00Z","service":"b","text":"deduplicated","fields":{"ref":{"ids":[1042]}}}"#,
            "\n",
            r#"{"time":"2026-11-28T10:20:00Z","service":"c","text":"unrelated"}"#,
            "\n",
            r#"{"time":"2026-11-28T10:30:00Z","service":"a","text":"order 1042_7_419 at the end"}"#,
        ))
        .unwrap()
    }

    fn block_on<T>(future: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }

    fn request(terms: Vec<Term>, max_messages: usize) -> Request {
        Request {
            terms,
            key: "1042".into(),
            from: at("2026-11-28T10:00:00Z"),
            to: at("2026-11-28T10:30:00Z"),
            max_messages,
            budget: crate::Budget::unlimited(),
        }
    }

    fn texts(found: Vec<Message>) -> Vec<String> {
        found.into_iter().map(|m| m.text.to_string()).collect()
    }

    #[test]
    fn window_is_half_open_and_terms_look_into_fields() {
        let found = select(sample(), &request(vec![Term::Prefix("1042".into())], 10)).unwrap();
        assert_eq!(texts(found), ["order 1042_7_418 parsed", "deduplicated"]);
        let found = select(sample(), &request(vec![], 10)).unwrap();
        assert_eq!(found.len(), 3);
    }

    #[test]
    fn a_field_term_compares_the_text_of_the_value_exactly() {
        let messages = parse(concat!(
            r#"{"time":"2026-11-28T10:01:00Z","service":"a","text":"number","fields":{"store":{"id":1042}}}"#,
            "\n",
            r#"{"time":"2026-11-28T10:02:00Z","service":"a","text":"padded","fields":{"store":{"id":"01042"}}}"#,
            "\n",
            r#"{"time":"2026-11-28T10:03:00Z","service":"a","text":"dotted key","fields":{"store.id":"1042"}}"#,
            "\n",
            r#"{"time":"2026-11-28T10:04:00Z","service":"a","text":"only in text 1042"}"#,
        ))
        .unwrap();
        let term = |value: &str| Term::Field {
            path: "store.id".into(),
            value: value.into(),
        };
        let found = select(messages.clone(), &request(vec![term("1042")], 10)).unwrap();
        assert_eq!(texts(found), ["number", "dotted key"]);
        let found = select(messages.clone(), &request(vec![term("01042")], 10)).unwrap();
        assert_eq!(texts(found), ["padded"]);
        let missing = Term::Field {
            path: "store.name".into(),
            value: "1042".into(),
        };
        assert!(
            select(messages, &request(vec![missing], 10))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn too_many_messages_are_refused_with_the_count() {
        let refused = select(sample(), &request(vec![], 2)).unwrap_err();
        assert!(matches!(refused, FetchError::TooMany { count: 3, max: 2 }));
    }

    #[test]
    fn file_source_reads_its_file() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/urdr-source-test")
            .join(std::process::id().to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("app.log");
        std::fs::write(
            &path,
            "2026-11-28 19:00:00 checkout INFO Order 1042 placed\n",
        )
        .unwrap();
        let source = FileSource::new(&FileConfig {
            path: path.clone(),
            format: FileFormat::Lines,
            pattern: Some(LINE.into()),
            tz: "Asia/Tokyo".into(),
            max_messages: 10,
            max_window: None,
        })
        .unwrap();
        let found = block_on(source.fetch(&request(vec![Term::Contains("1042".into())], 10)));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(texts(found.unwrap().messages), ["Order 1042 placed"]);
    }
}
