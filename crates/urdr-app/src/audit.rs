//! The audit log (threat-model.md, "Audit log"): one JSON line per call,
//! appended to a file of mode 0600; names, tokens and counts, never a
//! value. Friction, not a boundary: the agent runs as the same user and
//! can rewrite the file.
//!
//! Several processes append to one file (`urd mcp` and CLI commands). An
//! append of one write up to 4 KiB does not interleave with another on a
//! local file system, so a line is built whole and written at once, and
//! fields of variable length are cut.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

use serde_json::{Map, Value};

/// The longest line: appends up to this size do not interleave.
const MAX_LINE: usize = 4096;
/// The longest field of variable length.
const MAX_FIELD: usize = 512;

pub struct Audit {
    file: Option<File>,
    interface: &'static str,
    /// Why nothing is recorded, once a problem was met.
    problem: Mutex<Option<&'static str>>,
}

/// One field of an event; a long one is cut, and dropped when the line is
/// still too long.
pub enum Field {
    Short(Value),
    Long(String),
}

impl Field {
    pub fn text(text: impl Into<String>) -> Self {
        Field::Short(Value::String(text.into()))
    }

    pub fn number(number: usize) -> Self {
        Field::Short(number.into())
    }

    pub fn flag(flag: bool) -> Self {
        Field::Short(flag.into())
    }

    pub fn long(text: impl Into<String>) -> Self {
        Field::Long(text.into())
    }
}

impl Audit {
    /// No audit log at all: embedding and tests. Nothing is recorded and no
    /// header says so.
    pub fn none() -> Self {
        Self {
            file: None,
            interface: "",
            problem: Mutex::new(None),
        }
    }

    /// No audit log because there is nowhere to put it.
    pub fn missing(interface: &'static str, reason: &'static str) -> Self {
        tracing::warn!(reason, "audit log unavailable");
        Self {
            file: None,
            interface,
            problem: Mutex::new(Some(reason)),
        }
    }

    /// The log at `path` for `interface` (`mcp`, `cli`), made with its
    /// directory when missing. A log that cannot be opened is a warning
    /// and a header notice, never a refusal.
    pub fn open(path: &Path, interface: &'static str) -> Self {
        match open_append(path) {
            Ok(file) => Self {
                file: Some(file),
                interface,
                problem: Mutex::new(None),
            },
            Err(error) => {
                tracing::warn!(path = %path.display(), %error, "audit log cannot be opened");
                Self {
                    file: None,
                    interface,
                    problem: Mutex::new(Some("cannot be opened")),
                }
            }
        }
    }

    /// Why this run is not recorded, for the header.
    pub fn unavailable(&self) -> Option<&'static str> {
        *lock(&self.problem)
    }

    /// Appends one event. `fields` come from configured names, tokens and
    /// counts only.
    pub fn record(&self, event: &str, fields: Vec<(&str, Field)>) {
        let Some(file) = &self.file else {
            return;
        };
        if lock(&self.problem).is_some() {
            return;
        }
        let line = line(self.interface, event, fields);
        if let Err(error) = (&*file).write_all(line.as_bytes()) {
            tracing::warn!(%error, "audit log write failed; this run is not recorded");
            *lock(&self.problem) = Some("a write failed");
        }
    }
}

/// The line of an event: whole, at most `MAX_LINE` bytes.
fn line(interface: &str, event: &str, fields: Vec<(&str, Field)>) -> String {
    let mut short = Map::new();
    short.insert("time".into(), jiff::Timestamp::now().to_string().into());
    short.insert("pid".into(), std::process::id().into());
    short.insert("interface".into(), interface.into());
    short.insert("event".into(), event.into());
    let mut long = Map::new();
    for (name, field) in fields {
        match field {
            Field::Short(value) => {
                short.insert(name.into(), value);
            }
            Field::Long(text) => {
                long.insert(name.into(), cut(&text).into());
            }
        }
    }
    let mut all = short.clone();
    all.extend(long);
    let mut line = Value::Object(all).to_string();
    if line.len() >= MAX_LINE {
        short.insert("truncated".into(), true.into());
        line = Value::Object(short).to_string();
    }
    line.push('\n');
    line
}

/// At most `MAX_FIELD` bytes, cut on a character boundary.
fn cut(text: &str) -> String {
    if text.len() <= MAX_FIELD {
        return text.to_string();
    }
    let mut end = MAX_FIELD - 3;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

#[cfg(unix)]
fn open_append(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_append(path: &Path) -> std::io::Result<File> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    OpenOptions::new().append(true).create(true).open(path)
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_field_is_cut_and_a_line_too_long_drops_the_long_fields() {
        let line = line(
            "cli",
            "messages",
            vec![
                ("handle", Field::Short("h-1".into())),
                ("error", Field::Long("x".repeat(600))),
            ],
        );
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["error"].as_str().unwrap().len(), MAX_FIELD);
        assert!(value["error"].as_str().unwrap().ends_with("..."));
        let many: Vec<(&str, Field)> = ["a", "b", "c", "d", "e", "f", "g", "h", "i"]
            .into_iter()
            .map(|name| (name, Field::Long("y".repeat(600))))
            .collect();
        let line = line_of(many);
        assert!(line.len() < MAX_LINE);
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["truncated"], true);
        assert!(value.get("a").is_none());
        assert_eq!(value["event"], "timeline");
    }

    fn line_of(fields: Vec<(&str, Field)>) -> String {
        line("mcp", "timeline", fields)
    }

    #[test]
    fn a_multibyte_text_is_cut_on_a_character_boundary() {
        let text = "\u{44f}".repeat(400);
        let out = cut(&text);
        assert!(out.len() <= MAX_FIELD);
        assert!(out.ends_with("..."));
    }
}
