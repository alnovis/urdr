use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;

use serde_json::error::Category;

use urdr_model::message::Message;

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
}
