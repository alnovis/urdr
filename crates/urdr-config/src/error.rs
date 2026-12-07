//! A TOML error with the place it points at, so a tool can print
//! `path:line:column: message`.

use std::fmt;
use std::ops::Range;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TomlError {
    pub message: String,
    /// Bytes of the file the error points at, when the parser knows.
    pub span: Option<Range<usize>>,
}

impl TomlError {
    /// The 1-based line and column of the error in `text`.
    pub fn position(&self, text: &str) -> Option<(usize, usize)> {
        line_column(text, self.span.as_ref()?.start)
    }
}

/// The 1-based line and column of byte `offset` in `text`, counting
/// characters, not bytes, within the line.
pub fn line_column(text: &str, offset: usize) -> Option<(usize, usize)> {
    let before = text.get(..offset.min(text.len()))?;
    let line = before.matches('\n').count() + 1;
    let column = before
        .rsplit('\n')
        .next()
        .map_or(0, |last| last.chars().count())
        + 1;
    Some((line, column))
}

impl From<toml::de::Error> for TomlError {
    fn from(error: toml::de::Error) -> Self {
        Self {
            message: error.message().to_string(),
            span: error.span(),
        }
    }
}

impl fmt::Display for TomlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positions_count_lines_and_characters() {
        let text = "a = 1\n\u{E9}b = x\n";
        let error = TomlError {
            message: "m".into(),
            span: Some(10..11),
        };
        assert_eq!(error.position(text), Some((2, 4)));
        let parsed: Result<toml::Value, _> = toml::from_str("a = 1\nb = \n");
        let error = TomlError::from(parsed.unwrap_err());
        assert_eq!(error.position("a = 1\nb = \n").map(|p| p.0), Some(2));
    }
}
