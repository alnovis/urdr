//! Label and column templates: text with `{name}` placeholders.

use crate::text::ConfigText;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Piece<'a> {
    Text(&'a str),
    Name(&'a str),
}

/// A template in parts for a report: its text stays config text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    Text(ConfigText),
    Name(String),
}

/// The parts of a template written in the config.
pub fn parts(template: &ConfigText) -> Vec<Part> {
    pieces(template)
        .into_iter()
        .map(|piece| match piece {
            Piece::Text(text) => Part::Text(ConfigText::new(text)),
            Piece::Name(name) => Part::Name(name.to_string()),
        })
        .collect()
}

/// The template as text and placeholders in order; an unclosed brace and
/// everything after it is text.
pub fn pieces(template: &str) -> Vec<Piece<'_>> {
    let mut found = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            break;
        };
        if start > 0 {
            found.push(Piece::Text(&rest[..start]));
        }
        found.push(Piece::Name(&after[..end]));
        rest = &after[end + 1..];
    }
    if !rest.is_empty() {
        found.push(Piece::Text(rest));
    }
    found
}

/// The names inside `{...}`, in order.
pub fn placeholders(template: &str) -> Vec<&str> {
    pieces(template)
        .into_iter()
        .filter_map(|piece| match piece {
            Piece::Name(name) => Some(name),
            Piece::Text(_) => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_names_in_order() {
        assert_eq!(placeholders("{key}_{till}_{seq}"), ["key", "till", "seq"]);
        assert_eq!(
            placeholders("warning {tag}:{code} {detail"),
            ["tag", "code"]
        );
        assert!(placeholders("no placeholders").is_empty());
    }

    #[test]
    fn splits_text_and_names() {
        assert_eq!(
            pieces("warning {tag}:{code} {detail"),
            [
                Piece::Text("warning "),
                Piece::Name("tag"),
                Piece::Text(":"),
                Piece::Name("code"),
                Piece::Text(" {detail"),
            ]
        );
    }
}
