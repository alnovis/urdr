//! Where a problem of a profile is (profiles.md, "Tools for profile
//! authors"): the label a message starts with, as before, and the path of
//! TOML keys and array indexes it names. Only `urd profile check` turns a
//! path into a line and a column, from its own parse of the file: the
//! profile the engine works on carries no positions.

use std::fmt;
use std::ops::Range;

use toml::Spanned;
use toml::de::{DeTable, DeValue};

use crate::error::line_column;

/// One step of a path: a key as the file writes it, so `fields.order` is
/// two steps and `"buyer.phone"` one, or an index into an array, from 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Key(String),
    Index(usize),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Place {
    /// What a message starts with, such as `rule 3 match`; none for a
    /// message that names its place itself or names none.
    pub label: Option<String>,
    /// The path in the profile file; empty for a problem of the whole
    /// profile or of another file.
    pub path: Vec<Step>,
}

impl Place {
    pub fn new(label: impl Into<String>, path: Vec<Step>) -> Self {
        Self {
            label: Some(label.into()),
            path,
        }
    }
}

/// `Step::Key` from a key as the file writes it.
pub fn key(name: &str) -> Step {
    Step::Key(name.to_string())
}

/// The path of keys `names` from the top of the file.
pub fn keys(names: &[&str]) -> Vec<Step> {
    names.iter().map(|name| key(name)).collect()
}

/// The path of keys `names` inside element `i` of the array at `array`.
pub fn item(array: &[&str], i: usize, names: &[&str]) -> Vec<Step> {
    let mut path = keys(array);
    path.push(Step::Index(i));
    path.extend(keys(names));
    path
}

/// A problem or a warning with its place; it prints as before places came.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub at: Place,
    pub text: String,
}

impl Problem {
    pub fn new(at: Place, text: impl Into<String>) -> Self {
        Self {
            at,
            text: text.into(),
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.at.label {
            Some(label) => write!(f, "{label}: {}", self.text),
            None => f.write_str(&self.text),
        }
    }
}

/// A profile file parsed once with the positions of its keys and values.
pub struct Positions<'t> {
    text: &'t str,
    root: Option<Spanned<DeTable<'t>>>,
}

impl<'t> Positions<'t> {
    /// A file that does not parse has no positions.
    pub fn new(text: &'t str) -> Self {
        Self {
            text,
            root: DeTable::parse(text).ok(),
        }
    }

    /// The 1-based line and column of a place: the start of the last key
    /// or array element of its path the file has, so a missing field
    /// points to the table that should hold it. None when the path is
    /// empty or not even its first step is in the file.
    pub fn position(&self, place: &Place) -> Option<(usize, usize)> {
        let start = self.span(&place.path)?.start;
        line_column(self.text, start)
    }

    fn span(&self, path: &[Step]) -> Option<Range<usize>> {
        let mut table = Some(self.root.as_ref()?.get_ref());
        let mut value: Option<&DeValue<'t>> = None;
        let mut found = None;
        for step in path {
            let next = match (step, table, value) {
                (Step::Key(name), Some(table), _) => table
                    .iter()
                    .find(|(k, _)| k.get_ref() == name)
                    .map(|(k, v)| (k.span(), v)),
                (Step::Index(i), _, Some(DeValue::Array(array))) => {
                    array.get(*i).map(|v| (v.span(), v))
                }
                _ => None,
            };
            let Some((span, next)) = next else {
                break;
            };
            found = Some(span);
            value = Some(next.get_ref());
            table = match next.get_ref() {
                DeValue::Table(inner) => Some(inner),
                _ => None,
            };
        }
        found
    }
}

#[cfg(test)]
mod tests;
