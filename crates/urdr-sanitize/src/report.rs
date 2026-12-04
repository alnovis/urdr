//! Sanitizing the engine's report by origin (profiles.md, "Group values in
//! output"): a group value by its declared type, the requested key as
//! `<key>`, a service by name when the profile names it; strings of the
//! profile pass as written.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;
use urdr_config::config::TextMode;
use urdr_config::profile::{GroupType, SimpleType};
use urdr_config::text::ConfigText;
use urdr_model::norm::NormText;
use urdr_model::raw::{Gap, Origin, Raw};
use urdr_model::report::{Link, Report};

use crate::detect::Piece;
use crate::safe::SafeText;
use crate::sanitize::Sanitizer;
use crate::token::Token;

/// The visible length a `text` value is cut to.
pub const TEXT_LIMIT: usize = 80;

/// A value of the report after sanitizing.
#[derive(Debug, Clone, PartialEq)]
pub enum SafeValue {
    /// Detector pieces; `quoted` for a value of type `text`, `cut` when it
    /// was cut to `TEXT_LIMIT`.
    Text {
        pieces: Vec<Piece>,
        quoted: bool,
        cut: bool,
    },
    Token(Token),
    Key,
    /// Did not parse as its declared type; written `<invalid>`.
    Invalid,
    /// A `text` value in `rules-only` mode; written `<omitted>`, so the
    /// reader sees that a value was there.
    Omitted,
    /// A group without a type: must not reach output, so nothing is written.
    Untyped,
}

impl SafeValue {
    /// The digits of a plain integer value, with its sign, when it is one.
    fn integer(&self) -> Option<(bool, &str)> {
        let SafeValue::Text { pieces, .. } = self else {
            return None;
        };
        let [Piece::Text(text)] = pieces.as_slice() else {
            return None;
        };
        let text = text.as_str();
        INT.is_match(text).then(|| match text.strip_prefix('-') {
            Some(digits) => (true, digits),
            None => (false, text.trim_start_matches('+')),
        })
    }

    /// An integer in minor units as an amount with `places` digits after the
    /// point (`format.money`): `5` with 2 places is `0.05`, `-1250` is
    /// `-12.50`. Text that is no integer is invalid; a token stays a token.
    pub fn money(self, places: u8) -> SafeValue {
        let Some((negative, digits)) = self.integer() else {
            let tokened = matches!(&self, SafeValue::Text { pieces, .. }
                if pieces.iter().any(|p| !matches!(p, Piece::Text(_))));
            return match self {
                SafeValue::Text { .. } if !tokened => SafeValue::Invalid,
                other => other,
            };
        };
        let places = usize::from(places);
        let padded = format!("{digits:0>width$}", width = places + 1);
        let (whole, minor) = padded.split_at(padded.len() - places);
        let sign = if negative { "-" } else { "" };
        let amount = if places == 0 {
            format!("{sign}{whole}")
        } else {
            format!("{sign}{whole}.{minor}")
        };
        SafeValue::Text {
            pieces: vec![Piece::Text(SafeText::new(amount))],
            quoted: false,
            cut: false,
        }
    }

    /// An integer value replaced by its label (`format.enum`); any other
    /// value stays as it is.
    pub fn map_enum(self, labels: &BTreeMap<String, ConfigText>) -> SafeValue {
        let label = self.integer().and_then(|(negative, digits)| {
            let key = if negative {
                format!("-{digits}")
            } else {
                digits.to_string()
            };
            labels.get(&key)
        });
        match label {
            Some(label) => SafeValue::Text {
                pieces: vec![Piece::Text(SafeText::from(label.clone()))],
                quoted: false,
                cut: false,
            },
            None => self,
        }
    }
}

/// What sanitizing the report changed, for the header.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReportCounts {
    pub invalid: usize,
    pub cut: usize,
    pub merged: usize,
    /// Links whose value is not a key of the target, or whose target is
    /// not configured.
    pub links_dropped: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SafeReport {
    pub report: Report<SafeValue, SafeText>,
    pub counts: ReportCounts,
}

static INT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[+-]?[0-9]+$").unwrap());
static DECIMAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^-?[0-9]+(?:\.[0-9]+)?$").unwrap());

impl Sanitizer<'_> {
    pub fn report(&self, mut report: Report<Raw, ConfigText, Gap>) -> SafeReport {
        let mut counts = ReportCounts::default();
        let links = std::mem::take(&mut report.links);
        // A range keeps its numbers; where its bounds were read is left
        // behind here.
        let mut report = report.map(
            |raw| self.value(raw, &mut counts),
            SafeText::from,
            |gap| Some((gap.first, gap.last)),
        );
        for link in links {
            match self.link_value(link.profile.as_str(), &link.value.text) {
                Some(value) => report.links.push(Link {
                    profile: SafeText::from(link.profile),
                    value,
                    rows: link.rows,
                }),
                None => counts.links_dropped += 1,
            }
        }
        SafeReport { report, counts }
    }

    /// A link's value as a key of its target profile: as written when the
    /// target's key format takes all of it, a token when the target has a
    /// `key_category`; none when it is not a key there or the target is not
    /// configured.
    fn link_value(&self, profile: &str, text: &NormText) -> Option<SafeValue> {
        let target = self.links.get(profile)?;
        let key = SafeText::checked_key(text, &target.key)?;
        Some(match &target.category {
            Some(category) => {
                let canonical = self.detectors.canonical_for(category, text);
                SafeValue::Token(self.tokens.token(category, &canonical))
            }
            None => SafeValue::Text {
                pieces: vec![Piece::Text(key)],
                quoted: false,
                cut: false,
            },
        })
    }

    fn value(&self, raw: Raw, counts: &mut ReportCounts) -> SafeValue {
        let Raw { text, origin } = raw;
        match origin {
            Origin::Key => SafeValue::Key,
            Origin::Service if self.named.contains(text.as_str()) => SafeValue::Text {
                pieces: vec![Piece::Text(SafeText::new(text.to_string()))],
                quoted: false,
                cut: false,
            },
            Origin::Service => self.scanned(&text, counts),
            // Where a value was read does not change its output yet.
            Origin::Group(group) | Origin::Field { group, .. } => match self.types.get(&group) {
                None => SafeValue::Untyped,
                Some(GroupType::Simple(SimpleType::Int)) => self.checked(&INT, &text, counts),
                Some(GroupType::Simple(SimpleType::Decimal)) => {
                    self.checked(&DECIMAL, &text, counts)
                }
                Some(GroupType::Simple(SimpleType::Text)) => match self.text {
                    TextMode::RulesOnly => SafeValue::Omitted,
                    TextMode::Full => self.capped(&text, counts),
                },
                Some(GroupType::Category(category)) => {
                    let canonical = self.detectors.canonical_for(&category.category, &text);
                    let is_key = self.key.as_ref().is_some_and(|key| {
                        self.detectors.canonical_for(&category.category, key) == canonical
                    });
                    if is_key {
                        SafeValue::Key
                    } else {
                        SafeValue::Token(self.tokens.token(&category.category, &canonical))
                    }
                }
            },
        }
    }

    fn pieces(&self, text: &NormText, counts: &mut ReportCounts) -> Vec<Piece> {
        let scan = self.detectors.scan(text, self.key.as_ref(), self.tokens);
        counts.merged += scan.merged;
        scan.pieces
    }

    fn scanned(&self, text: &NormText, counts: &mut ReportCounts) -> SafeValue {
        SafeValue::Text {
            pieces: self.pieces(text, counts),
            quoted: false,
            cut: false,
        }
    }

    /// A value of a numeric type: its syntax, then the detectors, since a
    /// card number is an integer too.
    fn checked(&self, syntax: &Regex, text: &NormText, counts: &mut ReportCounts) -> SafeValue {
        if syntax.is_match(text) {
            self.scanned(text, counts)
        } else {
            counts.invalid += 1;
            SafeValue::Invalid
        }
    }

    /// A `text` value: detectors first, then cut to `TEXT_LIMIT` visible
    /// characters, a token counted at its widest and never cut.
    fn capped(&self, text: &NormText, counts: &mut ReportCounts) -> SafeValue {
        let pieces = self.pieces(text, counts);
        let mut kept = Vec::new();
        let mut width = 0;
        let mut cut = false;
        for piece in pieces {
            let piece_width = match &piece {
                Piece::Text(text) => text.as_str().chars().count(),
                // "<" category ":" 16 hex ">".
                Piece::Token(token) => token.category().len() + 19,
                Piece::Key => "<key>".len(),
            };
            if width + piece_width <= TEXT_LIMIT {
                width += piece_width;
                kept.push(piece);
                continue;
            }
            cut = true;
            if let Piece::Text(text) = &piece {
                let head: String = text.as_str().chars().take(TEXT_LIMIT - width).collect();
                if !head.is_empty() {
                    kept.push(Piece::Text(SafeText::new(head)));
                }
            }
            break;
        }
        if cut {
            counts.cut += 1;
        }
        SafeValue::Text {
            pieces: kept,
            quoted: true,
            cut,
        }
    }
}

#[cfg(test)]
mod tests;
