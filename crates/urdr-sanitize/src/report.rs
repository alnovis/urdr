//! Sanitizing the engine's report by origin (profiles.md, "Group values in
//! output"): a group value by its declared type, within what protects the
//! field it was read from; the requested key as `<key>`, a service by name
//! when the profile names it; strings of the profile pass as written.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

use regex::Regex;
use urdr_config::config::TextMode;
use urdr_config::profile::{GroupType, SimpleType};
use urdr_config::text::ConfigText;
use urdr_model::norm::NormText;
use urdr_model::raw::{FieldRef, Gap, Origin, Raw};
use urdr_model::report::{Link, Report};

use crate::detect::Piece;
use crate::safe::{SafeText, is_key};
use crate::sanitize::Sanitizer;
use crate::sanitize::{FieldDecision, Protection};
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
    /// A value read from a field whose protection forbids showing it here:
    /// part of a protected subtree, two categories for one value, or a
    /// field no longer found; written `<hidden>`.
    Hidden,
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
    /// Links whose value is not a key of the target, whose target is not
    /// configured, or whose field's protection the target cannot keep.
    pub links_dropped: usize,
    /// Values written `<hidden>` for their field's protection, in the whole
    /// report.
    pub hidden: usize,
}

/// What the fields a value was read from let the report show.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    Open,
    /// A token of this category, whatever the group's type.
    Token(String),
    Hidden,
}

/// The decision on each field read, asked of the app once per read.
struct Decisions<R> {
    resolve: R,
    known: HashMap<FieldRef, Option<FieldDecision>>,
}

impl<R: FnMut(&FieldRef) -> Option<FieldDecision>> Decisions<R> {
    fn decision(&mut self, read: &FieldRef) -> Option<&FieldDecision> {
        if !self.known.contains_key(read) {
            let found = (self.resolve)(read);
            self.known.insert(read.clone(), found);
        }
        self.known[read].as_ref()
    }

    /// One category of token for the reads, or none: a field not found or
    /// hidden hides the value, and two categories leave none to choose.
    fn verdict(&mut self, reads: &[FieldRef]) -> Verdict {
        let mut wanted: Option<String> = None;
        for read in reads {
            let protection = self.decision(read).map(|d| d.protection.clone());
            let category = match protection {
                None | Some(Protection::Hidden) => return Verdict::Hidden,
                Some(Protection::Open) => continue,
                Some(Protection::Category(category)) => category,
                Some(Protection::Secret) => "secret".to_string(),
                Some(Protection::Person) => "person".to_string(),
            };
            match &wanted {
                Some(known) if *known != category => return Verdict::Hidden,
                Some(_) => {}
                None => wanted = Some(category),
            }
        }
        wanted.map_or(Verdict::Open, Verdict::Token)
    }

    /// What a token of a value is made of: the card's text of the field,
    /// exactly as the card passes it on, when the value is that field
    /// whole, read by the value shown itself (`own`); else the value as it
    /// is, a part a `match` or `each` cut, or a value of the text standing
    /// for rows that read fields.
    fn shown(&mut self, own: Option<&FieldRef>, text: &NormText) -> String {
        let whole = own.and_then(|own| self.decision(own)?.whole.as_ref());
        match whole {
            Some(whole) if whole.read.as_str() == text.as_str() => whole.card.clone(),
            _ => text.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SafeReport {
    pub report: Report<SafeValue, SafeText>,
    pub counts: ReportCounts,
}

static INT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[+-]?[0-9]+$").unwrap());
static DECIMAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^-?[0-9]+(?:\.[0-9]+)?$").unwrap());

impl Sanitizer<'_> {
    /// The report as output shows it. `resolve` tells what protects a field
    /// a value was read from (`Sanitizer::field_decision`), and none when
    /// the record or the field is not found: then the value is not shown.
    /// It is asked once per field read.
    pub fn report(
        &self,
        mut report: Report<Raw, ConfigText, Gap>,
        resolve: impl FnMut(&FieldRef) -> Option<FieldDecision>,
    ) -> SafeReport {
        let mut counts = ReportCounts::default();
        let decisions = RefCell::new(Decisions {
            resolve,
            known: HashMap::new(),
        });
        let links = std::mem::take(&mut report.links);
        // A range keeps its numbers only when no bound around it was read
        // from a protected field; where its bounds were read stays here.
        let mut report = report.map(
            |raw| self.value(raw, &mut counts, &decisions),
            SafeText::from,
            |gap| {
                let open = decisions.borrow_mut().verdict(&gap.reads) == Verdict::Open;
                open.then_some((gap.first, gap.last))
            },
        );
        for link in links {
            let verdict = match &link.value.origin {
                Origin::Field { reads, .. } => decisions.borrow_mut().verdict(reads),
                _ => Verdict::Open,
            };
            // The target keeps a protected value only as a token of the
            // same category, made of what the card's token is; that value
            // is the one its key format checks too.
            let target = self.links.get(link.profile.as_str());
            let shown = match verdict {
                Verdict::Open => Some(link.value.text.to_string()),
                Verdict::Token(category)
                    if target.and_then(|t| t.category.as_deref()) == Some(category.as_str()) =>
                {
                    let own = match &link.value.origin {
                        Origin::Field { own, .. } => own.as_ref(),
                        _ => None,
                    };
                    Some(decisions.borrow_mut().shown(own, &link.value.text))
                }
                Verdict::Token(_) | Verdict::Hidden => None,
            };
            let value = shown
                .and_then(|shown| self.link_value(link.profile.as_str(), &link.value.text, &shown));
            match value {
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
    /// target's key format takes all of it; when the target has a
    /// `key_category`, a token made of `shown`, kept only if the format
    /// takes the key that token resolves to, as following the link checks
    /// it; none when it is not a key there or the target is not configured.
    fn link_value(&self, profile: &str, text: &NormText, shown: &str) -> Option<SafeValue> {
        let target = self.links.get(profile)?;
        Some(match &target.category {
            Some(category) => {
                let canonical = self.detectors.canonical_for(category, shown);
                if !is_key(NormText::new(&canonical).as_str(), &target.key) {
                    return None;
                }
                SafeValue::Token(self.tokens.token(category, &canonical))
            }
            None => SafeValue::Text {
                pieces: vec![Piece::Text(SafeText::checked_key(text, &target.key)?)],
                quoted: false,
                cut: false,
            },
        })
    }

    fn value<R: FnMut(&FieldRef) -> Option<FieldDecision>>(
        &self,
        raw: Raw,
        counts: &mut ReportCounts,
        decisions: &RefCell<Decisions<R>>,
    ) -> SafeValue {
        let Raw { text, origin } = raw;
        match origin {
            Origin::Key => SafeValue::Key,
            Origin::Service if self.named.contains(text.as_str()) => SafeValue::Text {
                pieces: vec![Piece::Text(SafeText::new(text.to_string()))],
                quoted: false,
                cut: false,
            },
            Origin::Service => self.scanned(&text, counts),
            Origin::Group(group) => self.typed(&group, &text, counts),
            // What protects the field narrows what the type would show, and
            // never shows what the type would not.
            Origin::Field { group, reads, own } => {
                match self.types.get(&group) {
                    None => return SafeValue::Untyped,
                    Some(GroupType::Simple(SimpleType::Text))
                        if self.text == TextMode::RulesOnly =>
                    {
                        return SafeValue::Omitted;
                    }
                    Some(_) => {}
                }
                let verdict = decisions.borrow_mut().verdict(&reads);
                match verdict {
                    Verdict::Hidden => {
                        counts.hidden += 1;
                        SafeValue::Hidden
                    }
                    Verdict::Token(category) => {
                        let shown = decisions.borrow_mut().shown(own.as_ref(), &text);
                        self.token(&category, &shown)
                    }
                    Verdict::Open => self.typed(&group, &text, counts),
                }
            }
        }
    }

    /// A group's value as its type shows it.
    fn typed(&self, group: &str, text: &NormText, counts: &mut ReportCounts) -> SafeValue {
        match self.types.get(group) {
            None => SafeValue::Untyped,
            Some(GroupType::Simple(SimpleType::Int)) => self.checked(&INT, text, counts),
            Some(GroupType::Simple(SimpleType::Decimal)) => self.checked(&DECIMAL, text, counts),
            Some(GroupType::Simple(SimpleType::Text)) => match self.text {
                TextMode::RulesOnly => SafeValue::Omitted,
                TextMode::Full => self.capped(text, counts),
            },
            Some(GroupType::Category(category)) => self.token(&category.category, text),
        }
    }

    /// A token of `category`, or `<key>` when the value is the key asked for.
    fn token(&self, category: &str, text: &str) -> SafeValue {
        let canonical = self.detectors.canonical_for(category, text);
        let is_key = self
            .key
            .as_ref()
            .is_some_and(|key| self.detectors.canonical_for(category, key) == canonical);
        if is_key {
            SafeValue::Key
        } else {
            SafeValue::Token(self.tokens.token(category, &canonical))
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
