//! Built-in detectors and the config's categories (obfuscation.md,
//! "Built-in detectors"). Text comes after the Unicode step, so patterns
//! use ASCII digits; letters are Unicode classes.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use phonenumber::country;
use regex::Regex;
use urdr_config::config::{Canonical, Checksum, Config};
use urdr_config::pattern;
use urdr_model::tree::{Layer, Tree};

use crate::canonical;
use crate::checksum;
use crate::safe::SafeText;
use crate::token::{Token, Tokenizer};

/// Key names whose values are secrets, in text and in trees.
pub const SECRET_NAMES: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "api_key",
    "apikey",
    "access_token",
    "token",
];

/// A part of scanned text: sanitized text, a token, or the requested key.
#[derive(Debug, Clone, PartialEq)]
pub enum Piece {
    Text(SafeText),
    Token(Token),
    Key,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Scan {
    pub pieces: Vec<Piece>,
    /// Partly overlapping matches merged into one token, for the header.
    pub merged: usize,
}

/// The detectors of one config.
pub struct Detectors {
    custom: Vec<Custom>,
    disabled: BTreeSet<String>,
    region: Option<Region>,
}

struct Custom {
    name: String,
    /// None for a category that applies only where a path names it.
    regex: Option<Regex>,
    checksum: Option<Checksum>,
    canonical: Canonical,
}

struct Region {
    id: country::Id,
    prefix: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Jwt,
    Bearer,
    Connection,
    Secret,
    Email,
    Iban,
    Card,
    Phone,
    Ip,
    Custom(usize),
    Opaque,
}

const BUILT_IN: &[Kind] = &[
    Kind::Jwt,
    Kind::Bearer,
    Kind::Connection,
    Kind::Secret,
    Kind::Email,
    Kind::Iban,
    Kind::Card,
    Kind::Phone,
    Kind::Ip,
];

static FORGED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)<([a-z][a-z0-9_]{0,31}:[0-9a-f]{12}(?:[0-9a-f]{4})?|key|invalid)>").unwrap()
});
static JWT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*").unwrap()
});
static BEARER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bbearer\s+([A-Za-z0-9._~+/-]{16,}=*)").unwrap());
static BASIC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bbasic\s+([A-Za-z0-9+/]{4,}={0,2})").unwrap());
static CONNECTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[a-z][a-z0-9+.-]{1,15}://([^\s:/@]*:[^\s@/]+@[^\s/?#]+)").unwrap()
});
static SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(?:[a-z0-9]+[_-])*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]token|token)["']?\s*[:=]\s*["']?([^\s"',;&]+)"#,
    )
    .unwrap()
});
static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[\p{L}\p{N}._%+-]+@[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)*\.\p{L}{2,}").unwrap()
});
static IBAN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[a-z]{2}[0-9]{2}(?: ?[a-z0-9]{4}){2,7}(?: ?[a-z0-9]{1,3})?\b").unwrap()
});
static CARD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:[0-9]{13,19}|[0-9]{4}(?:[ -][0-9]{4}){2,3}(?:[ -][0-9]{1,3})?)\b").unwrap()
});
static PHONE_PLUS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\+[0-9][0-9 ().-]{6,20}[0-9]").unwrap());
static PHONE_SHAPES: LazyLock<Regex> = LazyLock::new(|| {
    let mut shapes = vec![
        r"(?:[0-9][ -]?)?\([0-9]{3}\) ?[0-9]{3}-[0-9]{2}-[0-9]{2}".to_string(),
        r"(?:[0-9][ -]?)?\([0-9]{3}\) ?[0-9]{3}-[0-9]{4}".to_string(),
    ];
    for s in [" ", "-"] {
        shapes.push(format!(
            "(?:[0-9]{s})?[0-9]{{3}}{s}[0-9]{{3}}{s}[0-9]{{2}}{s}[0-9]{{2}}"
        ));
    }
    for s in [" ", "-", r"\."] {
        shapes.push(format!("(?:[0-9]{s})?[0-9]{{3}}{s}[0-9]{{3}}{s}[0-9]{{4}}"));
    }
    Regex::new(&shapes.join("|")).unwrap()
});
static DIGIT_RUN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[0-9]{6,15}\b").unwrap());
static IPV4: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b").unwrap());
static IPV6: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)[0-9a-f:]{3,39}").unwrap());
static OPAQUE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/_-]{20,}={0,2}").unwrap());
static UUID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b").unwrap()
});

/// A value found: the bytes the token covers and the detector's rank.
#[derive(Debug, Clone, Copy)]
struct Span {
    start: usize,
    end: usize,
    rank: usize,
    merged: bool,
}

impl Detectors {
    /// The config's categories and region; the config is already checked.
    pub fn new(config: &Config) -> Result<Self, String> {
        let custom = config
            .custom
            .iter()
            .map(|c| {
                let regex = c
                    .regex
                    .as_deref()
                    .map(pattern::compile)
                    .transpose()
                    .map_err(|e| format!("category '{}': {e}", c.name))?;
                Ok(Custom {
                    name: c.name.clone(),
                    regex,
                    checksum: c.checksum.clone(),
                    canonical: c.canonical,
                })
            })
            .collect::<Result<_, String>>()?;
        let region = match &config.phone_region {
            None => None,
            Some(code) => {
                let id = code
                    .parse::<country::Id>()
                    .map_err(|_| format!("phone_region: '{code}' is not a region"))?;
                let prefix = phonenumber::metadata::DATABASE
                    .by_id(code.as_str())
                    .and_then(|m| m.national_prefix())
                    .map(str::to_string);
                Some(Region { id, prefix })
            }
        };
        Ok(Self {
            custom,
            disabled: config.disable.iter().cloned().collect(),
            region,
        })
    }

    /// Escapes forged tokens, finds values and replaces them; `key` is the
    /// requested key, written as `<key>` where a value equals it.
    pub fn scan(&self, text: &str, key: Option<&str>, tokens: &Tokenizer) -> Scan {
        let text = escape_forged(text);
        let kinds = self.kinds();
        let mut hits = Vec::new();
        for (rank, &kind) in kinds.iter().enumerate() {
            for (start, end) in self.find(kind, &text) {
                hits.push(Span {
                    start,
                    end,
                    rank,
                    merged: false,
                });
            }
        }
        let (spans, merged) = resolve(hits);
        let mut pieces = Vec::new();
        let mut at = 0;
        for span in spans {
            if at < span.start {
                pieces.push(Piece::Text(SafeText::new(text[at..span.start].to_string())));
            }
            let kind = kinds[span.rank];
            let raw = &text[span.start..span.end];
            let canonical = if span.merged {
                raw.to_string()
            } else {
                self.canonical(kind, raw)
            };
            let is_key = key.is_some_and(|key| self.canonical(kind, key) == canonical);
            pieces.push(if is_key {
                Piece::Key
            } else {
                Piece::Token(tokens.token(self.name(kind), &canonical))
            });
            at = span.end;
        }
        if at < text.len() {
            pieces.push(Piece::Text(SafeText::new(text[at..].to_string())));
        }
        Scan { pieces, merged }
    }

    /// The detectors in priority order, without those turned off.
    fn kinds(&self) -> Vec<Kind> {
        BUILT_IN
            .iter()
            .copied()
            .filter(|&k| !self.disabled.contains(self.name(k)))
            .chain(
                (0..self.custom.len())
                    .filter(|&i| self.custom[i].regex.is_some())
                    .map(Kind::Custom),
            )
            .chain([Kind::Opaque])
            .collect()
    }

    fn name(&self, kind: Kind) -> &str {
        match kind {
            Kind::Jwt => "jwt",
            Kind::Bearer => "bearer",
            Kind::Connection => "connection",
            Kind::Secret => "secret",
            Kind::Email => "email",
            Kind::Iban => "iban",
            Kind::Card => "card",
            Kind::Phone => "phone",
            Kind::Ip => "ip",
            Kind::Custom(i) => &self.custom[i].name,
            Kind::Opaque => "opaque",
        }
    }

    fn canonical(&self, kind: Kind, raw: &str) -> String {
        match kind {
            Kind::Email => canonical::lower(raw),
            Kind::Iban => canonical::iban(raw),
            Kind::Card => canonical::digits(raw),
            Kind::Phone => self.phone_canonical(raw),
            Kind::Ip => raw
                .parse::<IpAddr>()
                .map_or_else(|_| raw.to_string(), |ip| ip.to_string()),
            Kind::Custom(i) => {
                let value = self.custom[i]
                    .regex
                    .as_ref()
                    .and_then(|regex| regex.captures(raw))
                    .and_then(|c| c.name("value"))
                    .map_or(raw, |m| m.as_str());
                match self.custom[i].canonical {
                    Canonical::Lower => canonical::lower(value),
                    Canonical::Digits => canonical::digits(value),
                    Canonical::E164 => self.phone_canonical(value),
                    Canonical::None => value.to_string(),
                }
            }
            Kind::Jwt | Kind::Bearer | Kind::Connection | Kind::Secret | Kind::Opaque => {
                raw.to_string()
            }
        }
    }

    /// The canonical form of `raw` under a category named by a path: a
    /// built-in name or one of the config's; another name keeps `raw`.
    pub fn canonical_for(&self, category: &str, raw: &str) -> String {
        let kind = BUILT_IN
            .iter()
            .copied()
            .chain([Kind::Opaque])
            .find(|&k| self.name(k) == category)
            .or_else(|| {
                self.custom
                    .iter()
                    .position(|c| c.name == category)
                    .map(Kind::Custom)
            });
        kind.map_or_else(|| raw.to_string(), |kind| self.canonical(kind, raw))
    }

    /// E.164 when the number parses, else its digits.
    fn phone_canonical(&self, raw: &str) -> String {
        match phonenumber::parse(self.region.as_ref().map(|r| r.id), raw) {
            Ok(number) if number.is_valid() => {
                number.format().mode(phonenumber::Mode::E164).to_string()
            }
            _ => canonical::digits(raw),
        }
    }

    /// The byte ranges a detector's tokens cover.
    fn find(&self, kind: Kind, text: &str) -> Vec<(usize, usize)> {
        let whole = |re: &Regex| -> Vec<(usize, usize)> {
            re.find_iter(text).map(|m| (m.start(), m.end())).collect()
        };
        let group = |re: &Regex| -> Vec<(usize, usize)> {
            re.captures_iter(text)
                .filter_map(|c| c.get(1))
                .map(|m| (m.start(), m.end()))
                .collect()
        };
        match kind {
            Kind::Jwt => whole(&JWT)
                .into_iter()
                .filter(|&(_, end)| !more_segments(&text[end..]))
                .collect(),
            Kind::Bearer => {
                let mut found = group(&BEARER);
                found.extend(
                    group(&BASIC)
                        .into_iter()
                        .filter(|&(s, e)| basic_credentials(&text[s..e])),
                );
                found
            }
            Kind::Connection => group(&CONNECTION),
            Kind::Secret => group(&SECRET),
            Kind::Email => whole(&EMAIL),
            Kind::Iban => whole(&IBAN)
                .into_iter()
                .filter(|&(s, e)| {
                    let iban = canonical::iban(&text[s..e]);
                    (15..=34).contains(&iban.len()) && checksum::mod97(&iban)
                })
                .collect(),
            Kind::Card => whole(&CARD)
                .into_iter()
                .filter(|&(s, e)| {
                    let digits = checksum::digits(&text[s..e]);
                    (13..=19).contains(&digits.len()) && checksum::luhn(&digits)
                })
                .collect(),
            Kind::Phone => self.phones(text),
            Kind::Ip => {
                let mut found: Vec<_> = whole(&IPV4)
                    .into_iter()
                    .filter(|&(s, e)| {
                        apart(text, s, e, '.') && text[s..e].parse::<Ipv4Addr>().is_ok()
                    })
                    .collect();
                found.extend(whole(&IPV6).into_iter().filter(|&(s, e)| {
                    let run = &text[s..e];
                    run.matches(':').count() >= 2
                        && run != "::"
                        && apart(text, s, e, ':')
                        && run.parse::<Ipv6Addr>().is_ok()
                }));
                found
            }
            Kind::Custom(i) => {
                let custom = &self.custom[i];
                let Some(regex) = &custom.regex else {
                    return Vec::new();
                };
                regex
                    .captures_iter(text)
                    .filter_map(|c| {
                        let whole = c.get(0)?;
                        let value = c.name("value").unwrap_or(whole);
                        let passes = custom
                            .checksum
                            .as_ref()
                            .is_none_or(|sum| checksum::passes(sum, value.as_str()));
                        passes.then_some((value.start(), value.end()))
                    })
                    .collect()
            }
            Kind::Opaque => {
                let mut found: Vec<_> = whole(&OPAQUE)
                    .into_iter()
                    .filter(|&(s, e)| high_entropy(&text[s..e]))
                    .collect();
                found.extend(whole(&UUID));
                found
            }
        }
    }

    fn phones(&self, text: &str) -> Vec<(usize, usize)> {
        let mut found: Vec<_> = PHONE_PLUS
            .find_iter(text)
            .filter(|m| {
                phonenumber::parse(None, m.as_str()).is_ok_and(|n| n.is_valid())
                    && apart(text, m.start(), m.end(), '-')
            })
            .map(|m| (m.start(), m.end()))
            .collect();
        found.extend(
            PHONE_SHAPES
                .find_iter(text)
                .filter(|m| {
                    apart(text, m.start(), m.end(), '-') && apart(text, m.start(), m.end(), '.')
                })
                .map(|m| (m.start(), m.end())),
        );
        if let Some(region) = &self.region {
            if let Some(prefix) = &region.prefix {
                found.extend(
                    DIGIT_RUN
                        .find_iter(text)
                        .filter(|m| {
                            m.as_str().starts_with(prefix.as_str())
                                && phonenumber::parse(Some(region.id), m.as_str())
                                    .is_ok_and(|n| n.is_valid())
                        })
                        .map(|m| (m.start(), m.end())),
                );
            }
        }
        found
    }
}

/// Forged tokens escaped so they cannot pass for real ones.
fn escape_forged(text: &str) -> String {
    FORGED.replace_all(text, "<!$1>").into_owned()
}

/// Whether a JWT match goes on with a fourth segment.
fn more_segments(rest: &str) -> bool {
    let mut chars = rest.chars();
    chars.next() == Some('.')
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Basic credentials decode to printable text with a colon.
fn basic_credentials(value: &str) -> bool {
    STANDARD
        .decode(value)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .is_some_and(|text| text.contains(':') && !text.chars().any(char::is_control))
}

/// A match stands apart: no letter or digit touches it, and `sep` with a
/// digit does not continue it on either side.
fn apart(text: &str, start: usize, end: usize, sep: char) -> bool {
    side(text[..start].chars().rev(), sep) && side(text[end..].chars(), sep)
}

/// One side of `apart`, read outward from the match.
fn side(mut chars: impl Iterator<Item = char>, sep: char) -> bool {
    match chars.next() {
        Some(c) if c == sep => !chars.next().is_some_and(|c| c.is_ascii_digit()),
        Some(c) => !c.is_alphanumeric(),
        None => true,
    }
}

/// The opaque rule: not all digits; hex only with entropy of 3.0 or more,
/// else a digit, a letter and entropy of 3.5 or more.
fn high_entropy(run: &str) -> bool {
    let body = run.trim_end_matches('=');
    if body.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return entropy(body) >= 3.0;
    }
    body.bytes().any(|b| b.is_ascii_digit())
        && body.bytes().any(|b| b.is_ascii_alphabetic())
        && entropy(body) >= 3.5
}

fn entropy(text: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in text.bytes() {
        counts[usize::from(b)] += 1;
    }
    let len = text.len() as f64;
    counts
        .iter()
        .filter(|&&n| n > 0)
        .map(|&n| {
            let p = f64::from(n) / len;
            -p * p.log2()
        })
        .sum()
}

/// Matches in priority order to spans: one inside another of higher rank is
/// dropped, one overlapping partly is merged with it into the higher rank.
fn resolve(hits: Vec<Span>) -> (Vec<Span>, usize) {
    let mut spans: Vec<Span> = Vec::new();
    let mut merged = 0;
    for hit in hits {
        let overlaps = |s: &Span, start: usize, end: usize| s.start < end && start < s.end;
        if spans
            .iter()
            .any(|s| overlaps(s, hit.start, hit.end) && s.start <= hit.start && hit.end <= s.end)
        {
            continue;
        }
        if !spans.iter().any(|s| overlaps(s, hit.start, hit.end)) {
            spans.push(hit);
            continue;
        }
        let mut joined = hit;
        while let Some(i) = spans
            .iter()
            .position(|s| overlaps(s, joined.start, joined.end))
        {
            let other = spans.remove(i);
            joined.start = joined.start.min(other.start);
            joined.end = joined.end.max(other.end);
            joined.rank = joined.rank.min(other.rank);
        }
        joined.merged = true;
        spans.push(joined);
        merged += 1;
    }
    spans.sort_by_key(|s| s.start);
    (spans, merged)
}

/// Whether a key names a secret: lower-cased, `-` read as `_`, it equals a
/// secret name or ends with `_` and one.
pub fn is_secret_key(key: &str) -> bool {
    let key = key.to_lowercase().replace('-', "_");
    SECRET_NAMES
        .iter()
        .any(|name| key == *name || key.ends_with(&format!("_{name}")))
}

/// The one token of a node that is replaced whole: a JWT or Basic
/// credentials. Its parts are never looked at.
pub fn node_token(node: &Tree<String>, tokens: &Tokenizer) -> Option<Token> {
    match node {
        Tree::Decoded {
            layer: Layer::Jwt,
            original,
            ..
        } => Some(tokens.token("jwt", original)),
        Tree::Decoded {
            layer: Layer::Basic,
            original,
            ..
        } => Some(tokens.token("bearer", original)),
        _ => None,
    }
}

impl Detectors {
    #[cfg(test)]
    fn named(&self) -> Vec<&str> {
        self.kinds().into_iter().map(|k| self.name(k)).collect()
    }
}

#[cfg(test)]
mod tests;
