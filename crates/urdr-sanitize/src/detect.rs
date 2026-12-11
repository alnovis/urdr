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
use urdr_config::text_key;
use urdr_model::norm::NormText;
use urdr_model::tree::{Layer, Tree};

use crate::canonical;
use crate::checksum;
use crate::safe::SafeText;
use crate::token::{Token, Tokenizer};

/// Endings of key names whose values are secrets, in text and in trees;
/// names are compared lower-cased, without `_` and `-`.
pub const SECRET_ENDINGS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "accesskey",
    "secretkey",
    "privatekey",
    "passphrase",
    "credentials",
];

/// Header names whose whole values are credentials.
pub const SECRET_HEADERS: &[&str] = &["authorization", "cookie", "setcookie"];

/// Key names whose values are a person's, in text and in trees: values with
/// no form a detector could see. Names are compared lower-cased, without
/// `_` and `-`. These match whole: as part of a longer name they mean
/// something else (`ipAddress`). Bare `name` and `user` are left out, being
/// as often a product or an organization. Keys whose meaning depends on the
/// system (a role that may hold a login or a code) belong in `person_keys`
/// of config.toml.
pub const PERSON_KEYS: &[&str] = &["address"];

/// Endings of key names whose values are a person's: unambiguous at the end
/// of a longer name (`customerLastName`, `deliveryAddress`). Names of a
/// person by role (`payerName`) say whose name it is. National ids and
/// other endings of one domain belong in `person_key_endings` of
/// config.toml.
pub const PERSON_KEY_ENDINGS: &[&str] = &[
    "passport",
    "passportnumber",
    "citizenship",
    "lastname",
    "firstname",
    "middlename",
    "fullname",
    "surname",
    "givenname",
    "familyname",
    "birthdate",
    "dateofbirth",
    "birthday",
    "customername",
    "buyername",
    "clientname",
    "personname",
    "cashiername",
    "operatorname",
    "cardholdername",
    "holdername",
    "payername",
    "recipientname",
    "person",
    "postaladdress",
    "deliveryaddress",
    "shippingaddress",
    "billingaddress",
    "homeaddress",
    "buyeraddress",
    "street",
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
    /// `PERSON_KEYS` and the config's `person_keys`, normalized.
    person_keys: BTreeSet<String>,
    /// `PERSON_KEY_ENDINGS` and the config's `person_key_endings`.
    person_key_endings: Vec<String>,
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
    Person,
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
    Kind::Person,
    Kind::Email,
    Kind::Iban,
    Kind::Card,
    Kind::Phone,
    Kind::Ip,
];

static FORGED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)<([a-z][a-z0-9_]{0,31}:[0-9a-f]{12}(?:[0-9a-f]{4})?|key|invalid|omitted|hidden)>",
    )
    .unwrap()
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
/// A key before `=` or `:`; its value is read apart, so a value never
/// swallows the next key.
static KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\b([a-z0-9][a-z0-9_-]*)["']?\s*[:=]"#).unwrap());
/// A key whose quoted value `quoted_values` hides: a whole name at the
/// start of a line or after a space, a tab, `{`, `(`, `[` or `,`, before
/// `:` or `=` on the same line.
static TEXT_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?m)(?:^|[ \t{{(\[,])({})[ \t]*[:=]",
        text_key::NAME
    ))
    .unwrap()
});
static VALUE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"^\s*["']?([^\s"',;&]+)"#).unwrap());
/// A person's unquoted value: to a separator or the end of the line, cut
/// later at the next key; a quoted one is `quoted_value`'s.
static PERSON_VALUE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^[ \t]*([^"'\r\n,;&]*[^\s"',;&])"#).unwrap());
/// A dump of bytes as hex pairs apart, 16 bytes or more: what it holds no
/// detector can see, so it goes whole.
static HEX_DUMP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[0-9A-Fa-f]{2}(?:[ :][0-9A-Fa-f]{2}){15,}\b").unwrap());
/// A header's unquoted value: to the end of the line, quotes within it
/// included; a quoted one is `quoted_value`'s.
static HEADER_VALUE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[ \t]*([^\r\n]*[^\r\n \t])").unwrap());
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
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/:@_-]{20,}={0,2}").unwrap());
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
        let person_keys = PERSON_KEYS
            .iter()
            .map(|k| k.to_string())
            .chain(config.person_keys.iter().map(|k| normal_key(k)))
            .collect();
        let person_key_endings = PERSON_KEY_ENDINGS
            .iter()
            .map(|k| k.to_string())
            .chain(config.person_key_endings.iter().map(|k| normal_key(k)))
            .collect();
        Ok(Self {
            custom,
            disabled: config.disable.iter().cloned().collect(),
            region,
            person_keys,
            person_key_endings,
        })
    }

    /// Whether values under `key` are a person's, in text or in a tree; never
    /// when the person category is turned off.
    pub fn is_person_key(&self, key: &str) -> bool {
        !self.disabled.contains("person") && self.person_name(key)
    }

    /// A whole key from the list, or an ending at the end of any word of the
    /// key, so `customerLastNameOld` is caught by `lastname`.
    fn person_name(&self, key: &str) -> bool {
        self.person_keys.contains(&normal_key(key))
            || word_prefixes(key)
                .iter()
                .any(|p| self.person_key_endings.iter().any(|e| p.ends_with(e)))
    }

    /// Values after person keys in free text: a quoted value whole, an
    /// unquoted one to a separator, the next key or the end of the line.
    fn persons(&self, text: &str) -> Vec<(usize, usize, usize)> {
        pairs(text)
            .filter_map(|Pair { name, key, after }| {
                if !self.person_name(name) {
                    return None;
                }
                if let Some((start, end)) = quoted_value(&text[after..]) {
                    let value = &text[after + start..after + end];
                    return (!is_unset(value)).then_some((key, after + start, after + end));
                }
                let m = PERSON_VALUE.captures(&text[after..])?.get(1)?;
                let mut value = m.as_str();
                if let Some(next) = KEY.find_iter(value).find(|k| k.start() > 0) {
                    value = value[..next.start()].trim_end();
                }
                let start = after + m.start();
                (!is_unset(value)).then_some((key, start, start + value.len()))
            })
            .collect()
    }

    /// The values after secret and person keys in `text`, by the detectors
    /// turned on: the category each takes, where its key starts and the
    /// value's byte range. For the source of text with decoded payloads in
    /// it, so a value is bounded by what was written, not by what decoding
    /// made of it.
    pub fn key_values(&self, text: &str) -> Vec<KeyValue> {
        let on = self.kinds();
        let mut found = Vec::new();
        let mut add = |category, list: Vec<(usize, usize, usize)>| {
            found.extend(list.into_iter().map(|(key, start, end)| KeyValue {
                category,
                key,
                start,
                end,
            }));
        };
        if on.contains(&Kind::Secret) {
            add("secret", secrets(text));
        }
        if on.contains(&Kind::Person) {
            add("person", self.persons(text));
        }
        found.sort_by_key(|v| v.start);
        found
    }

    /// The category of the detector turned on that takes the value of key
    /// `name` written `name="value"` in text, by the parse of `key_values`;
    /// none when no such detector takes it.
    pub fn key_name_category(&self, name: &str) -> Option<&'static str> {
        let text = format!("{name}=\"value\"");
        self.key_values(&text).first().map(|v| v.category)
    }

    /// The token of a value a key names, as the detector of `category`
    /// would write it.
    pub fn key_value_token(&self, category: &str, value: &str, tokens: &Tokenizer) -> Token {
        tokens.token(category, &self.canonical_for(category, value))
    }

    /// Escapes forged tokens, finds values and replaces them; `key` is the
    /// requested key, written as `<key>` where a value equals it.
    pub fn scan(&self, text: &NormText, key: Option<&NormText>, tokens: &Tokenizer) -> Scan {
        self.scan_kinds(text, key, tokens, self.kinds())
    }

    /// `scan` without the opaque detector: for a key in the audit log,
    /// where an order's UUID must stay readable and a phone must not.
    pub fn scan_personal(&self, text: &NormText, tokens: &Tokenizer) -> Scan {
        let mut kinds = self.kinds();
        kinds.retain(|kind| !matches!(kind, Kind::Opaque));
        self.scan_kinds(text, None, tokens, kinds)
    }

    fn scan_kinds(
        &self,
        text: &NormText,
        key: Option<&NormText>,
        tokens: &Tokenizer,
        kinds: Vec<Kind>,
    ) -> Scan {
        let text = escape_forged(text);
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
            Kind::Person => "person",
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
            Kind::Person => canonical::words(raw),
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
        self.kind_named(category)
            .map_or_else(|| raw.to_string(), |kind| self.canonical(kind, raw))
    }

    fn kind_named(&self, category: &str) -> Option<Kind> {
        BUILT_IN
            .iter()
            .copied()
            .chain([Kind::Opaque])
            .find(|&k| self.name(k) == category)
            .or_else(|| {
                self.custom
                    .iter()
                    .position(|c| c.name == category)
                    .map(Kind::Custom)
            })
    }

    /// Whether a bare value, such as a profile's example key, passes the
    /// detector of `category`: its whole text is one match. None where that
    /// cannot be told: a category without a regex; bearer, connection,
    /// secret and person, whose detectors need words around the value;
    /// opaque. A
    /// config category with a group `value` has its context outside the
    /// value, so only its checksum is tried.
    pub fn detects(&self, category: &str, text: &NormText) -> Option<bool> {
        let kind = self.kind_named(category)?;
        match kind {
            Kind::Bearer | Kind::Connection | Kind::Secret | Kind::Person | Kind::Opaque => None,
            Kind::Custom(i) => {
                let custom = &self.custom[i];
                let regex = custom.regex.as_ref()?;
                if regex.capture_names().flatten().any(|name| name == "value") {
                    custom
                        .checksum
                        .as_ref()
                        .map(|sum| checksum::passes(sum, text))
                } else {
                    Some(self.covers(kind, text))
                }
            }
            _ => Some(self.covers(kind, text)),
        }
    }

    fn covers(&self, kind: Kind, text: &str) -> bool {
        self.find(kind, text)
            .iter()
            .any(|&(start, end)| start == 0 && end == text.len())
    }

    /// The E.164 form of a phone number, when it parses for the region.
    pub fn e164(&self, raw: &str) -> Option<String> {
        match phonenumber::parse(self.region.as_ref().map(|r| r.id), raw) {
            Ok(number) if number.is_valid() => {
                Some(number.format().mode(phonenumber::Mode::E164).to_string())
            }
            _ => None,
        }
    }

    /// Whether the config set a phone region.
    pub fn has_region(&self) -> bool {
        self.region.is_some()
    }

    /// E.164 when the number parses, else its digits.
    fn phone_canonical(&self, raw: &str) -> String {
        self.e164(raw).unwrap_or_else(|| canonical::digits(raw))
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
            Kind::Secret => secrets(text).into_iter().map(|(_, s, e)| (s, e)).collect(),
            Kind::Person => self
                .persons(text)
                .into_iter()
                .map(|(_, s, e)| (s, e))
                .collect(),
            Kind::Email => whole(&EMAIL),
            Kind::Iban => checked(text, &IBAN, |c| {
                let m = c.get(0)?;
                let iban = canonical::iban(m.as_str());
                ((15..=34).contains(&iban.len()) && checksum::mod97(&iban))
                    .then_some((m.start(), m.end()))
            }),
            Kind::Card => checked(text, &CARD, |c| {
                let m = c.get(0)?;
                let digits = checksum::digits(m.as_str());
                (card_scheme(&digits) && checksum::luhn(&digits)).then_some((m.start(), m.end()))
            }),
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
                checked(text, regex, |c| {
                    let whole = c.get(0)?;
                    let value = c.name("value").unwrap_or(whole);
                    let passes = custom
                        .checksum
                        .as_ref()
                        .is_none_or(|sum| checksum::passes(sum, value.as_str()));
                    passes.then_some((value.start(), value.end()))
                })
            }
            Kind::Opaque => {
                let mut found: Vec<_> = whole(&OPAQUE)
                    .into_iter()
                    .flat_map(|(s, e)| opaque_parts(&text[s..e], s))
                    .collect();
                found.extend(whole(&UUID));
                found.extend(whole(&HEX_DUMP));
                found
            }
        }
    }

    fn phones(&self, text: &str) -> Vec<(usize, usize)> {
        let mut found = checked(text, &PHONE_PLUS, |c| {
            let m = c.get(0)?;
            (phonenumber::parse(None, m.as_str()).is_ok_and(|n| n.is_valid())
                && apart(text, m.start(), m.end(), '-'))
            .then_some((m.start(), m.end()))
        });
        found.extend(
            PHONE_SHAPES
                .find_iter(text)
                .filter(|m| {
                    apart(text, m.start(), m.end(), '-') && apart(text, m.start(), m.end(), '.')
                })
                .map(|m| (m.start(), m.end())),
        );
        if let Some(region) = &self.region
            && let Some(prefix) = &region.prefix
        {
            found.extend(checked(text, &DIGIT_RUN, |c| {
                let m = c.get(0)?;
                (m.as_str().starts_with(prefix.as_str())
                    && phonenumber::parse(Some(region.id), m.as_str()).is_ok_and(|n| n.is_valid()))
                .then_some((m.start(), m.end()))
            }));
        }
        found
    }
}

/// Groups one candidate of a checked category may span after a failed
/// check; past it the search does not extend the candidate.
pub const MAX_GROUPS: usize = 32;

/// Values of a category checked after its regex matches (a checksum, a
/// phone number that parses); `check` gives the span to cover or `None`.
/// A match that fails is not the end of it: candidates start at every group
/// boundary inside it (and at a `+` just before one) and end at group
/// boundaries, longest first, at most `MAX_GROUPS` groups each, so a value
/// next to other digits is still found and the work stays linear.
fn checked(
    text: &str,
    regex: &Regex,
    check: impl Fn(&regex::Captures) -> Option<(usize, usize)>,
) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(caps) = regex.captures_at(text, at) {
        let whole = caps.get(0).expect("group 0 is the match");
        if let Some(span) = check(&caps) {
            found.push(span);
            at = past(text, whole.start(), whole.end());
            continue;
        }
        let mut resume = whole.end();
        let mut taken = whole.start();
        for start in group_starts(text, whole.start(), whole.end()) {
            if start < taken {
                continue;
            }
            for end in group_ends(text, start).into_iter().rev() {
                let Some(caps) = regex.captures_at(&text[..end], start) else {
                    continue;
                };
                let m = caps.get(0).expect("group 0 is the match");
                if m.start() != start || m.end() != end {
                    continue;
                }
                if let Some(span) = check(&caps) {
                    found.push(span);
                    taken = end;
                    resume = resume.max(end);
                    break;
                }
            }
        }
        at = past(text, whole.start(), resume);
    }
    found
}

/// Where the search goes on: `end`, or one character on when a match was
/// empty.
fn past(text: &str, start: usize, end: usize) -> usize {
    if end > start {
        end
    } else {
        start + text[start..].chars().next().map_or(1, char::len_utf8)
    }
}

/// Where groups of letters and digits start in `from..to`, with the `+`
/// just before a group as a start of its own.
fn group_starts(text: &str, from: usize, to: usize) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut before: Option<char> = text[..from].chars().next_back();
    for (i, c) in text[from..to].char_indices() {
        let at = from + i;
        if c.is_alphanumeric() && !before.is_some_and(char::is_alphanumeric) {
            if before == Some('+') {
                starts.push(at - 1);
            }
            starts.push(at);
        }
        before = Some(c);
    }
    starts
}

/// Where the first `MAX_GROUPS` groups from `start` end, nearest first.
fn group_ends(text: &str, start: usize) -> Vec<usize> {
    let mut ends = Vec::new();
    let mut inside = false;
    for (i, c) in text[start..].char_indices() {
        let alnum = c.is_alphanumeric();
        if inside && !alnum {
            ends.push(start + i);
            if ends.len() == MAX_GROUPS {
                return ends;
            }
        }
        inside = alnum;
    }
    if inside {
        ends.push(text.len());
    }
    ends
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

/// The opaque spans of a run starting at `at`: the whole run when it is
/// base64 (cutting it would leave pieces short enough to pass), else its
/// parts between `/`, `:` and `@`, so a path or an image reference stays
/// readable and only its hashes go. A run with two names between its `/`
/// is a path, though its length may let it decode as base64.
fn opaque_parts(run: &str, at: usize) -> Vec<(usize, usize)> {
    let path = run.split('/').filter(|part| plain_name(part)).count() >= 2;
    if !run.contains([':', '@']) && !path && base64_run(run) {
        return if high_entropy(run) {
            vec![(at, at + run.len())]
        } else {
            Vec::new()
        };
    }
    let mut spans = Vec::new();
    let mut start = 0;
    for (i, c) in run.char_indices().chain([(run.len(), '/')]) {
        if matches!(c, '/' | ':' | '@') {
            let part = &run[start..i];
            if part.len() >= 20 && high_entropy(part) {
                spans.push((at + start, at + i));
            }
            start = i + 1;
        }
    }
    spans
}

/// Whether a whole run is base64, standard or URL-safe, with zero trailing
/// bits.
fn base64_run(run: &str) -> bool {
    use base64::alphabet;
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
    const CONFIG: GeneralPurposeConfig = GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(false);
    let standard = GeneralPurpose::new(&alphabet::STANDARD, CONFIG);
    let url_safe = GeneralPurpose::new(&alphabet::URL_SAFE, CONFIG);
    standard.decode(run).is_ok() || url_safe.decode(run).is_ok()
}

/// The opaque rule: random-looking and not a name.
fn high_entropy(run: &str) -> bool {
    let body = run.trim_end_matches('=');
    random_looking(body) && !is_name(body)
}

/// Not all digits; hex only with entropy of 3.0 or more, else a digit, a
/// letter and entropy of 3.5 or more.
fn random_looking(body: &str) -> bool {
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

/// Whether the first digits and the length fit a payment card scheme
/// (ISO/IEC 7812: the first digit is the industry, cards are 1 to 6), so a
/// long identifier that passes Luhn by chance, one in ten does, is no card.
fn card_scheme(digits: &[u8]) -> bool {
    let len = digits.len();
    let two = match digits {
        [a, b, ..] => a * 10 + b,
        _ => return false,
    };
    match (digits[0], two) {
        // UATP.
        (1, _) => len == 15,
        // Mastercard 2-series, Mir.
        (2, _) => (16..=19).contains(&len),
        // American Express.
        (3, 34 | 37) => len == 15,
        // Diners Club.
        (3, 30 | 36 | 38 | 39) => (14..=19).contains(&len),
        // JCB.
        (3, 35) => (16..=19).contains(&len),
        // Visa.
        (4, _) => matches!(len, 13 | 16 | 19),
        // Mastercard.
        (5, 51..=55) => len == 16,
        // Maestro.
        (5, 50 | 56..=59) => (13..=19).contains(&len),
        // Discover, UnionPay, Maestro, RuPay.
        (6, _) => (13..=19).contains(&len),
        _ => false,
    }
}

/// A name: of words and numbers, or a Kubernetes object name with its
/// generated tail.
fn is_name(text: &str) -> bool {
    plain_name(text) || generated_name(text)
}

/// The characters Kubernetes draws random name parts from
/// (`k8s.io/apimachinery/pkg/util/rand`): no vowels, no 0, 1 or 3.
const KUBERNETES_ALPHABET: &[u8] = b"bcdfghjklmnpqrstvwxz2456789";

/// A name Kubernetes generated from a base: five random characters after
/// `-`, before them an optional template hash in the same alphabet
/// (`api-7d9f8b6c5d-x7k2p` of a Deployment, `sync-29409840-x7k2p` of a
/// CronJob), and a base that is a name of words and numbers.
fn generated_name(text: &str) -> bool {
    let from_alphabet = |part: &str| part.bytes().all(|b| KUBERNETES_ALPHABET.contains(&b));
    let Some((rest, suffix)) = text.rsplit_once('-') else {
        return false;
    };
    if suffix.len() != 5 || !from_alphabet(suffix) {
        return false;
    }
    let base = match rest.rsplit_once('-') {
        Some((base, hash))
            if (6..=10).contains(&hash.len())
                && from_alphabet(hash)
                && !hash.bytes().all(|b| b.is_ascii_digit()) =>
        {
            base
        }
        _ => rest,
    };
    plain_name(base)
}

/// A name built of words and numbers, as thread and pool names are
/// (`http-nio-8080-exec-10`, `orderEventsConsumerWorker7`): split at `-`
/// and `_`, every part is digits, or words followed by digits, and one word
/// at least. A word is an optional capital and three or more lower-case
/// letters. Random strings change case too often and too unevenly for that
/// (the rate is pinned by a test on random strings).
fn plain_name(text: &str) -> bool {
    let mut word = false;
    let parts = text.split(['-', '_']).all(|part| {
        if part.is_empty() {
            return false;
        }
        let letters = part.bytes().take_while(u8::is_ascii_alphabetic).count();
        if !part.bytes().skip(letters).all(|b| b.is_ascii_digit()) {
            return false;
        }
        if letters == 0 {
            return true;
        }
        word = true;
        words(&part.as_bytes()[..letters])
    });
    parts && word
}

/// Letters that are words: each an optional capital, then three or more
/// lower-case letters.
fn words(letters: &[u8]) -> bool {
    let mut i = 0;
    while i < letters.len() {
        if letters[i].is_ascii_uppercase() {
            i += 1;
        }
        let lower = letters[i..]
            .iter()
            .take_while(|b| b.is_ascii_lowercase())
            .count();
        if lower < 3 {
            return false;
        }
        i += lower;
    }
    true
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
    let key = normal_key(key);
    SECRET_HEADERS.contains(&key.as_str()) || SECRET_ENDINGS.iter().any(|e| key.ends_with(e))
}

/// A key name as the key lists hold it: lower-cased, without `_` and `-`.
fn normal_key(key: &str) -> String {
    key.chars()
        .filter(|&c| c != '_' && c != '-')
        .flat_map(char::to_lowercase)
        .collect()
}

/// The normal key up to the end of each of its words, the whole key last;
/// words are parted by `_`, `-` and camel case: `customerLastNameOld`
/// gives `customer`, `customerlast`, `customerlastname`,
/// `customerlastnameold`.
fn word_prefixes(key: &str) -> Vec<String> {
    let chars: Vec<char> = key.chars().collect();
    let mut out = Vec::new();
    let mut normal = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if c != '_' && c != '-' {
            normal.extend(c.to_lowercase());
        }
        let word_ends = match chars.get(i + 1) {
            None => true,
            Some(&next) => {
                next == '_'
                    || next == '-'
                    || (next.is_uppercase() && (c.is_lowercase() || c.is_ascii_digit()))
                    || (c.is_uppercase()
                        && next.is_uppercase()
                        && chars.get(i + 2).is_some_and(|after| after.is_lowercase()))
            }
        };
        if word_ends && !normal.is_empty() && out.last() != Some(&normal) {
            out.push(normal.clone());
        }
    }
    out
}

/// A value that holds no secret: unset or already masked, as a whole.
pub fn is_unset(value: &str) -> bool {
    let lower = value.trim().to_lowercase();
    matches!(
        lower.as_str(),
        "" | "null" | "none" | "undefined" | "nil" | "<redacted>"
    ) || lower.chars().all(|c| matches!(c, '*' | 'x' | '\u{2022}'))
}

/// A value after a secret or person key, as `Detectors::key_values` finds
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyValue {
    pub category: &'static str,
    pub key: usize,
    pub start: usize,
    pub end: usize,
}

/// A key before `=` or `:` in text and where what follows the separator
/// starts: the grammar the key-name detectors share.
pub(crate) struct Pair<'t> {
    pub name: &'t str,
    /// Where the key starts.
    pub key: usize,
    pub after: usize,
}

pub(crate) fn pairs(text: &str) -> impl Iterator<Item = Pair<'_>> {
    KEY.captures_iter(text).filter_map(|c| {
        let name = c.get(1)?;
        Some(Pair {
            name: name.as_str(),
            key: name.start(),
            after: c.get(0)?.end(),
        })
    })
}

/// The bytes inside the quotes of a value that opens with `"` or `'` after
/// spaces, relative to `rest`: `\"`, `\'` and `\\` are escapes, and the
/// value ends at its own quote on the same line. None when no quote opens
/// there or it does not close on the line.
pub(crate) fn quoted_value(rest: &str) -> Option<(usize, usize)> {
    let open = rest.len() - rest.trim_start_matches([' ', '\t']).len();
    let quote = rest[open..]
        .chars()
        .next()
        .filter(|&c| c == '"' || c == '\'')?;
    let start = open + 1;
    let mut chars = rest[start..].char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some((_, '\n' | '\r')) | None => return None,
                Some(_) => {}
            },
            '\n' | '\r' => return None,
            c if c == quote => return Some((start, start + i)),
            _ => {}
        }
    }
    None
}

/// A quoted value after a key of `TEXT_KEY`.
pub(crate) struct Quoted<'t> {
    pub name: &'t str,
    /// Where the key starts.
    pub key: usize,
    /// The bytes inside the quotes.
    pub start: usize,
    pub end: usize,
}

/// The quoted values in `text` by their keys, in order; the search goes on
/// after a value's closing quote, so a pair inside a value is the value's.
pub(crate) fn quoted_values(text: &str) -> Vec<Quoted<'_>> {
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(c) = TEXT_KEY.captures_at(text, at) {
        let (Some(all), Some(name)) = (c.get(0), c.get(1)) else {
            break;
        };
        at = all.end();
        if let Some((start, end)) = quoted_value(&text[at..]) {
            found.push(Quoted {
                name: name.as_str(),
                key: name.start(),
                start: at + start,
                end: at + end,
            });
            // Past the closing quote, one byte.
            at += end + 1;
        }
    }
    found
}

/// Values after secret keys in free text: a quoted value whole, a header's
/// unquoted value to the end of its line, any other to a separator.
fn secrets(text: &str) -> Vec<(usize, usize, usize)> {
    pairs(text)
        .filter_map(|Pair { name, key, after }| {
            if !is_secret_key(name) {
                return None;
            }
            let normalized = name.to_lowercase().replace(['-', '_'], "");
            let header = SECRET_HEADERS.contains(&normalized.as_str());
            let (start, end) = match quoted_value(&text[after..]) {
                Some((start, end)) => (after + start, after + end),
                None => {
                    let value = if header { &HEADER_VALUE } else { &VALUE };
                    let m = value.captures(&text[after..])?.get(1)?;
                    (after + m.start(), after + m.end())
                }
            };
            let found = &text[start..end];
            // Bearer and Basic credentials are the bearer detector's.
            let scheme = found.split_whitespace().next().unwrap_or_default();
            let bearer = normalized == "authorization"
                && (scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("basic"));
            (!is_unset(found) && !bearer).then_some((key, start, end))
        })
        .collect()
}

/// The one token of a node that is replaced whole: a JWT or Basic
/// credentials. Its parts are never looked at.
pub fn node_token(node: &Tree<NormText>, tokens: &Tokenizer) -> Option<Token> {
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
