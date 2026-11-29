//! The declarative HTTP source (sources.md, "Declarative HTTP source"): the
//! request, the query language of `{query}`, auth from environment
//! variables, TLS, limits. Substitution goes only where it cannot change
//! the request's structure: parameter values and string leaves of the body,
//! never the path or a header.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;

use crate::profile::Delay;
use crate::source::Span;
use crate::text::ConfigText;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpSource {
    /// The backend's base URL; `request.path` is joined to it.
    pub url: String,
    pub request: Request,
    /// How the profile's search terms become `{query}`.
    pub query: QueryLanguage,
    #[serde(default)]
    pub time_format: TimeFormat,
    /// The jq expression that turns a response into normalized messages.
    pub map: String,
    /// The unit of numeric time in the output of `map`; numeric time
    /// without it is an error, never a guess.
    pub time_unit: Option<TimeUnit>,
    /// The number of messages one request asks for, as `{limit}`.
    pub page_size: Option<usize>,
    /// Zone of timestamps written without one.
    #[serde(default = "utc")]
    pub tz: String,
    #[serde(default = "default_timeout")]
    pub timeout: Delay,
    /// The largest response one request may return, counted after
    /// decompression.
    #[serde(default = "default_max_page_bytes")]
    pub max_page_bytes: usize,
    #[serde(default = "crate::source::default_max_messages")]
    pub max_messages: usize,
    pub max_window: Option<Span>,
    pub auth: Option<Auth>,
    /// A CA bundle (PEM) trusted in addition to the system roots, for a
    /// private CA or a self-signed server certificate.
    pub ca: Option<PathBuf>,
    /// SHA-256 of the server key's SubjectPublicKeyInfo, as curl writes them
    /// (`sha256//<base64>`); any one must match, on top of the usual chain
    /// and host name check.
    #[serde(default)]
    pub pins: Vec<String>,
}

fn utc() -> String {
    "UTC".into()
}

fn default_timeout() -> Delay {
    Delay(std::time::Duration::from_secs(30))
}

/// Eight MiB.
pub const MAX_PAGE_BYTES: usize = 8 << 20;

fn default_max_page_bytes() -> usize {
    MAX_PAGE_BYTES
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(default)]
    pub method: Method,
    pub path: String,
    /// Query parameters; values are templates.
    #[serde(default)]
    pub params: BTreeMap<String, String>,
    /// Fixed headers, without templates and without secrets.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// A JSON body written as a TOML table; its string leaves are templates.
    pub body: Option<toml::Value>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Method {
    #[default]
    Get,
    Post,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QueryLanguage {
    Lucene,
    Logql,
    /// No expression is built: the key goes as a query parameter.
    Sql,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeFormat {
    #[default]
    Rfc3339,
    EpochS,
    EpochMs,
    EpochNs,
}

impl TimeFormat {
    pub fn numeric(self) -> bool {
        self != TimeFormat::Rfc3339
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TimeUnit {
    S,
    Ms,
    Us,
    Ns,
}

impl TimeUnit {
    pub fn nanoseconds(self) -> i128 {
        match self {
            TimeUnit::S => 1_000_000_000,
            TimeUnit::Ms => 1_000_000,
            TimeUnit::Us => 1_000,
            TimeUnit::Ns => 1,
        }
    }
}

/// How the request authenticates; secrets come from environment variables
/// named after the source (`URDR_SOURCE_<NAME>_TOKEN`, `..._USER`,
/// `..._PASSWORD`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Auth {
    Basic,
    Bearer,
    Header { name: String },
    Cookie { name: String },
}

impl Auth {
    /// The environment variables this auth reads, for a source's prefix.
    pub fn variables(&self, prefix: &str) -> Vec<String> {
        match self {
            Auth::Basic => vec![format!("{prefix}_USER"), format!("{prefix}_PASSWORD")],
            Auth::Bearer | Auth::Header { .. } | Auth::Cookie { .. } => {
                vec![format!("{prefix}_TOKEN")]
            }
        }
    }
}

/// `URDR_SOURCE_` and the source name in upper case, `-` as `_`.
pub fn env_prefix(source: &str) -> String {
    format!(
        "URDR_SOURCE_{}",
        source.to_ascii_uppercase().replace('-', "_")
    )
}

/// The environment variable of `what` (`TOKEN`, `USER`, `PASSWORD`) for a
/// source: made of config text only, so errors may show it.
pub fn env_name(source: &str, what: &str) -> ConfigText {
    ConfigText::new(&format!("{}_{what}", env_prefix(source)))
}

/// A placeholder a template may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// The profile's search terms in the source's query language.
    Query,
    /// The key, escaped for the place it goes to.
    Key,
    From,
    To,
    /// `page_size`.
    Limit,
}

/// A piece of a parsed template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece {
    Text(String),
    Slot(Slot),
}

/// A template: text with `{query}`, `{key}`, `{from}`, `{to}` and
/// `{limit}`; `{{` and `}}` are literal braces.
pub fn template(text: &str) -> Result<Vec<Piece>, String> {
    let mut pieces = Vec::new();
    let mut literal = String::new();
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        if rest.starts_with("{{") || rest.starts_with("}}") {
            literal.push(c);
            rest = &rest[2..];
        } else if c == '{' {
            let end = rest
                .find('}')
                .ok_or_else(|| format!("'{text}': unclosed '{{'"))?;
            let slot = match &rest[1..end] {
                "query" => Slot::Query,
                "key" => Slot::Key,
                "from" => Slot::From,
                "to" => Slot::To,
                "limit" => Slot::Limit,
                other => {
                    return Err(format!(
                        "'{text}': unknown placeholder {{{other}}}; known: {{query}}, {{key}}, {{from}}, {{to}}, {{limit}}"
                    ));
                }
            };
            if !literal.is_empty() {
                pieces.push(Piece::Text(std::mem::take(&mut literal)));
            }
            pieces.push(Piece::Slot(slot));
            rest = &rest[end + 1..];
        } else if c == '}' {
            return Err(format!("'{text}': a lone '}}'; write '}}}}' for a brace"));
        } else {
            literal.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    if !literal.is_empty() {
        pieces.push(Piece::Text(literal));
    }
    Ok(pieces)
}

impl HttpSource {
    pub(crate) fn check(&self, name: &str, problems: &mut Vec<String>) {
        let at = format!("source {name}");
        let scheme = self.url.split_once("://").map(|(s, _)| s);
        match scheme {
            Some("https") => {}
            Some("http") if self.auth.is_none() || loopback(&self.url) => {}
            Some("http") => problems.push(format!(
                "{at}: auth over plain http is allowed only to localhost; use https"
            )),
            _ => problems.push(format!("{at}: url must start with https:// or http://")),
        }
        if !self.request.path.starts_with('/') {
            problems.push(format!("{at}: request.path must start with '/'"));
        }
        if self.request.path.contains(['{', '}']) {
            problems.push(format!("{at}: request.path cannot hold placeholders"));
        }
        for (header, value) in &self.request.headers {
            let lower = header.to_ascii_lowercase();
            if lower == "authorization" || lower == "cookie" {
                problems.push(format!(
                    "{at}: request.headers.{header}: credentials come from auth"
                ));
            }
            if value.contains(['{', '}']) {
                problems.push(format!(
                    "{at}: request.headers.{header} cannot hold placeholders"
                ));
            }
        }
        let mut slots = Vec::new();
        for (param, value) in &self.request.params {
            match template(value) {
                Ok(pieces) => slots.extend(slots_of(&pieces)),
                Err(e) => problems.push(format!("{at}: request.params.{param}: {e}")),
            }
        }
        if let Some(body) = &self.request.body {
            if !body.is_table() {
                problems.push(format!("{at}: request.body must be a table"));
            }
            leaves(body, &mut |text| match template(text) {
                Ok(pieces) => slots.extend(slots_of(&pieces)),
                Err(e) => problems.push(format!("{at}: request.body: {e}")),
            });
        }
        if self.query == QueryLanguage::Sql && slots.contains(&Slot::Query) {
            problems.push(format!(
                "{at}: query = \"sql\" builds no {{query}}; pass {{key}} as a parameter"
            ));
        }
        if slots.contains(&Slot::Limit) && self.page_size.is_none() {
            problems.push(format!("{at}: {{limit}} needs page_size"));
        }
        if self.page_size == Some(0) {
            problems.push(format!("{at}: page_size must be at least 1"));
        }
        if self.map.trim().is_empty() {
            problems.push(format!("{at}: map is empty"));
        }
        if !slots.contains(&Slot::Query) && !slots.contains(&Slot::Key) {
            problems.push(format!(
                "{at}: the request uses neither {{query}} nor {{key}}, so it would fetch every message"
            ));
        }
        if jiff::tz::TimeZone::get(&self.tz).is_err() {
            problems.push(format!("{at}: unknown time zone '{}'", self.tz));
        }
        if self.max_messages == 0 {
            problems.push(format!("{at}: max_messages must be at least 1"));
        }
        if self.max_page_bytes < 1024 {
            problems.push(format!("{at}: max_page_bytes must be at least 1024"));
        }
        if self.timeout.0.is_zero() {
            problems.push(format!("{at}: timeout must be longer than zero"));
        }
        if let Some(Auth::Header { name } | Auth::Cookie { name }) = &self.auth {
            let token = !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            if !token {
                problems.push(format!(
                    "{at}: auth name '{name}' must be letters, digits, '-' and '_'"
                ));
            }
        }
        for pin in &self.pins {
            let body = pin.strip_prefix("sha256//");
            let shaped = body.is_some_and(|b| {
                b.len() == 44
                    && b.ends_with('=')
                    && b[..43]
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
            });
            if !shaped {
                problems.push(format!(
                    "{at}: pin '{pin}' must be sha256// and 44 characters of base64"
                ));
            }
        }
    }
}

fn slots_of(pieces: &[Piece]) -> impl Iterator<Item = Slot> + '_ {
    pieces.iter().filter_map(|p| match p {
        Piece::Slot(slot) => Some(*slot),
        Piece::Text(_) => None,
    })
}

/// Calls `visit` on every string leaf of a TOML value.
pub fn leaves(value: &toml::Value, visit: &mut impl FnMut(&str)) {
    match value {
        toml::Value::String(text) => visit(text),
        toml::Value::Array(items) => items.iter().for_each(|v| leaves(v, visit)),
        toml::Value::Table(table) => table.values().for_each(|v| leaves(v, visit)),
        _ => {}
    }
}

fn loopback(url: &str) -> bool {
    let host = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or_default()
        .split(['/', '?'])
        .next()
        .unwrap_or_default();
    let host = host.rsplit_once(':').map_or(host, |(h, port)| {
        if port.bytes().all(|b| b.is_ascii_digit()) {
            h
        } else {
            host
        }
    });
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

#[cfg(test)]
mod tests;
