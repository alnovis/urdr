//! The declarative HTTP source (sources.md, "Declarative HTTP source"): the
//! request, the query language of `{query}`, auth from environment
//! variables, TLS, limits. Substitution goes only where it cannot change
//! the request's structure: parameter values and string leaves of the body,
//! never the path or a header.

use std::collections::BTreeMap;
use std::net::IpAddr;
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
    /// The jq expression that turns a response into normalized messages;
    /// or `records` with `mapping`.
    pub map: Option<String>,
    /// The jq expression that takes the records out of a response, each
    /// read by `mapping`.
    pub records: Option<String>,
    pub mapping: Option<Mapping>,
    /// The unit of numeric time in the output of `map`; numeric time
    /// without it is an error, never a guess.
    pub time_unit: Option<TimeUnit>,
    /// The number of messages one request asks for, as `{limit}`.
    pub page_size: Option<usize>,
    /// How the next page is asked for; without it, one request.
    pub paging: Option<Paging>,
    /// The longest a whole fetch may take, pages and retries included.
    #[serde(default = "default_max_fetch_time")]
    pub max_fetch_time: Delay,
    /// The requests a timeline may send to this source, retries and
    /// expansion included; by default derived from the page size.
    pub max_requests: Option<usize>,
    /// A jq expression giving the number of matching messages from the
    /// first page, for an exact refusal above `max_messages`.
    pub total: Option<String>,
    /// A jq expression giving the number of errors a backend reports in an
    /// answer it sends as a success.
    pub errors: Option<String>,
    /// The preset the source named, set by the loader.
    #[serde(skip)]
    pub preset: Option<ConfigText>,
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
    /// How long the source keeps messages, as its administrator says.
    pub retention: Option<Span>,
    pub auth: Option<Auth>,
    /// A set of credentials several sources share: its secrets go by
    /// `URDR_CREDENTIALS_<SET>_*` instead of the source's own name; `auth`
    /// still says which of them are needed and how they are sent.
    pub credentials: Option<String>,
    /// A CA bundle (PEM) trusted in addition to the system roots, for a
    /// private CA or a self-signed server certificate.
    pub ca: Option<PathBuf>,
    /// SHA-256 of the server key's SubjectPublicKeyInfo, as curl writes them
    /// (`sha256//<base64>`); any one must match, on top of the usual chain
    /// and host name check.
    #[serde(default)]
    pub pins: Vec<String>,
    /// Where the source may be reached: anywhere over verified TLS, or only
    /// at private addresses, where plain http and weaker TLS are allowed.
    #[serde(default)]
    pub transport: Transport,
    /// How the server's certificate is checked.
    #[serde(default)]
    pub tls_verify: TlsVerify,
    /// A condition every message of the source meets, such as the
    /// environment on a shared backend.
    pub filter: Option<Filter>,
    /// Logical fields by name: where the source reads each and how the
    /// backend searches it, for profiles with `field_names = "logical"`.
    #[serde(default)]
    pub fields: BTreeMap<String, LogicalField>,
}

/// A logical field of a source (sources.md, "Logical fields").
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogicalField {
    /// The path of the value in a message's fields, after `map` or
    /// `[mapping]`.
    pub read: String,
    /// How the backend looks for a value of the field; a field only read
    /// needs none.
    pub search: Option<FieldSearch>,
}

/// `search = { field = "<backend field>" }`, `search = { field = "<map
/// column>", entry = "<key>" }`, `search = { text = true }` or
/// `search = { json = "<path in the line>" }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldSearch {
    /// A field term of the query language: a column for SQL.
    Field(String),
    /// The value of one key of a SQL map column.
    Entry { field: String, entry: String },
    /// The value looked for in the text, then checked exactly on the field.
    Text,
    /// A value of the JSON line at a path of identifiers joined by dots,
    /// extracted by the backend (LogQL `| json`).
    Json(String),
}

impl<'de> Deserialize<'de> for FieldSearch {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Given {
            field: Option<String>,
            entry: Option<String>,
            text: Option<bool>,
            json: Option<String>,
        }
        let given = Given::deserialize(deserializer)?;
        match (given.field, given.entry, given.text, given.json) {
            (Some(field), None, None, None) => Ok(FieldSearch::Field(field)),
            (Some(field), Some(entry), None, None) => Ok(FieldSearch::Entry { field, entry }),
            (None, None, Some(true), None) => Ok(FieldSearch::Text),
            (None, None, None, Some(path)) => Ok(FieldSearch::Json(path)),
            (None, None, Some(false), None) => Err(serde::de::Error::custom(
                "search.text must be true; a field only read takes no search",
            )),
            _ => Err(serde::de::Error::custom(
                "search is { field = \"<backend field>\" } with an optional entry = \"<key>\", { text = true } or { json = \"<path>\" }, one of them",
            )),
        }
    }
}

/// The prefix of the names a SQL search binds its values under, as
/// `{urdr_q0:String}` in the query and `param_urdr_q0` in the request.
pub const SQL_BINDING: &str = "urdr_q";

/// Whether request parameter `name` is one a SQL search binds a value
/// under: `param_urdr_q` and digits.
pub fn sql_binding(name: &str) -> bool {
    name.strip_prefix("param_")
        .and_then(|rest| rest.strip_prefix(SQL_BINDING))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether `name` is a SQL identifier as a search may name a column: a
/// letter or `_`, then letters, digits or `_`.
pub fn sql_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Whether `path` is identifiers joined by dots, as `search.json` takes:
/// each a letter or `_`, then letters, digits or `_`.
pub fn json_path(path: &str) -> bool {
    path.split('.').all(sql_identifier)
}

/// How one record becomes a message (sources.md, "Mapping"): for each part
/// the first field that holds a value, a string not blank or a number.
/// Every field of the record but those of `drop` and `drop_prefixes` stays
/// in the message's fields, the ones read included, so a field search can
/// still check them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub time: String,
    #[serde(default, deserialize_with = "one_or_many")]
    pub service: Vec<String>,
    pub strip_service_prefix: Option<String>,
    /// The first field with a value is read as the level, an unknown one
    /// as `unknown`: the next field is not tried.
    #[serde(default, deserialize_with = "one_or_many")]
    pub level: Vec<String>,
    #[serde(default, deserialize_with = "one_or_many")]
    pub text: Vec<String>,
    #[serde(default)]
    pub drop: Vec<String>,
    #[serde(default)]
    pub drop_prefixes: Vec<String>,
}

/// A field name, or a list of them tried in order.
fn one_or_many<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Names {
        One(String),
        Many(Vec<String>),
    }
    Ok(match Names::deserialize(deserializer)? {
        Names::One(name) => vec![name],
        Names::Many(names) => names,
    })
}

/// `filter = { field, equals }`: sent with every query of the source, and
/// checked exactly on every message it returns, as a field search is.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    pub field: String,
    pub equals: String,
}

fn utc() -> String {
    "UTC".into()
}

fn default_timeout() -> Delay {
    Delay(std::time::Duration::from_secs(30))
}

fn default_max_fetch_time() -> Delay {
    Delay(std::time::Duration::from_secs(120))
}

/// How the next page is asked for (sources.md, "Paging").
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Paging {
    /// `{offset}`: the messages already fetched.
    Offset,
    /// `{cursor}`: what the jq expression `cursor` takes from a response.
    Cursor { cursor: String },
    /// `{from}` moves to the latest time of the page before.
    Time,
}

impl HttpSource {
    /// Whether the request carries `{query}`, which an expansion fetch fills
    /// with its field terms; a source that takes only `{key}` cannot expand.
    pub fn uses_query(&self) -> bool {
        let mut found = self.request.params.values().any(|value| query_in(value));
        if let Some(body) = &self.request.body {
            leaves(body, &mut |text| found |= query_in(text));
        }
        found
    }

    /// `max_requests`, or twice the pages `max_messages` takes, for retries
    /// and expansion, and ten more for small pages.
    pub fn max_requests(&self) -> usize {
        self.max_requests.unwrap_or_else(|| {
            let pages = self
                .max_messages
                .div_ceil(self.page_size.unwrap_or(usize::MAX).max(1));
            pages.max(1) * 2 + 10
        })
    }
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

impl Request {
    /// What the body is, without its content: `none`, `object`, `array` or
    /// `value`.
    pub fn body_kind(&self) -> &'static str {
        match &self.body {
            None => "none",
            Some(toml::Value::Table(_)) => "object",
            Some(toml::Value::Array(_)) => "array",
            Some(_) => "value",
        }
    }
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

/// Where a source may be reached (sources.md, "Transport").
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Transport {
    /// Anywhere, over https with the full check, or plain http to
    /// localhost.
    #[default]
    Public,
    /// Only to private addresses, checked as the name resolves at
    /// connection time; plain http and `tls_verify` other than full are
    /// allowed. The client's network is trusted: credentials and logs may
    /// cross it unencrypted, but never to a public address.
    PrivateNetwork,
}

/// How a server certificate is checked.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsVerify {
    /// The chain to a trusted root, the host name, and pins if any.
    #[default]
    Full,
    /// Neither chain nor name: the server's key must match a pin.
    PinOnly,
    /// Encryption without checking who the server is.
    None,
}

/// Whether an address is private: what `transport = "private-network"`
/// connects to. Link-local addresses are not (169.254.169.254 is a cloud's
/// metadata service).
pub fn private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback()
                || a == 10
                || (a == 172 && (16..32).contains(&b))
                || (a == 192 && b == 168)
                || (a == 100 && (64..128).contains(&b))
        }
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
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

/// `URDR_SOURCE_` and the source name in upper case, `-` as `_`: the
/// prefix of a source's own secrets.
pub fn env_prefix(source: &str) -> String {
    format!(
        "URDR_SOURCE_{}",
        source.to_ascii_uppercase().replace('-', "_")
    )
}

/// `URDR_CREDENTIALS_` and the name of a set of credentials, as for a
/// source.
pub fn credentials_prefix(set: &str) -> String {
    format!(
        "URDR_CREDENTIALS_{}",
        set.to_ascii_uppercase().replace('-', "_")
    )
}

/// The environment variable of `what` (`TOKEN`, `USER`, `PASSWORD`) for a
/// source's own secrets: made of config text only, so errors may show it.
pub fn env_name(source: &str, what: &str) -> ConfigText {
    secret_name(&env_prefix(source), what)
}

/// The variable of `what` under a prefix of secrets.
pub fn secret_name(prefix: &str, what: &str) -> ConfigText {
    ConfigText::new(&format!("{prefix}_{what}"))
}

impl HttpSource {
    /// The prefix of the secrets this source reads: of its set of
    /// credentials when it names one, else of its own name.
    pub fn secret_prefix(&self, source: &str) -> String {
        match &self.credentials {
            Some(set) => credentials_prefix(set),
            None => env_prefix(source),
        }
    }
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
    /// Offset paging: the messages already fetched.
    Offset,
    /// Cursor paging: the continuation from the page before.
    Cursor,
}

/// A piece of a parsed template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece {
    Text(String),
    Slot(Slot),
    /// `{from:str}` or `{to:str}`: a time that stays a string even as a
    /// whole body leaf in a numeric format.
    AsText(Slot),
}

/// A template: text with `{query}`, `{key}`, `{from}`, `{to}`, `{limit}`,
/// `{offset}` and `{cursor}`; `{{` and `}}` are literal braces.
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
            let piece = match &rest[1..end] {
                "query" => Piece::Slot(Slot::Query),
                "key" => Piece::Slot(Slot::Key),
                "from" => Piece::Slot(Slot::From),
                "to" => Piece::Slot(Slot::To),
                "from:str" => Piece::AsText(Slot::From),
                "to:str" => Piece::AsText(Slot::To),
                "limit" => Piece::Slot(Slot::Limit),
                "offset" => Piece::Slot(Slot::Offset),
                "cursor" => Piece::Slot(Slot::Cursor),
                other => {
                    return Err(format!(
                        "'{text}': unknown placeholder {{{other}}}; known: {{query}}, {{key}}, {{from}}, {{to}}, {{limit}}, {{offset}}, {{cursor}}; {{from:str}} and {{to:str}} keep a time a string"
                    ));
                }
            };
            if !literal.is_empty() {
                pieces.push(Piece::Text(std::mem::take(&mut literal)));
            }
            pieces.push(piece);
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

/// Adds the message of every rule whose condition holds.
fn violated(at: &str, rules: &[(bool, &str)], problems: &mut Vec<String>) {
    for (_, message) in rules.iter().filter(|(holds, _)| *holds) {
        problems.push(format!("{at}: {message}"));
    }
}

impl HttpSource {
    pub(crate) fn check(&self, name: &str, problems: &mut Vec<String>) {
        let at = format!("source {name}");
        self.check_credentials(&at, problems);
        self.check_search(&at, problems);
        self.check_transport(&at, problems);
        let slots = self.check_request(&at, problems);
        self.check_paging(&at, &slots, problems);
        self.check_answer(&at, problems);
        self.check_limits(&at, problems);
    }

    /// The set of credentials and the name auth sends them under.
    fn check_credentials(&self, at: &str, problems: &mut Vec<String>) {
        if let Some(set) = &self.credentials {
            if crate::catalog::name(set).is_none() {
                problems.push(format!(
                    "{at}: credentials '{set}': a name is a lower-case letter or digit, then up to 63 lower-case letters, digits, '_' or '-'"
                ));
            }
            if self.auth.is_none() {
                problems.push(format!(
                    "{at}: credentials needs auth, which says what of them is sent"
                ));
            }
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
    }

    /// The search: a filter, the names a SQL search binds, logical fields.
    fn check_search(&self, at: &str, problems: &mut Vec<String>) {
        // Checked on the merged source: a preset's filter and a source's
        // own request meet only here.
        if let Some(filter) = &self.filter {
            crate::profile::field_path(&format!("{at}: filter"), &filter.field, problems);
            if self.query != QueryLanguage::Lucene || !self.uses_query() {
                problems.push(format!(
                    "{at}: filter needs query = \"lucene\" and {{query}} in the request"
                ));
            }
        }
        // A SQL search with {query} binds its values under these names; a
        // template without {query} keeps every parameter it has.
        if self.query == QueryLanguage::Sql && self.uses_query() {
            for name in self.request.params.keys().filter(|n| sql_binding(n)) {
                problems.push(format!(
                    "{at}: request.params.{name}: names param_{SQL_BINDING}<n> are kept for the values of a SQL search with {{query}}"
                ));
            }
        }
        self.check_fields(at, problems);
    }

    /// Where the source is reached and how its certificate is checked.
    fn check_transport(&self, at: &str, problems: &mut Vec<String>) {
        let scheme = self.url.split_once("://").map(|(s, _)| s);
        let private_network = self.transport == Transport::PrivateNetwork;
        match scheme {
            Some("https") => {}
            Some("http") if loopback(&self.url) || private_network => {}
            // Logs are personal data as much as a token is a secret.
            Some("http") => problems.push(format!(
                "{at}: plain http is allowed only to localhost, or with transport = \"private-network\"; use https"
            )),
            _ => problems.push(format!("{at}: url must start with https:// or http://")),
        }
        let rules = [
            (
                self.tls_verify != TlsVerify::Full && !private_network,
                "tls_verify other than \"full\" needs transport = \"private-network\"",
            ),
            (
                self.tls_verify == TlsVerify::PinOnly && self.pins.is_empty(),
                "tls_verify = \"pin-only\" needs pins",
            ),
        ];
        violated(at, &rules, problems);
        // A literal address is checked now; a name, as it resolves.
        if private_network
            && let Ok(address) = host(&self.url).trim_matches(['[', ']']).parse::<IpAddr>()
            && !private(address)
        {
            problems.push(format!(
                "{at}: {address} is a public address; transport = \"private-network\" connects only to private ones"
            ));
        }
        // By form, not by a list of secret names, which always misses one.
        let authority = self
            .url
            .split_once("://")
            .map_or("", |(_, rest)| rest.split('/').next().unwrap_or_default());
        if authority.contains('@') || self.url.contains(['?', '#']) {
            problems.push(format!(
                "{at}: url takes no user, query or fragment; parameters go in request.params, credentials in auth"
            ));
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

    /// The request's path, headers and templates; returns the placeholders
    /// its parameters and body hold.
    fn check_request(&self, at: &str, problems: &mut Vec<String>) -> Vec<Slot> {
        let rules = [
            (
                !self.request.path.starts_with('/'),
                "request.path must start with '/'",
            ),
            (
                self.request.path.contains(['{', '}']),
                "request.path cannot hold placeholders",
            ),
        ];
        violated(at, &rules, problems);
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
        if !slots.contains(&Slot::Query) && !slots.contains(&Slot::Key) {
            problems.push(format!(
                "{at}: the request uses neither {{query}} nor {{key}}, so it would fetch every message"
            ));
        }
        slots
    }

    /// Paging and the placeholders it moves.
    fn check_paging(&self, at: &str, slots: &[Slot], problems: &mut Vec<String>) {
        let paging = self.paging.as_ref();
        let time = matches!(paging, Some(Paging::Time));
        let whole_params = self.request.params.values().all(|value| {
            let pieces = template(value).unwrap_or_default();
            !pieces.contains(&Piece::Slot(Slot::Cursor)) || pieces == [Piece::Slot(Slot::Cursor)]
        });
        let whole_body = self
            .request
            .body
            .as_ref()
            .is_none_or(|body| cursor_whole(body, false));
        let rules = [
            (
                slots.contains(&Slot::Limit) && self.page_size.is_none(),
                "{limit} needs page_size",
            ),
            (
                paging.is_some() && (self.page_size.is_none() || !slots.contains(&Slot::Limit)),
                "paging needs page_size and {limit} in the request",
            ),
            (
                slots.contains(&Slot::Offset) != matches!(paging, Some(Paging::Offset)),
                "{offset} goes with paging kind \"offset\", and that paging needs it",
            ),
            (
                slots.contains(&Slot::Cursor) != matches!(paging, Some(Paging::Cursor { .. })),
                "{cursor} goes with paging kind \"cursor\", and that paging needs it",
            ),
            (
                !whole_params || !whole_body,
                "{cursor} must be the whole value of a parameter or of an object member, so the first page can leave it out",
            ),
            (
                matches!(paging, Some(Paging::Cursor { cursor }) if cursor.trim().is_empty()),
                "paging.cursor is empty",
            ),
            (
                time && !slots.contains(&Slot::From),
                "paging kind \"time\" moves {from}, so the request needs it",
            ),
            (
                time && self.page_size == Some(1),
                "paging kind \"time\" needs page_size of at least 2: every page repeats the last timestamp of the page before",
            ),
        ];
        violated(at, &rules, problems);
    }

    /// How the answer is read: a map, or records with [mapping], and the
    /// time zone of its times.
    fn check_answer(&self, at: &str, problems: &mut Vec<String>) {
        match (&self.map, &self.records, &self.mapping) {
            (Some(map), None, None) if map.trim().is_empty() => {
                problems.push(format!("{at}: map is empty"));
            }
            (Some(_), None, None) => {}
            (None, Some(records), Some(mapping)) => {
                let rules = [
                    (records.trim().is_empty(), "records is empty"),
                    (mapping.time.trim().is_empty(), "mapping.time is empty"),
                ];
                violated(at, &rules, problems);
            }
            (Some(_), _, _) => problems.push(format!(
                "{at}: map excludes records and [mapping]; a source reads its answer one way"
            )),
            (None, Some(_), None) => problems.push(format!("{at}: records needs [mapping]")),
            (None, None, Some(_)) => problems.push(format!("{at}: [mapping] needs records")),
            (None, None, None) => problems.push(format!(
                "{at}: needs map, or records with [mapping], to read the answer"
            )),
        }
        if jiff::tz::TimeZone::get(&self.tz).is_err() {
            problems.push(format!("{at}: unknown time zone '{}'", self.tz));
        }
    }

    /// The sizes and times that bound a fetch.
    fn check_limits(&self, at: &str, problems: &mut Vec<String>) {
        let rules = [
            (self.page_size == Some(0), "page_size must be at least 1"),
            (
                self.max_fetch_time.0 < self.timeout.0,
                "max_fetch_time must be at least timeout",
            ),
            (
                self.max_requests == Some(0),
                "max_requests must be at least 1",
            ),
            (self.max_messages == 0, "max_messages must be at least 1"),
            (
                self.max_page_bytes < 1024,
                "max_page_bytes must be at least 1024",
            ),
            (self.timeout.0.is_zero(), "timeout must be longer than zero"),
        ];
        violated(at, &rules, problems);
    }
}

impl HttpSource {
    /// Names and paths of the logical fields, and that each value has one
    /// name: no logical name inside another, no read path inside another.
    fn check_fields(&self, at: &str, problems: &mut Vec<String>) {
        for (name, field) in &self.fields {
            let here = format!("{at}: fields.\"{name}\"");
            crate::profile::field_path(&here, name, problems);
            crate::profile::field_path(&format!("{here}.read"), &field.read, problems);
            match &field.search {
                Some(FieldSearch::Field(backend)) => {
                    crate::profile::field_path(&format!("{here}.search"), backend, problems);
                }
                Some(FieldSearch::Entry { field, entry }) => {
                    crate::profile::field_path(&format!("{here}.search"), field, problems);
                    if entry.is_empty() {
                        problems.push(format!("{here}.search.entry: empty"));
                    }
                }
                Some(FieldSearch::Json(path)) if !json_path(path) => problems.push(format!(
                    "{here}.search.json: '{path}' is not identifiers joined by dots (a letter or _, then letters, digits or _)"
                )),
                _ => {}
            }
        }
        let names: Vec<&str> = self.fields.keys().map(String::as_str).collect();
        let reads: Vec<(&str, &str)> = self
            .fields
            .iter()
            .map(|(name, field)| (field.read.as_str(), name.as_str()))
            .collect();
        for (i, outer) in names.iter().enumerate() {
            for inner in &names[i + 1..] {
                if let Some((parent, child)) = nested(outer, inner) {
                    problems.push(format!(
                        "{at}: logical field {child} lies inside {parent}; a value has one name"
                    ));
                }
            }
        }
        for (i, (read, name)) in reads.iter().enumerate() {
            for (other, other_name) in &reads[i + 1..] {
                if read == other {
                    problems.push(format!(
                        "{at}: logical fields {name} and {other_name} both read {read}; a value has one name"
                    ));
                } else if let Some((parent, child)) = nested(read, other) {
                    problems.push(format!(
                        "{at}: logical fields {name} and {other_name} read {parent} and {child} inside it; a value has one name"
                    ));
                }
            }
        }
    }
}

/// The two dotted paths as (parent, child) when one lies inside the other.
fn nested<'a>(a: &'a str, b: &'a str) -> Option<(&'a str, &'a str)> {
    let inside = |parent: &str, child: &str| {
        child
            .strip_prefix(parent)
            .is_some_and(|rest| rest.starts_with('.'))
    };
    if inside(a, b) {
        Some((a, b))
    } else if inside(b, a) {
        Some((b, a))
    } else {
        None
    }
}

fn slots_of(pieces: &[Piece]) -> impl Iterator<Item = Slot> + '_ {
    pieces.iter().filter_map(|p| match p {
        Piece::Slot(slot) | Piece::AsText(slot) => Some(*slot),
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

fn query_in(text: &str) -> bool {
    template(text).is_ok_and(|pieces| pieces.contains(&Piece::Slot(Slot::Query)))
}

/// Whether every `{cursor}` in a body is the whole value of an object
/// member, never an array item or part of a string.
fn cursor_whole(value: &toml::Value, in_array: bool) -> bool {
    match value {
        toml::Value::String(text) => {
            let pieces = template(text).unwrap_or_default();
            !pieces.contains(&Piece::Slot(Slot::Cursor))
                || (!in_array && pieces == [Piece::Slot(Slot::Cursor)])
        }
        toml::Value::Array(items) => items.iter().all(|v| cursor_whole(v, true)),
        toml::Value::Table(table) => table.values().all(|v| cursor_whole(v, false)),
        _ => true,
    }
}

/// The host of a url, without the port; an IPv6 address keeps its
/// brackets.
fn host(url: &str) -> &str {
    let host = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or_default()
        .split(['/', '?'])
        .next()
        .unwrap_or_default();
    host.rsplit_once(':').map_or(host, |(h, port)| {
        if port.bytes().all(|b| b.is_ascii_digit()) && !h.ends_with(':') {
            h
        } else {
            host
        }
    })
}

fn loopback(url: &str) -> bool {
    matches!(host(url), "localhost" | "127.0.0.1" | "[::1]")
}

#[cfg(test)]
mod tests;
