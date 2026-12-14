//! One request of a declarative HTTP source: the URL, parameters and JSON
//! body built from templates, auth from environment variables, no
//! redirects, a timeout, a bounded body, TLS with optional key pins.
//! Errors say what failed, never what the backend or `reqwest` said: either
//! may carry log content or the key.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use jiff::Timestamp;
use reqwest::header::{COOKIE, HeaderName, HeaderValue};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};

use urdr_config::http::{
    Auth, HttpSource, Method, Paging, Piece, QueryLanguage, Slot, TimeFormat, TlsVerify, Transport,
    private, secret_name, template,
};
use urdr_config::text::ConfigText;
use urdr_model::id::{InternalId, identify};
use urdr_model::message::Message;

use crate::map::{self, Map, MapError, Times};
use crate::query::{self, Rendered};
use crate::{Budget, FetchError, Fetched, Notice, Request, Source, Term, within_window};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HttpError {
    #[error("{} not set", names.iter().map(|n| n.as_str()).collect::<Vec<_>>().join(" not set, "))]
    Variables { names: Vec<ConfigText> },
    #[error("cannot read the CA file {path}")]
    CaFile { path: String },
    #[error("TLS setup failed: {reason}")]
    Tls { reason: &'static str },
    #[error("the request could not be built: {reason}")]
    Build { reason: &'static str },
    #[error("connection failed")]
    Connect,
    /// `transport = "private-network"` resolved the name to a public
    /// address and did not connect.
    #[error("{}", public_address(*address, *plain))]
    PublicAddress { address: IpAddr, plain: bool },
    #[error(
        "TLS: the server's certificate is not trusted; set ca, or tls_verify for a private network"
    )]
    Untrusted,
    /// `server` is the server's own pin, public, for updating the config.
    #[error(
        "TLS: the server's key {server} matches no pin; the certificate may have been regenerated"
    )]
    PinMismatch { server: String },
    #[error(
        "no answer within the timeout; HTTPS_PROXY is ignored, a source connects to its url directly"
    )]
    Timeout,
    #[error("redirect {status} refused: a source does not follow redirects")]
    Redirect { status: u16 },
    #[error("the backend answered {status}")]
    Status { status: u16 },
    #[error("a response over max_page_bytes {max}; lower the page limit")]
    TooLarge { max: usize },
    #[error("the request failed")]
    Transport,
    #[error("request budget max_requests {max} spent; narrow the window or raise page_size")]
    Budget { max: usize },
}

/// Paging that cannot go on, and the fetch's time limit.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PagingError {
    #[error(
        "page_size {page_size} messages or more share one timestamp; raise page_size (up to the server limit) or narrow the window"
    )]
    Stall { page_size: usize },
    #[error("a page brought no new messages; the source's paging does not advance")]
    NoProgress,
    #[error("the fetch exceeded max_fetch_time {}; narrow the window", delay(*after))]
    Deadline { after: Duration },
}

/// `120s`, or `500ms` when not whole seconds, as the config writes it.
pub fn delay(after: Duration) -> String {
    if after.subsec_millis() == 0 {
        format!("{}s", after.as_secs())
    } else {
        format!("{}ms", after.as_millis())
    }
}

/// Attempts of one request when the backend answers 429 or 503, and the
/// pauses between them when it sends no `Retry-After` in seconds (a date
/// is not read).
const ATTEMPTS: usize = 3;
const BACKOFF: [Duration; ATTEMPTS - 1] = [Duration::from_secs(1), Duration::from_secs(2)];
const MAX_RETRY_AFTER: Duration = Duration::from_secs(30);

/// The values a request's templates take.
pub struct Fill<'a> {
    pub terms: &'a [Term],
    pub key: &'a str,
    pub from: Timestamp,
    pub to: Timestamp,
    /// Offset paging: the messages fetched so far.
    pub offset: usize,
    /// Cursor paging: the continuation; none on the first page.
    pub cursor: Option<Value>,
    pub budget: Budget,
}

/// A page as the backend returned it, and the field searches done as
/// `contains`.
#[derive(Debug)]
pub struct Page {
    pub body: Vec<u8>,
    pub fallbacks: Vec<String>,
    /// The address the answer came from.
    pub peer: Option<IpAddr>,
}

/// A client for one configured HTTP source.
pub struct HttpClient {
    config: HttpSource,
    client: reqwest::Client,
    auth: Option<Credentials>,
}

enum Credentials {
    Basic {
        user: String,
        password: String,
    },
    Bearer(String),
    Header {
        name: HeaderName,
        value: HeaderValue,
    },
}

impl HttpClient {
    /// Reads the source's secrets from the environment and sets up TLS;
    /// `env` is `std::env::var`, or a map in tests.
    pub fn new(
        source: &str,
        config: &HttpSource,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, HttpError> {
        Self::with_lookup(source, config, env, system_lookup)
    }

    /// `new` with the lookup of private-network names given.
    pub(crate) fn with_lookup(
        source: &str,
        config: &HttpSource,
        env: impl Fn(&str) -> Option<String>,
        lookup: Lookup,
    ) -> Result<Self, HttpError> {
        // Every missing variable is named at once; an empty one is missing,
        // but for the password of basic auth.
        let prefix = config.secret_prefix(source);
        if let Some(auth) = &config.auth {
            let names: Vec<ConfigText> = parts(auth)
                .iter()
                .filter(|what| {
                    env(&secret_name(&prefix, what))
                        .is_none_or(|value| value.is_empty() && !may_be_empty(auth, what))
                })
                .map(|what| secret_name(&prefix, what))
                .collect();
            if !names.is_empty() {
                return Err(HttpError::Variables { names });
            }
        }
        let var = |what: &str| {
            let name = secret_name(&prefix, what);
            env(&name).ok_or(HttpError::Variables { names: vec![name] })
        };
        let auth = match &config.auth {
            None => None,
            Some(Auth::Basic) => Some(Credentials::Basic {
                user: var("USER")?,
                password: var("PASSWORD")?,
            }),
            Some(Auth::Bearer) => Some(Credentials::Bearer(var("TOKEN")?)),
            Some(Auth::Header { name }) => Some(Credentials::Header {
                name: HeaderName::try_from(name.as_str()).map_err(|_| HttpError::Build {
                    reason: "auth header name",
                })?,
                value: sensitive(&var("TOKEN")?)?,
            }),
            Some(Auth::Cookie { name }) => Some(Credentials::Header {
                name: COOKIE,
                value: sensitive(&format!("{name}={}", var("TOKEN")?))?,
            }),
        };
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(config.timeout.0)
            .gzip(true)
            .tls_backend_preconfigured(tls(config)?);
        if config.transport == Transport::PrivateNetwork {
            builder = builder.dns_resolver(PrivateOnly { lookup });
        }
        let client = builder.build().map_err(|_| HttpError::Build {
            reason: "the HTTP client",
        })?;
        Ok(Self {
            config: config.clone(),
            client,
            auth,
        })
    }

    /// One request with the templates filled; the body is read up to
    /// `max_page_bytes`.
    pub async fn page(&self, fill: &Fill<'_>) -> Result<Page, HttpError> {
        let language = self.config.query;
        // A SQL template takes the terms only through {query}; without it
        // the key alone goes, as it always did.
        let rendered = if language == QueryLanguage::Sql && self.config.uses_query() {
            query::sql(fill.terms)
        } else {
            query::render(language, fill.terms, self.config.filter.as_ref())
        };
        let Rendered {
            query,
            fallbacks,
            bindings,
        } = rendered.map_err(|_| HttpError::Build {
            reason: "the search terms",
        })?;
        let key = query::key(language, fill.key);
        let values = Values {
            query: query.unwrap_or_default(),
            key,
            from: fill.from,
            to: fill.to,
            format: self.config.time_format,
            limit: self.config.page_size.unwrap_or_default(),
            offset: fill.offset,
            cursor: fill.cursor.clone(),
        };
        let url = format!(
            "{}{}",
            self.config.url.trim_end_matches('/'),
            self.config.request.path
        );
        let mut request = match self.config.request.method {
            Method::Get => self.client.get(&url),
            Method::Post => self.client.post(&url),
        };
        let mut params = Vec::new();
        for (name, value) in &self.config.request.params {
            if !values.left_out(value) {
                params.push((name.clone(), values.text(value)?));
            }
        }
        // ClickHouse's HTTP interface takes a bound value as param_<name>.
        for (name, value) in bindings {
            params.push((format!("param_{name}"), escaped_parameter(&value)));
        }
        request = request.query(&params);
        for (name, value) in &self.config.request.headers {
            request = request.header(name.as_str(), value.as_str());
        }
        if let Some(body) = &self.config.request.body {
            let body = values.json(body)?;
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(
                    serde_json::to_vec(&body)
                        .map_err(|_| HttpError::Build { reason: "the body" })?,
                );
        }
        request = match &self.auth {
            None => request,
            Some(Credentials::Basic { user, password }) => request.basic_auth(user, Some(password)),
            Some(Credentials::Bearer(token)) => request.bearer_auth(token),
            Some(Credentials::Header { name, value }) => request.header(name, value.clone()),
        };
        let plain = self.config.url.starts_with("http://");
        let mut attempt = 0;
        let mut response = loop {
            if !fill.budget.take() {
                return Err(HttpError::Budget {
                    max: fill.budget.max(),
                });
            }
            let once = request.try_clone().ok_or(HttpError::Build {
                reason: "a request to repeat",
            })?;
            let response = once.send().await.map_err(|e| transport(e, plain))?;
            let busy = matches!(response.status().as_u16(), 429 | 503);
            if busy && attempt + 1 < ATTEMPTS {
                let wait = retry_after(response.headers()).unwrap_or(BACKOFF[attempt]);
                drop(response);
                tokio::time::sleep(wait).await;
                attempt += 1;
                continue;
            }
            break response;
        };
        let peer = response.remote_addr().map(|a| a.ip());
        let status = response.status();
        if status.is_redirection() {
            return Err(HttpError::Redirect {
                status: status.as_u16(),
            });
        }
        if !status.is_success() {
            return Err(HttpError::Status {
                status: status.as_u16(),
            });
        }
        let max = self.config.max_page_bytes;
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| transport(e, plain))? {
            if body.len() + chunk.len() > max {
                return Err(HttpError::TooLarge { max });
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Page {
            body,
            fallbacks,
            peer,
        })
    }
}

/// A source's compiled jq: its `map`, the `cursor` of cursor paging, and
/// the counts `total` and `errors`.
pub struct Compiled {
    pub map: Map,
    pub cursor: Option<Map>,
    pub total: Option<Map>,
    pub errors: Option<Map>,
}

impl Compiled {
    /// Every expression compiled, or what is wrong and in which.
    pub fn new(config: &HttpSource) -> Result<Self, String> {
        let compile =
            |field: &str, code: &str| Map::compile(code).map_err(|e| format!("{field}: {e}"));
        let cursor = match &config.paging {
            Some(Paging::Cursor { cursor }) => Some(compile("paging.cursor", cursor)?),
            _ => None,
        };
        let map = match (&config.map, &config.records, &config.mapping) {
            (Some(map), _, _) => compile("map", map)?,
            (None, Some(records), Some(mapping)) => {
                Map::records(records, mapping.clone()).map_err(|e| format!("records: {e}"))?
            }
            // Loading refuses a source without either.
            _ => return Err("map: none, and no records with [mapping]".into()),
        };
        Ok(Self {
            map,
            cursor,
            total: config
                .total
                .as_deref()
                .map(|c| compile("total", c))
                .transpose()?,
            errors: config
                .errors
                .as_deref()
                .map(|c| compile("errors", c))
                .transpose()?,
        })
    }
}

/// What one page gives: its messages, the next cursor and the total count.
struct Mapped {
    messages: Vec<Message>,
    cursor: Option<Value>,
    total: Option<usize>,
}

/// An HTTP source as a `Source`: pages, mapped, cut to the window.
pub struct HttpFetch {
    client: HttpClient,
    jq: Arc<Compiled>,
    tz: jiff::tz::TimeZone,
}

impl HttpFetch {
    /// `jq` is the source's compiled jq; `env` as in `HttpClient::new`.
    pub fn new(
        source: &str,
        config: &HttpSource,
        jq: Arc<Compiled>,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, HttpError> {
        let tz = jiff::tz::TimeZone::get(&config.tz).map_err(|_| HttpError::Build {
            reason: "the time zone",
        })?;
        Ok(Self {
            client: HttpClient::new(source, config, env)?,
            jq,
            tz,
        })
    }

    /// The pages of a request one after another, until a short page, no
    /// cursor, or a refusal.
    async fn pages(&self, request: &Request) -> Result<Fetched, FetchError> {
        let config = &self.client.config;
        let max = request.max_messages;
        let mut paged = Paged {
            fill: Fill {
                terms: &request.terms,
                key: &request.key,
                from: request.from,
                to: request.to,
                offset: 0,
                cursor: None,
                budget: request.budget.clone(),
            },
            messages: Vec::new(),
            before: Vec::new(),
        };
        let mut notices = Vec::new();
        let mut first = true;
        let mut peer = None;
        loop {
            let page = self.client.page(&paged.fill).await?;
            peer = page.peer.or(peer);
            if std::mem::take(&mut first) {
                notices.extend(page.fallbacks.into_iter().map(|field| Notice::FieldAsText {
                    field,
                    language: config.query,
                }));
            }
            // Time paging brings the boundary again, so it gets that much
            // more room; the count after the duplicates go is what counts.
            let room = max.saturating_sub(paged.messages.len()) + paged.before.len();
            let mapped = self.map(page.body, room).await.map_err(|e| match e {
                MapError::TooMany { .. } => MapError::TooMany { max },
                other => other,
            })?;
            // The first page's total counts everything the query matches.
            match mapped.total {
                Some(count)
                    if paged.messages.is_empty() && paged.before.is_empty() && count > max =>
                {
                    return Err(FetchError::TooMany { count, max });
                }
                _ => {}
            }
            let (outputs, next) = (mapped.messages, mapped.cursor);
            let full = config.page_size.is_some_and(|size| outputs.len() >= size);
            let page_size = config.page_size.unwrap_or_default();
            let more = match &config.paging {
                None => {
                    if full {
                        notices.push(Notice::PageFull { page_size });
                    }
                    paged.messages.extend(outputs);
                    false
                }
                Some(Paging::Offset | Paging::Cursor { .. }) => {
                    let cursor = matches!(config.paging, Some(Paging::Cursor { .. }));
                    paged.by_count(outputs, next, full, cursor)?
                }
                Some(Paging::Time) => paged.by_time(outputs, full, page_size)?,
            };
            // After the page is taken, twins at a time boundary dropped.
            if paged.messages.len() > max {
                return Err(MapError::TooMany { max }.into());
            }
            if !more {
                break;
            }
        }
        let (messages, outside) = within_window(paged.messages, request.from, request.to);
        notices.extend(outside);
        Ok(Fetched {
            messages,
            notices,
            peer,
        })
    }

    /// The first page of a request alone, mapped and cut to the window,
    /// within `max_fetch_time`: what `urd sources --check` probes with.
    pub async fn first_page(&self, request: &Request) -> Result<Fetched, FetchError> {
        let after = self.client.config.max_fetch_time.0;
        let one = async {
            let fill = Fill {
                terms: &request.terms,
                key: &request.key,
                from: request.from,
                to: request.to,
                offset: 0,
                cursor: None,
                budget: request.budget.clone(),
            };
            let page = self.client.page(&fill).await?;
            let language = self.client.config.query;
            let mut notices: Vec<Notice> = page
                .fallbacks
                .into_iter()
                .map(|field| Notice::FieldAsText { field, language })
                .collect();
            let mapped = self.map(page.body, request.max_messages).await?;
            let (messages, outside) = within_window(mapped.messages, request.from, request.to);
            notices.extend(outside);
            Ok(Fetched {
                messages,
                notices,
                peer: page.peer,
            })
        };
        tokio::time::timeout(after, one)
            .await
            .unwrap_or(Err(PagingError::Deadline { after }.into()))
    }

    /// `map`, and `cursor` when paging has one, over one page: jq on a
    /// whole page is CPU work, done off the runtime's threads. A LogQL
    /// answer loses the labels the JSON search keeps for itself before any
    /// expression reads it, so one record has one id whichever query
    /// brought it, whatever the map does with labels.
    async fn map(&self, body: Vec<u8>, room: usize) -> Result<Mapped, MapError> {
        let (jq, tz, unit) = (
            Arc::clone(&self.jq),
            self.tz.clone(),
            self.client.config.time_unit,
        );
        let logql = self.client.config.query == QueryLanguage::Logql;
        tokio::task::spawn_blocking(move || {
            let mut input = map::parse(&body)?;
            if logql {
                map::drop_keys(&mut input, query::reserved_label);
            }
            if let Some(errors) = &jq.errors {
                let count = errors.count(input.clone(), "errors")?;
                if count > 0 {
                    return Err(MapError::Reported { count });
                }
            }
            let total = match &jq.total {
                Some(total) => Some(total.count(input.clone(), "total")?),
                None => None,
            };
            let cursor = match &jq.cursor {
                Some(cursor) => cursor.cursor(input.clone())?,
                None => None,
            };
            // A total over the limit refuses before the page is mapped.
            let messages = match total {
                Some(total) if total > room => Vec::new(),
                _ => jq.map.messages(input, room, &Times { unit, tz: &tz })?,
            };
            Ok(Mapped {
                messages,
                cursor,
                total,
            })
        })
        .await
        .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))
    }
}

/// `value` as ClickHouse reads a query parameter, in its escaped format:
/// a backslash starts an escape there, so a value's own backslash, tab,
/// line break, carriage return and NUL are written as escapes; the URL
/// encoding comes after.
fn escaped_parameter(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\0' => out.push_str("\\0"),
            c => out.push(c),
        }
    }
    out
}

/// What changes from one page to the next: the request's fill, the
/// messages taken, and the page before (offset, cursor) or the messages at
/// its last timestamp (time).
struct Paged<'a> {
    fill: Fill<'a>,
    messages: Vec<Message>,
    before: Vec<InternalId>,
}

impl Paged<'_> {
    /// Offset or cursor paging: a page the same as the one before is
    /// refused. Returns whether another page follows.
    fn by_count(
        &mut self,
        outputs: Vec<Message>,
        next: Option<Value>,
        full: bool,
        cursor: bool,
    ) -> Result<bool, FetchError> {
        let ids = ids(&outputs);
        if !ids.is_empty() && ids == self.before {
            return Err(PagingError::NoProgress.into());
        }
        self.fill.offset += outputs.len();
        self.messages.extend(outputs);
        if !full || (cursor && next.is_none()) {
            return Ok(false);
        }
        self.fill.cursor = next;
        self.before = ids;
        Ok(true)
    }

    /// Time paging: the next page starts at this one's last timestamp, so
    /// messages taken there already are dropped when they come again; a
    /// full page that does not move on is refused. Returns whether another
    /// page follows.
    fn by_time(
        &mut self,
        outputs: Vec<Message>,
        full: bool,
        page_size: usize,
    ) -> Result<bool, FetchError> {
        let latest = outputs.iter().map(|m| m.time).max();
        if full && latest <= Some(self.fill.from) {
            return Err(PagingError::Stall { page_size }.into());
        }
        let at_latest: Vec<Message> = outputs
            .iter()
            .filter(|m| Some(m.time) == latest)
            .cloned()
            .collect();
        let (at_from, rest): (Vec<_>, Vec<_>) =
            outputs.into_iter().partition(|m| m.time == self.fill.from);
        self.messages.extend(rest);
        self.messages.extend(
            identify(at_from)
                .into_iter()
                .filter(|(id, _)| !self.before.contains(id))
                .map(|(_, m)| m),
        );
        match latest {
            Some(latest) if full => {
                self.before = ids(&at_latest);
                self.fill.from = latest;
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

/// The ids of a page's messages, in order, to compare pages.
fn ids(messages: &[Message]) -> Vec<InternalId> {
    let mut ids: Vec<InternalId> = identify(messages.to_vec())
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    ids.sort();
    ids
}

impl Source for HttpFetch {
    /// All pages within `max_fetch_time`.
    async fn fetch(&self, request: &Request) -> Result<Fetched, FetchError> {
        let after = self.client.config.max_fetch_time.0;
        tokio::time::timeout(after, self.pages(request))
            .await
            .unwrap_or(Err(PagingError::Deadline { after }.into()))
    }
}

/// `Retry-After` in seconds, at most `MAX_RETRY_AFTER`; a date is not read.
fn retry_after(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    let seconds: u64 = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()?;
    Some(Duration::from_secs(seconds).min(MAX_RETRY_AFTER))
}

/// The environment variables an auth reads under a prefix of secrets
/// (`HttpSource::secret_prefix`).
pub fn secrets(prefix: &str, auth: &Auth) -> Vec<ConfigText> {
    parts(auth)
        .iter()
        .map(|what| secret_name(prefix, what))
        .collect()
}

/// The secrets `auth` takes, by kind.
fn parts(auth: &Auth) -> &'static [&'static str] {
    match auth {
        Auth::Basic => &["USER", "PASSWORD"],
        Auth::Bearer | Auth::Header { .. } | Auth::Cookie { .. } => &["TOKEN"],
    }
}

/// Whether secret `kind` (`user`, `password`, `token`, any case) of `auth`
/// may be set empty: the password of basic auth alone, for a server's user
/// that has none. Missing is never allowed.
pub fn may_be_empty(auth: &Auth, kind: &str) -> bool {
    matches!(auth, Auth::Basic) && kind.eq_ignore_ascii_case("PASSWORD")
}

/// The certificates of a CA file, as `ca` names it.
pub fn ca_certificates(path: &std::path::Path) -> Result<Vec<CertificateDer<'static>>, HttpError> {
    let failed = || HttpError::CaFile {
        path: path.display().to_string(),
    };
    CertificateDer::pem_file_iter(path)
        .map_err(|_| failed())?
        .map(|cert| cert.map_err(|_| failed()))
        .collect()
}

fn sensitive(text: &str) -> Result<HeaderValue, HttpError> {
    let mut value = HeaderValue::from_str(text).map_err(|_| HttpError::Build {
        reason: "a credential is not a valid header value",
    })?;
    value.set_sensitive(true);
    Ok(value)
}

fn public_address(address: IpAddr, plain: bool) -> String {
    if plain {
        format!("plain http to a public address {address}; use https")
    } else {
        format!(
            "{address} is a public address; transport = \"private-network\" connects only to private ones"
        )
    }
}

/// A failed request as the step that failed. The cause is looked for in
/// the error's chain by type: the private-network resolver's refusal, an
/// untrusted certificate, a pin mismatch. Nothing the server sent is in
/// any of them.
fn transport(error: reqwest::Error, plain: bool) -> HttpError {
    if error.is_timeout() {
        return HttpError::Timeout;
    }
    let mut source = std::error::Error::source(&error);
    while let Some(cause) = source {
        // An io::Error hides what it wraps from source(): unwrap each layer
        // (rustls' errors come two layers deep).
        let mut layers = vec![cause];
        while let Some(inner) = layers
            .last()
            .and_then(|e| e.downcast_ref::<std::io::Error>())
            .and_then(|io| io.get_ref())
        {
            layers.push(inner as &(dyn std::error::Error + 'static));
        }
        for found in layers {
            if let Some(PublicAddress(address)) = found.downcast_ref::<PublicAddress>() {
                return HttpError::PublicAddress {
                    address: *address,
                    plain,
                };
            }
            match found.downcast_ref::<rustls::Error>() {
                Some(rustls::Error::InvalidCertificate(_)) => return HttpError::Untrusted,
                Some(rustls::Error::General(message)) if message.starts_with(PIN_MISMATCH) => {
                    return HttpError::PinMismatch {
                        server: message[PIN_MISMATCH.len()..].to_string(),
                    };
                }
                _ => {}
            }
        }
        source = cause.source();
    }
    if error.is_connect() {
        HttpError::Connect
    } else {
        HttpError::Transport
    }
}

/// The resolver's refusal: the name gave a public address.
#[derive(Debug, thiserror::Error)]
#[error("{0} is a public address")]
pub struct PublicAddress(pub IpAddr);

/// How a name's addresses are found: the system's resolver, or a fake in
/// tests.
pub(crate) type Lookup = fn(&str) -> std::io::Result<Vec<IpAddr>>;

fn system_lookup(name: &str) -> std::io::Result<Vec<IpAddr>> {
    use std::net::ToSocketAddrs;
    Ok((name, 0).to_socket_addrs()?.map(|a| a.ip()).collect())
}

/// The resolver of `transport = "private-network"`: the name is resolved
/// as the connection is made, and the connection goes to exactly the
/// addresses checked. One public address among them refuses the name
/// whole: a name that also points outside is suspect, and keeping only the
/// private ones would hide a rebinding.
struct PrivateOnly {
    lookup: Lookup,
}

impl reqwest::dns::Resolve for PrivateOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let (lookup, name) = (self.lookup, name.as_str().to_string());
        Box::pin(async move {
            let found = tokio::task::spawn_blocking(move || lookup(&name))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)??;
            if let Some(public) = found.iter().find(|a| !private(**a)) {
                return Err(Box::new(PublicAddress(*public)) as _);
            }
            let addresses: reqwest::dns::Addrs =
                Box::new(found.into_iter().map(|a| SocketAddr::new(a, 0)));
            Ok(addresses)
        })
    }
}

/// What the placeholders of one request stand for.
struct Values {
    query: String,
    key: String,
    from: Timestamp,
    to: Timestamp,
    format: TimeFormat,
    /// `page_size`; the config check keeps `{limit}` out without it.
    limit: usize,
    offset: usize,
    cursor: Option<Value>,
}

/// An epoch number as a JSON number.
fn number(digits: &str) -> Value {
    serde_json::from_str(digits).unwrap_or(Value::Null)
}

impl Values {
    fn time(&self, at: Timestamp) -> String {
        match self.format {
            TimeFormat::Rfc3339 => at.strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            TimeFormat::EpochS => at.as_second().to_string(),
            TimeFormat::EpochMs => at.as_millisecond().to_string(),
            TimeFormat::EpochNs => at.as_nanosecond().to_string(),
        }
    }

    fn text(&self, text: &str) -> Result<String, HttpError> {
        let pieces = template(text).map_err(|_| HttpError::Build {
            reason: "a template",
        })?;
        Ok(pieces
            .iter()
            .map(|piece| match piece {
                Piece::Text(text) => text.clone(),
                Piece::Slot(slot) | Piece::AsText(slot) => match slot {
                    Slot::Query => self.query.clone(),
                    Slot::Key => self.key.clone(),
                    Slot::From => self.time(self.from),
                    Slot::To => self.time(self.to),
                    Slot::Limit => self.limit.to_string(),
                    Slot::Offset => self.offset.to_string(),
                    Slot::Cursor => match &self.cursor {
                        Some(Value::String(text)) => text.clone(),
                        Some(value) => value.to_string(),
                        None => String::new(),
                    },
                },
            })
            .collect())
    }

    /// A parameter or body member that is just `{cursor}`, on the first
    /// page: left out whole.
    fn left_out(&self, text: &str) -> bool {
        self.cursor.is_none() && template(text).as_deref() == Ok(&[Piece::Slot(Slot::Cursor)][..])
    }

    /// The body as JSON: templates fill string leaves only; a leaf that is
    /// just `{from}` or `{to}` becomes a number when the time format is,
    /// one that is just `{limit}` or `{offset}` always does, and one that is
    /// just `{cursor}` takes the cursor's JSON value.
    fn json(&self, value: &toml::Value) -> Result<Value, HttpError> {
        Ok(match value {
            toml::Value::String(text) => match template(text).as_deref() {
                Ok([Piece::Slot(Slot::From)]) if self.format.numeric() => {
                    number(&self.time(self.from))
                }
                Ok([Piece::Slot(Slot::To)]) if self.format.numeric() => number(&self.time(self.to)),
                Ok([Piece::Slot(Slot::Limit)]) => Value::from(self.limit),
                Ok([Piece::Slot(Slot::Offset)]) => Value::from(self.offset),
                Ok([Piece::Slot(Slot::Cursor)]) => self.cursor.clone().unwrap_or(Value::Null),
                _ => Value::String(self.text(text)?),
            },
            toml::Value::Integer(n) => Value::from(*n),
            toml::Value::Float(f) => Value::from(*f),
            toml::Value::Boolean(b) => Value::from(*b),
            toml::Value::Datetime(d) => Value::String(d.to_string()),
            toml::Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|item| self.json(item))
                    .collect::<Result<_, _>>()?,
            ),
            toml::Value::Table(table) => Value::Object(
                table
                    .iter()
                    .filter(|(_, v)| !v.as_str().is_some_and(|text| self.left_out(text)))
                    .map(|(k, v)| Ok((k.clone(), self.json(v)?)))
                    .collect::<Result<_, HttpError>>()?,
            ),
        })
    }
}

/// System roots and the configured CA; with pins, a verifier that checks
/// them after the usual chain and host name check, before any request.
/// `tls_verify` other than full drops the chain and name check: only the
/// pin, or nothing.
fn tls(config: &HttpSource) -> Result<rustls::ClientConfig, HttpError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let algorithms = provider.signature_verification_algorithms;
    let verifier: Arc<dyn ServerCertVerifier> = match config.tls_verify {
        TlsVerify::Full => full(config, &provider)?,
        TlsVerify::PinOnly => Arc::new(PinOnly {
            pins: config.pins.clone(),
            algorithms,
        }),
        TlsVerify::None => Arc::new(Unverified { algorithms }),
    };
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| HttpError::Tls {
            reason: "protocol versions",
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

/// The full check: a chain to the system roots or `ca`, the host name, and
/// the pins when there are some.
fn full(
    config: &HttpSource,
    provider: &Arc<rustls::crypto::CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, HttpError> {
    let mut roots = RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    if let Some(path) = &config.ca {
        for cert in ca_certificates(path)? {
            roots.add(cert).map_err(|_| HttpError::CaFile {
                path: path.display().to_string(),
            })?;
        }
    }
    let chain = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|_| HttpError::Tls {
            reason: "no trusted roots",
        })?;
    Ok(if config.pins.is_empty() {
        chain
    } else {
        Arc::new(Pinned {
            chain,
            pins: config.pins.clone(),
        })
    })
}

/// How a pin mismatch reads in rustls' error, so the client can name it:
/// the message carries the server's own pin, public, for updating.
const PIN_MISMATCH: &str = "pin mismatch: ";

fn pin_check(pins: &[String], end_entity: &CertificateDer<'_>) -> Result<(), rustls::Error> {
    match spki_pin(end_entity) {
        Some(pin) if pins.contains(&pin) => Ok(()),
        Some(pin) => Err(rustls::Error::General(format!("{PIN_MISMATCH}{pin}"))),
        None => Err(rustls::Error::General(
            "no public key in the certificate".into(),
        )),
    }
}

/// `tls_verify = "pin-only"`: no chain, no name; the server's key must
/// match a pin. Handshake signatures are still checked.
#[derive(Debug)]
struct PinOnly {
    pins: Vec<String>,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinOnly {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        pin_check(&self.pins, end_entity).map(|()| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// `tls_verify = "none"`: encryption without checking who the server is.
/// Handshake signatures are still checked.
#[derive(Debug)]
struct Unverified {
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Unverified {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// The usual verification, then one of the SPKI pins must match the
/// server's key.
#[derive(Debug)]
struct Pinned {
    chain: Arc<WebPkiServerVerifier>,
    pins: Vec<String>,
}

/// The pin of a certificate's key, as curl writes it.
pub fn spki_pin(cert: &CertificateDer<'_>) -> Option<String> {
    let parsed = rustls::server::ParsedCertificate::try_from(cert).ok()?;
    let digest = Sha256::digest(parsed.subject_public_key_info().as_ref());
    Some(format!(
        "sha256//{}",
        base64::engine::general_purpose::STANDARD.encode(digest)
    ))
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.chain.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        pin_check(&self.pins, end_entity).map(|()| verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.chain.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.chain.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.chain.supported_verify_schemes()
    }
}

#[cfg(test)]
pub(crate) mod tests;
