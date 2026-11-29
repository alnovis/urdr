//! One request of a declarative HTTP source: the URL, parameters and JSON
//! body built from templates, auth from environment variables, no
//! redirects, a timeout, a bounded body, TLS with optional key pins.
//! Errors say what failed, never what the backend or `reqwest` said: either
//! may carry log content or the key.

use std::sync::Arc;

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
use urdr_config::http::{Auth, HttpSource, Method, Piece, Slot, TimeFormat, env_name, template};
use urdr_config::text::ConfigText;

use crate::map::{Map, Times};
use crate::query::{self, Rendered};
use crate::{FetchError, Fetched, Notice, Request, Source, Term, within_window};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HttpError {
    #[error("environment variable {name} is not set")]
    Variable { name: ConfigText },
    #[error("cannot read the CA file {path}")]
    CaFile { path: String },
    #[error("TLS setup failed: {reason}")]
    Tls { reason: &'static str },
    #[error("the request could not be built: {reason}")]
    Build { reason: &'static str },
    #[error("connection failed")]
    Connect,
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
}

/// The values a request's templates take.
pub struct Fill<'a> {
    pub terms: &'a [Term],
    pub key: &'a str,
    pub from: Timestamp,
    pub to: Timestamp,
}

/// A page as the backend returned it, and the field searches done as
/// `contains`.
#[derive(Debug)]
pub struct Page {
    pub body: Vec<u8>,
    pub fallbacks: Vec<String>,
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
        let var = |what: &str| {
            let name = env_name(source, what);
            env(&name).ok_or(HttpError::Variable { name })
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
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(config.timeout.0)
            .gzip(true)
            .tls_backend_preconfigured(tls(config)?)
            .build()
            .map_err(|_| HttpError::Build {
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
        let Rendered { query, fallbacks } = query::render(language, fill.terms);
        let key = query::key(language, fill.key);
        let values = Values {
            query: query.unwrap_or_default(),
            key,
            from: fill.from,
            to: fill.to,
            format: self.config.time_format,
            limit: self.config.page_size.unwrap_or_default(),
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
            params.push((name.as_str(), values.text(value)?));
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
        let mut response = request.send().await.map_err(transport)?;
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
        while let Some(chunk) = response.chunk().await.map_err(transport)? {
            if body.len() + chunk.len() > max {
                return Err(HttpError::TooLarge { max });
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Page { body, fallbacks })
    }
}

/// An HTTP source as a `Source`: one page, mapped, cut to the window.
pub struct HttpFetch {
    client: HttpClient,
    map: Arc<Map>,
    tz: jiff::tz::TimeZone,
}

impl HttpFetch {
    /// `map` is the source's compiled `map`; `env` as in `HttpClient::new`.
    pub fn new(
        source: &str,
        config: &HttpSource,
        map: Arc<Map>,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, HttpError> {
        let tz = jiff::tz::TimeZone::get(&config.tz).map_err(|_| HttpError::Build {
            reason: "the time zone",
        })?;
        Ok(Self {
            client: HttpClient::new(source, config, env)?,
            map,
            tz,
        })
    }
}

impl Source for HttpFetch {
    async fn fetch(&self, request: &Request) -> Result<Fetched, FetchError> {
        let config = &self.client.config;
        let page = self
            .client
            .page(&Fill {
                terms: &request.terms,
                key: &request.key,
                from: request.from,
                to: request.to,
            })
            .await?;
        let mut notices: Vec<Notice> = page
            .fallbacks
            .into_iter()
            .map(|field| Notice::FieldAsText {
                field,
                language: config.query,
            })
            .collect();
        let (map, tz, unit, max) = (
            Arc::clone(&self.map),
            self.tz.clone(),
            config.time_unit,
            request.max_messages,
        );
        let body = page.body;
        // jq on a whole page is CPU work, done off the runtime's threads.
        let messages =
            tokio::task::spawn_blocking(move || map.run(&body, max, &Times { unit, tz: &tz }))
                .await
                .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))?;
        if let Some(page_size) = config.page_size.filter(|&size| messages.len() >= size) {
            notices.push(Notice::PageFull { page_size });
        }
        let (messages, outside) = within_window(messages, request.from, request.to);
        notices.extend(outside);
        Ok(Fetched { messages, notices })
    }
}

fn sensitive(text: &str) -> Result<HeaderValue, HttpError> {
    let mut value = HeaderValue::from_str(text).map_err(|_| HttpError::Build {
        reason: "a credential is not a valid header value",
    })?;
    value.set_sensitive(true);
    Ok(value)
}

fn transport(error: reqwest::Error) -> HttpError {
    if error.is_timeout() {
        HttpError::Timeout
    } else if error.is_connect() {
        HttpError::Connect
    } else {
        HttpError::Transport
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
                Piece::Slot(Slot::Query) => self.query.clone(),
                Piece::Slot(Slot::Key) => self.key.clone(),
                Piece::Slot(Slot::From) => self.time(self.from),
                Piece::Slot(Slot::To) => self.time(self.to),
                Piece::Slot(Slot::Limit) => self.limit.to_string(),
            })
            .collect())
    }

    /// The body as JSON: templates fill string leaves only; a leaf that is
    /// just `{from}` or `{to}` becomes a number when the time format is,
    /// and one that is just `{limit}` always does.
    fn json(&self, value: &toml::Value) -> Result<Value, HttpError> {
        Ok(match value {
            toml::Value::String(text) => match template(text).as_deref() {
                Ok([Piece::Slot(Slot::From)]) if self.format.numeric() => {
                    number(&self.time(self.from))
                }
                Ok([Piece::Slot(Slot::To)]) if self.format.numeric() => number(&self.time(self.to)),
                Ok([Piece::Slot(Slot::Limit)]) => Value::from(self.limit),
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
                    .map(|(k, v)| Ok((k.clone(), self.json(v)?)))
                    .collect::<Result<_, HttpError>>()?,
            ),
        })
    }
}

/// System roots and the configured CA; with pins, a verifier that checks
/// them after the usual chain and host name check, before any request.
fn tls(config: &HttpSource) -> Result<rustls::ClientConfig, HttpError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    if let Some(path) = &config.ca {
        let shown = path.display().to_string();
        let certs = CertificateDer::pem_file_iter(path).map_err(|_| HttpError::CaFile {
            path: shown.clone(),
        })?;
        for cert in certs {
            let cert = cert.map_err(|_| HttpError::CaFile {
                path: shown.clone(),
            })?;
            roots.add(cert).map_err(|_| HttpError::CaFile {
                path: shown.clone(),
            })?;
        }
    }
    let chain = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|_| HttpError::Tls {
            reason: "no trusted roots",
        })?;
    let verifier: Arc<dyn ServerCertVerifier> = if config.pins.is_empty() {
        chain
    } else {
        Arc::new(Pinned {
            chain,
            pins: config.pins.clone(),
        })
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
        match spki_pin(end_entity) {
            Some(pin) if self.pins.contains(&pin) => Ok(verified),
            _ => Err(rustls::Error::General(
                "the server key matches no pin".into(),
            )),
        }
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
mod tests;
