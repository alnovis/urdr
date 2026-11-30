//! `urd sources` (sources.md, "Checking sources"): what each source is and
//! what it needs, and with a probe whether it answers. It prints config,
//! names, counts and the fixed templates of fetch errors: never a secret's
//! value, never what a backend said, never a message.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use jiff::{SignedDuration, Timestamp};
use urdr_config::catalog::Catalog;
use urdr_config::http::{Auth, HttpSource, Paging, QueryLanguage, TlsVerify, Transport, private};
use urdr_config::profile::Profile;
use urdr_config::source::{FileFormat, FileSource as FileConfig, Source as SourceConfig, Span};
use urdr_config::text::ConfigText;
use urdr_model::message::Level;
use urdr_source::file::{FileSource, matches};
use urdr_source::http::{Compiled, HttpError, HttpFetch, ca_certificates};
use urdr_source::{Budget, FetchError, Fetched, Notice, Request, Source, Term, terms};

use crate::error::AppError;
use crate::secrets::{Place, Secrets, taken};
use crate::session::{random_id, source_error};

/// What to send to each source besides describing it.
pub enum Probe<'a> {
    None,
    /// One request that matches nothing: connection, TLS, auth, the shape
    /// of an answer.
    Connection,
    /// The profile's example key over the last hour: the map on real
    /// messages, counted.
    Data {
        profile: &'a str,
    },
}

/// The text to print and whether every source passed.
pub struct Report {
    pub text: String,
    pub ok: bool,
}

/// Every source, or the one named, described and probed.
pub async fn sources(
    catalog: &Catalog,
    only: Option<&str>,
    probe: Probe<'_>,
    secrets: &Secrets,
) -> Result<Report, AppError> {
    let chosen: Vec<(&ConfigText, &SourceConfig)> = match only {
        Some(name) => {
            let found =
                catalog
                    .sources
                    .get_key_value(name)
                    .ok_or_else(|| AppError::UnknownSource {
                        known: catalog.sources.keys().cloned().collect(),
                    })?;
            vec![found]
        }
        None => catalog.sources.iter().collect(),
    };
    let profile = match &probe {
        Probe::Data { profile } => {
            Some(
                catalog
                    .profiles
                    .get(*profile)
                    .ok_or_else(|| AppError::UnknownProfile {
                        known: catalog.profiles.keys().cloned().collect(),
                    })?,
            )
        }
        _ => None,
    };
    let mut report = Report {
        text: match secrets.store_state() {
            Ok(()) => "key store: available\n".to_string(),
            Err(e) => format!("key store: unavailable ({})\n", e.reason()),
        },
        ok: true,
    };
    for (name, source) in chosen {
        let mut lines = Lines::default();
        match source {
            SourceConfig::Http(config) => {
                http(name, config, &probe, profile, secrets, &mut lines).await;
            }
            SourceConfig::File(config) => file(name, config, &probe, profile, &mut lines).await,
        }
        report.ok &= lines.ok;
        report.text.push_str(&lines.text);
    }
    Ok(report)
}

#[derive(Default)]
struct Lines {
    text: String,
    ok: bool,
}

impl Lines {
    fn line(&mut self, text: impl AsRef<str>) {
        self.text.push_str(text.as_ref());
        self.text.push('\n');
    }

    fn problem(&mut self, text: impl AsRef<str>) {
        self.ok = false;
        self.line(text);
    }
}

async fn http(
    name: &ConfigText,
    config: &HttpSource,
    probe: &Probe<'_>,
    profile: Option<&Profile>,
    secrets: &Secrets,
    lines: &mut Lines,
) {
    lines.ok = true;
    lines.line(format!("{name}: http{}", preset(config.preset.as_ref())));
    lines.line(format!(
        "  url {}, tz {}, query {}",
        config.url,
        config.tz,
        language(config.query)
    ));
    lines.line(format!(
        "  limits: max_messages {}, max_window {}, {}, timeout {}, max_fetch_time {}, max_requests {}",
        config.max_messages,
        config.max_window.map_or("none".into(), |s| length(s.0)),
        retention(config.retention),
        length(config.timeout.0),
        length(config.max_fetch_time.0),
        config.max_requests()
    ));
    let paging = match &config.paging {
        None => "none",
        Some(Paging::Offset) => "offset",
        Some(Paging::Cursor { .. }) => "cursor",
        Some(Paging::Time) => "time",
    };
    lines.line(format!(
        "  paging: {paging}, page_size {}",
        config.page_size.map_or("none".into(), |n| n.to_string())
    ));
    let mut warnings = Vec::new();
    match &config.auth {
        None => lines.line("  auth: none"),
        Some(auth) => {
            let mut missing = false;
            let mut states = Vec::new();
            for (kind, variable) in taken(name, Some(auth)) {
                let found = secrets.find(variable.as_str());
                missing |= found.from.is_none();
                states.push(format!(
                    "{variable} {}",
                    found.from.map_or("missing", Place::text)
                ));
                if found.shadowed.contains(&Place::Environment) {
                    warnings.push(format!(
                        "  warning: {variable} in the environment is shadowed by the {}; unset it",
                        found.from.map_or("missing", Place::text)
                    ));
                } else if found.from == Some(Place::Environment) && secrets.store_state().is_ok() {
                    warnings.push(format!(
                        "  warning: {variable} comes from the environment; put it in the key store: urd secret set {name} {kind}"
                    ));
                }
            }
            let text = format!("  auth {}: {}", auth_kind(auth), states.join(", "));
            if missing {
                lines.problem(text);
            } else {
                lines.line(text);
            }
        }
    }
    let plain = config.url.starts_with("http://");
    match config.transport {
        Transport::Public => lines.line("  transport: public"),
        Transport::PrivateNetwork if plain => lines.line(
            "  transport: plain http, private network only (credentials and logs unencrypted on the wire)",
        ),
        Transport::PrivateNetwork => lines.line("  transport: private network only"),
    }
    let verify = match config.tls_verify {
        TlsVerify::Full => "full",
        TlsVerify::PinOnly => "pin-only (no chain or name check)",
        TlsVerify::None => "none (encrypted, server not verified)",
    };
    if !plain || config.ca.is_some() || !config.pins.is_empty() {
        let ca = match &config.ca {
            None => Ok("no ca".to_string()),
            Some(path) => ca_certificates(path)
                .map(|certs| format!("ca {}, {} certificates", path.display(), certs.len()))
                .map_err(|_| format!("ca {} cannot be read as PEM", path.display())),
        };
        let pins = config.pins.len();
        match ca {
            Ok(ca) => lines.line(format!("  tls: {verify}, {ca}, {pins} pins")),
            Err(ca) => lines.problem(format!("  tls: {verify}, {ca}, {pins} pins")),
        }
    }
    let compiled = match Compiled::new(config) {
        Ok(compiled) => {
            let mut names = vec!["map"];
            names.extend(compiled.cursor.as_ref().map(|_| "paging.cursor"));
            names.extend(compiled.total.as_ref().map(|_| "total"));
            names.extend(compiled.errors.as_ref().map(|_| "errors"));
            lines.line(format!("  jq: {} compile", names.join(", ")));
            Some(Arc::new(compiled))
        }
        Err(e) => {
            lines.problem(format!("  jq: {e}"));
            None
        }
    };
    if matches!(probe, Probe::None) {
        return;
    }
    for warning in warnings {
        lines.line(warning);
    }
    let Some(compiled) = compiled else {
        lines.problem("  check: skipped, the jq does not compile");
        return;
    };
    let fetch = match HttpFetch::new(name, config, compiled, |var| secrets.find(var).value) {
        Ok(fetch) => fetch,
        // The auth line above names them already.
        Err(HttpError::Variables { .. }) => {
            lines.problem("  check: skipped, auth variables missing");
            return;
        }
        Err(e) => {
            let error = source_error(name, e.into());
            lines.problem(format!("  check: failed: {}", error.text().as_str()));
            return;
        }
    };
    let started = Instant::now();
    match probe {
        Probe::Data { .. } => {
            let profile = profile.expect("a data probe names a profile");
            let request = data_request(profile, config.max_messages);
            let fetched = fetch.first_page(&request).await;
            data(name, &request, fetched, started, lines);
        }
        _ => {
            let request = connection_request(config.max_messages);
            match fetch.first_page(&request).await {
                Ok(fetched) if fetched.messages.is_empty() => lines.line(format!(
                    "  check: ok in {}{} (connection, auth, response shape); map not exercised on messages",
                    took(started),
                    connected(fetched.peer)
                )),
                Ok(fetched) => lines.line(format!(
                    "  check: ok in {}{}; {} messages mapped for a term that matches nothing",
                    took(started),
                    connected(fetched.peer),
                    fetched.messages.len()
                )),
                Err(e) => failed(name, "check", e, lines),
            }
        }
    }
}

async fn file(
    name: &ConfigText,
    config: &FileConfig,
    probe: &Probe<'_>,
    profile: Option<&Profile>,
    lines: &mut Lines,
) {
    lines.ok = true;
    lines.line(format!("{name}: file{}", preset(config.preset.as_ref())));
    let format = match config.format {
        FileFormat::Jsonl => "jsonl",
        FileFormat::Lines => "lines",
    };
    lines.line(format!(
        "  path {}, format {format}, tz {}",
        config.path.display(),
        config.tz
    ));
    lines.line(format!(
        "  limits: max_messages {}, max_window {}, {}",
        config.max_messages,
        config.max_window.map_or("none".into(), |s| length(s.0)),
        retention(config.retention)
    ));
    if matches!(probe, Probe::None) {
        return;
    }
    let source = match FileSource::new(config) {
        Ok(source) => source,
        Err(e) => return failed(name, "check", e.into(), lines),
    };
    let started = Instant::now();
    match probe {
        Probe::Data { .. } => {
            let profile = profile.expect("a data probe names a profile");
            let request = data_request(profile, config.max_messages);
            let fetched = source.fetch(&request).await;
            data(name, &request, fetched, started, lines);
        }
        _ => {
            let whole = Request {
                terms: Vec::new(),
                key: String::new(),
                from: Timestamp::MIN,
                to: Timestamp::MAX,
                max_messages: usize::MAX,
                budget: Budget::unlimited(),
            };
            match source.fetch(&whole).await {
                Ok(fetched) => lines.line(format!(
                    "  check: ok in {}, {} messages",
                    took(started),
                    fetched.messages.len()
                )),
                Err(e) => failed(name, "check", e, lines),
            }
        }
    }
}

/// A term no log holds, over the last minute, one request.
fn connection_request(max_messages: usize) -> Request {
    let nothing = format!("urdr-check-{:016x}", random_id());
    let now = Timestamp::now();
    Request {
        terms: vec![Term::Contains(nothing.clone())],
        key: nothing,
        from: now - SignedDuration::from_mins(1),
        to: now,
        max_messages,
        budget: Budget::new(1),
    }
}

/// The profile's example key and search over the last hour, one request.
fn data_request(profile: &Profile, max_messages: usize) -> Request {
    let now = Timestamp::now();
    Request {
        terms: terms(&profile.search, &profile.example),
        key: profile.example.to_string(),
        from: now - SignedDuration::from_hours(1),
        to: now,
        max_messages,
        budget: Budget::new(1),
    }
}

/// Counts of a data probe: no value, no field name, not the key.
fn data(
    name: &ConfigText,
    request: &Request,
    fetched: Result<Fetched, FetchError>,
    started: Instant,
    lines: &mut Lines,
) {
    let fetched = match fetched {
        Ok(fetched) => fetched,
        Err(e) => return failed(name, "data", e, lines),
    };
    let messages: Vec<_> = fetched
        .messages
        .iter()
        .filter(|m| matches(m, &request.terms))
        .collect();
    let outside: usize = fetched
        .notices
        .iter()
        .map(|n| match n {
            Notice::OutsideWindow { count, .. } => *count,
            _ => 0,
        })
        .sum();
    if messages.is_empty() {
        lines.line(format!(
            "  data: the example key found nothing in the last hour ({}); map not exercised",
            took(started)
        ));
        return;
    }
    let levels = messages
        .iter()
        .filter(|m| m.level != Level::Unknown)
        .count();
    let keys: BTreeSet<&String> = messages.iter().flat_map(|m| m.fields.keys()).collect();
    let outside = if outside > 0 {
        format!("; {outside} outside the window")
    } else {
        String::new()
    };
    lines.line(format!(
        "  data: mapped {} messages in {}: level set {levels}, fields {} distinct keys{outside}",
        messages.len(),
        took(started),
        keys.len()
    ));
}

fn failed(name: &ConfigText, what: &str, error: FetchError, lines: &mut Lines) {
    let error = source_error(name, error);
    lines.problem(format!("  {what}: failed: {}", error.text().as_str()));
}

fn preset(preset: Option<&ConfigText>) -> String {
    preset.map_or(String::new(), |p| format!(", preset {p}"))
}

fn language(query: QueryLanguage) -> &'static str {
    match query {
        QueryLanguage::Lucene => "lucene",
        QueryLanguage::Logql => "logql",
        QueryLanguage::Sql => "sql",
    }
}

fn auth_kind(auth: &Auth) -> &'static str {
    match auth {
        Auth::Basic => "basic",
        Auth::Bearer => "bearer",
        Auth::Header { .. } => "header",
        Auth::Cookie { .. } => "cookie",
    }
}

/// Unset is said, so the administrator sees it can be filled in.
fn retention(retention: Option<Span>) -> String {
    retention.map_or("retention not set".into(), |s| {
        format!("retention {}", length(s.0))
    })
}

/// A length as the config writes it: `7d`, `30s`, `500ms`.
fn length(length: Duration) -> String {
    if length.subsec_millis() != 0 {
        return format!("{}ms", length.as_millis());
    }
    let seconds = length.as_secs();
    for (unit, size) in [("d", 86_400), ("h", 3_600), ("m", 60)] {
        if seconds >= size && seconds.is_multiple_of(size) {
            return format!("{}{unit}", seconds / size);
        }
    }
    format!("{seconds}s")
}

/// `, connected to 10.20.3.7 (private)`: where the answer came from.
fn connected(peer: Option<std::net::IpAddr>) -> String {
    peer.map_or(String::new(), |address| {
        let kind = if private(address) {
            "private"
        } else {
            "public"
        };
        format!(", connected to {address} ({kind})")
    })
}

fn took(started: Instant) -> String {
    format!("{} ms", started.elapsed().as_millis())
}
