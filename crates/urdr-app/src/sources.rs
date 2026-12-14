//! `urd sources` (sources.md, "Checking sources"): what each source is and
//! what it needs, and with a probe whether it answers. It prints config,
//! names, counts and the fixed templates of fetch errors: never a secret's
//! value, never what a backend said, never a message.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use jiff::{SignedDuration, Timestamp};
use urdr_config::catalog::Catalog;
use urdr_config::http::{
    Auth, FieldSearch, Filter, HttpSource, Method, Paging, QueryLanguage, TimeFormat, TimeUnit,
    TlsVerify, Transport, private,
};
use urdr_config::source::{
    FileFormat, FileSource as FileConfig, Origin, Origins, Source as SourceConfig, Span,
};
use urdr_config::text::ConfigText;
use urdr_model::id::Scope;
use urdr_model::message::{Level, Message};
use urdr_source::file::FileSource;
use urdr_source::http::{Compiled, HttpError, HttpFetch, ca_certificates};
use urdr_source::{Budget, FetchError, Fetched, Notice, Request, Source, Term, terms};

use crate::error::AppError;
use crate::pipeline::{Prepared, Terms};
use crate::secrets::{Place, Secrets, State, taken};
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
            let (name, profile) = catalog.profiles.get_key_value(*profile).ok_or_else(|| {
                AppError::UnknownProfile {
                    known: catalog.profiles.keys().cloned().collect(),
                }
            })?;
            Some((name, profile))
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
        // What a data probe sends and checks exactly, as a timeline would;
        // a profile that does not fit the source is refused before any
        // request.
        let asked = profile.map(
            |(profile_name, profile)| -> Result<DataTerms, &ConfigText> {
                let plan = Terms::new(&catalog.config, profile, name.as_str(), source)
                    .map_err(|_| profile_name)?;
                let prepared = plan
                    .prepare(terms(&profile.search, &profile.example))
                    .map_err(|_| profile_name)?;
                Ok(DataTerms {
                    key: profile.example.to_string(),
                    prepared,
                    plan,
                })
            },
        );
        let (asked, refused) = match asked {
            Some(Err(profile_name)) => {
                lines.problem(format!(
                    "{name}: profile {profile_name} does not fit this source: run urd profile check <file> --source {name}"
                ));
                (None, true)
            }
            Some(Ok(asked)) => (Some(asked), false),
            None => (None, false),
        };
        match source {
            _ if refused => {}
            SourceConfig::Http(config) => {
                http(name, config, &probe, asked.as_ref(), secrets, &mut lines).await;
            }
            SourceConfig::File(config) => {
                file(name, config, &probe, asked.as_ref(), &mut lines).await;
            }
        }
        report.ok &= lines.ok;
        report.text.push_str(&lines.text);
    }
    Ok(report)
}

/// What a data probe asks a source for: the profile's example key, and
/// the terms for the backend and for the exact check.
struct DataTerms<'a> {
    key: String,
    prepared: Prepared,
    /// What a page goes through, as in a timeline.
    plan: Terms<'a>,
}

/// `urd sources NAME --show`: the settings one source runs with, each with
/// where it comes from. Offline: no request, and no secret store, since it
/// takes none; secrets by name only. The connection shows scheme, host and
/// port; the request its method and the names of its parameters, headers
/// and top-level body keys, never a value, since any of them may hold an id
/// or a secret written into the config.
pub fn show(catalog: &Catalog, name: &str) -> Result<String, AppError> {
    let (name, source) =
        catalog
            .sources
            .get_key_value(name)
            .ok_or_else(|| AppError::UnknownSource {
                known: catalog.sources.keys().cloned().collect(),
            })?;
    let origins = catalog.origins.get(name).cloned().unwrap_or_default();
    let shown = Shown(&origins);
    let mut lines = Lines::default();
    let defined = origin(&Origin::Source(origins.file.clone()));
    match source {
        SourceConfig::Http(config) => show_http(name, config, &shown, &defined, &mut lines),
        SourceConfig::File(config) => show_file(name, config, &shown, &defined, &mut lines),
    }
    Ok(lines.text)
}

/// Where the settings of one source come from, as `show` prints it.
struct Shown<'a>(&'a Origins);

impl Shown<'_> {
    /// A top-level setting.
    fn at(&self, key: &str) -> String {
        origin(&self.0.of(&[key]))
    }

    /// A node by its path of keys.
    fn under(&self, path: &[&str]) -> String {
        origin(&self.0.of(path))
    }

    /// The keys of a table, each with where it comes from, or none.
    fn keys(&self, table: &[&str]) -> String {
        let found: Vec<String> = self
            .0
            .keys_under(table)
            .into_iter()
            .map(|(key, from)| format!("{key} ({})", origin(&from)))
            .collect();
        if found.is_empty() {
            "none".to_string()
        } else {
            found.join(", ")
        }
    }
}

fn show_http(
    name: &ConfigText,
    config: &HttpSource,
    shown: &Shown,
    defined: &str,
    lines: &mut Lines,
) {
    let on = shown
        .0
        .base
        .as_ref()
        .map_or(String::new(), |base| format!(" on {base}"));
    lines.line(format!(
        "{name}: http{}{on}, defined in {defined}",
        preset(config.preset.as_ref())
    ));
    http_connection(name, config, shown, lines);
    http_request(config, shown, lines);
    http_reading(config, shown, lines);
    http_limits(config, shown, lines);
}

/// Where the source is reached, how its certificate is checked, its auth.
fn http_connection(name: &ConfigText, config: &HttpSource, shown: &Shown, lines: &mut Lines) {
    lines.line(format!(
        "  connection {} ({})",
        connection(&config.url),
        shown.at("url")
    ));
    lines.line(format!(
        "  transport {} ({}), tls_verify {} ({}), ca {} ({}), pins {} ({})",
        transport(config.transport),
        shown.at("transport"),
        tls_verify(config.tls_verify),
        shown.at("tls_verify"),
        if config.ca.is_some() { "set" } else { "none" },
        shown.at("ca"),
        config.pins.len(),
        shown.at("pins")
    ));
    match &config.auth {
        None => lines.line(format!("  auth none ({})", shown.at("auth"))),
        Some(auth) => {
            let names: Vec<String> = taken(&config.secret_prefix(name), Some(auth))
                .into_iter()
                .map(|(_, variable)| variable.to_string())
                .collect();
            let set = config.credentials.as_ref().map_or(String::new(), |set| {
                format!(", credentials {set} ({})", shown.at("credentials"))
            });
            lines.line(format!(
                "  auth {} ({}){set}: secrets {}",
                auth_kind(auth),
                shown.at("auth"),
                names.join(", ")
            ));
        }
    }
}

/// The request by method and the names of its parts, and the filter.
fn http_request(config: &HttpSource, shown: &Shown, lines: &mut Lines) {
    let method = match config.request.method {
        Method::Get => "GET",
        Method::Post => "POST",
    };
    lines.line(format!(
        "  request {method} ({}), path set ({})",
        shown.under(&["request", "method"]),
        shown.under(&["request", "path"])
    ));
    lines.line(format!(
        "    params: {}",
        shown.keys(&["request", "params"])
    ));
    lines.line(format!(
        "    headers: {}",
        shown.keys(&["request", "headers"])
    ));
    let body = match config.request.body_kind() {
        "none" => "none".to_string(),
        "object" => format!("object: {}", shown.keys(&["request", "body"])),
        kind => format!("{kind} ({})", shown.under(&["request", "body"])),
    };
    lines.line(format!("    body: {body}"));
    // The field only: its value may name a tenant.
    if let Some(filter) = &config.filter {
        lines.line(format!(
            "  filter field {} ({})",
            filter.field,
            shown.at("filter")
        ));
    }
}

/// How the answer is read: logical fields, the query language and times,
/// the jq programs and the mapping.
fn http_reading(config: &HttpSource, shown: &Shown, lines: &mut Lines) {
    for (logical, field) in &config.fields {
        lines.line(format!(
            "  field {logical}: read {} ({}), search {} ({})",
            field.read,
            shown.under(&["fields", logical, "read"]),
            search(field.search.as_ref()),
            shown.under(&["fields", logical, "search"])
        ));
    }
    lines.line(format!(
        "  query {} ({}), time_format {} ({}), time_unit {} ({}), tz {} ({})",
        language(config.query),
        shown.at("query"),
        time_format(config.time_format),
        shown.at("time_format"),
        config.time_unit.map_or("none", time_unit),
        shown.at("time_unit"),
        config.tz,
        shown.at("tz")
    ));
    let mut jq = vec![match &config.map {
        Some(_) => format!("map ({})", shown.at("map")),
        None => format!("records ({})", shown.at("records")),
    }];
    jq.extend(
        config
            .total
            .as_ref()
            .map(|_| format!("total ({})", shown.at("total"))),
    );
    jq.extend(
        config
            .errors
            .as_ref()
            .map(|_| format!("errors ({})", shown.at("errors"))),
    );
    lines.line(format!("  jq: {}", jq.join(", ")));
    // Field names are config; the prefix is a value, said as set.
    if let Some(mapping) = &config.mapping {
        let part = |key: &str, names: &[String]| {
            let names = if names.is_empty() {
                "none".to_string()
            } else {
                names.join(" ")
            };
            format!("{key} {names} ({})", shown.under(&["mapping", key]))
        };
        let mut parts = vec![
            part("time", std::slice::from_ref(&mapping.time)),
            part("service", &mapping.service),
            part("level", &mapping.level),
            part("text", &mapping.text),
            part("drop", &mapping.drop),
            part("drop_prefixes", &mapping.drop_prefixes),
        ];
        if mapping.strip_service_prefix.is_some() {
            parts.push(format!(
                "strip_service_prefix set ({})",
                shown.under(&["mapping", "strip_service_prefix"])
            ));
        }
        lines.line(format!("  mapping: {}", parts.join(", ")));
    }
}

/// Paging, the limits of a fetch and the preset's parameters.
fn http_limits(config: &HttpSource, shown: &Shown, lines: &mut Lines) {
    lines.line(format!(
        "  paging {} ({}), page_size {} ({})",
        paging(config.paging.as_ref()),
        shown.at("paging"),
        config.page_size.map_or("none".into(), |n| n.to_string()),
        shown.at("page_size")
    ));
    // Computed when not set, so it says so instead of "default".
    let requests = match shown.0.of(&["max_requests"]) {
        Origin::Default => "derived from page_size".to_string(),
        other => origin(&other),
    };
    lines.line(format!(
        "  limits: max_messages {} ({}), max_window {} ({}), retention {} ({}), \
         timeout {} ({}), max_fetch_time {} ({}), max_requests {} ({requests}), \
         max_page_bytes {} ({})",
        config.max_messages,
        shown.at("max_messages"),
        config.max_window.map_or("none".into(), |s| length(s.0)),
        shown.at("max_window"),
        config.retention.map_or("none".into(), |s| length(s.0)),
        shown.at("retention"),
        length(config.timeout.0),
        shown.at("timeout"),
        length(config.max_fetch_time.0),
        shown.at("max_fetch_time"),
        config.max_requests(),
        bytes(config.max_page_bytes),
        shown.at("max_page_bytes")
    ));
    let parameters: Vec<String> = shown
        .0
        .parameters()
        .into_iter()
        .map(|(name, from)| format!("{name} ({})", origin(&from)))
        .collect();
    if !parameters.is_empty() {
        lines.line(format!("  parameters: {}", parameters.join(", ")));
    }
}

fn show_file(
    name: &ConfigText,
    config: &FileConfig,
    shown: &Shown,
    defined: &str,
    lines: &mut Lines,
) {
    lines.line(format!(
        "{name}: file{}, defined in {defined}",
        preset(config.preset.as_ref())
    ));
    lines.line(format!(
        "  path {} ({}), format {} ({}), tz {} ({})",
        config.path.display(),
        shown.at("path"),
        match config.format {
            FileFormat::Jsonl => "jsonl",
            FileFormat::Lines => "lines",
        },
        shown.at("format"),
        config.tz,
        shown.at("tz")
    ));
    lines.line(format!(
        "  limits: max_messages {} ({}), max_window {} ({}), retention {} ({})",
        config.max_messages,
        shown.at("max_messages"),
        config.max_window.map_or("none".into(), |s| length(s.0)),
        shown.at("max_window"),
        config.retention.map_or("none".into(), |s| length(s.0)),
        shown.at("retention")
    ));
}

fn paging(paging: Option<&Paging>) -> &'static str {
    match paging {
        None => "none",
        Some(Paging::Offset) => "offset",
        Some(Paging::Cursor { .. }) => "cursor",
        Some(Paging::Time) => "time",
    }
}

fn transport(transport: Transport) -> &'static str {
    match transport {
        Transport::Public => "public",
        Transport::PrivateNetwork => "private-network",
    }
}

fn tls_verify(verify: TlsVerify) -> &'static str {
    match verify {
        TlsVerify::Full => "full",
        TlsVerify::PinOnly => "pin-only",
        TlsVerify::None => "none",
    }
}

fn time_format(format: TimeFormat) -> &'static str {
    match format {
        TimeFormat::Rfc3339 => "rfc3339",
        TimeFormat::EpochS => "epoch_s",
        TimeFormat::EpochMs => "epoch_ms",
        TimeFormat::EpochNs => "epoch_ns",
    }
}

/// How a logical field is searched.
fn search(search: Option<&FieldSearch>) -> String {
    match search {
        None => "none".to_string(),
        Some(FieldSearch::Field(backend)) => format!("field {backend}"),
        Some(FieldSearch::Text) => "text".to_string(),
        Some(FieldSearch::Entry { field, entry }) => format!("field {field} entry {entry}"),
        Some(FieldSearch::Json(path)) => format!("json {path}"),
    }
}

fn origin(origin: &Origin) -> String {
    match origin {
        Origin::Source(Some(file)) => file.clone(),
        Origin::Source(None) => "source".into(),
        Origin::Preset(name) => format!("preset {name}"),
        Origin::Default => "default".into(),
    }
}

/// Scheme, host and port of a url: a path may hold an id or a secret.
fn connection(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let host = rest.split('/').next().unwrap_or(rest);
    let base = if rest.len() > host.len() + 1 {
        ", base path set"
    } else {
        ""
    };
    format!("{scheme}://{host}{base}")
}

fn time_unit(unit: TimeUnit) -> &'static str {
    match unit {
        TimeUnit::S => "s",
        TimeUnit::Ms => "ms",
        TimeUnit::Us => "us",
        TimeUnit::Ns => "ns",
    }
}

fn bytes(bytes: usize) -> String {
    if bytes >= 1 << 20 && bytes.is_multiple_of(1 << 20) {
        format!("{} MiB", bytes >> 20)
    } else {
        bytes.to_string()
    }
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
    asked: Option<&DataTerms<'_>>,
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
    lines.line(format!(
        "  paging: {}, page_size {}",
        paging(config.paging.as_ref()),
        config.page_size.map_or("none".into(), |n| n.to_string())
    ));
    let warnings = http_auth(name, config, secrets, lines);
    http_transport(config, lines);
    let compiled = http_jq(config, lines);
    // Without a probe the warnings about the environment stay out; with
    // one they come even when the jq does not compile.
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
    http_probe(name, config, probe, asked, secrets, compiled, lines).await;
}

/// Where each secret of the auth is found; returns the warnings about the
/// environment, for a probe to print.
fn http_auth(
    name: &ConfigText,
    config: &HttpSource,
    secrets: &Secrets,
    lines: &mut Lines,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let Some(auth) = &config.auth else {
        lines.line("  auth: none");
        return warnings;
    };
    let mut missing = false;
    let mut states = Vec::new();
    for (kind, variable) in taken(&config.secret_prefix(name), Some(auth)) {
        let found = secrets.find(variable.as_str());
        let state = State::of(&found, auth, kind);
        missing |= state == State::Missing;
        states.push(format!("{variable} {}", state.text()));
        if found.shadowed.contains(&Place::Environment) {
            warnings.push(format!(
                "  warning: {variable} in the environment is shadowed by the {}; unset it",
                found.from.map_or("missing", Place::text)
            ));
        } else if found.from == Some(Place::Environment) && secrets.store_state().is_ok() {
            let set = match &config.credentials {
                Some(set) => format!("--credentials {set}"),
                None => name.to_string(),
            };
            warnings.push(format!(
                "  warning: {variable} comes from the environment; put it in the key store: urd secret set {set} {kind}"
            ));
        }
    }
    let set = config
        .credentials
        .as_ref()
        .map_or(String::new(), |set| format!(", credentials {set}"));
    let text = format!("  auth {}{set}: {}", auth_kind(auth), states.join(", "));
    if missing {
        lines.problem(text);
    } else {
        lines.line(text);
    }
    warnings
}

/// The transport, and TLS when it applies: its check, the ca and pins.
fn http_transport(config: &HttpSource, lines: &mut Lines) {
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
}

/// The jq programs compiled, or the first that does not compile.
fn http_jq(config: &HttpSource, lines: &mut Lines) -> Option<Arc<Compiled>> {
    match Compiled::new(config) {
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
    }
}

/// The probe itself: one request that matches nothing, or the profile's
/// example key over the last hour.
async fn http_probe(
    name: &ConfigText,
    config: &HttpSource,
    probe: &Probe<'_>,
    asked: Option<&DataTerms<'_>>,
    secrets: &Secrets,
    compiled: Arc<Compiled>,
    lines: &mut Lines,
) {
    let fetch = match HttpFetch::new(name, config, compiled, |var| secrets.find(var).for_source()) {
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
            let asked = asked.expect("a data probe names a profile");
            let request = data_request(asked, config.max_messages);
            let fetched = fetch.first_page(&request).await;
            data(name, asked, config.filter.as_ref(), fetched, started, lines);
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
    asked: Option<&DataTerms<'_>>,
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
            let asked = asked.expect("a data probe names a profile");
            let request = data_request(asked, config.max_messages);
            let fetched = source.fetch(&request).await;
            data(name, asked, None, fetched, started, lines);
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
fn data_request(asked: &DataTerms<'_>, max_messages: usize) -> Request {
    let now = Timestamp::now();
    Request {
        terms: asked.prepared.backend.clone(),
        key: asked.key.clone(),
        from: now - SignedDuration::from_hours(1),
        to: now,
        max_messages,
        budget: Budget::new(1),
    }
}

/// Counts of a data probe: no value, no field name read from a message,
/// not the key; a profile naming logical fields gets one line per field
/// the source declares, by its declared name. What a timeline keeps is
/// counted: the source's filter and the search terms, both checked
/// exactly, as `session` does.
fn data(
    name: &ConfigText,
    asked: &DataTerms<'_>,
    filter: Option<&Filter>,
    fetched: Result<Fetched, FetchError>,
    started: Instant,
    lines: &mut Lines,
) {
    let fetched = match fetched {
        Ok(fetched) => fetched,
        Err(e) => return failed(name, "data", e, lines),
    };
    let outside: usize = fetched
        .notices
        .iter()
        .map(|n| match n {
            Notice::OutsideWindow { count, .. } => *count,
            _ => 0,
        })
        .sum();
    // What the map gave on the page, the window's dropped included.
    let mapped = fetched.messages.len() + outside;
    let kept = asked.plan.keep(
        fetched.messages,
        filter,
        &asked.prepared.local,
        &mut Scope::default(),
    );
    let messages: Vec<&Message> = kept.records.iter().map(|r| &r.message).collect();
    let declared = asked.plan.declared();
    if messages.is_empty() {
        // The search fields may be what a record lacks: the records left
        // out say nothing of the others.
        if mapped == 0 {
            let unchecked = match declared {
                Some(_) => "field presence unchecked",
                None => "map not exercised",
            };
            lines.line(format!(
                "  data: the example key found nothing in the last hour ({}); {unchecked}",
                took(started)
            ));
            return;
        }
        // In the order the steps run: the window, the filter, the check.
        let why: Vec<String> = [
            (outside, "outside the window"),
            (kept.filtered, "left out by the source's filter"),
            (kept.unmatched, "did not match the search exactly"),
        ]
        .into_iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, step)| format!("{count} {step}"))
        .collect();
        let unchecked = match declared {
            Some(_) => "; field presence unchecked",
            None => "",
        };
        lines.line(format!(
            "  data: mapped {mapped} messages in {}, none kept: {}{unchecked}",
            took(started),
            why.join(", ")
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
    for field in declared.into_iter().flatten() {
        let found = messages
            .iter()
            .filter(|m| m.fields.contains_key(field))
            .count();
        let left_out = kept
            .records
            .iter()
            .filter(|r| r.dropped.iter().any(|d| d == field))
            .count();
        let left_out = if left_out > 0 {
            format!("; {left_out} left out (object or array)")
        } else {
            String::new()
        };
        lines.line(format!(
            "  field {field}: {found} of {}{left_out}",
            messages.len()
        ));
    }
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
