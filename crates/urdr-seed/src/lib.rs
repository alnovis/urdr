//! Fixtures into log engines: the one copy of the Loki push and of
//! Graylog's GELF input and send, shared by the engine tests
//! (`urdr-source/tests/engines.rs`, `urdr-app/tests/loki_golden.rs`) and
//! `cargo xtask seed-loki`. Times come from the caller. Not published.

use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use serde_json::{Value, json};

/// One message of a normalized JSONL fixture.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Line {
    pub time: Timestamp,
    pub service: String,
    pub level: String,
    pub text: String,
}

/// The lines of a normalized JSONL fixture: `time`, `service`, `level`,
/// `text` per line.
pub fn read_jsonl(text: &str) -> Result<Vec<Line>, String> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(i, line)| serde_json::from_str(line).map_err(|e| format!("line {}: {e}", i + 1)))
        .collect()
}

/// The lines moved in time so the last one is at `end`, in whole
/// milliseconds, their order and the intervals between them kept. A log
/// engine refuses messages older than its retention, so a fixture of fixed
/// dates is moved to now before a push.
pub fn shifted(lines: &[Line], end: Timestamp) -> Vec<Line> {
    let Some(last) = lines.iter().map(|l| l.time).max() else {
        return Vec::new();
    };
    let by = SignedDuration::from_millis(end.as_millisecond() - last.as_millisecond());
    lines
        .iter()
        .map(|line| Line {
            time: line.time + by,
            ..line.clone()
        })
        .collect()
}

/// An HTTP client with the ring provider rustls needs.
pub fn client() -> reqwest::Client {
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::new()
}

/// Pushes `lines` to Loki at `url`, one stream per line, labelled with
/// `labels` and with the line's `service_name` and `level`.
pub async fn loki_push(
    client: &reqwest::Client,
    url: &str,
    labels: &[(&str, &str)],
    lines: &[Line],
) -> Result<(), String> {
    let streams: Vec<Value> = lines
        .iter()
        .map(|line| {
            let mut stream = serde_json::Map::new();
            for (name, value) in labels {
                stream.insert((*name).to_string(), json!(value));
            }
            stream.insert("service_name".into(), json!(line.service));
            stream.insert("level".into(), json!(line.level));
            json!({
                "stream": stream,
                "values": [[line.time.as_nanosecond().to_string(), line.text]],
            })
        })
        .collect();
    let response = client
        .post(format!("{url}/loki/api/v1/push"))
        .header("Content-Type", "application/json")
        .body(json!({ "streams": streams }).to_string())
        .send()
        .await
        .map_err(|e| format!("push to {url}: {e}"))?;
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    let body = response.text().await.unwrap_or_default();
    Err(format!("push to {url}: {status}: {body}"))
}

/// A Graylog API request with basic auth and the header its API wants.
fn graylog(
    request: reqwest::RequestBuilder,
    (user, password): (&str, &str),
    body: Option<Value>,
) -> reqwest::RequestBuilder {
    let request = request
        .basic_auth(user, Some(password))
        .header("X-Requested-By", "urdr-seed");
    match body {
        Some(body) => request
            .header("Content-Type", "application/json")
            .body(body.to_string()),
        None => request,
    }
}

/// The answer's JSON (null when it is not JSON), or the engine's words on
/// any status but success.
async fn answer(request: reqwest::RequestBuilder, what: &str) -> Result<Value, String> {
    let response = request.send().await.map_err(|e| format!("{what}: {e}"))?;
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("{what}: {status}: {body}"));
    }
    Ok(serde_json::from_str(&body).unwrap_or(Value::Null))
}

/// The one GELF HTTP input every test uses, on port 12201; runs keep
/// their events apart by a field of their own (`_run`).
pub const GELF_INPUT: &str = "urdr-test gelf";

/// The input `GELF_INPUT` of Graylog's API at `url`, made unless it is
/// there. Graylog fails to bind a second input on the port, so callers
/// running in parallel on a fresh Graylog make it one at a time.
pub async fn graylog_input(
    client: &reqwest::Client,
    url: &str,
    auth: (&str, &str),
) -> Result<(), String> {
    let title = GELF_INPUT;
    let inputs = answer(
        graylog(client.get(format!("{url}/api/system/inputs")), auth, None),
        "inputs",
    )
    .await?;
    let present = inputs["inputs"]
        .as_array()
        .is_some_and(|all| all.iter().any(|i| i["title"] == title));
    if present {
        return Ok(());
    }
    let input = json!({
        "title": title,
        "type": "org.graylog2.inputs.gelf.http.GELFHttpInput",
        "global": true,
        "configuration": {
            "bind_address": "0.0.0.0",
            "port": 12201,
            "recv_buffer_size": 1048576,
            "number_worker_threads": 2,
            "enable_cors": true,
            "max_chunk_size": 65536,
            "idle_writer_timeout": 60,
            "decompress_size_limit": 8388608,
            "tls_enable": false,
        },
    });
    let made = graylog(
        client.post(format!("{url}/api/system/inputs")),
        auth,
        Some(input),
    );
    answer(made, "make the input").await.map(|_| ())
}

/// The GELF level of a level name.
fn syslog(level: &str) -> u8 {
    match level {
        "error" => 3,
        "warn" => 4,
        _ => 6,
    }
}

/// `lines` sent to the GELF HTTP input at `gelf`, each at its own time,
/// with `host` as the service and its additional fields (named without
/// GELF's `_`). The first send waits up to 30 seconds for the input to
/// start.
pub async fn graylog_send(
    client: &reqwest::Client,
    gelf: &str,
    lines: &[(Line, serde_json::Map<String, Value>)],
) -> Result<(), String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    for (i, (line, fields)) in lines.iter().enumerate() {
        let mut message = json!({
            "version": "1.1",
            "host": line.service,
            "short_message": line.text,
            "timestamp": line.time.as_millisecond() as f64 / 1000.0,
            "level": syslog(&line.level),
        });
        for (name, value) in fields {
            message[format!("_{name}")] = value.clone();
        }
        loop {
            let send = client
                .post(format!("{gelf}/gelf"))
                .header("Content-Type", "application/json")
                .body(message.to_string())
                .send()
                .await;
            match send {
                Ok(response) if response.status().is_success() => break,
                Ok(response) => return Err(format!("gelf: {}", response.status())),
                Err(_) if i == 0 && std::time::Instant::now() < deadline => {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
                Err(e) => return Err(format!("gelf: {e}")),
            }
        }
    }
    Ok(())
}

/// The OpenTelemetry exporter's `otel_logs` columns, without its indexes
/// and TTL.
pub const OTEL_LOGS: &str = "CREATE TABLE IF NOT EXISTS otel_logs (
    Timestamp DateTime64(9),
    TimestampTime DateTime DEFAULT toDateTime(Timestamp),
    TraceId String,
    SpanId String,
    TraceFlags UInt8,
    SeverityText LowCardinality(String),
    SeverityNumber UInt8,
    ServiceName LowCardinality(String),
    Body String,
    ResourceSchemaUrl LowCardinality(String),
    ResourceAttributes Map(LowCardinality(String), String),
    ScopeSchemaUrl LowCardinality(String),
    ScopeName String,
    ScopeVersion LowCardinality(String),
    ScopeAttributes Map(LowCardinality(String), String),
    LogAttributes Map(LowCardinality(String), String)
) ENGINE = MergeTree
PARTITION BY toDate(TimestampTime)
ORDER BY (ServiceName, TimestampTime, Timestamp)";

/// A time as `otel_logs` takes it in JSON: in milliseconds, with its zone,
/// so a server in any time zone reads the same moment.
pub fn otel_time(time: Timestamp) -> String {
    time.strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

/// Where the tests write and read ClickHouse: the server of deploy/engines
/// when none of `URDR_ENGINE_CLICKHOUSE_USER`,
/// `URDR_ENGINE_CLICKHOUSE_PASSWORD` (empty allowed) and
/// `URDR_ENGINE_CLICKHOUSE_DB` is set; another one when all are, the last
/// a database of the tests' own, so nothing lands in one of the server's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClickhouseTarget {
    pub user: String,
    pub password: String,
    /// The tests' database on another server; none on the engines' own.
    pub database: Option<String>,
}

impl ClickhouseTarget {
    /// The target `get` names, `get` reading an environment variable;
    /// another server's settings are checked whole before any request.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        const NAMES: [&str; 3] = [
            "URDR_ENGINE_CLICKHOUSE_USER",
            "URDR_ENGINE_CLICKHOUSE_PASSWORD",
            "URDR_ENGINE_CLICKHOUSE_DB",
        ];
        let values = NAMES.map(get);
        // Any one of them means another server: a forgotten one never
        // falls back to the engines' server and its default database.
        let [Some(user), Some(password), Some(database)] = values else {
            if values.iter().all(Option::is_none) {
                return Ok(Self {
                    user: "urdr".into(),
                    password: "test-only-clickhouse".into(),
                    database: None,
                });
            }
            let missing: Vec<&str> = NAMES
                .iter()
                .zip(&values)
                .filter(|(_, value)| value.is_none())
                .map(|(name, _)| *name)
                .collect();
            return Err(format!(
                "another ClickHouse needs {} all set (the password may be empty); missing: {}",
                NAMES.join(", "),
                missing.join(", ")
            ));
        };
        if !identifier(&database) || SYSTEM_DATABASES.contains(&database.as_str()) {
            return Err(format!(
                "URDR_ENGINE_CLICKHOUSE_DB must name a database of the tests' own (a letter or _, then letters, digits or _, and not {}), not '{database}'",
                SYSTEM_DATABASES.join(", ")
            ));
        }
        Ok(Self {
            user,
            password,
            database: Some(database),
        })
    }

    pub fn auth(&self) -> (&str, &str) {
        (&self.user, &self.password)
    }

    /// Table `name` of the target: in its database, if it has one.
    pub fn table(&self, name: &str) -> String {
        match &self.database {
            Some(database) => format!("{database}.{name}"),
            None => name.to_string(),
        }
    }

    /// `OTEL_LOGS` for table `name` of the target.
    pub fn otel_logs(&self, name: &str) -> String {
        OTEL_LOGS.replacen("otel_logs", &self.table(name), 1)
    }

    /// `rows` inserted into table `name`, made by `create` when missing,
    /// and the target's database first.
    pub async fn insert(
        &self,
        client: &reqwest::Client,
        url: &str,
        create: &str,
        name: &str,
        rows: &[Value],
    ) -> Result<(), String> {
        if let Some(database) = &self.database {
            let made = client
                .post(format!("{url}/"))
                .basic_auth(&self.user, Some(&self.password))
                .body(format!("CREATE DATABASE IF NOT EXISTS {database}"));
            answer(made, &format!("create database {database}")).await?;
        }
        clickhouse_insert_into(client, url, self.auth(), create, &self.table(name), rows).await
    }
}

/// The databases a server has of its own, names case-sensitive as
/// ClickHouse takes them: never the tests'.
const SYSTEM_DATABASES: [&str; 4] = [
    "default",
    "system",
    "information_schema",
    "INFORMATION_SCHEMA",
];

/// A letter or `_`, then letters, digits or `_`.
fn identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// `rows` inserted into `table`, made by `create` when missing. A column a
/// row leaves out takes its default; times with their zone are parsed
/// best effort.
pub async fn clickhouse_insert_into(
    client: &reqwest::Client,
    url: &str,
    (user, password): (&str, &str),
    create: &str,
    table: &str,
    rows: &[Value],
) -> Result<(), String> {
    let post = || {
        client
            .post(format!("{url}/"))
            .basic_auth(user, Some(password))
    };
    // ClickHouse refuses a POST without a body length, which an empty body
    // does not get: the statement goes as the body.
    answer(post().body(create.to_string()), &format!("create {table}")).await?;
    let body: String = rows.iter().map(|row| row.to_string() + "\n").collect();
    let query = format!(
        "INSERT INTO {table} SETTINGS date_time_input_format = 'best_effort' FORMAT JSONEachRow"
    );
    let insert = post().query(&[("query", query)]).body(body);
    answer(insert, &format!("insert into {table}"))
        .await
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The target of an environment holding `vars`.
    fn target(vars: &[(&str, &str)]) -> Result<ClickhouseTarget, String> {
        ClickhouseTarget::from_env(|name| {
            vars.iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| v.to_string())
        })
    }

    #[test]
    fn another_clickhouse_needs_its_password_and_a_database_of_its_own() {
        let engines = target(&[]).unwrap();
        assert_eq!(engines.auth(), ("urdr", "test-only-clickhouse"));
        assert_eq!(engines.table("otel_logs"), "otel_logs");
        assert!(
            engines
                .otel_logs("otel_logs")
                .starts_with("CREATE TABLE IF NOT EXISTS otel_logs (")
        );
        let user = ("URDR_ENGINE_CLICKHOUSE_USER", "default");
        let empty = ("URDR_ENGINE_CLICKHOUSE_PASSWORD", "");
        let other = target(&[user, empty, ("URDR_ENGINE_CLICKHOUSE_DB", "urdr_test")]).unwrap();
        assert_eq!(other.auth(), ("default", ""));
        assert_eq!(other.table("otel_logs"), "urdr_test.otel_logs");
        assert!(
            other
                .otel_logs("urdr_zoned_logs")
                .starts_with("CREATE TABLE IF NOT EXISTS urdr_test.urdr_zoned_logs (")
        );
        // Any one of the three means another server, which needs them all;
        // an empty password is a password, a missing one a mistake.
        let db = ("URDR_ENGINE_CLICKHOUSE_DB", "urdr_test");
        let needs = "another ClickHouse needs URDR_ENGINE_CLICKHOUSE_USER, URDR_ENGINE_CLICKHOUSE_PASSWORD, URDR_ENGINE_CLICKHOUSE_DB all set (the password may be empty); missing: ";
        for (vars, missing) in [
            (&[user, db][..], "URDR_ENGINE_CLICKHOUSE_PASSWORD"),
            (
                &[user][..],
                "URDR_ENGINE_CLICKHOUSE_PASSWORD, URDR_ENGINE_CLICKHOUSE_DB",
            ),
            (
                &[db][..],
                "URDR_ENGINE_CLICKHOUSE_USER, URDR_ENGINE_CLICKHOUSE_PASSWORD",
            ),
            (
                &[empty][..],
                "URDR_ENGINE_CLICKHOUSE_USER, URDR_ENGINE_CLICKHOUSE_DB",
            ),
            (&[empty, db][..], "URDR_ENGINE_CLICKHOUSE_USER"),
        ] {
            assert_eq!(
                target(vars).unwrap_err(),
                format!("{needs}{missing}"),
                "{vars:?}"
            );
        }
        // Not an identifier, or a database the server has of its own.
        for database in [
            "",
            "urdr test",
            "1db",
            "a.b",
            "default",
            "system",
            "information_schema",
            "INFORMATION_SCHEMA",
        ] {
            let refused =
                target(&[user, empty, ("URDR_ENGINE_CLICKHOUSE_DB", database)]).unwrap_err();
            assert!(
                refused.starts_with(
                    "URDR_ENGINE_CLICKHOUSE_DB must name a database of the tests' own"
                ) && refused.ends_with(&format!("not '{database}'")),
                "{database:?}: {refused}"
            );
        }
    }

    #[test]
    fn a_shift_keeps_order_and_intervals_and_ends_where_asked() {
        let lines = read_jsonl(
            "{\"time\":\"2026-11-25T10:00:00Z\",\"service\":\"a\",\"level\":\"info\",\"text\":\"one\"}\n\
             {\"time\":\"2026-11-25T10:00:01.250Z\",\"service\":\"b\",\"level\":\"warn\",\"text\":\"two\"}\n",
        )
        .unwrap();
        let end: Timestamp = "2026-12-01T09:59:00.5Z".parse().unwrap();
        let moved = shifted(&lines, end);
        assert_eq!(moved[1].time, end);
        assert_eq!(
            moved[1].time.duration_since(moved[0].time),
            lines[1].time.duration_since(lines[0].time)
        );
        assert_eq!(moved[0].text, "one");
        assert!(
            read_jsonl("{\"time\":1}")
                .unwrap_err()
                .starts_with("line 1: ")
        );
    }
}
