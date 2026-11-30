//! Fixtures into log engines: the one copy of the push format, shared by
//! the engine tests (`urdr-source/tests/engines.rs`, `urdr-app/tests/
//! loki_golden.rs`) and `cargo xtask seed-loki`. Not published.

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

#[cfg(test)]
mod tests {
    use super::*;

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
