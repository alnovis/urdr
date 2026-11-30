//! The audit log (threat-model.md, "Audit log"): one whole JSON line per
//! call, a private file, names and tokens and counts but never a value,
//! and a header that says when nothing is recorded.

mod common;

use std::path::{Path, PathBuf};

use common::mcp::Session;
use common::{audit_log, scratch, text, urd_env};
use serde_json::{Value, json};

const EMAIL: &str = "alice@example.com";
const WINDOW: [&str; 4] = [
    "--from",
    "2026-11-25T10:00:00Z",
    "--to",
    "2026-11-25T10:30:00Z",
];

/// An order profile over two messages, one with an email.
fn config(name: &str) -> PathBuf {
    let dir = scratch().join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sources")).unwrap();
    std::fs::create_dir_all(dir.join("profiles")).unwrap();
    let fixture = dir.join("fixture.jsonl");
    std::fs::write(
        &fixture,
        format!(
            "{{\"time\":\"2026-11-25T10:01:00Z\",\"service\":\"shop\",\"level\":\"info\",\"text\":\"order 1042 paid by {EMAIL}\"}}\n\
             {{\"time\":\"2026-11-25T10:02:00Z\",\"service\":\"shop\",\"level\":\"info\",\"text\":\"order 1042 shipped\"}}\n"
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("sources/app.toml"),
        format!(
            "[source.app]\ntype = \"file\"\npath = '{}'\nformat = \"jsonl\"\n",
            fixture.display()
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("profiles/orders.toml"),
        "description = \"an order by number\"\nkey = '^[0-9a-z@.]+$'\nexample = \"1042\"\n\
         search = [{ contains = \"{key}\" }]\n",
    )
    .unwrap();
    dir
}

fn urd(dir: &Path, command: &str, key: &str, extra: &[&str]) -> std::process::Output {
    let mut args = vec![
        "--config-dir",
        dir.to_str().unwrap(),
        command,
        "--profile",
        "orders",
        "--key",
        key,
        "--source",
        "app",
    ];
    args.extend(WINDOW);
    args.extend(extra);
    urd_env(dir, &args, &[])
}

/// Every line of the log, each of which must be one JSON object.
fn events(dir: &Path) -> Vec<Value> {
    std::fs::read_to_string(audit_log(dir))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}")))
        .collect()
}

#[test]
fn calls_are_recorded_by_tokens_and_counts_in_a_private_file() {
    let dir = config("audit-calls");
    let out = urd(&dir, "timeline", "1042", &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let out = urd(
        &dir,
        "messages",
        "1042",
        &["--contains", EMAIL, "--service", "shop"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    // A key that is an email is recorded as a token, not as written.
    urd(&dir, "timeline", EMAIL, &[]);

    let log = std::fs::read_to_string(audit_log(&dir)).unwrap();
    assert!(!log.contains("alice"), "{log}");
    let events = events(&dir);
    let timeline = &events[0];
    assert_eq!(timeline["event"], "timeline");
    assert_eq!(timeline["interface"], "cli");
    assert_eq!(timeline["key"], "1042");
    assert_eq!(timeline["profile"], "orders");
    assert_eq!(timeline["messages"], 2);
    assert_eq!(timeline["tokens"], json!({ "email": 1 }));
    let messages = events.iter().find(|e| e["event"] == "messages").unwrap();
    assert_eq!(messages["contains"], "17 chars");
    assert_eq!(messages["service"], "shop");
    let by_email = events.last().unwrap();
    assert!(
        by_email["key"].as_str().unwrap().starts_with("<email:"),
        "{by_email}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(audit_log(&dir))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn a_log_that_cannot_be_opened_is_named_in_the_header() {
    let dir = config("audit-unavailable");
    // A file where the log's directory would be.
    std::fs::write(
        dir.join("config.toml"),
        "audit_log = \"fixture.jsonl/audit.jsonl\"\n",
    )
    .unwrap();
    let out = urd(&dir, "timeline", "1042", &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).contains(
            "\nnotice: audit log unavailable (cannot be opened); this run is not recorded\n"
        ),
        "{}",
        text(&out.stdout)
    );
    assert!(
        text(&out.stderr).contains("audit log cannot be opened"),
        "{}",
        text(&out.stderr)
    );
}

/// Two servers append to one file at once: every line stays whole.
#[test]
fn two_servers_append_whole_lines() {
    let dir = config("audit-two");
    let long = "x".repeat(600);
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                let mut session = Session::start(&dir, "warn", json!({}));
                let (page, failed) = session.call(
                    "timeline",
                    json!({
                        "profile": "orders",
                        "key": "1042",
                        "source": "app",
                        "from": "2026-11-25T10:00:00Z",
                        "to": "2026-11-25T10:30:00Z"
                    }),
                );
                assert!(!failed, "{page}");
                let handle = page
                    .strip_prefix("handle: ")
                    .and_then(|rest| rest.split(' ').next())
                    .unwrap()
                    .to_owned();
                for _ in 0..100 {
                    session.call("messages", json!({ "handle": handle, "service": long }));
                }
                session.finish();
            });
        }
    });
    let events = events(&dir);
    let messages: Vec<&Value> = events.iter().filter(|e| e["event"] == "messages").collect();
    assert_eq!(messages.len(), 200);
    assert!(messages.iter().all(|e| e["interface"] == "mcp"));
    // The filter is cut to 512 bytes, the mark included.
    assert_eq!(messages[0]["service"].as_str().unwrap().len(), 512);
}
