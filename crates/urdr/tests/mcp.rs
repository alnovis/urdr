//! `urd mcp` as an MCP client starts it: raw JSON-RPC over stdin and stdout,
//! the test playing the client. Every line of stdout must be a JSON-RPC
//! message, with urdr's logs at their most verbose.

mod common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use common::mcp::Session;
use common::{root, scratch};
use serde_json::{Value, json};

/// A config directory with the store profile and `sources`.
fn config(name: &str, sources: &str) -> PathBuf {
    let dir = scratch().join(name);
    std::fs::create_dir_all(dir.join("sources")).unwrap();
    std::fs::create_dir_all(dir.join("profiles")).unwrap();
    std::fs::write(dir.join("sources/sources.toml"), sources).unwrap();
    std::fs::copy(
        root().join("profiles/store/profile.toml"),
        dir.join("profiles/store.toml"),
    )
    .unwrap();
    dir
}

fn file_source() -> String {
    format!(
        "[source.app]\ntype = \"file\"\npath = '{}'\nformat = \"jsonl\"\n",
        root().join("profiles/store/fixture.jsonl").display()
    )
}

/// A stack of four frames in the field `stack_trace`.
const STACK_LINE: &str = r#"{"time":"2026-11-25T10:00:00Z","service":"api","level":"error","text":"failed 1042","fields":{"stack_trace":"x.Err: boom\n\tat a.A.one(A.java:1)\n\tat s.L.a(L.java:1)\n\tat s.L.b(L.java:2)\n\tat s.L.c(L.java:3)"}}"#;

/// A profile that folds the frames of `stack_trace`.
const FOLDING: &str = "key = '^[0-9]+$'\nexample = \"1042\"\nsearch = [{ contains = \"{key}\" }]\n\
                       allow = [\"stack_trace\"]\n[[fold]]\nfield = \"stack_trace\"\nframe = '^\\s+at '\n";

#[test]
fn message_folds_what_the_profile_folds_and_full_unfolds_it() {
    let dir = scratch().join("fold-mcp");
    std::fs::create_dir_all(dir.join("sources")).unwrap();
    std::fs::create_dir_all(dir.join("profiles")).unwrap();
    std::fs::write(dir.join("stack.jsonl"), format!("{STACK_LINE}\n")).unwrap();
    std::fs::write(
        dir.join("sources/sources.toml"),
        format!(
            "[source.app]\ntype = \"file\"\npath = '{}'\nformat = \"jsonl\"\n",
            dir.join("stack.jsonl").display()
        ),
    )
    .unwrap();
    std::fs::write(dir.join("profiles/fold.toml"), FOLDING).unwrap();
    let mut session = Session::start(&dir, "warn", json!({}));
    let (page, failed) = session.call(
        "timeline",
        json!({
            "profile": "fold",
            "key": "1042",
            "source": "app",
            "from": "2026-11-25T09:00:00Z",
            "to": "2026-11-25T11:00:00Z"
        }),
    );
    assert!(!failed, "{page}");
    let handle = page
        .strip_prefix("handle: ")
        .and_then(|rest| rest.split(' ').next())
        .unwrap()
        .to_owned();
    let (folded, failed) = session.call("message", json!({ "handle": handle, "id": "m1" }));
    assert!(!failed, "{folded}");
    assert!(
        folded.contains("x.Err: boom\n\tat a.A.one(A.java:1)\n\t... 3 frames")
            && folded.ends_with(&format!(
                "\nfolded frames: stack_trace 3 of 4; full: message(handle={handle}, id=m1, full=true)"
            )),
        "{folded}"
    );
    let (full, failed) = session.call(
        "message",
        json!({ "handle": handle, "id": "m1", "full": true }),
    );
    assert!(!failed, "{full}");
    assert!(
        full.contains("\tat s.L.b(L.java:2)\n\tat s.L.c(L.java:3)")
            && !full.contains("folded frames"),
        "{full}"
    );
    session.finish();
}

#[test]
fn contains_finds_a_hidden_value_by_its_token_only() {
    let dir = scratch().join("quoted-mcp");
    std::fs::create_dir_all(dir.join("sources")).unwrap();
    std::fs::create_dir_all(dir.join("profiles")).unwrap();
    // Past the 200 characters of a card.
    let steps = "step ".repeat(50);
    std::fs::write(
        dir.join("quoted.jsonl"),
        format!(
            r#"{{"time":"2026-11-25T10:01:00Z","service":"api","level":"info","text":"order 1042 {steps}\nnote=\"Ivan Petrov\""}}
"#
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("sources/sources.toml"),
        format!(
            "[source.app]\ntype = \"file\"\npath = '{}'\nformat = \"jsonl\"\n",
            dir.join("quoted.jsonl").display()
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("profiles/quoted.toml"),
        "key = '^[0-9]+$'\nexample = \"1042\"\nsearch = [{ contains = \"{key}\" }]\n\
         quoted_values = \"hidden\"\n",
    )
    .unwrap();
    let mut session = Session::start(&dir, "warn", json!({}));
    let (page, failed) = session.call(
        "timeline",
        json!({
            "profile": "quoted",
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
    let (one, failed) = session.call("message", json!({ "handle": handle, "id": "m1" }));
    assert!(!failed && !one.contains("Ivan"), "{one}");
    let start = one.find("<opaque:").unwrap();
    let token = &one[start..start + one[start..].find('>').unwrap() + 1];
    // The card does not show the token, the line under it does.
    let (cards, failed) = session.call("messages", json!({ "handle": handle, "contains": token }));
    let under = cards.lines().find(|l| l.contains(token));
    assert!(
        !failed
            && under.is_some_and(|l| l.starts_with("  match: ...")
                && l.ends_with(&format!("step \\nnote=\"{token}\""))),
        "{cards}"
    );
    let card = cards.lines().find(|l| l.starts_with("m1 ")).unwrap();
    assert!(!card.contains("<opaque:"), "{cards}");
    let (none, failed) = session.call("messages", json!({ "handle": handle, "contains": "Ivan" }));
    assert!(!failed && !none.contains("m1 "), "{none}");
    session.finish();
}

#[test]
fn five_read_only_tools_and_only_timeline_reaches_out() {
    let mut session = Session::start(&config("tools", &file_source()), "warn", json!({}));
    let listed = session.request("tools/list", json!({}));
    let tools = listed["result"]["tools"].as_array().unwrap();
    let mut names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["message", "messages", "profiles", "sources", "timeline"]
    );
    for tool in tools {
        let hints = &tool["annotations"];
        let name = tool["name"].as_str().unwrap();
        assert_eq!(hints["readOnlyHint"], true, "{name}");
        assert_eq!(hints["destructiveHint"], false, "{name}");
        assert_eq!(hints["idempotentHint"], true, "{name}");
        assert_eq!(hints["openWorldHint"], name == "timeline", "{name}");
    }
    session.finish();
}

#[test]
fn a_timeline_and_its_messages_over_the_channel_with_trace_logs() {
    let mut session = Session::start(&config("timeline", &file_source()), "trace", json!({}));
    let (sources, failed) = session.call("sources", json!({}));
    assert!(!failed);
    assert_eq!(sources, "app: file");
    let (profiles, _) = session.call("profiles", json!({}));
    assert!(
        profiles.starts_with("store: receipts of one store"),
        "{profiles}"
    );

    let (page, failed) = session.call(
        "timeline",
        json!({
            "profile": "store",
            "key": "1042",
            "source": "app",
            "from": "2026-11-25T10:00:00Z",
            "to": "2026-11-25T10:30:00Z"
        }),
    );
    assert!(!failed, "{page}");
    assert!(page.contains("| source app |"), "{page}");
    let handle = page
        .strip_prefix("handle: ")
        .and_then(|rest| rest.split(' ').next())
        .unwrap()
        .to_owned();
    let (cards, failed) = session.call("messages", json!({ "handle": handle }));
    assert!(!failed && cards.contains("m1"), "{cards}");
    let (message, failed) = session.call("message", json!({ "handle": handle, "id": "m1" }));
    assert!(!failed, "{message}");

    let (refused, failed) = session.call(
        "timeline",
        json!({ "profile": "nosuch", "key": "1", "source": "app" }),
    );
    assert!(failed);
    assert_eq!(refused, "unknown profile; profiles: store");
    let (refused, failed) =
        session.call("timeline", json!({ "handle": handle, "profile": "store" }));
    assert!(failed);
    assert_eq!(
        refused,
        "timeline takes either profile, key and source, or handle and offset, not both"
    );
    // The events that found no row, alone, and only from a handle.
    let (alone, failed) = session.call("timeline", json!({ "handle": handle, "unattached": 0 }));
    assert!(!failed, "{alone}");
    assert!(
        alone.contains("\n\n## Unattached\nm1 ") && !alone.contains("## Rows"),
        "{alone}"
    );
    let (refused, failed) = session.call(
        "timeline",
        json!({ "handle": handle, "unattached": 0, "offset": 0 }),
    );
    assert!(failed);
    assert_eq!(
        refused,
        "unattached shows the events that found no row alone; it takes no offset"
    );
    let (refused, failed) = session.call(
        "timeline",
        json!({ "profile": "store", "key": "1042", "source": "app", "unattached": 0 }),
    );
    assert!(failed);
    assert_eq!(refused, "unattached goes with handle");

    for line in session.finish().0 {
        let message: Value =
            serde_json::from_str(&line).unwrap_or_else(|_| panic!("not JSON on stdout: {line}"));
        assert_eq!(message["jsonrpc"], "2.0", "{line}");
    }
}

/// The store fixture as `{"hits": [...]}` over HTTP.
fn answer() -> Vec<u8> {
    let fixture = std::fs::read_to_string(root().join("profiles/store/fixture.jsonl")).unwrap();
    let hits: Vec<&str> = fixture.lines().filter(|l| !l.trim().is_empty()).collect();
    let body = format!("{{\"hits\": [{}]}}", hits.join(","));
    let mut out = format!(
        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body.as_bytes());
    out
}

/// A server that answers its first request after `first` and every later
/// one at once.
fn slow_then_fast(first: Duration) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for (n, stream) in listener.incoming().enumerate() {
            let Ok(mut stream) = stream else { break };
            thread::spawn(move || {
                let mut buf = [0u8; 65536];
                let _ = stream.read(&mut buf);
                if n == 0 {
                    thread::sleep(first);
                }
                let _ = stream.write_all(&answer());
            });
        }
    });
    port
}

#[test]
fn a_cancelled_timeline_frees_its_source_and_gets_no_answer() {
    let port = slow_then_fast(Duration::from_secs(5));
    let sources = format!(
        "[source.remote]\ntype = \"http\"\nurl = \"http://127.0.0.1:{port}\"\nquery = \"logql\"\nmap = \".hits[]\"\n\n[source.remote.request]\npath = \"/search\"\nparams = {{ query = \"{{query}}\", start = \"{{from}}\", end = \"{{to}}\" }}\n"
    );
    let mut session = Session::start(&config("cancel", &sources), "warn", json!({}));
    let arguments = json!({
        "profile": "store",
        "key": "1042",
        "source": "remote",
        "from": "2026-11-25T10:00:00Z",
        "to": "2026-11-25T10:30:00Z"
    });
    let slow = session.ask(
        "tools/call",
        json!({ "name": "timeline", "arguments": arguments }),
    );
    thread::sleep(Duration::from_millis(300));
    session.send(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": slow, "reason": "the test gave up" }
    }));
    let started = Instant::now();
    let fast = session.ask(
        "tools/call",
        json!({ "name": "timeline", "arguments": arguments }),
    );
    let response = session.answer(fast);
    assert_ne!(response["result"]["isError"], true, "{response}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the cancelled call still held the source: {:?}",
        started.elapsed()
    );
    let (lines, _) = session.finish();
    assert!(
        !lines
            .iter()
            .any(|line| serde_json::from_str::<Value>(line).unwrap()["id"] == slow),
        "the cancelled request got an answer"
    );
}
