//! `urd mcp` as an MCP client starts it: raw JSON-RPC over stdin and stdout,
//! the test playing the client. Every line of stdout must be a JSON-RPC
//! message, with urdr's logs at their most verbose.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant};

use common::{root, scratch};
use serde_json::{Value, json};

const TIMEOUT: Duration = Duration::from_secs(10);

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

/// A `urd mcp` process; `lines` gets every line of its stdout.
struct Session {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    seen: Vec<String>,
    next_id: i64,
}

impl Session {
    fn start(config: &Path, log: &str) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_urd"))
            .args(["--config-dir", config.to_str().unwrap(), "mcp"])
            .env("HOME", config)
            .env("XDG_CONFIG_HOME", config)
            .env("URDR_LOG", log)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let stdin = child.stdin.take();
        let mut session = Session {
            child,
            stdin,
            lines,
            seen: Vec::new(),
            next_id: 1,
        };
        let init = session.request(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "urdr-test", "version": "0" }
            }),
        );
        assert_eq!(init["result"]["serverInfo"]["name"], "urdr", "{init}");
        let instructions = init["result"]["instructions"].as_str().unwrap_or_default();
        assert!(instructions.starts_with("urdr prepares logs"), "{init}");
        session.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        session
    }

    fn send(&mut self, message: &Value) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{message}").unwrap();
        stdin.flush().unwrap();
    }

    fn next_line(&mut self, wait: Duration) -> Option<Value> {
        let line = self.lines.recv_timeout(wait).ok()?;
        self.seen.push(line.clone());
        Some(serde_json::from_str(&line).unwrap_or(Value::Null))
    }

    /// Sends a request with a fresh id and returns that id.
    fn ask(&mut self, method: &str, params: Value) -> i64 {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        id
    }

    /// The response with `id`, skipping other messages.
    fn answer(&mut self, id: i64) -> Value {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let message = self
                .next_line(left)
                .unwrap_or_else(|| panic!("no response to request {id}"));
            if message["id"] == id {
                return message;
            }
        }
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.ask(method, params);
        self.answer(id)
    }

    /// A tool's result text and whether it is an error.
    fn call(&mut self, tool: &str, arguments: Value) -> (String, bool) {
        let response = self.request(
            "tools/call",
            json!({ "name": tool, "arguments": arguments }),
        );
        let result = &response["result"];
        let text = result["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("{tool}: {response}"))
            .to_owned();
        (text, result["isError"] == true)
    }

    /// Closes stdin, waits for the exit, and returns every stdout line.
    fn finish(mut self) -> Vec<String> {
        drop(self.stdin.take());
        while self.next_line(Duration::from_secs(5)).is_some() {}
        for _ in 0..100 {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "urd mcp exited with {status}");
                return self.seen;
            }
            thread::sleep(Duration::from_millis(50));
        }
        self.child.kill().unwrap();
        panic!("urd mcp did not exit after stdin closed");
    }
}

#[test]
fn five_read_only_tools_and_only_timeline_reaches_out() {
    let mut session = Session::start(&config("tools", &file_source()), "warn");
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
    let mut session = Session::start(&config("timeline", &file_source()), "trace");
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

    for line in session.finish() {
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
    let mut session = Session::start(&config("cancel", &sources), "warn");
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
    let lines = session.finish();
    assert!(
        !lines
            .iter()
            .any(|line| serde_json::from_str::<Value>(line).unwrap()["id"] == slow),
        "the cancelled request got an answer"
    );
}
