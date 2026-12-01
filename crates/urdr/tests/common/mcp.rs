//! A raw JSON-RPC client of `urd mcp`, as an MCP client starts it: the test
//! sends every message itself, so it can declare any capabilities, answer
//! the server's requests any way, and speak a protocol without initialize.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// How long a response may take: a guard against a hang, not a speed
/// test. `URDR_TEST_TIMEOUT` in seconds sets it for a slower runner.
fn timeout() -> Duration {
    std::env::var("URDR_TEST_TIMEOUT")
        .ok()
        .and_then(|s| s.parse().ok())
        .map_or(Duration::from_secs(60), Duration::from_secs)
}

/// Lines of stderr shown when a response does not come.
const STDERR_TAIL: usize = 20;

/// The protocol without initialize: each request says its version and the
/// client's capabilities in `_meta`.
pub const STATELESS: &str = "2026-07-28";

pub struct Session {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    /// stderr so far, line by line: its tail tells a slow server from a
    /// stuck one.
    stderr: Arc<Mutex<Vec<String>>>,
    stderr_done: thread::JoinHandle<()>,
    seen: Vec<String>,
    next_id: i64,
    /// For the protocol without initialize: the `_meta` of every request.
    meta: Option<Value>,
}

impl Session {
    /// `urd mcp` over `config` with `URDR_LOG=log`, initialized with
    /// `capabilities` at protocol 2025-06-18.
    pub fn start(config: &Path, log: &str, capabilities: Value) -> Self {
        let mut session = Self::spawn(config, log, None);
        let init = session.request(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": capabilities,
                "clientInfo": { "name": "urdr-test", "version": "0" }
            }),
        );
        assert_eq!(init["result"]["serverInfo"]["name"], "urdr", "{init}");
        let instructions = init["result"]["instructions"].as_str().unwrap_or_default();
        assert!(instructions.starts_with("urdr prepares logs"), "{init}");
        session.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        session
    }

    /// `urd mcp` spoken to at protocol 2026-07-28, without initialize.
    pub fn stateless(config: &Path, log: &str, capabilities: Value) -> Self {
        let meta = json!({
            "io.modelcontextprotocol/protocolVersion": STATELESS,
            "io.modelcontextprotocol/clientCapabilities": capabilities,
            "io.modelcontextprotocol/clientInfo": { "name": "urdr-test", "version": "0" }
        });
        Self::spawn(config, log, Some(meta))
    }

    fn spawn(config: &Path, log: &str, meta: Option<Value>) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_urd"))
            .args(["--config-dir", config.to_str().unwrap(), "mcp"])
            .env("HOME", config)
            .env("XDG_CONFIG_HOME", config)
            .env("XDG_STATE_HOME", super::state_home(config))
            .env(super::KEY_STORE.0, super::KEY_STORE.1)
            .env("URDR_LOG", log)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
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
        let pipe = child.stderr.take().unwrap();
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let written = Arc::clone(&stderr);
        let stderr_done = thread::spawn(move || {
            for line in BufReader::new(pipe).lines() {
                let Ok(line) = line else { break };
                written.lock().unwrap().push(line);
            }
        });
        let stdin = child.stdin.take();
        Session {
            child,
            stdin,
            lines,
            stderr,
            stderr_done,
            seen: Vec::new(),
            next_id: 1,
            meta,
        }
    }

    pub fn send(&mut self, message: &Value) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{message}").unwrap();
        stdin.flush().unwrap();
    }

    /// The next message from the server, or None after `wait`.
    pub fn next(&mut self, wait: Duration) -> Option<Value> {
        let line = self.lines.recv_timeout(wait).ok()?;
        self.seen.push(line.clone());
        Some(serde_json::from_str(&line).unwrap_or(Value::Null))
    }

    /// Sends a request with a fresh id, and `_meta` without initialize.
    pub fn ask(&mut self, method: &str, mut params: Value) -> i64 {
        let id = self.next_id;
        self.next_id += 1;
        if let Some(meta) = &self.meta {
            params["_meta"] = meta.clone();
        }
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        id
    }

    /// The response with `id`; `serve` answers each request the server
    /// sends meanwhile (method and params in, result out).
    pub fn answer_with(&mut self, id: i64, mut serve: impl FnMut(&str, &Value) -> Value) -> Value {
        let wait = timeout();
        let deadline = Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let Some(message) = self.next(left) else {
                // urdr's own logs carry no values (the canary checks it),
                // so their tail can be shown.
                let stderr = self.stderr.lock().unwrap();
                let tail = &stderr[stderr.len().saturating_sub(STDERR_TAIL)..];
                panic!(
                    "no response to request {id} in {wait:?}; the last lines of stderr:\n{}",
                    tail.join("\n")
                );
            };
            if message["id"] == id && message.get("method").is_none() {
                return message;
            }
            if let Some(method) = message["method"].as_str()
                && message.get("id").is_some()
            {
                let result = serve(method, &message["params"]);
                self.send(&json!({ "jsonrpc": "2.0", "id": message["id"], "result": result }));
            }
        }
    }

    pub fn answer(&mut self, id: i64) -> Value {
        self.answer_with(id, |method, _| panic!("unexpected request {method}"))
    }

    pub fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.ask(method, params);
        self.answer(id)
    }

    /// A tool's result text and whether it is an error.
    pub fn call(&mut self, tool: &str, arguments: Value) -> (String, bool) {
        let response = self.request(
            "tools/call",
            json!({ "name": tool, "arguments": arguments }),
        );
        text(&response)
    }

    /// Closes stdin, waits for the exit; every stdout line and stderr.
    pub fn finish(mut self) -> (Vec<String>, String) {
        drop(self.stdin.take());
        while self.next(Duration::from_secs(5)).is_some() {}
        for _ in 0..100 {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "urd mcp exited with {status}");
                self.stderr_done.join().unwrap();
                let mut stderr = self.stderr.lock().unwrap().join("\n");
                if !stderr.is_empty() {
                    stderr.push('\n');
                }
                return (self.seen, stderr);
            }
            thread::sleep(Duration::from_millis(50));
        }
        self.child.kill().unwrap();
        panic!("urd mcp did not exit after stdin closed");
    }
}

/// The result text of a `tools/call` response and whether it is an error.
pub fn text(response: &Value) -> (String, bool) {
    let result = &response["result"];
    let text = result["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("no text: {response}"))
        .to_owned();
    (text, result["isError"] == true)
}
