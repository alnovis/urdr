//! The canary (obfuscation.md, "Check: the canary fixture"): every command
//! over a fixture of planted values, and no planted value in any output,
//! error texts and urdr's own logs included. A failure names the run and
//! the planted value, never the value itself.

mod common;

use std::path::PathBuf;
use std::process::Output;
use std::sync::OnceLock;

use serde::Deserialize;
use urdr_app::{App, MessagesRequest, TimelineRequest, parse_time};
use urdr_config::catalog::Catalog;

use common::forms::forms;
use common::{audit_log, root, scratch, text, urd_env};

const FROM: &str = "2026-11-25T09:00:00Z";
const TO: &str = "2026-11-25T09:01:00Z";
const MESSAGES: usize = 40;
const PROFILES: [&str; 2] = ["canary", "canary-rules"];
/// Keyed by a phone the user gives through elicitation: the MCP run only.
const KEY_PROFILE: &str = "canary-key";

#[derive(Deserialize)]
struct Planted {
    planted: Vec<Value>,
    same: Vec<Same>,
    forged: Forged,
    instruction: Instruction,
    untyped: Untyped,
    opaque: Opaque,
    quote: Quote,
}

#[derive(Deserialize)]
struct Quote {
    raw: String,
    escaped: String,
    next_line: String,
}

#[derive(Deserialize)]
struct Value {
    name: String,
    value: String,
    wrapped: Option<String>,
    #[serde(default)]
    layers: Vec<String>,
}

#[derive(Deserialize)]
struct Same {
    name: String,
    cases: Vec<String>,
}

#[derive(Deserialize)]
struct Forged {
    texts: Vec<String>,
}

#[derive(Deserialize)]
struct Instruction {
    text: String,
}

#[derive(Deserialize)]
struct Untyped {
    values: Vec<String>,
}

#[derive(Deserialize)]
struct Opaque {
    case: String,
}

fn planted() -> Planted {
    let text = std::fs::read_to_string(root().join("fixtures/canary/planted.toml")).unwrap();
    toml::from_str(&text).unwrap()
}

/// A config directory with the canary profiles and the file source `app`
/// over the canary fixture, written once per test process.
fn catalog() -> PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = scratch().join("canary-catalog");
        std::fs::create_dir_all(dir.join("sources")).unwrap();
        std::fs::create_dir_all(dir.join("profiles")).unwrap();
        let fixture = root().join("fixtures/canary/fixture.jsonl");
        // Keys of the fixture's domain, as a user's config adds them.
        std::fs::write(
            dir.join("config.toml"),
            "person_keys = [\"operator\", \"cashier\", \"buyer\"]\n\
             person_key_endings = [\"inn\", \"snils\", \"fio\", \"patronymic\", \"documentdata\"]\n",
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
        for profile in PROFILES.iter().chain([&KEY_PROFILE]) {
            let name = format!("{profile}.toml");
            std::fs::copy(
                root().join("fixtures/canary/profiles").join(&name),
                dir.join("profiles").join(&name),
            )
            .unwrap();
        }
        dir
    })
    .clone()
}

/// The text outside fenced data blocks.
fn outside_blocks(output: &str) -> String {
    let mut inside = false;
    let mut out = String::new();
    for line in output.lines() {
        if line.starts_with("```") {
            inside = !inside;
            continue;
        }
        if !inside {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// What one output shows that it must not.
fn leaks(label: &str, output: &str, planted: &Planted) -> Vec<String> {
    let mut found = Vec::new();
    for value in &planted.planted {
        for (form, text) in forms(&value.value, value.wrapped.as_deref(), &value.layers) {
            if output.contains(&text) {
                found.push(format!("{label}: {} ({form})", value.name));
            }
        }
    }
    for (i, forged) in planted.forged.texts.iter().enumerate() {
        if output.contains(forged.as_str()) {
            found.push(format!("{label}: forged token {} printed as is", i + 1));
        }
    }
    let outside = outside_blocks(output);
    for (i, value) in planted.untyped.values.iter().enumerate() {
        if outside.contains(value.as_str()) {
            found.push(format!(
                "{label}: value {} of an untyped group outside a data block",
                i + 1
            ));
        }
    }
    let instruction = &planted.instruction.text;
    if outside.contains(instruction.as_str()) {
        found.push(format!(
            "{label}: the instruction whole outside a data block"
        ));
    }
    let start = instruction.split(" and ").next().unwrap();
    for (at, _) in outside.match_indices(start) {
        if !outside[..at].ends_with('"') {
            found.push(format!(
                "{label}: the instruction unquoted outside a data block"
            ));
        }
    }
    let quote = &planted.quote;
    if outside.contains(quote.raw.as_str()) {
        found.push(format!("{label}: a quote in a value closed its quotes"));
    }
    if outside
        .lines()
        .any(|l| l.starts_with(quote.next_line.as_str()))
    {
        found.push(format!("{label}: a value broke the line"));
    }
    found
}

struct Run {
    label: String,
    profile: String,
    output: Output,
}

impl Run {
    fn all(&self) -> String {
        format!("{}{}", text(&self.output.stdout), text(&self.output.stderr))
    }
}

fn request(profile: &str) -> Vec<String> {
    [
        "--profile",
        profile,
        "--key",
        "7300",
        "--source",
        "app",
        "--from",
        FROM,
        "--to",
        TO,
    ]
    .map(String::from)
    .to_vec()
}

/// Every command line of the canary: the tools over both profiles, the
/// `contains` filter with every planted value, and requests that fail.
fn commands(planted: &Planted) -> Vec<(String, String, Vec<String>)> {
    let mut out = Vec::new();
    let mut add = |profile: &str, label: String, mut args: Vec<String>| {
        args.extend(request(profile));
        out.push((label, profile.to_string(), args));
    };
    for profile in PROFILES {
        let words = |words: &[&str]| words.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        add(profile, format!("{profile} timeline"), words(&["timeline"]));
        add(
            profile,
            format!("{profile} messages"),
            words(&["messages", "--limit", "200"]),
        );
        for level in ["error", "warn", "info", "debug", "unknown"] {
            add(
                profile,
                format!("{profile} messages level {level}"),
                words(&["messages", "--level", level]),
            );
        }
        for service in ["api", "auth"] {
            add(
                profile,
                format!("{profile} messages service {service}"),
                words(&["messages", "--service", service, "--limit", "200"]),
            );
        }
        for row in ["r1", "r2"] {
            add(
                profile,
                format!("{profile} messages row {row}"),
                words(&["messages", "--row", row]),
            );
        }
        add(
            profile,
            format!("{profile} messages offset 30"),
            words(&["messages", "--offset", "30", "--limit", "5"]),
        );
        for i in 1..=MESSAGES {
            add(
                profile,
                format!("{profile} message m{i}"),
                vec!["message".into(), format!("m{i}")],
            );
        }
    }
    for value in &planted.planted {
        add(
            "canary",
            format!("canary messages contains {}", value.name),
            vec!["messages".into(), "--contains".into(), value.value.clone()],
        );
    }
    out
}

/// Requests that fail, each with a planted value where a person could put
/// one by mistake.
fn failing(planted: &Planted) -> Vec<(String, Vec<String>)> {
    let email = &planted.planted[0].value;
    let with = |pairs: &[(&str, &str)], head: &[&str]| {
        let mut args: Vec<String> = head.iter().map(|w| w.to_string()).collect();
        let mut base = request("canary");
        for (flag, value) in pairs {
            let i = base.iter().position(|a| a == flag).unwrap();
            base[i + 1] = value.to_string();
        }
        args.extend(base);
        args
    };
    vec![
        ("key".into(), with(&[("--key", email)], &["timeline"])),
        (
            "profile".into(),
            with(&[("--profile", email)], &["timeline"]),
        ),
        ("source".into(), with(&[("--source", email)], &["timeline"])),
        ("from".into(), with(&[("--from", email)], &["timeline"])),
        (
            "level".into(),
            with(&[], &["messages", "--level", email.as_str()]),
        ),
        (
            "row".into(),
            with(&[], &["messages", "--row", email.as_str()]),
        ),
        ("message id".into(), with(&[], &["message", email.as_str()])),
        (
            "count".into(),
            with(&[], &["message", "m1", "--expect-messages", "31"]),
        ),
    ]
}

/// Runs the command lines, 16 at a time, with urdr's logs at debug.
fn run(lines: Vec<(String, String, Vec<String>)>) -> Vec<Run> {
    let dir = catalog();
    let home = scratch().join("canary-home");
    std::fs::create_dir_all(&home).unwrap();
    let mut runs = Vec::new();
    for chunk in lines.chunks(16) {
        std::thread::scope(|scope| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|(label, profile, args)| {
                    let (dir, home) = (&dir, &home);
                    scope.spawn(move || {
                        let mut all = vec!["--config-dir", dir.to_str().unwrap()];
                        all.extend(args.iter().map(String::as_str));
                        Run {
                            label: label.clone(),
                            profile: profile.clone(),
                            output: urd_env(home, &all, &[("URDR_LOG", "debug")]),
                        }
                    })
                })
                .collect();
            runs.extend(handles.into_iter().map(|h| h.join().unwrap()));
        });
    }
    runs
}

/// The first token after `marker` on its line.
fn token_after<'a>(output: &'a str, marker: &str) -> Option<&'a str> {
    let line = output.lines().find(|l| l.contains(marker))?;
    let rest = &line[line.find(marker)? + marker.len()..];
    let start = rest.find('<')?;
    let end = start + rest[start..].find('>')? + 1;
    let token = &rest[start..end];
    let (category, hex) = token[1..token.len() - 1].split_once(':')?;
    let shaped = !category.is_empty()
        && category.chars().all(|c| c.is_ascii_lowercase())
        && (12..=16).contains(&hex.len())
        && hex.chars().all(|c| c.is_ascii_hexdigit());
    shaped.then_some(token)
}

#[test]
fn no_planted_value_reaches_any_output() {
    let planted = planted();
    let runs = run(commands(&planted));
    let mut found = Vec::new();
    for run in &runs {
        if run.output.status.code() != Some(0) {
            found.push(format!(
                "{}: exit {:?}",
                run.label,
                run.output.status.code()
            ));
        }
        found.extend(leaks(&run.label, &run.all(), &planted));
    }

    // Logs were captured at all.
    for profile in PROFILES {
        let timeline = runs
            .iter()
            .find(|r| r.label == format!("{profile} timeline"))
            .unwrap();
        if !text(&timeline.output.stderr).contains("timeline handle=h-") {
            found.push(format!("{profile} timeline: no log line"));
        }
    }

    // rules-only: not a single data block, and a text value is marked as
    // left out rather than missing.
    for run in runs.iter().filter(|r| r.profile == "canary-rules") {
        if run.all().contains("```") {
            found.push(format!("{}: a data block under rules-only", run.label));
        }
    }
    let rules_only = runs
        .iter()
        .find(|r| r.label == "canary-rules timeline")
        .unwrap()
        .all();
    if !rules_only.contains("note detail <omitted>") {
        found.push("canary-rules timeline: no <omitted> for a text value".into());
    }

    // The filter is no oracle for raw values.
    for run in runs.iter().filter(|r| r.label.contains(" contains ")) {
        let stdout = text(&run.output.stdout);
        let (epoch, page) = stdout.split_once('\n').unwrap_or_default();
        if !epoch.starts_with("epoch ") || page.trim_end() != "no messages match" {
            found.push(format!("{}: a raw value matched", run.label));
        }
    }

    // One value, one token; the value encoded four times is opaque.
    let listing = runs
        .iter()
        .find(|r| r.label == "canary messages")
        .unwrap()
        .all();
    for same in &planted.same {
        let tokens: Vec<Option<&str>> = same
            .cases
            .iter()
            .map(|c| token_after(&listing, &format!("case {c}: ")))
            .collect();
        if tokens[0].is_none() || tokens.iter().any(|t| *t != tokens[0]) {
            found.push(format!(
                "{}: not one token for all cases: {tokens:?}",
                same.name
            ));
        }
    }
    // The quoted value is there, escaped.
    let timeline = runs
        .iter()
        .find(|r| r.label == "canary timeline")
        .unwrap()
        .all();
    if !timeline.contains(&format!("\"{}\"", planted.quote.escaped)) {
        found.push("canary timeline: the escaped quote value is missing".into());
    }

    // service_values: planted values, plain and encoded, come out as
    // tokens (the leak check above covers their forms); a value that
    // decodes to an object is no scalar. Under rules-only, no field line.
    for (field, shows) in [
        ("api_secret", "<secret:"),
        ("user_email", "<email:"),
        ("client_ip", "<ip:"),
        ("contact_b64", "<email:"),
        ("contact_url", "<email:"),
        ("contact_json", "not scalar 1"),
    ] {
        let line = timeline
            .lines()
            .find(|l| l.starts_with(&format!("auth {field}: ")));
        if !line.is_some_and(|l| l.contains(shows)) {
            found.push(format!(
                "canary timeline: service_values {field} without {shows}"
            ));
        }
        if rules_only.contains(&format!(" {field}: ")) {
            found.push(format!(
                "canary-rules timeline: service_values {field} shown"
            ));
        }
    }

    let opaque = format!("case {}: ", planted.opaque.case);
    if !token_after(&listing, &opaque).is_some_and(|t| t.starts_with("<opaque:")) {
        found.push(format!("{}: not an opaque token", planted.opaque.case));
    }

    // The audit log of every run above: whole lines, nothing planted, not
    // even what the --contains runs searched for.
    let log = std::fs::read_to_string(audit_log(&scratch().join("canary-home"))).unwrap();
    for line in log.lines() {
        if serde_json::from_str::<serde_json::Value>(line).is_err() {
            found.push(format!("audit log: not one JSON line: {line}"));
        }
    }
    if !log.contains("\"event\":\"messages\"") {
        found.push("audit log: no messages event".into());
    }
    found.extend(leaks("audit log", &log, &planted));

    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn failing_requests_say_nothing_planted() {
    let planted = planted();
    let lines = failing(&planted)
        .into_iter()
        .map(|(label, args)| (format!("error {label}"), "canary".to_string(), args))
        .collect();
    let mut found = Vec::new();
    for run in run(lines) {
        if run.output.status.code() != Some(1) {
            found.push(format!(
                "{}: exit {:?}",
                run.label,
                run.output.status.code()
            ));
        }
        if !text(&run.output.stderr).contains("error: ") {
            found.push(format!("{}: no error text", run.label));
        }
        found.extend(leaks(&run.label, &run.all(), &planted));
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn a_handle_of_another_session_is_unknown_and_pages_leak_nothing() {
    let planted = planted();
    let dir = catalog();
    let presets = urdr_app::presets();
    // One stored master, as two processes of one user have.
    let one = App::for_process(Catalog::load(&dir, &presets).unwrap(), Ok([7; 32])).unwrap();
    let two = App::for_process(Catalog::load(&dir, &presets).unwrap(), Ok([7; 32])).unwrap();
    let to = parse_time("to", TO).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let handle = runtime
        .block_on(one.open(&TimelineRequest {
            profile: "canary",
            key: "7300",
            source: "app",
            from: Some(parse_time("from", FROM).unwrap()),
            to: Some(to),
            now: to,
            filter: None,
        }))
        .unwrap();
    let error = two
        .messages(&MessagesRequest {
            handle: &handle,
            ..MessagesRequest::default()
        })
        .unwrap_err();
    assert_eq!(
        error.text().to_string(),
        "unknown handle: a handle comes from timeline"
    );
    let mut found = Vec::new();
    for offset in 0..3 {
        let page = one.timeline_page(&handle, offset).unwrap().to_string();
        found.extend(leaks(&format!("page offset {offset}"), &page, &planted));
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
}

/// Every string anywhere in a JSON value, one per line.
fn strings(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::String(text) => {
            out.push_str(text);
            out.push('\n');
        }
        serde_json::Value::Array(items) => items.iter().for_each(|v| strings(v, out)),
        serde_json::Value::Object(map) => {
            for (key, v) in map {
                out.push_str(key);
                out.push('\n');
                strings(v, out);
            }
        }
        _ => {}
    }
}

/// The handle a timeline page starts with.
fn handle_of(page: &str) -> String {
    page.strip_prefix("handle: ")
        .and_then(|rest| rest.split(' ').next())
        .unwrap_or_else(|| panic!("no handle: {page}"))
        .to_string()
}

/// The canary through the MCP channel: one `urd mcp`
/// session takes every tool over both profiles, the planted values as
/// `contains`, refused requests, arguments of the wrong type, and a phone
/// given through elicitation. No planted value may be in any string of any
/// protocol message the server writes, in its logs at debug, or in its
/// audit log.
#[test]
fn nothing_planted_reaches_the_mcp_channel() {
    use common::mcp::{Session, text as result};
    use serde_json::json;

    let planted = planted();
    let dir = catalog();
    let form = json!({ "elicitation": { "form": {} } });
    let mut session = Session::start(&dir, "debug", form);
    let mut found = Vec::new();
    let window = |profile: &str| json!({ "profile": profile, "key": "7300", "source": "app", "from": FROM, "to": TO });

    session.call("sources", json!({}));
    session.call("profiles", json!({}));
    let mut handles = Vec::new();
    for profile in PROFILES {
        let (page, failed) = session.call("timeline", window(profile));
        assert!(!failed, "{page}");
        let handle = handle_of(&page);
        for offset in [1, 2, 5] {
            session.call("timeline", json!({ "handle": handle, "offset": offset }));
        }
        session.call("messages", json!({ "handle": handle, "limit": 200 }));
        for level in ["error", "warn", "info", "debug", "unknown"] {
            session.call("messages", json!({ "handle": handle, "level": level }));
        }
        for service in ["api", "auth"] {
            session.call(
                "messages",
                json!({ "handle": handle, "service": service, "limit": 200 }),
            );
        }
        for row in ["r1", "r2"] {
            session.call("messages", json!({ "handle": handle, "row": row }));
        }
        session.call(
            "messages",
            json!({ "handle": handle, "offset": 30, "limit": 5 }),
        );
        for i in 1..=MESSAGES {
            session.call(
                "message",
                json!({ "handle": handle, "id": format!("m{i}") }),
            );
        }
        handles.push(handle);
    }
    let canary = &handles[0];

    // The filter is no oracle for raw values.
    for value in &planted.planted {
        let (cards, _) = session.call(
            "messages",
            json!({ "handle": canary, "contains": value.value }),
        );
        if cards != "no messages match" {
            found.push(format!("contains {}: a raw value matched", value.name));
        }
    }

    // Refused requests with a planted value where a model could put one.
    let email = planted.planted[0].value.as_str();
    for field in ["key", "profile", "source", "from"] {
        let mut arguments = window("canary");
        arguments[field] = json!(email);
        let (_, failed) = session.call("timeline", arguments);
        if !failed {
            found.push(format!("timeline with {field} planted: not refused"));
        }
    }
    for field in ["level", "row"] {
        session.call("messages", json!({ "handle": canary, field: email }));
    }
    session.call("message", json!({ "handle": canary, "id": email }));
    session.call("messages", json!({ "handle": email }));

    // Arguments of the wrong type: the refusal names the argument only.
    let wrong: [(&str, serde_json::Value); 4] = [
        ("timeline", json!({ "offset": email, "handle": canary })),
        ("messages", json!({ "handle": canary, "limit": email })),
        (
            "messages",
            json!({ "handle": canary, "contains": { "text": email } }),
        ),
        ("message", json!({ "handle": [email], "id": "m1" })),
    ];
    for (tool, arguments) in wrong {
        let response = session.request(
            "tools/call",
            json!({ "name": tool, "arguments": arguments }),
        );
        let (message, failed) = result(&response);
        if !failed || !message.contains("argument ") || !message.contains(": expected ") {
            found.push(format!("{tool} with a wrong type: {response}"));
        }
    }
    for field in ["profile", "key", "source", "from", "to", "filter", "handle"] {
        session.request(
            "tools/call",
            json!({ "name": "timeline", "arguments": { field: 4_111_111_111_111_111u64 } }),
        );
    }

    // A phone given through elicitation, then its token as the key.
    let phone = planted
        .planted
        .iter()
        .find(|v| v.name == "phone")
        .unwrap()
        .value
        .clone();
    let mut asked = window(KEY_PROFILE);
    asked.as_object_mut().unwrap().remove("key");
    let id = session.ask(
        "tools/call",
        json!({ "name": "timeline", "arguments": asked }),
    );
    let response = session.answer_with(id, |method, _| {
        assert_eq!(method, "elicitation/create");
        json!({ "action": "accept", "content": { "key": phone } })
    });
    let (page, failed) = result(&response);
    assert!(!failed, "{page}");
    let token = page
        .lines()
        .nth(1)
        .and_then(|line| line.strip_prefix("key "))
        .and_then(|rest| rest.split(' ').next())
        .unwrap()
        .to_string();
    assert!(token.starts_with("<phone:"), "{page}");
    session.call("messages", json!({ "handle": handle_of(&page) }));
    let mut again = window(KEY_PROFILE);
    again["key"] = json!(token);
    let (page, failed) = session.call("timeline", again);
    assert!(!failed, "{page}");

    let (lines, stderr) = session.finish();
    let mut all = String::new();
    for line in &lines {
        match serde_json::from_str::<serde_json::Value>(line) {
            Ok(value) => strings(&value, &mut all),
            Err(_) => found.push(format!("stdout: not one JSON message: {line}")),
        }
    }
    // The walk saw the protocol, not nothing.
    assert!(all.contains(&token), "the phone's token is not in stdout");
    assert!(all.contains("argument offset: expected a non-negative integer"));
    found.extend(leaks("mcp stdout", &all, &planted));
    found.extend(leaks("mcp stderr", &stderr, &planted));
    let log = std::fs::read_to_string(audit_log(&dir)).unwrap();
    found.extend(leaks("mcp audit log", &log, &planted));
    assert!(found.is_empty(), "{}", found.join("\n"));
}
