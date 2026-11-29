//! The canary (obfuscation.md, "Check: the canary fixture"): every command
//! over a fixture of planted values, and no planted value in any output,
//! error texts and urdr's own logs included. A failure names the run and
//! the planted value, never the value itself.

mod common;

use std::path::PathBuf;
use std::process::Output;
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::Deserialize;
use urdr_app::{App, MessagesRequest, TimelineRequest, parse_time};
use urdr_config::catalog::Catalog;

use common::{root, scratch, text, urd_env};

const FROM: &str = "2026-11-25T09:00:00Z";
const TO: &str = "2026-11-25T09:01:00Z";
const MESSAGES: usize = 32;
const PROFILES: [&str; 2] = ["canary", "canary-rules"];

#[derive(Deserialize)]
struct Planted {
    planted: Vec<Value>,
    same: Vec<Same>,
    forged: Forged,
    instruction: Instruction,
    untyped: Untyped,
    opaque: Opaque,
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
        std::fs::write(
            dir.join("sources/app.toml"),
            format!(
                "[source.app]\ntype = \"file\"\npath = '{}'\nformat = \"jsonl\"\n",
                fixture.display()
            ),
        )
        .unwrap();
        for profile in PROFILES {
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

/// Letters, digits and `-_.!~*'()` stay, as in a URI component.
const COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'!')
    .remove(b'~')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');

/// The forms of a planted value that must not appear, each with what it is.
fn forms(value: &Value) -> Vec<(String, String)> {
    let raw = &value.value;
    let mut out = vec![("value".to_string(), raw.clone())];
    let digits: String = raw.chars().filter(char::is_ascii_digit).collect();
    if digits.len() >= 7 {
        out.push(("digits".into(), digits));
    }
    let bare: String = raw.chars().filter(|c| !matches!(c, ' ' | '-')).collect();
    out.push(("without separators".into(), bare));
    out.push((
        "URL component".into(),
        utf8_percent_encode(raw, COMPONENT).to_string(),
    ));
    out.push((
        "URL, all encoded".into(),
        utf8_percent_encode(raw, NON_ALPHANUMERIC).to_string(),
    ));
    for (name, engine) in [
        ("base64", &STANDARD),
        ("base64 unpadded", &STANDARD_NO_PAD),
        ("base64 URL-safe", &URL_SAFE),
        ("base64 URL-safe unpadded", &URL_SAFE_NO_PAD),
    ] {
        out.push((name.into(), engine.encode(raw)));
    }
    let json = serde_json::to_string(raw).unwrap();
    out.push(("JSON".into(), json[1..json.len() - 1].to_string()));
    let ascii: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii() {
                c.to_string()
            } else {
                format!("\\u{:04x}", u32::from(c))
            }
        })
        .collect();
    out.push(("JSON, ASCII escapes".into(), ascii));
    if let Some(wrapped) = &value.wrapped {
        for (i, layer) in layers(wrapped, &value.layers).into_iter().enumerate() {
            out.push((format!("encoding layer {}", i + 1), layer));
        }
    }
    out.sort();
    out.dedup_by(|a, b| a.1 == b.1);
    out
}

/// Every text from the outermost encoding down to the JSON inside it.
fn layers(wrapped: &str, layers: &[String]) -> Vec<String> {
    let mut out = vec![wrapped.to_string()];
    let mut current = wrapped.to_string();
    for layer in layers {
        current = match layer.as_str() {
            "base64" => String::from_utf8(STANDARD.decode(&current).unwrap()).unwrap(),
            "url" => percent_decode_str(&current).decode_utf8().unwrap().into(),
            "json" => break,
            other => panic!("unknown layer {other}"),
        };
        out.push(current.clone());
    }
    out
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
        for (form, text) in forms(value) {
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

    // rules-only: not a single data block.
    for run in runs.iter().filter(|r| r.profile == "canary-rules") {
        if run.all().contains("```") {
            found.push(format!("{}: a data block under rules-only", run.label));
        }
    }

    // The filter is no oracle for raw values.
    for run in runs.iter().filter(|r| r.label.contains(" contains ")) {
        if text(&run.output.stdout).trim_end() != "no messages match" {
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
    let opaque = format!("case {}: ", planted.opaque.case);
    if !token_after(&listing, &opaque).is_some_and(|t| t.starts_with("<opaque:")) {
        found.push(format!("{}: not an opaque token", planted.opaque.case));
    }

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
    let mut one = App::for_process(Catalog::load(&dir).unwrap()).unwrap();
    let mut two = App::for_process(Catalog::load(&dir).unwrap()).unwrap();
    let to = parse_time("to", TO).unwrap();
    let handle = one
        .open(&TimelineRequest {
            profile: "canary",
            key: "7300",
            source: "app",
            from: Some(parse_time("from", FROM).unwrap()),
            to: Some(to),
            now: to,
        })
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
