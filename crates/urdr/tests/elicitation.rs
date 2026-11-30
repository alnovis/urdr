//! A sensitive key asked from the user (mcp.md, "Sensitive keys"), with the
//! test playing the client: a form inside the call up to 2025-11-25, an
//! InputRequiredResult answered by calling again from 2026-07-28. The value
//! the user gives reaches no output and no log.

mod common;

use std::path::PathBuf;

use common::mcp::{Session, text};
use common::{audit_log, scratch};
use serde_json::{Value, json};

/// What the user types; its digits must show nowhere.
const TYPED: &str = "+49 30 1234567";
const DIGITS: &str = "1234567";

fn phone_profile(description: &str) -> String {
    format!(
        "description = \"{description}\"\nkey = '^\\+[0-9]{{10,15}}$'\nexample = \"+49301234567\"\n\
         key_category = \"phone\"\nsearch = [{{ contains = \"{{key}}\" }}]\n"
    )
}

/// customers and contacts keyed by phone, cards by a card number, over
/// messages that mention the number.
fn config(name: &str) -> PathBuf {
    let dir = scratch().join(name);
    std::fs::create_dir_all(dir.join("sources")).unwrap();
    std::fs::create_dir_all(dir.join("profiles")).unwrap();
    let fixture = dir.join("fixture.jsonl");
    std::fs::write(
        &fixture,
        "{\"time\":\"2026-11-25T10:01:00Z\",\"service\":\"crm\",\"level\":\"info\",\"text\":\"customer +49301234567 signed in\"}\n\
         {\"time\":\"2026-11-25T10:02:00Z\",\"service\":\"crm\",\"level\":\"info\",\"text\":\"customer +49301234567 ordered\"}\n",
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
    let profiles = [
        ("customers", phone_profile("a customer by phone")),
        ("contacts", phone_profile("a contact by phone")),
        (
            "cards",
            "description = \"a payment by card\"\nkey = '^[0-9]{16}$'\nexample = \"4111111111111111\"\nkey_category = \"card\"\n".to_string(),
        ),
    ];
    for (name, text) in profiles {
        std::fs::write(dir.join(format!("profiles/{name}.toml")), text).unwrap();
    }
    dir
}

fn arguments(profile: &str) -> Value {
    json!({
        "profile": profile,
        "source": "app",
        "from": "2026-11-25T10:00:00Z",
        "to": "2026-11-25T10:30:00Z"
    })
}

const FORM: &str = r#"{"elicitation": {"form": {}}}"#;

fn form() -> Value {
    serde_json::from_str(FORM).unwrap()
}

/// A timeline of customers whose key the client asks for and answers with
/// `action`, `content` given on accept.
fn asked(session: &mut Session, action: &str) -> (String, bool) {
    let id = session.ask(
        "tools/call",
        json!({ "name": "timeline", "arguments": arguments("customers") }),
    );
    let mut asks = 0;
    let response = session.answer_with(id, |method, params| {
        assert_eq!(method, "elicitation/create");
        let message = params["message"].as_str().unwrap();
        assert_eq!(
            message,
            "urdr needs the phone for profile customers. urdr does not pass it to the model."
        );
        asks += 1;
        match action {
            "accept" => json!({ "action": "accept", "content": { "key": TYPED } }),
            other => json!({ "action": other }),
        }
    });
    assert_eq!(asks, 1);
    text(&response)
}

fn nothing_shows_the_value(session: Session) {
    let (lines, stderr) = session.finish();
    for line in lines {
        assert!(!line.contains(DIGITS), "the value on stdout: {line}");
    }
    let leaked: Vec<&str> = stderr.lines().filter(|l| l.contains(DIGITS)).collect();
    assert!(leaked.is_empty(), "the value in the logs: {leaked:#?}");
}

#[test]
fn an_accepted_form_becomes_a_token_key_and_the_value_shows_nowhere() {
    let dir = config("accept");
    let mut session = Session::start(&dir, "trace", form());
    let (page, failed) = asked(&mut session, "accept");
    assert!(!failed, "{page}");
    let header = page.lines().nth(1).unwrap();
    assert!(header.starts_with("key <phone:"), "{header}");
    assert!(page.contains(" | 2 messages"), "{page}");
    nothing_shows_the_value(session);
    // The audit log has the outcome and the token, not the value.
    let log = std::fs::read_to_string(audit_log(&dir)).unwrap();
    assert!(!log.contains(DIGITS), "the value in the audit log: {log}");
    let token = header
        .strip_prefix("key ")
        .unwrap()
        .split(' ')
        .next()
        .unwrap();
    let accepted = log
        .lines()
        .find(|line| line.contains("\"event\":\"elicitation\"") && line.contains("\"accepted\""))
        .unwrap_or_else(|| panic!("{log}"));
    assert!(
        accepted.contains(&format!("\"key\":\"{token}\"")),
        "{accepted}"
    );
}

#[test]
fn a_declined_or_cancelled_form_says_what_to_do() {
    let mut session = Session::start(&config("decline"), "warn", form());
    assert_eq!(
        asked(&mut session, "decline"),
        (
            "the client declined the key request (some clients decline without asking); run urd timeline in a terminal".to_string(),
            true
        )
    );
    assert_eq!(
        asked(&mut session, "cancel"),
        (
            "the key request was cancelled; call timeline again or run urd timeline in a terminal"
                .to_string(),
            true
        )
    );
    session.finish();
}

#[test]
fn without_form_elicitation_or_for_a_credential_nothing_is_asked() {
    let mut session = Session::start(&config("no-form"), "warn", json!({}));
    assert_eq!(
        session.call("timeline", arguments("customers")),
        (
            "this client cannot ask the user (no form elicitation); run urd timeline in a terminal"
                .to_string(),
            true
        )
    );
    let mut session_with_form = Session::start(&config("credential"), "warn", form());
    assert_eq!(
        session_with_form.call("timeline", arguments("cards")),
        (
            "profile cards takes its key through a page of the server, which comes in a later version; it is not available in local mode".to_string(),
            true
        )
    );
    session.finish();
    session_with_form.finish();
}

/// The `InputRequiredResult` of a timeline of `profile`: its request state.
fn input_required(session: &mut Session, profile: &str) -> String {
    let response = session.request(
        "tools/call",
        json!({ "name": "timeline", "arguments": arguments(profile) }),
    );
    let result = &response["result"];
    assert_eq!(result["resultType"], "input_required", "{response}");
    let asked = &result["inputRequests"]["key"];
    assert_eq!(asked["method"], "elicitation/create", "{response}");
    result["requestState"].as_str().unwrap().to_string()
}

/// The timeline of `profile` again, answering `state` with the typed value.
fn answered(session: &mut Session, profile: &str, state: &str) -> (String, bool) {
    let response = session.request(
        "tools/call",
        json!({
            "name": "timeline",
            "arguments": arguments(profile),
            "inputResponses": { "key": { "action": "accept", "content": { "key": TYPED } } },
            "requestState": state
        }),
    );
    text(&response)
}

#[test]
fn without_initialize_the_key_comes_back_with_the_call_once_and_for_its_profile() {
    let mut session = Session::stateless(&config("stateless"), "trace", form());
    let state = input_required(&mut session, "customers");
    let (page, failed) = answered(&mut session, "customers", &state);
    assert!(!failed, "{page}");
    assert!(
        page.lines().nth(1).unwrap().starts_with("key <phone:"),
        "{page}"
    );
    assert_eq!(
        answered(&mut session, "customers", &state),
        (
            "the key request expired; call timeline again".to_string(),
            true
        )
    );
    let other = input_required(&mut session, "customers");
    assert_eq!(
        answered(&mut session, "contacts", &other),
        (
            "the answer belongs to a key request for another profile; call timeline again"
                .to_string(),
            true
        )
    );
    nothing_shows_the_value(session);
}
