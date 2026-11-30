use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use urdr_decode::tree;

use super::*;

const HEAD: &str = r#"
key = '^[0-9]+$'
example = "1"
stages = ["checkout", "worker-9f86d081884c7d659a2f"]
"#;

const RULES: &str = r#"
[[rule]]
service = "checkout"
match = '^stored'
bind = "follows"
outcome = "note"
label = "stored"

[[rule]]
service = "worker-9f86d081884c7d659a2f"
match = '^done'
bind = "follows"
outcome = "note"
label = "done"
"#;

fn tokens() -> Tokenizer {
    Tokenizer::new(b"master", [7; 8])
}

/// Sanitizes one message under `config` and a profile of `HEAD`, `extra`
/// and `RULES`; tokens are written as `<category>`.
fn run(
    config: &str,
    extra: &str,
    service: &str,
    text: &str,
    fields: Value,
    rule_root: Option<&str>,
) -> (Option<String>, Option<String>, String, Counts) {
    let config = Config::from_toml(config).unwrap();
    let profile = Profile::from_toml(&format!("{HEAD}{extra}{RULES}")).unwrap();
    let detectors = Detectors::new(&config).unwrap();
    let tokens = tokens();
    let sanitizer = Sanitizer::new(&config, &profile, &detectors, &tokens, Some("42")).unwrap();
    let message = Message {
        time: "2026-11-29T10:00:00Z".parse().unwrap(),
        service: service.into(),
        level: Level::Info,
        text: text.into(),
        fields: serde_json::from_value(fields).unwrap(),
    };
    let safe = sanitizer.message(
        &message,
        &tree::text(&message.text).tree,
        &tree::fields(&message.fields).tree,
        rule_root,
    );
    (
        safe.text.as_ref().map(show),
        safe.fields.as_ref().map(show),
        show(&safe.service),
        safe.counts,
    )
}

fn fields(extra: &str, value: Value) -> (String, Counts) {
    let (_, fields, _, counts) = run("", extra, "checkout", "x", value, None);
    (fields.unwrap(), counts)
}

fn show(node: &SafeNode) -> String {
    match node {
        SafeNode::Object { entries, hidden } => {
            let mut inner: Vec<String> = entries
                .iter()
                .map(|(k, v)| format!("{}: {}", show_key(k), show(v)))
                .collect();
            if *hidden > 0 {
                inner.push(format!("hidden {hidden}"));
            }
            format!("{{{}}}", inner.join(", "))
        }
        SafeNode::Array(items) => {
            format!(
                "[{}]",
                items.iter().map(show).collect::<Vec<_>>().join(", ")
            )
        }
        SafeNode::Text(pieces) => pieces.iter().map(show_piece).collect(),
        SafeNode::Join(parts) => parts.iter().map(show).collect(),
        SafeNode::Number(n) => n.to_string(),
        SafeNode::Bool(b) => b.to_string(),
        SafeNode::Null => "null".into(),
        SafeNode::Token(token) => format!("<{}>", token.category()),
        SafeNode::Key => "<key>".into(),
    }
}

fn show_key(key: &SafeKey) -> String {
    match key {
        SafeKey::Name(name) => name.to_string(),
        SafeKey::Token(token) => format!("<{}>", token.category()),
        SafeKey::Key => "<key>".into(),
    }
}

fn show_piece(piece: &Piece) -> String {
    match piece {
        Piece::Text(text) => text.to_string(),
        Piece::Token(token) => format!("<{}>", token.category()),
        Piece::Key => "<key>".into(),
    }
}

mod paths {
    use super::*;

    #[test]
    fn allowed_scalars_pass_and_the_rest_is_counted() {
        let (out, counts) = fields(
            "allow = [\"trace_id\", \"count\"]\n",
            json!({"trace_id": "t-1", "user": "bob", "count": 3}),
        );
        assert_eq!(out, "{count: 3, trace_id: t-1, hidden 1}");
        assert_eq!(counts.hidden, 1);
    }

    #[test]
    fn an_allowed_object_is_shown_empty() {
        let (out, counts) = fields(
            "allow = [\"body\"]\n",
            json!({"body": {"name": "ivan.petrov", "city": "x"}}),
        );
        assert_eq!(out, "{body: {hidden 1}}");
        assert_eq!(counts.allow_on_object, 1);
    }

    #[test]
    fn paths_go_into_nested_and_decoded_objects_and_arrays() {
        let (out, _) = fields(
            "allow = [\"body.items[].sku\", \"body.total\"]\n",
            json!({"body": "{\"items\":[{\"sku\":\"a\",\"owner\":\"x\"},{\"sku\":\"b\"}],\"total\":7,\"note\":\"n\"}"}),
        );
        assert_eq!(
            out,
            "{body: {items: [{sku: a, hidden 1}, {sku: b}], total: 7, hidden 1}}"
        );
    }

    #[test]
    fn keys_under_a_star_are_tokens() {
        let (out, _) = fields(
            "allow = [\"limits.*.used\"]\n",
            json!({"limits": {"u-17": {"used": 5, "max": 9}, "bob@example.com": {"used": 1}}}),
        );
        assert_eq!(
            out,
            "{limits: {<email>: {used: 1}, <opaque>: {used: 5, hidden 1}}}"
        );
    }

    #[test]
    fn a_flat_key_wins_over_a_nested_object_as_in_the_engine() {
        let (out, counts) = fields(
            "allow = [\"demo.order.id\"]\n",
            json!({"demo.order.id": "flat", "demo": {"order": {"id": "nested"}}}),
        );
        assert_eq!(out, "{demo.order.id: flat, hidden 1}");
        assert_eq!(counts.ambiguous, 1);
    }
}

mod categories {
    use super::*;

    const CONFIG: &str = "[[category]]\nname = \"name\"\ncanonical = \"lower\"\n";

    #[test]
    fn a_category_path_passes_its_field_as_a_token() {
        let (_, out, _, _) = run(
            CONFIG,
            "[categories]\n\"buyer.name\" = \"name\"\n\"buyer.address\" = \"name\"\n",
            "checkout",
            "x",
            json!({"buyer": {"name": "Ivan Petrov", "address": {"city": "C", "street": "S"}}}),
            None,
        );
        // The address object is one token: its keys do not come out.
        assert_eq!(out.unwrap(), "{buyer: {address: <name>, name: <name>}}");
    }

    #[test]
    fn a_secret_key_takes_its_value_even_on_an_allowed_path() {
        let (out, _) = fields(
            "allow = [\"db.password\", \"db.host\", \"db.token\"]\n",
            json!({"db": {"password": "hunter2", "host": "h1", "token": {"a": 1}}}),
        );
        assert_eq!(out, "{db: {host: h1, password: <secret>, token: <secret>}}");
    }

    #[test]
    fn a_person_key_takes_its_value_even_on_an_allowed_path() {
        let (out, _) = fields(
            "allow = [\"doc.operatorInn\", \"doc.cashierName\", \"doc.kind\", \"doc.address\"]\n",
            json!({"doc": {
                "operatorInn": "500100732259",
                "cashierName": "Ivan Petrov",
                "kind": "SALE",
                "address": {"city": "x"}
            }}),
        );
        // An object under a person key is no scalar: the allow-list rules it.
        assert_eq!(
            out,
            "{doc: {address: {hidden 1}, cashierName: <person>, kind: SALE, operatorInn: <person>}}"
        );
    }

    #[test]
    fn the_requested_key_under_a_category_is_written_as_key() {
        let (_, out, _, _) = run(
            "",
            "[categories]\n\"order\" = \"opaque\"\n",
            "checkout",
            "x",
            json!({"order": "42"}),
            None,
        );
        assert_eq!(out.unwrap(), "{order: <key>}");
    }
}

mod text {
    use super::*;

    const TEXT: &str = r#"order {"id":"o-1","name":"Ivan"} by bob@example.com"#;

    #[test]
    fn json_in_text_without_a_root_is_hidden() {
        let (text, _, _, counts) = run("", "", "checkout", TEXT, json!({}), None);
        assert_eq!(text.unwrap(), "order {hidden 2} by <email>");
        assert_eq!(counts.hidden, 2);
    }

    #[test]
    fn a_service_root_names_it_and_a_rule_root_wins() {
        let extra = "allow = [\"body.id\", \"payload.name\"]\n[[json_root]]\nservice = \"checkout\"\nroot = \"body\"\n";
        let (text, ..) = run("", extra, "checkout", TEXT, json!({}), None);
        assert_eq!(text.unwrap(), "order {id: o-1, hidden 1} by <email>");
        let (text, ..) = run("", extra, "checkout", TEXT, json!({}), Some("payload"));
        assert_eq!(text.unwrap(), "order {name: Ivan, hidden 1} by <email>");
    }

    #[test]
    fn atomic_and_opaque_nodes_become_one_token() {
        let basic = format!("auth Basic {}", STANDARD.encode("user:pass"));
        let (text, ..) = run("", "", "checkout", &basic, json!({}), None);
        assert_eq!(text.unwrap(), "auth Basic <bearer>");
        let one = STANDARD.encode("user@example.com");
        let four = STANDARD.encode(STANDARD.encode(STANDARD.encode(&one)));
        let (text, ..) = run("", "", "checkout", &format!("v {four}"), json!({}), None);
        assert_eq!(text.unwrap(), "v <opaque>");
    }

    #[test]
    fn rules_only_sends_no_text_and_no_fields() {
        let (text, fields, ..) = run(
            "text = \"rules-only\"",
            "allow = [\"trace_id\"]\n",
            "checkout",
            TEXT,
            json!({"trace_id": "t"}),
            None,
        );
        assert_eq!((text, fields), (None, None));
    }

    #[test]
    fn services_named_by_the_profile_keep_their_name() {
        let hashed = "worker-9f86d081884c7d659a2f";
        let (.., service, _) = run("", "", hashed, "x", json!({}), None);
        assert_eq!(service, hashed);
        let (.., service, _) = run("", "", "worker-1a2b3c4d5e6f7a8b9c0d", "x", json!({}), None);
        assert_eq!(service, "<opaque>");
    }
}
