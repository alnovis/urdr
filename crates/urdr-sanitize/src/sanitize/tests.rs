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

    pub(super) const CONFIG: &str = "[[category]]\nname = \"name\"\ncanonical = \"lower\"\n";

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
            "allow = [\"doc.passportNumber\", \"doc.cashierName\", \"doc.kind\", \"doc.address\"]\n",
            json!({"doc": {
                "passportNumber": "AB1234567",
                "cashierName": "Ada Lovelace",
                "kind": "SALE",
                "address": {"city": "x"}
            }}),
        );
        // An object under a person key is no scalar: the allow-list rules it.
        assert_eq!(
            out,
            "{doc: {address: {hidden 1}, cashierName: <person>, kind: SALE, passportNumber: <person>}}"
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

mod projections {
    use super::*;

    /// The projections of `paths` over one message, as `index keys = node`;
    /// first checks that projecting changed nothing else.
    fn project(
        config: &str,
        extra: &str,
        text: &str,
        fields: Value,
        rule_root: Option<&str>,
        paths: &[&str],
    ) -> Vec<String> {
        let config = Config::from_toml(config).unwrap();
        let profile = Profile::from_toml(&format!("{HEAD}{extra}{RULES}")).unwrap();
        let detectors = Detectors::new(&config).unwrap();
        let tokens = tokens();
        let paths: Vec<Path> = paths.iter().map(|p| Path::parse(p).unwrap()).collect();
        let message = Message {
            time: "2026-11-29T10:00:00Z".parse().unwrap(),
            service: "checkout".into(),
            level: Level::Info,
            text: text.into(),
            fields: serde_json::from_value(fields).unwrap(),
        };
        let text = tree::text(&message.text).tree;
        let fields = tree::fields(&message.fields).tree;
        let plain = Sanitizer::new(&config, &profile, &detectors, &tokens, Some("42"))
            .unwrap()
            .message(&message, &text, &fields, rule_root);
        let projecting = Sanitizer::new(&config, &profile, &detectors, &tokens, Some("42"))
            .unwrap()
            .with_projections(&paths)
            .message(&message, &text, &fields, rule_root);
        assert_eq!(
            SafeMessage {
                projected: Vec::new(),
                ..projecting.clone()
            },
            plain
        );
        projecting
            .projected
            .iter()
            .map(|p| {
                let keys: Vec<String> = p.keys.iter().map(show_key).collect();
                format!("{} {} = {}", p.projection, keys.join("."), show(&p.node))
            })
            .collect()
    }

    #[test]
    fn a_projection_records_what_output_keeps() {
        let found = project(
            "",
            "allow = [\"version\", \"pod\"]\n",
            "x",
            json!({"version": "1.2", "pod": "p", "user": "bob"}),
            None,
            &["version", "user", "missing"],
        );
        assert_eq!(found, ["0 version = 1.2"]);
    }

    #[test]
    fn a_projection_allows_nothing() {
        let found = project(
            "",
            "allow = [\"limits.*.used\"]\n",
            "x",
            json!({"limits": {"cpu": {"used": 5, "max": 9}}, "user": {"name": "bob"}}),
            None,
            &["limits.cpu.used", "limits.cpu.max", "user.name"],
        );
        // The key stays a token: the projection names it, `allow` does not.
        assert_eq!(found, ["0 limits.<opaque>.used = 5"]);
    }

    #[test]
    fn keys_under_a_star_are_tokens_and_tell_values_apart() {
        let found = project(
            "",
            "allow = [\"limits.*.used\"]\n",
            "x",
            json!({"limits": {"u-17": {"used": 5}, "bob@example.com": {"used": 1}}}),
            None,
            &["limits.*.used"],
        );
        assert_eq!(
            found,
            ["0 limits.<email>.used = 1", "0 limits.<opaque>.used = 5"]
        );
    }

    #[test]
    fn objects_show_empty_and_a_category_object_is_one_token() {
        let found = project(
            categories::CONFIG,
            "allow = [\"meta\"]\n[categories]\n\"buyer.address\" = \"name\"\n",
            "x",
            json!({"meta": {"a": 1}, "buyer": {"address": {"city": "C"}}}),
            None,
            &["meta", "buyer.address"],
        );
        assert_eq!(found, ["1 buyer.address = <name>", "0 meta = {hidden 1}"]);
    }

    #[test]
    fn json_in_the_text_starts_with_its_root_and_every_payload_counts() {
        let text = r#"order {"id":"o-1"} then {"id":"o-2"}"#;
        let found = project(
            "",
            "allow = [\"body.id\"]\n",
            text,
            json!({}),
            Some("body"),
            &["body.id"],
        );
        assert_eq!(found, ["0 body.id = o-1", "0 body.id = o-2"]);
        let extra =
            "allow = [\"body.id\"]\n[[json_root]]\nservice = \"checkout\"\nroot = \"body\"\n";
        let found = project("", extra, text, json!({}), None, &["body.id"]);
        assert_eq!(found, ["0 body.id = o-1", "0 body.id = o-2"]);
    }

    #[test]
    fn array_items_add_no_key() {
        let found = project(
            "",
            "allow = [\"items[].sku\"]\n",
            "x",
            json!({"items": [{"sku": "a"}, {"sku": "b"}]}),
            None,
            &["items[].sku"],
        );
        assert_eq!(found, ["0 items.sku = a", "0 items.sku = b"]);
    }

    #[test]
    fn rules_only_projects_nothing() {
        let found = project(
            "text = \"rules-only\"",
            "allow = [\"version\"]\n",
            "x",
            json!({"version": "1.2"}),
            None,
            &["version"],
        );
        assert!(found.is_empty());
    }

    #[test]
    fn an_ambiguous_projection_is_not_counted() {
        let found = project(
            "",
            "allow = [\"demo\"]\n",
            "x",
            json!({"demo.order.id": "flat", "demo": {"order": {"id": "nested"}}}),
            None,
            &["demo.order.id"],
        );
        // Only `allow` decides: `demo` is an object, shown empty.
        assert!(found.is_empty());
    }
}

mod logical {
    use std::collections::BTreeMap;

    use urdr_config::http::LogicalField;
    use urdr_config::logical::normalize;
    use urdr_model::raw::FieldRef;

    use super::*;

    /// A record of `fields` normalized by `declared` (logical name, read)
    /// and sanitized under `config` and a profile of `extra`, projecting
    /// `paths`.
    fn sanitize(
        config: &str,
        extra: &str,
        declared: &[(&str, &str)],
        fields: Value,
        paths: &[&str],
    ) -> (Message, SafeMessage) {
        let config = Config::from_toml(config).unwrap();
        let profile = Profile::from_toml(&format!("{HEAD}{extra}{RULES}")).unwrap();
        let detectors = Detectors::new(&config).unwrap();
        let tokens = tokens();
        let declared: BTreeMap<String, LogicalField> = declared
            .iter()
            .map(|(name, read)| {
                let read = read.to_string();
                (name.to_string(), LogicalField { read, search: None })
            })
            .collect();
        let record = Message {
            time: "2026-11-29T10:00:00Z".parse().unwrap(),
            service: "checkout".into(),
            level: Level::Info,
            text: "x".into(),
            fields: serde_json::from_value(fields).unwrap(),
        };
        let normalized = normalize(&declared, record);
        let paths: Vec<Path> = paths.iter().map(|p| Path::parse(p).unwrap()).collect();
        let message = normalized.message;
        let safe = Sanitizer::new(&config, &profile, &detectors, &tokens, Some("42"))
            .unwrap()
            .with_projections(&paths)
            .logical_message(
                &message,
                &tree::text(&message.text).tree,
                &tree::fields(&message.fields).tree,
                None,
                &normalized.carried,
            );
        (message, safe)
    }

    /// The fields as shown, and the counts.
    fn shown(
        config: &str,
        extra: &str,
        declared: &[(&str, &str)],
        fields: Value,
    ) -> (String, Counts) {
        let (_, safe) = sanitize(config, extra, declared, fields, &[]);
        (show(&safe.fields.unwrap()), safe.counts)
    }

    /// The node of the first field shown.
    fn first(safe: &SafeMessage) -> SafeNode {
        match &safe.fields {
            Some(SafeNode::Object { entries, .. }) => entries[0].1.clone(),
            _ => panic!("an object"),
        }
    }

    #[test]
    fn engine_category_and_projection_find_one_flat_logical_key() {
        let (message, safe) = sanitize(
            "",
            "allow = [\"k8s.pod.name\"]\n",
            &[("k8s.pod.name", "kubernetes_pod_name")],
            json!({"kubernetes_pod_name": "pod-1", "kubernetes_host": "node-2"}),
            &["k8s.pod.name"],
        );
        // The engine reads a group by Path::find over the decoded fields.
        let fields = tree::fields(&message.fields).tree;
        let found = Path::parse("k8s.pod.name").unwrap().find(&fields).unwrap();
        assert!(!found.ambiguous);
        assert_eq!(show(safe.fields.as_ref().unwrap()), "{k8s.pod.name: pod-1}");
        assert_eq!(safe.projected.len(), 1);
        assert_eq!(safe.projected[0].node, first(&safe));
        // A category on the logical name keeps it whole, the same token in
        // the fields and in the projection.
        let (_, safe) = sanitize(
            "",
            "allow = [\"k8s.pod.name\"]\n[categories]\n\"k8s.pod.name\" = \"opaque\"\n",
            &[("k8s.pod.name", "kubernetes_pod_name")],
            json!({"kubernetes_pod_name": "pod-1"}),
            &["k8s.pod.name"],
        );
        assert_eq!(show(&first(&safe)), "<opaque>");
        assert_eq!(safe.projected[0].node, first(&safe));
    }

    #[test]
    fn a_person_key_of_the_collector_protects_a_neutral_logical_name() {
        let config = "person_keys = [\"operator\"]\n";
        let extra = "allow = [\"staff.on_duty\"]\n";
        let declared = [("staff.on_duty", "meta.operator")];
        let (_, safe) = sanitize(
            config,
            extra,
            &declared,
            json!({"meta": {"operator": "Ivan Petrov"}}),
            &["staff.on_duty"],
        );
        assert_eq!(show(&first(&safe)), "<person>");
        // The card and Services see the same token.
        assert_eq!(safe.projected[0].node, first(&safe));
        // The logical name alone would not protect it: the collector's key
        // does.
        let bare = run(
            config,
            extra,
            "checkout",
            "x",
            json!({"staff.on_duty": "Ivan Petrov"}),
            None,
        )
        .1
        .unwrap();
        assert_eq!(bare, "{staff.on_duty: Ivan Petrov}");
        // A flat key "meta.operator" is another key: the walk of the record
        // under it checks that name, as it would without renaming.
        let flat = json!({"meta.operator": "Ivan Petrov"});
        let raw = run(
            config,
            "allow = [\"meta.operator\"]\n",
            "checkout",
            "x",
            flat.clone(),
            None,
        )
        .1
        .unwrap();
        let (logical, _) = shown(config, extra, &declared, flat);
        assert_eq!(raw.replace("meta.operator", "staff.on_duty"), logical);
    }

    #[test]
    fn a_category_follows_the_keys_the_record_was_read_by() {
        let config = "[categories]\n\"*.ref\" = \"opaque\"\n";
        let extra = "allow = [\"order.code\"]\n";
        let declared = [("order.code", "order.ref")];
        let (nested, _) = shown(config, extra, &declared, json!({"order": {"ref": "R-1"}}));
        assert_eq!(nested, "{order.code: <opaque>}");
        // Under the logical name alone `*.ref` meets no key.
        let bare = run(
            config,
            extra,
            "checkout",
            "x",
            json!({"order.code": "R-1"}),
            None,
        );
        assert_eq!(bare.1.unwrap(), "{order.code: R-1}");
        // One key "order.ref" is what `*` takes whole, as the walk under
        // the collector's keys would.
        let (flat, _) = shown(config, extra, &declared, json!({"order.ref": "R-1"}));
        assert_eq!(flat, "{order.code: R-1}");
        // A key name the collector used that marks a secret.
        let (secret, _) = shown(
            "",
            "allow = [\"auth.value\"]\n",
            &[("auth.value", "api_token")],
            json!({"api_token": "abc123"}),
        );
        assert_eq!(secret, "{auth.value: <secret>}");
    }

    #[test]
    fn the_collectors_keys_are_normalized_as_the_walk_normalizes_them() {
        // A read the config would refuse, given directly: a fullwidth
        // letter the walk of the record turns into "meta".
        let (_, safe) = sanitize(
            "[categories]\n\"meta.operator\" = \"opaque\"\n",
            "allow = [\"staff.on_duty\"]\n",
            &[("staff.on_duty", "\u{ff4d}eta.operator")],
            json!({"\u{ff4d}eta": {"operator": "Ivan Petrov"}}),
            &["staff.on_duty"],
        );
        assert_eq!(show(&first(&safe)), "<opaque>");
        assert_eq!(safe.projected[0].node, first(&safe));
    }

    #[test]
    fn a_part_of_a_protected_tree_is_not_carried() {
        let (card, counts) = shown(
            "[categories]\n\"payment\" = \"opaque\"\n",
            "allow = [\"pay.last4\"]\n",
            &[("pay.last4", "payment.last4")],
            json!({"payment": {"last4": "4242"}}),
        );
        assert_eq!(card, "{hidden 1}");
        assert_eq!((counts.refused, counts.hidden), (1, 1));
        let (secret, counts) = shown(
            "",
            "allow = [\"auth.kind\"]\n",
            &[("auth.kind", "token.kind")],
            json!({"token": {"kind": "bearer"}}),
        );
        assert_eq!(secret, "{hidden 1}");
        assert_eq!(counts.refused, 1);
    }

    #[test]
    fn two_categories_for_one_value_hide_it() {
        let profile =
            "allow = [\"contact.primary\"]\n[categories]\n\"contact.primary\" = \"email\"\n";
        let declared = [("contact.primary", "buyer.ref")];
        let record = json!({"buyer": {"ref": "R-1"}});
        let (both, counts) = shown(
            "[categories]\n\"buyer.ref\" = \"opaque\"\n",
            profile,
            &declared,
            record.clone(),
        );
        assert_eq!(both, "{hidden 1}");
        assert_eq!(counts.refused, 1);
        // The same category on both names is no conflict.
        let (same, counts) = shown(
            "[categories]\n\"buyer.ref\" = \"email\"\n",
            profile,
            &declared,
            record,
        );
        assert_eq!(same, "{contact.primary: <email>}");
        assert_eq!(counts.refused, 0);
    }

    #[test]
    fn a_logical_field_is_protected_by_its_collectors_keys_for_a_group_too() {
        let config = Config::from_toml("person_keys = [\"operator\"]\n").unwrap();
        let profile = Profile::from_toml(&format!("{HEAD}{RULES}")).unwrap();
        let detectors = Detectors::new(&config).unwrap();
        let tokens = tokens();
        let sanitizer = Sanitizer::new(&config, &profile, &detectors, &tokens, None).unwrap();
        let declared: BTreeMap<String, LogicalField> = BTreeMap::from([(
            "staff.on_duty".to_string(),
            LogicalField {
                read: "meta.operator".into(),
                search: None,
            },
        )]);
        let record = Message {
            time: "2026-11-29T10:00:00Z".parse().unwrap(),
            service: "checkout".into(),
            level: Level::Info,
            text: "x".into(),
            fields: serde_json::from_value(json!({"meta": {"operator": "Ivan Petrov"}})).unwrap(),
        };
        let normalized = normalize(&declared, record);
        let message = normalized.message;
        let read = FieldRef {
            message: urdr_model::id::identify(vec![message.clone()])[0].0,
            path: "staff.on_duty".into(),
            in_text: false,
        };
        let protection = |carried| {
            sanitizer.field_protection(
                &tree::fields(&message.fields).tree,
                &tree::text(&message.text).tree,
                &read,
                carried,
            )
        };
        assert_eq!(
            protection(Some(&normalized.carried)),
            Some(Protection::Person)
        );
        // Without where it was read, the neutral name asks for nothing.
        assert_eq!(protection(None), Some(Protection::Open));
    }
}

mod protection {
    use urdr_model::id::identify;
    use urdr_model::raw::FieldRef;

    use super::*;

    /// What protects the value read at `path` of a message with `fields`
    /// and `text`, under `config` and a profile of `extra`.
    fn protection(
        config: &str,
        extra: &str,
        text: &str,
        fields: Value,
        path: &str,
        in_text: bool,
    ) -> Option<Protection> {
        let config = Config::from_toml(config).unwrap();
        let profile = Profile::from_toml(&format!("{HEAD}{extra}{RULES}")).unwrap();
        let detectors = Detectors::new(&config).unwrap();
        let tokens = tokens();
        let sanitizer = Sanitizer::new(&config, &profile, &detectors, &tokens, None).unwrap();
        let message = Message {
            time: "2026-11-29T10:00:00Z".parse().unwrap(),
            service: "checkout".into(),
            level: Level::Info,
            text: text.into(),
            fields: serde_json::from_value(fields).unwrap(),
        };
        let read = FieldRef {
            message: identify(vec![message.clone()])[0].0,
            path: path.into(),
            in_text,
        };
        sanitizer.field_protection(
            &tree::fields(&message.fields).tree,
            &tree::text(&message.text).tree,
            &read,
            None,
        )
    }

    /// In the fields only.
    fn field(config: &str, fields: Value, path: &str) -> Option<Protection> {
        protection(config, "", "x", fields, path, false)
    }

    fn category(name: &str) -> Option<Protection> {
        Some(Protection::Category(name.into()))
    }

    #[test]
    fn a_category_on_the_path_or_through_a_star_protects_the_value() {
        let record = json!({"order": {"ref": "R-1"}});
        let exact = "[categories]\n\"order.ref\" = \"opaque\"\n";
        assert_eq!(
            field(exact, record.clone(), "order.ref"),
            category("opaque")
        );
        let star = "[categories]\n\"*.ref\" = \"opaque\"\n";
        assert_eq!(field(star, record.clone(), "order.ref"), category("opaque"));
        // The card shows the same node as a token of that category.
        let card = fields(&format!("allow = [\"order.ref\"]\n{star}"), record).0;
        assert_eq!(card, "{order: {ref: <opaque>}}");
    }

    #[test]
    fn a_flat_key_beside_a_nested_one_is_read_and_protected_alike() {
        let record = json!({"a.b": {"c": "flat"}, "a": {"b": {"c": "nested"}}});
        let config = "[categories]\n\"a.b.c\" = \"opaque\"\n";
        // The engine takes the longest key, the flat one; so does the card.
        assert_eq!(field(config, record.clone(), "a.b.c"), category("opaque"));
        let card = fields(
            "allow = [\"a\"]\n[categories]\n\"a.b.c\" = \"opaque\"\n",
            record,
        )
        .0;
        assert!(card.contains("a.b: {c: <opaque>}"), "{card}");
    }

    #[test]
    fn key_names_protect_the_value_they_hold_or_hide_what_is_under_them() {
        assert_eq!(
            field("", json!({"api_token": "abc123"}), "api_token"),
            Some(Protection::Secret)
        );
        // An unset value is shown as it is.
        assert_eq!(
            field("", json!({"api_token": ""}), "api_token"),
            Some(Protection::Open)
        );
        // A secret key above keeps the whole subtree.
        assert_eq!(
            field("", json!({"token": {"kind": "bearer"}}), "token.kind"),
            Some(Protection::Hidden)
        );
        let person = "person_keys = [\"operator\"]\n";
        assert_eq!(
            field(
                person,
                json!({"meta": {"operator": "Ivan"}}),
                "meta.operator"
            ),
            Some(Protection::Person)
        );
        // A person key on an object protects no part of it.
        assert_eq!(
            field(person, json!({"operator": {"id": "7"}}), "operator.id"),
            Some(Protection::Open)
        );
        // A category above keeps the whole subtree.
        assert_eq!(
            field(
                "[categories]\n\"payment\" = \"opaque\"\n",
                json!({"payment": {"last4": "4242"}}),
                "payment.last4"
            ),
            Some(Protection::Hidden)
        );
    }

    #[test]
    fn json_is_followed_where_the_engine_follows_it() {
        let config = "[categories]\n\"payload.card\" = \"opaque\"\n";
        // JSON in a string field.
        assert_eq!(
            field(
                config,
                json!({"payload": "{\"card\":\"4242\"}"}),
                "payload.card"
            ),
            category("opaque")
        );
        // JSON in the text, under a rule's root: the first JSON only.
        let config = "[categories]\n\"body.order.id\" = \"opaque\"\n";
        let in_text = |text| protection(config, "", text, json!({}), "body.order.id", true);
        assert_eq!(
            in_text(r#"stored {"order":{"id":"o-7"}}"#),
            category("opaque")
        );
        assert_eq!(
            in_text(r#"stored {"x":1} then {"order":{"id":"o-8"}}"#),
            None
        );
        // The root only names the JSON, as the card has it: a root named
        // like a secret key protects nothing; a category on a real key does.
        let text = r#"stored {"id":"7"}"#;
        assert_eq!(
            protection("", "", text, json!({}), "token.id", true),
            Some(Protection::Open)
        );
        let card = run(
            "",
            "allow = [\"token.id\"]\n[[json_root]]\nservice = \"checkout\"\nroot = \"token\"\n",
            "checkout",
            text,
            json!({}),
            None,
        )
        .0
        .unwrap();
        assert!(card.contains("id: 7"), "{card}");
        assert_eq!(
            protection(
                "[categories]\n\"token.id\" = \"opaque\"\n",
                "",
                text,
                json!({}),
                "token.id",
                true
            ),
            category("opaque")
        );
        // Never into a JWT.
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI0MSJ9.c2lnbmF0dXJl";
        assert_eq!(field("", json!({"auth": jwt}), "auth.payload.sub"), None);
    }

    #[test]
    fn a_decoded_structure_read_whole_is_hidden() {
        // A JSON string field read whole, and a scalar inside it.
        let record = json!({"payload": "{\"card\":\"4242\",\"kind\":\"sale\"}"});
        assert_eq!(
            field("", record.clone(), "payload"),
            Some(Protection::Hidden)
        );
        assert_eq!(field("", record, "payload.kind"), Some(Protection::Open));
        // The root alone names the whole first JSON of the text.
        let whole = protection("", "", r#"stored {"id":"7"}"#, json!({}), "body", true);
        assert_eq!(whole, Some(Protection::Hidden));
    }

    #[test]
    fn a_value_read_whole_with_a_part_the_card_replaces_is_hidden() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI0MSJ9.c2lnbmF0dXJl";
        // A JWT, Basic credentials and a text with JSON in it, read whole.
        let cases = [
            (json!({"v": jwt}), Some(Protection::Hidden)),
            (json!({"v": "Basic dXNlcjpwYXNz"}), Some(Protection::Hidden)),
            (
                json!({"v": "sent {\"card\":\"4242\"} ok"}),
                Some(Protection::Hidden),
            ),
            // A decoded scalar keeps the field's own policy.
            (json!({"v": "hello%20world"}), Some(Protection::Open)),
        ];
        for (record, expected) in cases {
            let tree = tree::fields(&serde_json::from_value(record.clone()).unwrap()).tree;
            assert_eq!(field("", record, "v"), expected, "{tree:?}");
        }
        // JSON in JSON past the depth decoding goes to is opaque.
        let deepest = json!({"d": 1}).to_string();
        let third = json!({"c": deepest}).to_string();
        let second = json!({"b": third}).to_string();
        let record = json!({"v": json!({"a": second}).to_string()});
        let fields = serde_json::from_value(record.clone()).unwrap();
        assert!(format!("{:?}", tree::fields(&fields).tree).contains("Opaque"));
        assert_eq!(field("", record, "v.a.b.c"), Some(Protection::Hidden));
    }

    #[test]
    fn a_token_decision_names_the_value_as_read_and_as_the_card_tokenizes_it() {
        let config = Config::from_toml("[categories]\n\"code\" = \"opaque\"\n").unwrap();
        let profile = Profile::from_toml(&format!("{HEAD}{RULES}")).unwrap();
        let detectors = Detectors::new(&config).unwrap();
        let tokens = tokens();
        let sanitizer = Sanitizer::new(&config, &profile, &detectors, &tokens, None).unwrap();
        let decide = |value: &str| {
            let fields = serde_json::from_value(json!({ "code": value })).unwrap();
            let read = FieldRef {
                message: identify(vec![Message {
                    time: "2026-11-29T10:00:00Z".parse().unwrap(),
                    service: "checkout".into(),
                    level: Level::Info,
                    text: "x".into(),
                    fields: Default::default(),
                }])[0]
                    .0,
                path: "code".into(),
                in_text: false,
            };
            let fields = tree::fields(&fields).tree;
            let text = tree::text(&NormText::new("x")).tree;
            sanitizer
                .field_decision(&fields, &text, &read, None)
                .unwrap()
        };
        let decoded = decide("alpha%20bravo");
        assert_eq!(decoded.protection, Protection::Category("opaque".into()));
        let whole = decoded.whole.unwrap();
        assert_eq!(
            (whole.read.as_str(), whole.card.as_str()),
            ("alpha%20bravo", "alpha bravo")
        );
    }

    #[test]
    fn a_joined_value_goes_to_the_token_as_the_card_passes_it() {
        use urdr_model::raw::{Origin, Raw};
        use urdr_model::report::{Header, Report, Row};
        use urdr_model::tree::Layer;

        let config = Config::from_toml("[categories]\n\"code\" = \"opaque\"\n").unwrap();
        let profile =
            Profile::from_toml(&format!("{HEAD}[types]\ncode = \"text\"\n{RULES}")).unwrap();
        let detectors = Detectors::new(&config).unwrap();
        let tokens = tokens();
        let sanitizer = Sanitizer::new(&config, &profile, &detectors, &tokens, None).unwrap();
        // Text and a decoded part starting with a combining accent: the
        // card's text is the parts as they are, which normalizing again
        // would change at the seam.
        let join = Tree::Join(vec![
            Tree::Text(NormText::new("cafe")),
            Tree::Decoded {
                layer: Layer::Url,
                original: NormText::new("%CC%81"),
                decoded: Box::new(Tree::Text(NormText::new("\u{301}"))),
            },
        ]);
        let fields = Tree::Object(vec![(NormText::new("code"), join)]);
        let text = tree::text(&NormText::new("x")).tree;
        let message = Message {
            time: "2026-11-29T10:00:00Z".parse().unwrap(),
            service: "checkout".into(),
            level: Level::Info,
            text: "x".into(),
            fields: Default::default(),
        };
        let read = FieldRef {
            message: identify(vec![message.clone()])[0].0,
            path: "code".into(),
            in_text: false,
        };
        let whole = sanitizer
            .field_decision(&fields, &text, &read, None)
            .unwrap()
            .whole
            .unwrap();
        assert_eq!(whole.card, "cafe\u{301}");
        assert_ne!(NormText::new(&whole.card).as_str(), whole.card);
        // The card's token and the report's are one.
        let card = sanitizer.message(&message, &text, &fields, None);
        let Some(SafeNode::Object { entries, .. }) = card.fields else {
            panic!("fields");
        };
        let SafeNode::Token(in_card) = &entries[0].1 else {
            panic!("a token: {:?}", entries[0].1);
        };
        let value = Raw {
            text: whole.read.clone(),
            origin: Origin::Field {
                group: "code".into(),
                reads: vec![read.clone()],
                own: Some(read.clone()),
            },
        };
        let report = Report {
            header: Header {
                messages: 1,
                cut: 0,
            },
            columns: Vec::new(),
            rows: vec![Row {
                values: [("code".to_string(), value)].into_iter().collect(),
                start: "2026-11-29T10:00:00Z".parse().unwrap(),
                messages: Vec::new(),
                events: Vec::new(),
                cells: Vec::new(),
            }],
            unattached: Vec::new(),
            findings: Vec::new(),
            links: Vec::new(),
            services: Vec::new(),
        };
        let safe = sanitizer.report(report, |read| {
            sanitizer.field_decision(&fields, &text, read, None)
        });
        assert_eq!(
            safe.report.rows[0].values["code"],
            crate::report::SafeValue::Token(in_card.clone())
        );
    }

    #[test]
    fn a_node_found_but_not_read_as_a_value_has_no_protection() {
        let record = json!({"order": {"id": null, "ref": "R-1"}});
        assert_eq!(field("", record.clone(), "order.id"), None);
        assert_eq!(field("", record.clone(), "order"), None);
        assert_eq!(
            field("", record.clone(), "order.ref"),
            Some(Protection::Open)
        );
        assert_eq!(field("", record, "order.missing"), None);
    }
}

mod key_values {
    use super::*;

    const VALUE: &str = "Ivan Petrov Sergeevich";

    fn text(line: &str) -> String {
        run("", "", "checkout", line, json!({}), None).0.unwrap()
    }

    /// The value as written, in base64 and URL-encoded.
    fn forms() -> [String; 3] {
        [
            VALUE.to_string(),
            STANDARD.encode(VALUE),
            VALUE.replace(' ', "%20"),
        ]
    }

    #[test]
    fn a_quoted_value_after_a_secret_or_person_key_goes_whole_however_written() {
        for (key, category) in [("password", "<secret>"), ("operatorName", "<person>")] {
            for form in forms() {
                for (line, expected) in [
                    (
                        format!("{key}: \"{form}\""),
                        format!("{key}: \"{category}\""),
                    ),
                    (format!("{key}=\"{form}\""), format!("{key}=\"{category}\"")),
                    (format!("{key}='{form}'"), format!("{key}='{category}'")),
                ] {
                    assert_eq!(text(&line), expected, "{line}");
                }
            }
        }
    }

    #[test]
    fn an_encoded_unquoted_value_keeps_its_key() {
        // A person's unquoted value runs to the end of the line, a name of
        // several words whole; a secret's to the next space.
        for (key, category, tail) in [
            ("password", "<secret>", " next"),
            ("operatorName", "<person>", ""),
        ] {
            for form in &forms()[1..] {
                assert_eq!(text(&format!("{key}={form}")), format!("{key}={category}"));
                assert_eq!(
                    text(&format!("{key}: {form} next")),
                    format!("{key}: {category}{tail}"),
                    "{form}"
                );
            }
        }
    }

    #[test]
    fn the_source_bounds_the_value_not_what_decoding_made() {
        // A quote and a line break inside the payload, a tail after it.
        let payload = STANDARD.encode("a\"b\nc");
        let out = text(&format!("password=\"{payload} tail\" rest"));
        assert_eq!(out, "password=\"<secret>\" rest");
        // An escaped quote is in the value.
        assert_eq!(
            text(r#"password: "a\"b c" rest"#),
            "password: \"<secret>\" rest"
        );
    }

    #[test]
    fn a_layer_whose_value_cannot_be_placed_is_one_opaque_token() {
        // A combining long solidus composes with the "=" before it into
        // U+2260 in the decoded text: the prefix and the secret decoded apart
        // no longer match their place there.
        let line = "?operatorName=Ivan&password=%CC%B8cd&mode=read";
        assert_eq!(text(line), "<opaque>");
    }

    #[test]
    fn a_character_the_unicode_step_changes_keeps_the_value_in_its_place() {
        // The numero sign becomes "No" and the ligature "fi" in the decoded
        // text, so the value lies one byte further there than in the source.
        for (escaped, shown) in [(r"\342\204\226", "No"), (r"\357\254\201", "fi")] {
            let line = format!("user: \"{escaped} 47\"\noperatorName: \"{VALUE}\"");
            assert_eq!(
                text(&line),
                format!("user: \"{shown} 47\"\noperatorName: \"<person>\""),
                "{escaped}"
            );
        }
        // A zero-width space the Unicode step drops inside the secret.
        assert_eq!(
            text("?operatorName=Ivan&password=ab%E2%80%8Bcd&mode=read"),
            "?operatorName=<person>&password=<secret>&mode=read"
        );
    }

    #[test]
    fn a_query_string_keeps_the_secret_whole_and_the_other_parameters() {
        let encoded = VALUE.replace(' ', "%20");
        assert_eq!(
            text(&format!("?user=x&password={encoded}&mode=read")),
            "?user=x&password=<secret>&mode=read"
        );
        assert_eq!(
            text(&format!("?password={encoded}&mode=read")),
            "?password=<secret>&mode=read"
        );
    }

    #[test]
    fn json_under_a_secret_key_is_the_secret_not_structure() {
        let payload = STANDARD.encode(r#"{"user":"ivan","pin":"1234"}"#);
        let (out, _, _, counts) = run(
            "",
            "allow = [\"user\"]\n",
            "checkout",
            &format!("password=\"{payload}\""),
            json!({}),
            None,
        );
        assert_eq!(out.unwrap(), "password=\"<secret>\"");
        assert_eq!(counts.hidden, 0);
        assert_eq!(
            text(r#"password='{"user":"ivan"}' rest"#),
            "password='<secret>' rest"
        );
    }

    #[test]
    fn a_plain_note_is_as_in_0_5_0() {
        for form in forms() {
            assert_eq!(
                text(&format!("note: \"{form}\"")),
                format!("note: \"{VALUE}\""),
                "{form}"
            );
        }
    }
}

mod quoted_values {
    use super::*;

    const VALUE: &str = "Ivan Petrov Sergeevich";

    /// The text of `line` with quoted values hidden by config.toml and the
    /// profile's `extra`.
    fn hidden(extra: &str, line: &str) -> String {
        let config = "quoted_values = \"hidden\"\n";
        run(config, extra, "checkout", line, json!({}), None)
            .0
            .unwrap()
    }

    #[test]
    fn a_quoted_value_nothing_recognises_is_one_opaque_token() {
        let line = format!("note=\"{VALUE}\" n=5 tail: '{VALUE}' rest");
        assert_eq!(
            hidden("", &line),
            "note=\"<opaque>\" n=5 tail: '<opaque>' rest"
        );
        // Unquoted, unclosed, across a line, and empty values stay.
        for line in [
            format!("note={VALUE}"),
            format!("note=\"{VALUE}"),
            "note=\"a\nb\"".to_string(),
            "note=\"\" mode=''".to_string(),
        ] {
            assert_eq!(hidden("", &line), line);
        }
        // What a secret's key would take for a mask is a value here.
        assert_eq!(
            hidden("", "mode='null' note=\"xxx\""),
            "mode='<opaque>' note=\"<opaque>\""
        );
        // Off by default.
        assert_eq!(
            text_of("", &format!("note=\"{VALUE}\"")),
            format!("note=\"{VALUE}\"")
        );
    }

    fn text_of(extra: &str, line: &str) -> String {
        run("", extra, "checkout", line, json!({}), None).0.unwrap()
    }

    #[test]
    fn the_profile_alone_hides_them_too() {
        let extra = "quoted_values = \"hidden\"\n";
        assert_eq!(
            text_of(extra, &format!("note=\"{VALUE}\"")),
            "note=\"<opaque>\""
        );
    }

    #[test]
    fn a_detector_that_takes_the_whole_value_keeps_its_category() {
        assert_eq!(
            hidden("", "contact=\"ivan@example.com\""),
            "contact=\"<email>\""
        );
        // A part is not enough: the whole value goes.
        assert_eq!(
            hidden("", "contact=\"mail ivan@example.com\""),
            "contact=\"<opaque>\""
        );
    }

    #[test]
    fn the_requested_key_quoted_is_no_exception() {
        // `run` requests key 42; no detector takes a bare number.
        assert_eq!(hidden("", "orderId=\"42\""), "orderId=\"<opaque>\"");
        assert_eq!(text_of("", "orderId=\"42\""), "orderId=\"42\"");
    }

    #[test]
    fn a_secret_or_person_key_keeps_its_handling() {
        assert_eq!(
            hidden("", &format!("password=\"{VALUE}\" operatorName='{VALUE}'")),
            "password=\"<secret>\" operatorName='<person>'"
        );
    }

    #[test]
    fn a_key_value_inside_a_quoted_value_leaves_no_tail() {
        assert_eq!(
            hidden("", "note=\"password=abc def\" rest"),
            "note=\"<opaque>\" rest"
        );
    }

    #[test]
    fn text_keys_free_a_key_exactly_as_written() {
        let extra = "text_keys = [\"status\", \"name\"]\n";
        assert_eq!(
            hidden(extra, "status=\"shipped\" Status=\"shipped\""),
            "status=\"shipped\" Status=\"<opaque>\""
        );
        assert_eq!(
            hidden(extra, "name=\"shipped\" user.name=\"shipped\""),
            "name=\"shipped\" user.name=\"<opaque>\""
        );
        // A freed value still goes through the detectors.
        assert_eq!(
            hidden(extra, "status=\"ivan@example.com\""),
            "status=\"<email>\""
        );
    }

    #[test]
    fn a_pair_inside_a_quoted_value_is_the_value() {
        let extra = "text_keys = [\"status\"]\n";
        assert_eq!(
            hidden(extra, "note='text status=\"x\" tail' rest"),
            "note='<opaque>' rest"
        );
    }

    #[test]
    fn a_key_starts_a_line_or_follows_a_separator_and_keeps_its_line() {
        assert_eq!(
            hidden("", "{note: \"a b\", (x='c d'), [y=\"e f\"]"),
            "{note: \"<opaque>\", (x='<opaque>'), [y=\"<opaque>\"]"
        );
        assert_eq!(hidden("", "a\nnote=\"a b\""), "a\nnote=\"<opaque>\"");
        // Glued to a word, or with a line break before `=`, it is no key.
        for line in ["x;note=\"a b\"", "note\n=\"a b\""] {
            assert_eq!(hidden("", line), line);
        }
    }

    #[test]
    fn an_encoded_value_is_bounded_by_the_source() {
        for form in [STANDARD.encode(VALUE), VALUE.replace(' ', "%20")] {
            assert_eq!(hidden("", &format!("note=\"{form}\"")), "note=\"<opaque>\"");
        }
        let payload = STANDARD.encode("a\"b\nc");
        assert_eq!(
            hidden("", &format!("note=\"{payload} tail\" rest")),
            "note=\"<opaque>\" rest"
        );
        // Decoded whole, an email is still an email.
        let email = STANDARD.encode("ivan@example.com");
        assert_eq!(hidden("", &format!("note=\"{email}\"")), "note=\"<email>\"");
    }

    #[test]
    fn a_text_escaped_whole_hides_its_quoted_values() {
        assert_eq!(
            hidden("", &format!(r#"note=\"{VALUE}\" rest"#)),
            "note=\"<opaque>\" rest"
        );
    }

    #[test]
    fn quoted_json_alone_goes_by_paths_but_not_under_a_secret_key() {
        let extra =
            "allow = [\"body.user\"]\n[[json_root]]\nservice = \"checkout\"\nroot = \"body\"\n";
        assert_eq!(
            hidden(extra, r#"data='{"user":"ivan","pin":"1234"}' rest"#),
            "data='{user: ivan, hidden 1}' rest"
        );
        assert_eq!(
            hidden(extra, r#"password='{"user":"ivan"}' rest"#),
            "password='<secret>' rest"
        );
        assert_eq!(
            hidden(extra, r#"data='x {"user":"ivan"}' rest"#),
            "data='<opaque>' rest"
        );
    }

    #[test]
    fn quoted_json_found_by_an_escape_layer_goes_by_paths_too() {
        // The text is escaped whole, so the layer bounds the quoted value
        // and hands it down: JSON alone still goes by paths, and a secret
        // key still closes it whole.
        let extra =
            "allow = [\"body.user\"]\n[[json_root]]\nservice = \"checkout\"\nroot = \"body\"\n";
        assert_eq!(
            hidden(extra, r#"data='{\"user\":\"ivan\",\"pin\":\"1234\"}' rest"#),
            "data='{user: ivan, hidden 1}' rest"
        );
        assert_eq!(
            hidden(extra, r#"password='{\"user\":\"ivan\"}' rest"#),
            "password='<secret>' rest"
        );
    }
}
