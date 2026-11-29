//! `xtask sample --sanitize`: every message sanitized with all top-level
//! fields of its file allowed; tokens counted by category per field name
//! and in the text. Field names that a detector takes (values used as keys)
//! print as `<dynamic-key>`, names seen in fewer than `RARE` messages as
//! `<rare-key>`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use urdr_config::config::Config;
use urdr_config::profile::Profile;
use urdr_decode::tree;
use urdr_model::message::Message;
use urdr_model::norm::NormText;
use urdr_sanitize::detect::{Detectors, Piece};
use urdr_sanitize::sanitize::{SafeKey, SafeNode, Sanitizer};
use urdr_sanitize::token::Tokenizer;
use urdr_source::file::read_jsonl;

const RARE: usize = 3;

#[derive(Default)]
struct Field {
    messages: usize,
    tokens: BTreeMap<String, usize>,
    objects: usize,
}

pub fn run(paths: &[PathBuf]) -> Result<(), String> {
    let config = Config::default();
    let detectors = Detectors::new(&config)?;
    let tokens = Tokenizer::new(b"sample", [0; 8]);
    let mut text_tokens = BTreeMap::new();
    let (mut hidden, mut merged, mut messages) = (0, 0, 0);
    let mut by_name: BTreeMap<String, Field> = BTreeMap::new();
    for (i, path) in paths.iter().enumerate() {
        let file = read_jsonl(path).map_err(|e| format!("file {}: {e}", i + 1))?;
        let profile = profile_allowing(&file)?;
        let sanitizer = Sanitizer::new(&config, &profile, &detectors, &tokens, None)
            .map_err(|p| p.join("; "))?;
        for message in &file {
            let safe = sanitizer.message(
                message,
                &tree::text(&message.text).tree,
                &tree::fields(&message.fields).tree,
                None,
            );
            messages += 1;
            hidden += safe.counts.hidden;
            merged += safe.counts.merged;
            if let Some(text) = &safe.text {
                count(text, &mut text_tokens);
            }
            if let Some(SafeNode::Object { entries, .. }) = &safe.fields {
                for (key, value) in entries {
                    let SafeKey::Name(name) = key else { continue };
                    let field = by_name.entry(name.to_string()).or_default();
                    field.messages += 1;
                    if matches!(value, SafeNode::Object { entries, .. } if entries.is_empty()) {
                        field.objects += 1;
                    }
                    count(value, &mut field.tokens);
                }
            }
        }
    }
    println!(
        "sanitize: messages {messages}; text tokens [{}]; hidden {hidden}; merged {merged}",
        join(&text_tokens)
    );
    let mut rows: BTreeMap<String, Field> = BTreeMap::new();
    for (name, field) in by_name {
        let shown = if takes_whole(&detectors, &tokens, &name) {
            "<dynamic-key>".to_string()
        } else if field.messages < RARE {
            "<rare-key>".to_string()
        } else {
            name
        };
        let row = rows.entry(shown).or_default();
        row.messages += field.messages;
        row.objects += field.objects;
        for (k, v) in field.tokens {
            *row.tokens.entry(k).or_default() += v;
        }
    }
    let mut rows: Vec<_> = rows.into_iter().collect();
    rows.sort_by(|a, b| b.1.messages.cmp(&a.1.messages).then(a.0.cmp(&b.0)));
    for (name, row) in rows {
        println!(
            "sanitize: field {name}: messages {}; objects {}; tokens [{}]",
            row.messages,
            row.objects,
            join(&row.tokens)
        );
    }
    Ok(())
}

/// A profile that allows every top-level field of `messages` whose name
/// parses as a path.
fn profile_allowing(messages: &[Message]) -> Result<Profile, String> {
    let names: BTreeSet<&str> = messages
        .iter()
        .flat_map(|m| m.fields.keys().map(String::as_str))
        .filter(|name| urdr_config::path::Path::parse(name).is_ok())
        .collect();
    let allow: Vec<String> = names
        .iter()
        .map(|name| serde_json::Value::String(name.to_string()).to_string())
        .collect();
    let text = format!(
        "key = '^x$'\nexample = \"x\"\nallow = [{}]\n",
        allow.join(", ")
    );
    Profile::from_toml(&text).map_err(|e| e.to_string())
}

/// Whether a detector takes the whole name, as it would a value.
fn takes_whole(detectors: &Detectors, tokens: &Tokenizer, name: &str) -> bool {
    detectors
        .scan(&NormText::new(name), None, tokens)
        .pieces
        .iter()
        .any(|p| !matches!(p, Piece::Text(_)))
}

fn count(node: &SafeNode, out: &mut BTreeMap<String, usize>) {
    match node {
        SafeNode::Object { entries, .. } => entries.iter().for_each(|(_, v)| count(v, out)),
        SafeNode::Array(items) | SafeNode::Join(items) => items.iter().for_each(|i| count(i, out)),
        SafeNode::Text(pieces) => {
            for piece in pieces {
                if let Piece::Token(token) = piece {
                    *out.entry(token.category().to_string()).or_default() += 1;
                }
            }
        }
        SafeNode::Token(token) => *out.entry(token.category().to_string()).or_default() += 1,
        SafeNode::Number(_) | SafeNode::Bool(_) | SafeNode::Null | SafeNode::Key => {}
    }
}

fn join(map: &BTreeMap<String, usize>) -> String {
    map.iter()
        .map(|(k, v)| format!("{k} {v}"))
        .collect::<Vec<_>>()
        .join(", ")
}
