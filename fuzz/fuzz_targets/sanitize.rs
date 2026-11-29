//! The way the app takes a message, decode, sanitize, render, never panics,
//! and a planted value put in the text or a field under up to three layers
//! of encoding never reaches the output.

#![no_main]

use std::collections::BTreeMap;
use std::sync::LazyLock;

use arbitrary::Arbitrary;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use libfuzzer_sys::fuzz_target;
use percent_encoding::utf8_percent_encode;
use serde_json::Value;
use urdr_config::config::Config;
use urdr_config::profile::Profile;
use urdr_decode::tree;
use urdr_model::id::ExternalId;
use urdr_model::message::{Level, Message};
use urdr_sanitize::detect::Detectors;
use urdr_sanitize::sanitize::Sanitizer;
use urdr_sanitize::token::Tokenizer;

#[path = "../../crates/urdr/tests/common/forms.rs"]
mod forms;

const PROFILE: &str = r#"
key = '^\d{1,20}$'
example = "7300"
allow = ["*"]
"#;

/// Text to plant and the value in it that must not reach output.
const PLANTED: [(&str, &str); 6] = [
    ("quill.fuzz7@example.org", "quill.fuzz7@example.org"),
    ("4539148803436467", "4539148803436467"),
    ("+493090182736", "+493090182736"),
    ("DE89370400440532013000", "DE89370400440532013000"),
    (
        "Authorization: Bearer fz_9f8e7d6c5b4a39281706",
        "fz_9f8e7d6c5b4a39281706",
    ),
    ("password=Fz-secret-4471", "Fz-secret-4471"),
];

static CONFIG: LazyLock<Config> = LazyLock::new(Config::default);
static PROFILE_: LazyLock<Profile> = LazyLock::new(|| Profile::from_toml(PROFILE).unwrap());
static DETECTORS: LazyLock<Detectors> = LazyLock::new(|| Detectors::new(&CONFIG).unwrap());
static TOKENS: LazyLock<Tokenizer> = LazyLock::new(|| Tokenizer::new(b"fuzz", [2; 8]));
static SANITIZER: LazyLock<Sanitizer<'static>> =
    LazyLock::new(|| Sanitizer::new(&CONFIG, &PROFILE_, &DETECTORS, &TOKENS, None).unwrap());
static FORMS: LazyLock<Vec<Vec<String>>> = LazyLock::new(|| {
    PLANTED
        .iter()
        .map(|(_, value)| {
            forms::forms(value, None, &[])
                .into_iter()
                .map(|(_, form)| form)
                .collect()
        })
        .collect()
});

#[derive(Arbitrary, Debug)]
struct Input {
    prefix: String,
    suffix: String,
    planted: u8,
    layers: Vec<u8>,
    in_field: bool,
    fields: Vec<(String, String)>,
}

fn encode(text: &str, layer: u8) -> String {
    match layer % 4 {
        0 => utf8_percent_encode(text, forms::COMPONENT).to_string(),
        1 => STANDARD.encode(text),
        2 => URL_SAFE.encode(text),
        _ => serde_json::json!({ "note": text }).to_string(),
    }
}

fuzz_target!(|input: Input| {
    let index = usize::from(input.planted) % PLANTED.len();
    let (text, _) = PLANTED[index];
    let encoded = input
        .layers
        .iter()
        .take(3)
        .fold(text.to_string(), |text, layer| encode(&text, *layer));
    let mut fields: BTreeMap<String, Value> = input
        .fields
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();
    let message_text = if input.in_field {
        fields.insert("note".into(), Value::String(encoded));
        format!("{} {}", input.prefix, input.suffix)
    } else {
        format!("{} {encoded} {}", input.prefix, input.suffix)
    };
    let message = Message {
        time: "2026-11-25T09:00:00Z".parse().unwrap(),
        service: "api".into(),
        level: Level::Info,
        text: message_text.as_str().into(),
        fields,
    };
    let text_tree = tree::text(&message.text).tree;
    let fields_tree = tree::fields(&message.fields).tree;
    let safe = SANITIZER.message(&message, &text_tree, &fields_tree, None);
    let output = urdr_render::message(ExternalId::from_position(0), &safe).to_string();

    // A form the fuzzer wrote itself, outside the planted place, may stand
    // where no detector can tell it; only the planted copy is checked.
    let forms = &FORMS[index];
    let written = |s: &str| forms.iter().any(|f| s.contains(f.as_str()));
    if written(&input.prefix)
        || written(&input.suffix)
        || input.fields.iter().any(|(k, v)| written(k) || written(v))
    {
        return;
    }
    for form in forms {
        assert!(
            !output.contains(form.as_str()),
            "planted value {index} reached output\ninput: {input:?}\noutput: {output}"
        );
    }
});
