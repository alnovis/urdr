//! Property tests (architecture.md, "Testing"): spelling variants of one
//! value give one token, no encoding of a planted value survives, decoding
//! is idempotent. Messages go the way the app takes them: decode, sanitize,
//! render.

mod common;

use std::collections::BTreeMap;
use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use percent_encoding::utf8_percent_encode;
use proptest::prelude::*;
use serde_json::Value;
use urdr_config::config::Config;
use urdr_config::path::Path;
use urdr_config::profile::Profile;
use urdr_decode::tree;
use urdr_model::id::ExternalId;
use urdr_model::message::{Level, Message};
use urdr_model::norm::NormText;
use urdr_model::tree::{OpaqueReason, Tree};
use urdr_sanitize::detect::{Detectors, Piece};
use urdr_sanitize::sanitize::{SafeKey, SafeNode, Sanitizer};
use urdr_sanitize::token::{LongTokens, Tokenizer};

use common::forms::{COMPONENT, forms};

const PROFILE: &str = r#"
key = '^\d{1,20}$'
example = "7300"
allow = ["note"]
"#;

/// A config category with a weighted checksum, as in obfuscation.md.
const CONFIG_TOML: &str = r#"
[[category]]
name = "tax_id"
regex = 'TAX\s?(?P<value>[0-9]{10})'
checksum = { weighted = [{ weights = [2, 4, 10, 3, 5, 9, 4, 6, 8], modulus = 11, remap = { 10 = 0 }, at = 9 }] }
canonical = "digits"
"#;

static CONFIG: LazyLock<Config> = LazyLock::new(|| Config::from_toml(CONFIG_TOML).unwrap());
static PROFILE_: LazyLock<Profile> = LazyLock::new(|| Profile::from_toml(PROFILE).unwrap());
static DETECTORS: LazyLock<Detectors> = LazyLock::new(|| Detectors::new(&CONFIG).unwrap());
static TOKENS: LazyLock<Tokenizer> = LazyLock::new(|| Tokenizer::new(b"properties", [1; 8]));
static SANITIZER: LazyLock<Sanitizer<'static>> =
    LazyLock::new(|| Sanitizer::new(&CONFIG, &PROFILE_, &DETECTORS, &TOKENS, None).unwrap());

/// A message as the app outputs it: decoded, sanitized, rendered in full.
fn output(text: &str, fields: BTreeMap<String, Value>) -> String {
    let message = Message {
        time: "2026-11-25T09:00:00Z".parse().unwrap(),
        service: "api".into(),
        level: Level::Info,
        text: text.into(),
        fields,
    };
    let text = tree::text(&message.text).tree;
    let fields = tree::fields(&message.fields).tree;
    let safe = SANITIZER.message(&message, &text, &fields, None);
    urdr_render::message(ExternalId::from_position(0), &safe, &LongTokens::default()).to_string()
}

/// The first token after `marker`.
fn token_after(output: &str, marker: &str) -> Option<String> {
    let rest = &output[output.find(marker)? + marker.len()..];
    let start = rest.find('<')?;
    let end = start + rest[start..].find('>')? + 1;
    let token = &rest[start..end];
    token[1..].split_once(':').map(|_| token.to_string())
}

const HIDDEN: [char; 10] = [
    '\u{200b}', '\u{200c}', '\u{200d}', '\u{2060}', '\u{feff}', '\u{202a}', '\u{202c}', '\u{202e}',
    '\u{2066}', '\u{2069}',
];

/// Digits of another script: full-width, Arabic-Indic, Devanagari.
fn script_digits(text: &str, script: u8) -> String {
    let zero = match script {
        0 => return text.to_string(),
        1 => 0xff10,
        2 => 0x0660,
        _ => 0x0966,
    };
    text.chars()
        .map(|c| match c.to_digit(10) {
            Some(d) => char::from_u32(zero + d).unwrap(),
            None => c,
        })
        .collect()
}

/// `text` with hidden characters put in at `positions` (taken modulo the
/// length, in characters).
fn with_hidden(text: &str, positions: &[(usize, usize)]) -> String {
    let mut chars: Vec<char> = text.chars().collect();
    for &(at, which) in positions {
        let at = at % (chars.len() + 1);
        chars.insert(at, HIDDEN[which % HIDDEN.len()]);
    }
    chars.into_iter().collect()
}

fn email() -> impl Strategy<Value = String> {
    (
        "[a-z]{3,8}",
        "[a-z]{3,8}",
        1u32..999,
        "[a-z]{4,8}",
        0usize..3,
    )
        .prop_map(|(first, last, n, domain, tld)| {
            let tld = ["org", "com", "net"][tld];
            format!("{first}.{last}{n}@{domain}.{tld}")
        })
}

/// A card number of 16 digits starting with 4 that passes Luhn.
fn card() -> impl Strategy<Value = String> {
    proptest::collection::vec(0u32..10, 14).prop_map(|digits| {
        let mut number = vec![4];
        number.extend(digits);
        let sum: u32 = number
            .iter()
            .rev()
            .enumerate()
            .map(|(i, &d)| {
                if i % 2 == 0 {
                    let d = d * 2;
                    if d > 9 { d - 9 } else { d }
                } else {
                    d
                }
            })
            .sum();
        number.push((10 - sum % 10) % 10);
        number
            .iter()
            .map(|d| char::from_digit(*d, 10).unwrap())
            .collect()
    })
}

/// A Berlin number in E.164 with eight subscriber digits.
fn phone() -> impl Strategy<Value = String> {
    "[2-9][0-9]{7}".prop_map(|subscriber| format!("+4930{subscriber}"))
}

/// Spelling changes that keep the value: case, separators, digits of
/// other scripts, hidden characters.
#[derive(Debug, Clone)]
struct Spelling {
    upper: bool,
    separator: usize,
    script: u8,
    hidden: Vec<(usize, usize)>,
}

fn spelling() -> impl Strategy<Value = Spelling> {
    (
        any::<bool>(),
        0usize..3,
        0u8..4,
        proptest::collection::vec((0usize..64, 0usize..10), 0..4),
    )
        .prop_map(|(upper, separator, script, hidden)| Spelling {
            upper,
            separator,
            script,
            hidden,
        })
}

/// Groups of four (cards) or the usual blocks (phones), split by the
/// separator; 0 keeps the digits together.
fn grouped(digits: &str, separator: usize, phone: bool) -> String {
    let sep = match separator {
        0 => return digits.to_string(),
        1 => " ",
        _ => "-",
    };
    if phone {
        let rest = &digits[5..];
        return format!("+49{sep}30{sep}{}{sep}{}", &rest[..4], &rest[4..]);
    }
    digits
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(sep)
}

fn respelled(kind: usize, value: &str, s: &Spelling) -> String {
    let text = match kind {
        0 if s.upper => value.to_uppercase(),
        0 => value.to_string(),
        1 => script_digits(&grouped(value, s.separator, false), s.script),
        _ => script_digits(&grouped(value, s.separator, true), s.script),
    };
    with_hidden(&text, &s.hidden)
}

fn token_of(text: &str) -> Option<String> {
    token_after(
        &output(&format!("value: {text} end"), BTreeMap::new()),
        "value: ",
    )
}

proptest! {
    #[test]
    fn spelling_variants_of_one_value_give_one_token(
        (kind, value) in prop_oneof![
            email().prop_map(|v| (0usize, v)),
            card().prop_map(|v| (1usize, v)),
            phone().prop_map(|v| (2usize, v)),
        ],
        spelling in spelling(),
    ) {
        let plain = token_of(&value);
        prop_assume!(plain.is_some());
        let variant = respelled(kind, &value, &spelling);
        prop_assert_eq!(token_of(&variant), plain, "variant {:?}", variant);
    }
}

/// One way to encode a text.
#[derive(Debug, Clone, Copy)]
enum Layer {
    Url,
    Base64,
    Base64Url,
    Json,
}

fn encode(text: &str, layer: Layer) -> String {
    match layer {
        Layer::Url => utf8_percent_encode(text, COMPONENT).to_string(),
        Layer::Base64 => STANDARD.encode(text),
        Layer::Base64Url => URL_SAFE.encode(text),
        Layer::Json => serde_json::json!({ "note": text }).to_string(),
    }
}

fn layer() -> impl Strategy<Value = Layer> {
    prop_oneof![
        Just(Layer::Url),
        Just(Layer::Base64),
        Just(Layer::Base64Url),
        Just(Layer::Json),
    ]
}

/// A value of every kind the detectors know by shape, planted alone.
fn planted() -> impl Strategy<Value = String> {
    prop_oneof![email(), card(), phone()]
}

/// An IBAN of Germany with valid check digits.
fn iban() -> impl Strategy<Value = String> {
    "[0-9]{18}".prop_map(|bban| {
        let numeric = format!("{bban}131400");
        let rest = numeric
            .bytes()
            .fold(0u32, |acc, b| (acc * 10 + u32::from(b - b'0')) % 97);
        format!("DE{:02}{bban}", 98 - rest)
    })
}

/// A ten-digit id that passes the weighted checksum of `CONFIG_TOML`.
fn tax_id() -> impl Strategy<Value = String> {
    proptest::collection::vec(0u32..10, 9).prop_map(|digits| {
        let weights = [2, 4, 10, 3, 5, 9, 4, 6, 8];
        let sum: u32 = digits.iter().zip(weights).map(|(d, w)| d * w).sum();
        let check = match sum % 11 {
            10 => 0,
            n => n,
        };
        digits
            .iter()
            .chain([&check])
            .map(|d| char::from_digit(*d, 10).unwrap())
            .collect()
    })
}

/// A planted value: the text put in a message and the value in it.
#[derive(Debug, Clone)]
struct Plant {
    text: String,
    value: String,
}

fn spaced(value: &str, from: usize) -> String {
    let (head, tail) = value.split_at(from);
    let groups: Vec<&str> = tail
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!("{head}{}", groups.join(" "))
}

/// Every category with a check, in its plain and its grouped form, and
/// email.
fn plant() -> impl Strategy<Value = Plant> {
    let plain = |value: String| Plant {
        text: value.clone(),
        value,
    };
    prop_oneof![
        email().prop_map(plain),
        (card(), any::<bool>()).prop_map(|(value, grouped)| Plant {
            text: if grouped {
                spaced(&value, 0)
            } else {
                value.clone()
            },
            value,
        }),
        (phone(), any::<bool>()).prop_map(|(value, grouped)| Plant {
            text: if grouped {
                format!("+49 30 {} {}", &value[5..9], &value[9..])
            } else {
                value.clone()
            },
            value,
        }),
        (iban(), any::<bool>()).prop_map(|(value, grouped)| Plant {
            text: if grouped {
                spaced(&value, 0)
            } else {
                value.clone()
            },
            value,
        }),
        tax_id().prop_map(|value| Plant {
            text: format!("TAX {value}"),
            value,
        }),
    ]
}

/// Where a value is put. Encoded values stand where a token stands; a raw
/// value also stands between groups of digits and inside compound words.
#[derive(Debug, Clone)]
enum Place {
    Token,
    AfterKey,
    Quoted,
    Field,
    Path,
    Query,
    Digits(String, String),
    Compound(usize, bool),
}

fn place() -> impl Strategy<Value = Place> {
    let digits = "[0-9]{1,9}( [0-9]{1,9})?";
    prop_oneof![
        Just(Place::Token),
        Just(Place::AfterKey),
        Just(Place::Quoted),
        Just(Place::Field),
        Just(Place::Path),
        Just(Place::Query),
        (digits, digits).prop_map(|(a, b)| Place::Digits(a, b)),
        (0usize..3, any::<bool>()).prop_map(|(shape, upper)| Place::Compound(shape, upper)),
    ]
}

fn raw_only(place: &Place) -> bool {
    matches!(place, Place::Digits(..) | Place::Compound(..))
}

proptest! {
    #[test]
    fn no_encoding_of_a_planted_value_survives(
        plant in plant(),
        layers in proptest::collection::vec(layer(), 0..=3),
        place in place(),
        prefix in "[a-z ]{0,20}",
        suffix in "[a-z ]{0,20}",
    ) {
        let layers = if raw_only(&place) { Vec::new() } else { layers };
        let mut encoded = plant.text.clone();
        let mut layers_seen = Vec::new();
        for layer in &layers {
            encoded = encode(&encoded, *layer);
            layers_seen.push(encoded.clone());
        }
        // A path segment carries base64url without padding on top.
        if matches!(place, Place::Path) {
            encoded = URL_SAFE_NO_PAD.encode(&encoded);
            layers_seen.push(encoded.clone());
        }
        let mut fields = BTreeMap::new();
        let text = match &place {
            Place::Token => format!("{prefix} {encoded} {suffix}"),
            Place::AfterKey => format!("{prefix} payload={encoded} {suffix}"),
            Place::Quoted => format!("{prefix} \"{encoded}\" {suffix}"),
            Place::Field => {
                fields.insert("note".to_string(), Value::String(encoded.clone()));
                format!("{prefix} {suffix}")
            }
            Place::Path => format!("{prefix} https://h.example/x/{encoded} {suffix}"),
            Place::Query => format!("{prefix} https://h.example/x?a=1&b={encoded} {suffix}"),
            Place::Digits(before, after) => format!("{prefix} {before} {encoded} {after} {suffix}"),
            Place::Compound(shape, upper) => {
                let word = match shape {
                    0 => format!("x.{encoded}.y"),
                    1 => format!("{encoded}@host"),
                    _ => format!("a-{encoded}"),
                };
                let word = if *upper { word.to_uppercase() } else { word };
                format!("{prefix} {word} {suffix}")
            }
        };
        let shown = output(&text, fields);
        let mut forbidden = forms(&plant.value, None, &[]);
        forbidden.extend(forms(&plant.text, None, &[]));
        for (form, form_text) in forbidden {
            prop_assert!(
                !shown.contains(&form_text),
                "{} survived {:?} at {:?}: {}", form, layers, place, shown
            );
        }
        for (i, layer_text) in layers_seen.iter().enumerate() {
            prop_assert!(
                layer_text.len() < 8 || !shown.contains(layer_text.as_str()),
                "encoding layer {} survived {:?} at {:?}: {}", i + 1, layers, place, shown
            );
        }
    }
}

/// The input the spelling property found: a run of the local part looked
/// like base64.
#[test]
fn an_upper_case_email_is_one_token() {
    let lower = token_of("icvaisna.aaa1@aaaa.org");
    assert!(lower.is_some());
    assert_eq!(token_of("ICVAISNA.AAA1@AAAA.ORG"), lower);
}

/// Every decoded payload of a tree whose subtree no limit cut.
fn decoded_nodes(tree: &Tree<NormText>, out: &mut Vec<Tree<NormText>>) {
    match tree {
        Tree::Object(items) => items.iter().for_each(|(_, v)| decoded_nodes(v, out)),
        Tree::Array(items) | Tree::Join(items) => items.iter().for_each(|v| decoded_nodes(v, out)),
        Tree::Decoded { decoded, .. } => {
            if !cut(decoded) {
                out.push(tree.clone());
            }
            decoded_nodes(decoded, out);
        }
        _ => {}
    }
}

/// Whether a depth or size limit stopped decoding somewhere below.
fn cut(tree: &Tree<NormText>) -> bool {
    match tree {
        Tree::Opaque { reason, .. } => matches!(reason, OpaqueReason::Depth | OpaqueReason::Limit),
        Tree::Object(items) => items.iter().any(|(_, v)| cut(v)),
        Tree::Array(items) | Tree::Join(items) => items.iter().any(cut),
        Tree::Decoded { decoded, .. } => cut(decoded),
        _ => false,
    }
}

/// Texts that decode: encoded planted values with words around them, and
/// any text at all.
fn decodable() -> impl Strategy<Value = String> {
    prop_oneof![
        (
            planted(),
            proptest::collection::vec(layer(), 1..=3),
            "[a-z ]{0,12}"
        )
            .prop_map(|(value, layers, words)| {
                let encoded = layers
                    .iter()
                    .fold(value, |text, layer| encode(&text, *layer));
                format!("{words} {encoded}")
            }),
        any::<String>(),
    ]
}

/// What a path reached, as each reader can tell it.
#[derive(Debug, PartialEq)]
enum Seen {
    Value(String),
    /// A JWT or Basic node, a token as a whole.
    Token,
    /// An object, shown empty.
    Object,
}

const WORDS: [&str; 4] = ["alpha", "beta", "gamma", "delta"];
/// Keys with dots among them, so a path can take a flat or a nested key.
const KEYS: [&str; 5] = ["a", "b", "c", "a.b", "b.c"];

/// Objects of `KEYS` over words, some of them inside decoded layers.
fn fields_tree() -> impl Strategy<Value = Tree<NormText>> {
    let leaf = proptest::sample::select(&WORDS[..]).prop_map(|w| Tree::Text(NormText::new(w)));
    let object = |values: BoxedStrategy<Tree<NormText>>| {
        proptest::collection::btree_map(proptest::sample::select(&KEYS[..]), values, 1..=4)
            .prop_map(|entries| {
                Tree::Object(
                    entries
                        .into_iter()
                        .map(|(k, v)| (NormText::new(k), v))
                        .collect(),
                )
            })
    };
    let value = leaf.prop_recursive(3, 24, 4, move |inner| {
        (object(inner), 0..4u8).prop_map(|(object, wrap)| {
            use urdr_model::tree::Layer as TreeLayer;
            let layer = match wrap {
                1 => TreeLayer::Json,
                2 => TreeLayer::Jwt,
                3 => TreeLayer::Basic,
                _ => return object,
            };
            Tree::Decoded {
                layer,
                original: NormText::new("..."),
                decoded: Box::new(object),
            }
        })
    });
    object(value.boxed())
}

fn literal_path() -> impl Strategy<Value = String> {
    proptest::collection::vec(proptest::sample::select(&["a", "b", "c"][..]), 1..=3)
        .prop_map(|parts| parts.join("."))
}

/// What the engine reads at a node `Path::find` returned.
fn engine_seen(node: &Tree<NormText>) -> Seen {
    match node {
        Tree::Text(text) => Seen::Value(text.to_string()),
        Tree::Decoded { layer, .. } if !urdr_config::path::enters(*layer) => Seen::Token,
        _ => Seen::Object,
    }
}

/// The first node the sanitizer kept: with one allowed path, the one it
/// reached.
fn sanitizer_seen(node: &SafeNode) -> Option<Seen> {
    match node {
        SafeNode::Text(pieces) => Some(Seen::Value(
            pieces
                .iter()
                .map(|p| match p {
                    Piece::Text(text) => text.to_string(),
                    other => format!("{other:?}"),
                })
                .collect(),
        )),
        SafeNode::Token(_) => Some(Seen::Token),
        SafeNode::Object { entries, .. } => entries.iter().find_map(|(_, v)| sanitizer_seen(v)),
        _ => None,
    }
}

fn any_path() -> impl Strategy<Value = String> {
    proptest::collection::vec(proptest::sample::select(&["a", "b", "c", "*"][..]), 1..=3)
        .prop_map(|parts| parts.join("."))
}

/// The node under `keys` in a sanitized tree.
fn at<'n>(node: &'n SafeNode, keys: &[SafeKey]) -> Option<&'n SafeNode> {
    let Some((first, rest)) = keys.split_first() else {
        return Some(node);
    };
    match node {
        SafeNode::Object { entries, .. } => entries
            .iter()
            .find(|(key, _)| key == first)
            .and_then(|(_, value)| at(value, rest)),
        _ => None,
    }
}

proptest! {
    #[test]
    fn projections_change_no_output_and_record_what_it_shows(
        fields in fields_tree(),
        allow in proptest::collection::vec(any_path(), 0..=3),
        projections in proptest::collection::vec(any_path(), 1..=3),
    ) {
        let allow: Vec<String> = allow.iter().map(|p| format!("\"{p}\"")).collect();
        let profile = Profile::from_toml(&format!(
            "key = '^\\d+$'\nexample = \"1\"\nallow = [{}]\n",
            allow.join(", ")
        ))
        .unwrap();
        let paths: Vec<Path> = projections.iter().map(|p| Path::parse(p).unwrap()).collect();
        let message = Message {
            time: "2026-11-25T09:00:00Z".parse().unwrap(),
            service: "api".into(),
            level: Level::Info,
            text: NormText::default(),
            fields: BTreeMap::new(),
        };
        let text = Tree::Text(NormText::default());
        let plain = Sanitizer::new(&CONFIG, &profile, &DETECTORS, &TOKENS, None)
            .unwrap()
            .message(&message, &text, &fields, None);
        let projecting = Sanitizer::new(&CONFIG, &profile, &DETECTORS, &TOKENS, None)
            .unwrap()
            .with_projections(&paths)
            .message(&message, &text, &fields, None);
        prop_assert_eq!(&projecting.fields, &plain.fields);
        prop_assert_eq!(projecting.counts, plain.counts);
        let shown = plain.fields.as_ref().unwrap();
        for found in &projecting.projected {
            prop_assert_eq!(at(shown, &found.keys), Some(&found.node), "{:?}", found);
        }
    }

    #[test]
    fn a_path_names_the_same_node_for_the_engine_and_the_sanitizer(
        fields in fields_tree(),
        path in literal_path(),
    ) {
        let engine = Path::parse(&path).unwrap().find(&fields).map(|f| engine_seen(f.node));
        let profile = Profile::from_toml(&format!(
            "key = '^\\d+$'\nexample = \"1\"\nallow = [\"{path}\"]\n"
        ))
        .unwrap();
        let sanitizer = Sanitizer::new(&CONFIG, &profile, &DETECTORS, &TOKENS, None).unwrap();
        let message = Message {
            time: "2026-11-25T09:00:00Z".parse().unwrap(),
            service: "api".into(),
            level: Level::Info,
            text: NormText::default(),
            fields: BTreeMap::new(),
        };
        let safe = sanitizer.message(&message, &Tree::Text(NormText::default()), &fields, None);
        let seen = safe.fields.as_ref().and_then(sanitizer_seen).or(
            (safe.counts.allow_on_object > 0).then_some(Seen::Object),
        );
        prop_assert_eq!(engine, seen, "path {} in {:?}", path, fields);
    }
}

proptest! {
    #[test]
    fn normalizing_twice_changes_nothing(text in any::<String>()) {
        let once = NormText::new(&text);
        prop_assert_eq!(NormText::new(once.as_str()), once);
    }

    #[test]
    fn decoding_normalized_text_gives_the_same_tree(text in decodable()) {
        let normalized = NormText::new(&text);
        prop_assert_eq!(tree::text(normalized.as_str()), tree::text(&text));
    }

    #[test]
    fn a_payload_decoded_again_gives_the_same_node(text in decodable()) {
        let mut nodes = Vec::new();
        decoded_nodes(&tree::text(&text).tree, &mut nodes);
        for node in nodes {
            let Tree::Decoded { original, .. } = &node else { unreachable!() };
            let again = tree::text(original.as_str()).tree;
            let same = again == node
                || matches!(&again, Tree::Join(parts) if parts.len() == 1 && parts[0] == node);
            prop_assert!(same, "{:?}\nagain {:?}", node, again);
        }
    }
}
