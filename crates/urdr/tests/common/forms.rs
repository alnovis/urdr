//! The forms of a planted value that must not appear in any output, shared
//! by the canary and the property tests.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};

/// Letters, digits and `-_.!~*'()` stay, as in a URI component.
pub const COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'!')
    .remove(b'~')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');

/// The forms of `raw`, each with what it is: the value, its digits, its
/// form without separators, URL and base64 encodings, JSON escapes; with
/// `wrapped`, every layer of that encoding too.
pub fn forms(raw: &str, wrapped: Option<&str>, layers: &[String]) -> Vec<(String, String)> {
    let mut out = vec![("value".to_string(), raw.to_string())];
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
    let hex: Vec<String> = raw.bytes().map(|b| format!("{b:02X}")).collect();
    out.push(("hex bytes".into(), hex.join(" ")));
    out.push(("hex bytes, lower case".into(), hex.join(" ").to_lowercase()));
    let octal: String = raw
        .bytes()
        .map(|b| {
            if b.is_ascii() {
                char::from(b).to_string()
            } else {
                format!("\\{b:03o}")
            }
        })
        .collect();
    out.push(("octal escapes".into(), octal));
    if let Some(wrapped) = wrapped {
        for (i, layer) in unwrap(wrapped, layers).into_iter().enumerate() {
            out.push((format!("encoding layer {}", i + 1), layer));
        }
    }
    out.sort();
    out.dedup_by(|a, b| a.1 == b.1);
    out
}

/// Every text from the outermost encoding down to the JSON inside it.
fn unwrap(wrapped: &str, layers: &[String]) -> Vec<String> {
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
