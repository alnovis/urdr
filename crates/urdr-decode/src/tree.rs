//! Nested decoding (obfuscation.md, "Pipeline", step 2, "Decoding
//! candidates", "Composite formats" and "Limits"): JWT, JSON inside text,
//! JSON string escapes, URL encoding and base64, with the Unicode step after
//! every layer. Below `MAX_DEPTH` layers, or past the limits, a payload
//! becomes `Opaque`.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use percent_encoding::percent_decode_str;
use serde_json::Value;
use urdr_model::tree::{Layer, OpaqueReason, Tree};

use urdr_model::norm::NormText;

/// Layers decoded on one path; a payload found below them is opaque.
pub const MAX_DEPTH: usize = 3;
/// Nodes one call may build.
pub const MAX_NODES: usize = 10_000;
/// Bytes one call may decode or read while trying to parse JSON.
pub const MAX_WORK: usize = 1 << 20;
/// The shortest base64 run tried, without padding: 6 decoded bytes.
const MIN_BASE64: usize = 8;
/// The shortest printable run of a binary result that is kept.
const MIN_RUN: usize = 4;

/// Padded or not; when padded, the length is checked by `base64_decoded`.
/// Trailing bits must be zero.
const BASE64: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_encode_padding(false)
    .with_decode_padding_mode(DecodePaddingMode::Indifferent)
    .with_decode_allow_trailing_bits(false);
const STANDARD: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, BASE64);
const URL_SAFE: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, BASE64);

/// A decoded text or value with what the decoder saw on the way.
#[derive(Debug, Clone, PartialEq)]
pub struct Parsed {
    pub tree: Tree<NormText>,
    /// One entry per base64 run that decoded to binary bytes: its printable
    /// runs, for the header counts only. Such a run stays text in `tree`.
    pub binary: Vec<Vec<String>>,
}

/// A message text.
pub fn text(text: &str) -> Parsed {
    let mut ctx = Ctx::default();
    let tree = decode(text, 0, &mut ctx);
    Parsed {
        tree,
        binary: ctx.binary,
    }
}

/// A structured value.
pub fn value(value: &Value) -> Parsed {
    let mut ctx = Ctx::default();
    let tree = json(value, 0, &mut ctx);
    Parsed {
        tree,
        binary: ctx.binary,
    }
}

/// The fields of a message as one object, under one set of limits.
pub fn fields(fields: &BTreeMap<String, Value>) -> Parsed {
    let mut ctx = Ctx::default();
    let tree = Tree::Object(
        fields
            .iter()
            .map(|(k, v)| (NormText::new(k), json(v, 0, &mut ctx)))
            .collect(),
    );
    Parsed {
        tree,
        binary: ctx.binary,
    }
}

#[derive(Default)]
struct Ctx {
    binary: Vec<Vec<String>>,
    nodes: usize,
    work: usize,
}

impl Ctx {
    /// Counts the cost; false once a limit is passed.
    fn spend(&mut self, nodes: usize, work: usize) -> bool {
        self.nodes += nodes;
        self.work += work;
        self.nodes <= MAX_NODES && self.work <= MAX_WORK
    }
}

fn opaque(reason: OpaqueReason, original: &str) -> Tree<NormText> {
    Tree::Opaque {
        reason,
        original: NormText::new(original),
    }
}

fn decode(text: &str, depth: usize, ctx: &mut Ctx) -> Tree<NormText> {
    let text = NormText::new(text);
    let decoded = if depth > 0 { text.len() } else { 0 };
    if !ctx.spend(1, decoded) {
        return opaque(OpaqueReason::Limit, &text);
    }
    let mut parts = Vec::new();
    let mut plain = 0;
    let mut i = 0;
    while i < text.len() {
        let rest = &text[i..];
        if rest.starts_with(['{', '[']) {
            let (found, read) = json_at(rest);
            ctx.spend(0, read);
            if let Some((found, len)) = found {
                plain_part(&text[plain..i], depth, ctx, &mut parts);
                parts.push(layer(Layer::Json, &rest[..len], depth, |d| {
                    json(&found, d, ctx)
                }));
                i += len;
                plain = i;
                continue;
            }
        }
        i += rest.chars().next().map_or(1, char::len_utf8);
    }
    plain_part(&text[plain..], depth, ctx, &mut parts);
    join(parts)
}

/// Text between JSON payloads: escaped JSON as a whole, else URL, JWT and
/// base64 runs inside it.
fn plain_part(text: &str, depth: usize, ctx: &mut Ctx, parts: &mut Vec<Tree<NormText>>) {
    if text.is_empty() {
        return;
    }
    if let Some(unescaped) = unescape(text) {
        parts.push(layer(Layer::Escape, text, depth, |d| {
            decode(&unescaped, d, ctx)
        }));
        return;
    }
    let mut plain = 0;
    let mut i = 0;
    while i < text.len() {
        let rest = &text[i..];
        let before = text[..i].chars().next_back();
        let at_start = before.is_none_or(|c| !word(c));
        let in_path = before == Some('/');
        if at_start || in_path {
            let found = if at_start && token_left(before) && after_basic(&text[..i]) {
                basic(rest, depth, ctx)
            } else {
                None
            }
            .or_else(|| {
                at_start
                    .then(|| candidate(rest, token_left(before), depth, ctx))
                    .flatten()
            })
            .or_else(|| in_path.then(|| path_segment(rest, depth, ctx)).flatten());
            if let Some((tree, len)) = found {
                push_text(parts, &text[plain..i]);
                parts.push(tree);
                i += len;
                plain = i;
                continue;
            }
            // Skip the run so no candidate starts inside it, but stop at a
            // `/`: a path segment after it is a candidate of its own.
            let run = base64_run(rest);
            let run = rest[..run].find('/').map_or(run, |slash| slash.max(1));
            if at_start && run > 0 {
                i += run;
                continue;
            }
        }
        i += rest.chars().next().map_or(1, char::len_utf8);
    }
    push_text(parts, &text[plain..]);
}

/// A URL stretch, a JWT or a printable base64 run at the start of `rest`,
/// with its length; base64 only as a whole token (`token` says the left
/// side bounds one).
fn candidate(
    rest: &str,
    token: bool,
    depth: usize,
    ctx: &mut Ctx,
) -> Option<(Tree<NormText>, usize)> {
    let url = rest.find(url_end).unwrap_or(rest.len());
    match percent_decoded(&rest[..url]) {
        Some(Some(decoded)) => {
            let tree = layer(Layer::Url, &rest[..url], depth, |d| {
                decode(&decoded, d, ctx)
            });
            return Some((tree, url));
        }
        Some(None) => {
            return Some((
                opaque(OpaqueReason::Unparsed(Layer::Url), &rest[..url]),
                url,
            ));
        }
        None => {}
    }
    if let Some((len, header)) = jwt_at(rest) {
        let original = &rest[..len];
        let tree = layer(Layer::Jwt, original, depth, |d| {
            jwt_parts(original, &header, d, ctx)
        });
        return Some((tree, len));
    }
    let run = base64_run(rest);
    if !token || !token_right(&rest[run..]) || rest[..run].trim_end_matches('=').len() < MIN_BASE64
    {
        return None;
    }
    let bytes = base64_decoded(&rest[..run])?;
    match printable(&bytes) {
        Some(decoded) => base64_layer(&rest[..run], &decoded, depth, ctx).map(|tree| (tree, run)),
        None => {
            ctx.binary.push(printable_runs(&bytes));
            None
        }
    }
}

/// A URL path segment of base64url (`/` before it, `/`, `?`, `#` or the
/// end of the URL after it), as unsubscribe and reset links carry one.
fn path_segment(rest: &str, depth: usize, ctx: &mut Ctx) -> Option<(Tree<NormText>, usize)> {
    let run = rest
        .bytes()
        .take_while(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        .count();
    let after = rest[run..].chars().next();
    let ends = after.is_none_or(|c| matches!(c, '/' | '?' | '#') || url_end(c));
    if !ends || run < MIN_BASE64 {
        return None;
    }
    let bytes = URL_SAFE.decode(&rest[..run]).ok()?;
    let decoded = printable(&bytes)?;
    base64_layer(&rest[..run], &decoded, depth, ctx).map(|tree| (tree, run))
}

/// A decoded base64 run as a layer, unless the text says nothing: it must
/// be mostly letters and digits, decode further, or sit too deep to look
/// at. A word that happens to decode to printable noise stays text.
fn base64_layer(
    original: &str,
    decoded: &str,
    depth: usize,
    ctx: &mut Ctx,
) -> Option<Tree<NormText>> {
    let tree = layer(Layer::Base64, original, depth, |d| decode(decoded, d, ctx));
    let deeper = match &tree {
        Tree::Decoded { decoded, .. } => layered(decoded),
        _ => true,
    };
    (deeper || meaningful(decoded)).then_some(tree)
}

/// Whether a tree holds a decoded or opaque payload anywhere.
fn layered(tree: &Tree<NormText>) -> bool {
    match tree {
        Tree::Decoded { .. } | Tree::Opaque { .. } => true,
        Tree::Join(parts) | Tree::Array(parts) => parts.iter().any(layered),
        Tree::Object(items) => items.iter().any(|(_, v)| layered(v)),
        _ => false,
    }
}

/// At least half of the characters other than spaces are letters or
/// digits.
fn meaningful(text: &str) -> bool {
    let shown = text.chars().filter(|c| !c.is_whitespace()).count();
    let alnum = text.chars().filter(|c| c.is_alphanumeric()).count();
    alnum * 2 >= shown
}

/// What may stand before a base64 token: the start, a space, a quote, a
/// bracket, or a separator of a key, a list or a query.
fn token_left(before: Option<char>) -> bool {
    before.is_none_or(|c| c.is_whitespace() || token_edge(c))
}

/// What may stand after one: the same, or a full stop that ends a sentence.
fn token_right(after: &str) -> bool {
    let mut chars = after.chars();
    match chars.next() {
        None => true,
        Some('.') => chars.next().is_none_or(char::is_whitespace),
        Some(c) => c.is_whitespace() || token_edge(c),
    }
}

fn token_edge(c: char) -> bool {
    matches!(
        c,
        '"' | '\''
            | '`'
            | '='
            | ':'
            | ','
            | '&'
            | ';'
            | '('
            | ')'
            | '['
            | ']'
            | '{'
            | '}'
            | '<'
            | '>'
    )
}

/// Whether `before` ends with the word `basic` and spaces.
fn after_basic(before: &str) -> bool {
    let word = before.trim_end();
    if word.len() == before.len() || word.len() < 5 || !word.is_char_boundary(word.len() - 5) {
        return false;
    }
    let (head, tail) = word.split_at(word.len() - 5);
    tail.eq_ignore_ascii_case("basic") && head.chars().next_back().is_none_or(|c| !word_char(c))
}

fn word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Basic credentials: a base64 run that decodes to printable text with a
/// `:`, as one layer kept whole.
fn basic(rest: &str, depth: usize, ctx: &mut Ctx) -> Option<(Tree<NormText>, usize)> {
    let run = base64_run(rest);
    let credentials = printable(&base64_decoded(&rest[..run])?)?;
    if !credentials.contains(':') {
        return None;
    }
    let tree = layer(Layer::Basic, &rest[..run], depth, |_| {
        ctx.spend(1, credentials.len());
        Tree::Text(NormText::new(&credentials))
    });
    Some((tree, run))
}

/// Appends text, merged with a text part just before it.
fn push_text(parts: &mut Vec<Tree<NormText>>, text: &str) {
    if text.is_empty() {
        return;
    }
    match parts.last_mut() {
        Some(Tree::Text(last)) => *last = NormText::new(&format!("{last}{text}")),
        _ => parts.push(Tree::Text(NormText::new(text))),
    }
}

fn join(mut parts: Vec<Tree<NormText>>) -> Tree<NormText> {
    match parts.len() {
        0 => Tree::Text(NormText::default()),
        1 => parts.remove(0),
        _ => Tree::Join(parts),
    }
}

/// A payload of `layer`; below `MAX_DEPTH` opaque.
fn layer(
    layer: Layer,
    original: &str,
    depth: usize,
    inner: impl FnOnce(usize) -> Tree<NormText>,
) -> Tree<NormText> {
    if depth >= MAX_DEPTH {
        return opaque(OpaqueReason::Depth, original);
    }
    Tree::Decoded {
        layer,
        original: NormText::new(original),
        decoded: Box::new(inner(depth + 1)),
    }
}

fn json(value: &Value, depth: usize, ctx: &mut Ctx) -> Tree<NormText> {
    if !ctx.spend(1, 0) {
        return opaque(OpaqueReason::Limit, &value.to_string());
    }
    match value {
        Value::Object(map) => Tree::Object(
            map.iter()
                .map(|(k, v)| (NormText::new(k), json(v, depth, ctx)))
                .collect(),
        ),
        Value::Array(items) => Tree::Array(items.iter().map(|v| json(v, depth, ctx)).collect()),
        Value::String(s) => decode(s, depth, ctx),
        Value::Number(n) => Tree::Number(n.clone()),
        Value::Bool(b) => Tree::Bool(*b),
        Value::Null => Tree::Null,
    }
}

/// A JSON object, or an array holding an object or an array, at the start
/// of `text`, with its length in bytes; and the bytes read to find out.
fn json_at(text: &str) -> (Option<(Value, usize)>, usize) {
    let mut stream = serde_json::Deserializer::from_str(text).into_iter::<Value>();
    let found = match stream.next() {
        Some(Ok(found)) => found,
        Some(Err(error)) => return (None, error_offset(text, &error)),
        None => return (None, text.len()),
    };
    let len = stream.byte_offset();
    let structured = match &found {
        Value::Object(_) => true,
        Value::Array(items) => items.iter().any(|v| v.is_object() || v.is_array()),
        _ => false,
    };
    (structured.then_some((found, len)), len)
}

/// Where a JSON error was detected, in bytes from the start of `text`.
fn error_offset(text: &str, error: &serde_json::Error) -> usize {
    let line_start = match error.line() {
        0 | 1 => 0,
        line => text
            .match_indices('\n')
            .nth(line - 2)
            .map_or(text.len(), |(at, _)| at + 1),
    };
    (line_start + error.column()).min(text.len())
}

/// The length of a JWT at the start of `text` and its header: three
/// base64url segments joined by `.`, no fourth one, the first decoding to a
/// JSON object with an `alg` key.
fn jwt_at(text: &str) -> Option<(usize, Value)> {
    let segment = |from: usize| {
        from + text.as_bytes()[from..]
            .iter()
            .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            .count()
    };
    let first = segment(0);
    let bytes = text.as_bytes();
    if first == 0 || bytes.get(first) != Some(&b'.') {
        return None;
    }
    let second = segment(first + 1);
    if bytes.get(second) != Some(&b'.') {
        return None;
    }
    let end = segment(second + 1);
    let more = bytes.get(end) == Some(&b'.')
        && bytes
            .get(end + 1)
            .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if more {
        return None;
    }
    let header = URL_SAFE.decode(&text[..first]).ok()?;
    let header: Value = serde_json::from_slice(&header).ok()?;
    header.get("alg")?;
    Some((end, header))
}

/// The parts of a JWT; a part that does not decode is opaque, and the
/// object stays a JWT.
fn jwt_parts(original: &str, header: &Value, depth: usize, ctx: &mut Ctx) -> Tree<NormText> {
    let mut segments = original.splitn(3, '.').skip(1);
    let payload = segments.next().unwrap_or_default();
    let signature = segments.next().unwrap_or_default();
    let payload = if payload.is_empty() {
        Tree::Text(NormText::default())
    } else {
        match URL_SAFE.decode(payload) {
            Err(_) => opaque(OpaqueReason::Unparsed(Layer::Base64), payload),
            Ok(bytes) => match std::str::from_utf8(&bytes) {
                Err(_) => opaque(OpaqueReason::Binary, payload),
                Ok(text) => match serde_json::from_str::<Value>(text) {
                    Ok(claims) if claims.is_object() => json(&claims, depth, ctx),
                    _ => opaque(OpaqueReason::Unparsed(Layer::Json), payload),
                },
            },
        }
    };
    let signature = if signature.is_empty() {
        Tree::Text(NormText::default())
    } else if URL_SAFE.decode(signature).is_ok() {
        opaque(OpaqueReason::Binary, signature)
    } else {
        opaque(OpaqueReason::Unparsed(Layer::Base64), signature)
    };
    Tree::Object(vec![
        ("header".into(), json(header, depth, ctx)),
        ("payload".into(), payload),
        ("signature".into(), signature),
    ])
}

/// The text with its escapes resolved, or None when it has none worth
/// resolving: JSON string escapes, then bytes written as `\320` or `\xd0`
/// when they spell non-ASCII UTF-8, as protobuf text and C write it.
fn unescape(text: &str) -> Option<String> {
    let json = unescape_json(text);
    let after_json = json.as_deref().unwrap_or(text);
    unescape_bytes(after_json).or(json)
}

/// Bytes written as `\NNN` (three octal digits) or `\xNN`, resolved run by
/// run: a run of adjacent escapes is resolved when one of its bytes is
/// above 0x7F and the run makes UTF-8, so a binary field next to a name
/// does not keep the name escaped; an ASCII path such as `C:\123` stays as
/// it is.
fn unescape_bytes(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let escape_at = |i: usize| -> Option<(u8, usize)> {
        if bytes.get(i) != Some(&b'\\') {
            return None;
        }
        match bytes.get(i + 1)? {
            b'x' => {
                let hex = text.get(i + 2..i + 4)?;
                u8::from_str_radix(hex, 16).ok().map(|b| (b, 4))
            }
            b'0'..=b'3' => {
                let oct = text.get(i + 1..i + 4)?;
                oct.bytes()
                    .all(|b| (b'0'..=b'7').contains(&b))
                    .then(|| u8::from_str_radix(oct, 8).ok())
                    .flatten()
                    .map(|b| (b, 4))
            }
            _ => None,
        }
    };
    let mut out = String::with_capacity(text.len());
    let mut plain = 0;
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        let mut run = Vec::new();
        while let Some((byte, len)) = escape_at(i) {
            run.push(byte);
            i += len;
        }
        if run.is_empty() {
            i += 1;
            continue;
        }
        if run.iter().any(|&b| b > 0x7F)
            && let Ok(decoded) = std::str::from_utf8(&run)
        {
            out.push_str(&text[plain..start]);
            out.push_str(decoded);
            plain = i;
        }
    }
    if plain == 0 {
        return None;
    }
    out.push_str(&text[plain..]);
    Some(out)
}

/// The text with JSON string escapes resolved, when it holds an escaped
/// quote or a `\uXXXX`; other backslashes stay.
fn unescape_json(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let escaped = bytes
        .windows(2)
        .enumerate()
        .any(|(i, w)| w == b"\\\"" || (w == b"\\u" && hex4(&text[i + 2..]).is_some()));
    if !escaped {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let Some(&(_, next)) = chars.peek() else {
            out.push(c);
            break;
        };
        let simple = match next {
            '"' => Some('"'),
            '\\' => Some('\\'),
            '/' => Some('/'),
            'n' => Some('\n'),
            't' => Some('\t'),
            'r' => Some('\r'),
            'b' => Some('\u{8}'),
            'f' => Some('\u{c}'),
            _ => None,
        };
        if let Some(s) = simple {
            out.push(s);
            chars.next();
        } else if let Some(unit) = (next == 'u').then(|| hex4(&text[i + 2..])).flatten() {
            let low = (0xD800..0xDC00)
                .contains(&unit)
                .then(|| text.get(i + 6..i + 8).filter(|s| *s == "\\u"))
                .flatten()
                .and_then(|_| hex4(&text[i + 8..]))
                .filter(|low| (0xDC00..0xE000).contains(low));
            let (code, len) = match low {
                Some(low) => (0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00), 11),
                None => (unit, 5),
            };
            out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
            for _ in 0..len {
                chars.next();
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

fn hex4(text: &str) -> Option<u32> {
    let digits = text.get(..4)?;
    digits
        .bytes()
        .all(|b| b.is_ascii_hexdigit())
        .then(|| u32::from_str_radix(digits, 16).ok())
        .flatten()
}

/// A character that continues a word, so a run cannot start after it.
fn word(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '+' | '/' | '_' | '-' | '%')
}

fn url_end(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '"' | '\'' | '`' | '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}'
        )
}

/// None when the run holds no valid `%XX`; else the decoded text, or None
/// inside when a `%` starts no valid `%XX` or the bytes are not UTF-8.
fn percent_decoded(run: &str) -> Option<Option<String>> {
    let bytes = run.as_bytes();
    let (mut valid, mut invalid) = (false, false);
    for (i, _) in run.match_indices('%') {
        let hex = bytes
            .get(i + 1..i + 3)
            .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit));
        if hex {
            valid = true;
        } else {
            invalid = true;
        }
    }
    if !valid {
        return None;
    }
    if invalid {
        return Some(None);
    }
    Some(
        percent_decode_str(run)
            .decode_utf8()
            .ok()
            .map(|s| s.into_owned()),
    )
}

fn base64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_')
}

/// The length of the base64 run at the start of `text`, with up to two `=`
/// of padding when nothing of the alphabet follows them.
fn base64_run(text: &str) -> usize {
    let bytes = text.as_bytes();
    let body = bytes.iter().take_while(|&&b| base64_char(b)).count();
    let pad = bytes[body..]
        .iter()
        .take(2)
        .take_while(|&&b| b == b'=')
        .count();
    match bytes.get(body + pad) {
        Some(&b) if pad > 0 && (base64_char(b) || b == b'=') => body,
        _ => body + pad,
    }
}

/// Standard or URL-safe base64, never both; padded to a multiple of 4 or
/// not padded; zero trailing bits.
fn base64_decoded(run: &str) -> Option<Vec<u8>> {
    let body = run.trim_end_matches('=');
    if body.len() != run.len() && !run.len().is_multiple_of(4) {
        return None;
    }
    let standard = body.bytes().any(|b| b == b'+' || b == b'/');
    let safe = body.bytes().any(|b| b == b'-' || b == b'_');
    let engine = match (standard, safe) {
        (true, true) => return None,
        (false, true) => &URL_SAFE,
        _ => &STANDARD,
    };
    engine.decode(run).ok()
}

/// The decoded text when it is UTF-8 with at least 90% printable characters.
fn printable(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let total = text.chars().count();
    let shown = text
        .chars()
        .filter(|&c| !c.is_control() || matches!(c, '\n' | '\t' | '\r'))
        .count();
    (shown * 10 >= total * 9).then(|| text.to_string())
}

/// Runs of printable ASCII of `MIN_RUN` bytes or more, as `strings` finds
/// them.
fn printable_runs(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|b| !(0x20..0x7f).contains(b))
        .filter(|run| run.len() >= MIN_RUN)
        .map(|run| String::from_utf8_lossy(run).into_owned())
        .collect()
}

#[cfg(test)]
mod tests;
