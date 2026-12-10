//! Escapes in log text resolved: JSON string escapes, bytes written as
//! `\320` or `\xd0`, and URL percent-encoding. The decoder uses them to
//! build layers; the sanitizer uses them to bound a value by the text as
//! it was written and decode that value alone.

use percent_encoding::percent_decode_str;

/// The text with its escapes resolved, or None when it has none worth
/// resolving: JSON string escapes, then bytes written as `\320` or `\xd0`
/// when they spell non-ASCII UTF-8, as protobuf text and C write it.
pub fn unescape(text: &str) -> Option<String> {
    let json = unescape_json(text);
    let after_json = json.as_deref().unwrap_or(text);
    unescape_bytes(after_json).or(json)
}

/// `text` resolved the way `unescape` resolved the whole text it starts:
/// JSON escapes when `json` (the whole text had them), then byte runs. A
/// prefix that does not cut an escape resolves to a prefix of the whole.
pub fn unescape_as(text: &str, json: bool) -> String {
    let after_json = if json {
        resolve_json(text)
    } else {
        text.to_string()
    };
    unescape_bytes(&after_json).unwrap_or(after_json)
}

/// Whether `unescape` resolves JSON escapes in `text`: it holds an escaped
/// quote or a `\uXXXX`.
pub fn json_escaped(text: &str) -> bool {
    text.as_bytes()
        .windows(2)
        .enumerate()
        .any(|(i, w)| w == b"\\\"" || (w == b"\\u" && hex4(&text[i + 2..]).is_some()))
}

/// Bytes written as `\NNN` (three octal digits) or `\xNN`, resolved run by
/// run: a run of adjacent escapes is resolved when one of its bytes is
/// above 0x7F and the run makes UTF-8, so a binary field next to a name
/// does not keep the name escaped; an ASCII path such as `C:\123` stays as
/// it is.
pub fn unescape_bytes(text: &str) -> Option<String> {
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
pub fn unescape_json(text: &str) -> Option<String> {
    json_escaped(text).then(|| resolve_json(text))
}

/// JSON string escapes resolved, whether or not the text holds any.
fn resolve_json(text: &str) -> String {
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
    out
}

fn hex4(text: &str) -> Option<u32> {
    let digits = text.get(..4)?;
    digits
        .bytes()
        .all(|b| b.is_ascii_hexdigit())
        .then(|| u32::from_str_radix(digits, 16).ok())
        .flatten()
}

/// None when the run holds no valid `%XX`; else the decoded text, or None
/// inside when a `%` starts no valid `%XX` or the bytes are not UTF-8.
pub fn percent_decoded(run: &str) -> Option<Option<String>> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decoding_is_all_or_nothing() {
        assert_eq!(percent_decoded("a%41"), Some(Some("aA".into())));
        assert_eq!(percent_decoded("a+b%20c"), Some(Some("a+b c".into())));
        assert_eq!(percent_decoded("100%"), None);
        assert_eq!(percent_decoded("plain"), None);
        assert_eq!(percent_decoded("%41%4"), Some(None));
        assert_eq!(percent_decoded("%41%zz"), Some(None));
        assert_eq!(percent_decoded("%FF"), Some(None));
    }

    #[test]
    fn unescape_resolves_json_escapes() {
        let bs = "\\";
        let pair = [bs, "ud83d", bs, "ude00"].concat();
        assert_eq!(
            unescape(&format!("{bs}\"a{bs}\" {pair}")).as_deref(),
            Some("\"a\" \u{1F600}")
        );
        let lone = [bs, "ud83d x"].concat();
        assert_eq!(unescape(&lone).as_deref(), Some("\u{FFFD} x"));
        assert_eq!(
            unescape(&format!("{bs}\"{bs}n{bs}t{bs}{bs}")).as_deref(),
            Some("\"\n\t\\")
        );
        assert_eq!(unescape(r"C:\users\new"), None);
    }

    #[test]
    fn unescape_resolves_bytes_that_spell_non_ascii_utf8() {
        // Protobuf text writes non-ASCII as octal bytes, C as \x bytes.
        assert_eq!(
            unescape(r#"user: "\320\234\320\221 \342\204\226 47""#).as_deref(),
            Some("user: \"\u{41c}\u{411} \u{2116} 47\"")
        );
        assert_eq!(
            unescape(r"name \xd0\x9c\xd0\x91").as_deref(),
            Some("name \u{41c}\u{411}")
        );
        // Escaped quotes and octal bytes in one text.
        assert_eq!(
            unescape(r#"a \"b\" \320\234"#).as_deref(),
            Some("a \"b\" \u{41c}")
        );
        // ASCII bytes alone change nothing; bytes that are not UTF-8 stay.
        assert_eq!(unescape(r"C:\123\x41"), None);
        assert_eq!(unescape(r"\377\376"), None);
        // Each run of escapes is judged apart: a binary field does not
        // keep the name next to it escaped.
        assert_eq!(
            unescape(r#"sign: "\377\376\001" name: "\320\234\320\221""#).as_deref(),
            Some("sign: \"\\377\\376\\001\" name: \"\u{41c}\u{411}\"")
        );
    }

    #[test]
    fn a_prefix_resolves_to_a_prefix_of_the_whole() {
        let whole = r#"password: "a\"b c" rest \n"#;
        let resolved = unescape(whole).unwrap();
        let json = json_escaped(whole);
        for cut in [0, 11, 16, 18, whole.len()] {
            assert!(
                resolved.starts_with(&unescape_as(&whole[..cut], json)),
                "{cut}"
            );
        }
        // Without the gate a prefix keeps its JSON escapes, as the whole
        // text would.
        assert_eq!(unescape_as(r"a\nb", false), r"a\nb");
        assert_eq!(unescape_as(r"a\nb", true), "a\nb");
    }
}
