//! `NormText`: text after the Unicode step of the pipeline (obfuscation.md,
//! "Pipeline", step 1). It can only be built by normalizing, so a function
//! that takes it cannot be handed text that skipped the step.
//!
//! A part of normalized text keeps no hidden character and only ASCII
//! digits. Joining parts (a label template and a group value) can compose
//! characters, so detectors run on each value by its origin, never on a
//! finished label.

use std::borrow::Cow;
use std::fmt;
use std::ops::{Deref, Range};

use serde::{Deserialize, Deserializer};
use unicode_normalization::UnicodeNormalization;

/// Text without control characters (newline and tab kept), bidi controls
/// and zero-width characters, in NFKC, with every decimal digit of any
/// script written as its ASCII digit.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NormText(String);

/// Written like a string, so reports read the same as before the type.
impl fmt::Debug for NormText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl NormText {
    pub fn new(text: &str) -> Self {
        Self(normalize(text).into_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// A part of this text, by byte range at char boundaries.
    pub fn slice(&self, range: Range<usize>) -> Self {
        Self(self.0[range].to_string())
    }
}

impl Deref for NormText {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for NormText {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for NormText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for NormText {
    fn from(text: &str) -> Self {
        Self::new(text)
    }
}

impl From<String> for NormText {
    fn from(text: String) -> Self {
        Self::new(&text)
    }
}

impl PartialEq<str> for NormText {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<String> for NormText {
    fn eq(&self, other: &String) -> bool {
        &self.0 == other
    }
}

impl PartialEq<&str> for NormText {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl<'de> Deserialize<'de> for NormText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self::new(&String::deserialize(deserializer)?))
    }
}

/// The first code point of every run of ten decimal digits (Unicode `Nd`);
/// a digit's value is its distance from the start of its run. Checked
/// against the `Nd` table of the `regex` crate by a test.
const DIGIT_ZEROS: &[u32] = &[
    0x0030, 0x0660, 0x06F0, 0x07C0, 0x0966, 0x09E6, 0x0A66, 0x0AE6, 0x0B66, 0x0BE6, 0x0C66, 0x0CE6,
    0x0D66, 0x0DE6, 0x0E50, 0x0ED0, 0x0F20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80,
    0x1A90, 0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0,
    0xFF10, 0x104A0, 0x10D30, 0x10D40, 0x11066, 0x110F0, 0x11136, 0x111D0, 0x112F0, 0x11450,
    0x114D0, 0x11650, 0x116C0, 0x116D0, 0x116DA, 0x11730, 0x118E0, 0x11950, 0x11BF0, 0x11C50,
    0x11D50, 0x11DA0, 0x11F50, 0x16130, 0x16A60, 0x16AC0, 0x16B50, 0x16D70, 0x1CCF0, 0x1D7CE,
    0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6, 0x1E140, 0x1E2F0, 0x1E4F0, 0x1E5F1, 0x1E950, 0x1FBF0,
];

/// Plain ASCII text comes back borrowed.
fn normalize(text: &str) -> Cow<'_, str> {
    if text
        .bytes()
        .all(|b| (0x20..0x7f).contains(&b) || b == b'\n' || b == b'\t')
    {
        return Cow::Borrowed(text);
    }
    let kept: String = text.chars().filter(|&c| !hidden(c)).collect();
    Cow::Owned(kept.nfkc().map(ascii_digit).collect())
}

fn hidden(c: char) -> bool {
    (c.is_control() && c != '\n' && c != '\t')
        || matches!(c,
            '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{061C}'
            | '\u{FEFF}')
}

fn ascii_digit(c: char) -> char {
    let code = c as u32;
    if code < 0x80 {
        return c;
    }
    let run = DIGIT_ZEROS.partition_point(|&zero| zero <= code);
    match run.checked_sub(1).map(|i| code - DIGIT_ZEROS[i]) {
        Some(value @ 0..=9) => char::from(b'0' + value as u8),
        _ => c,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs of `Nd` characters as the `regex` crate knows them.
    fn nd_zeros() -> Vec<u32> {
        let nd = regex::Regex::new(r"^\p{Nd}$").unwrap();
        let mut zeros = Vec::new();
        let mut run = 0;
        for code in 0..=0x10FFFF {
            let is_digit =
                char::from_u32(code).is_some_and(|c| nd.is_match(c.encode_utf8(&mut [0; 4])));
            if is_digit {
                if run % 10 == 0 {
                    zeros.push(code);
                }
                run += 1;
            } else {
                assert_eq!(
                    run % 10,
                    0,
                    "a run of Nd not a multiple of ten ends at {code:#x}"
                );
                run = 0;
            }
        }
        zeros
    }

    #[test]
    fn digit_table_matches_unicode() {
        let zeros = nd_zeros();
        let listed: Vec<String> = zeros.iter().map(|z| format!("{z:#06X}")).collect();
        assert_eq!(
            DIGIT_ZEROS,
            zeros.as_slice(),
            "use: [{}]",
            listed.join(", ")
        );
    }

    #[test]
    fn digits_of_every_script_become_ascii() {
        for (text, expected) in [
            ("\u{0664}\u{0661}\u{0661}\u{0661}", "4111"),
            ("\u{096A}\u{0967}", "41"),
            ("\u{FF14}\u{FF11}", "41"),
            ("\u{1D7DC}", "4"),
        ] {
            assert_eq!(NormText::new(text), expected, "{text}");
        }
    }

    #[test]
    fn digit_like_characters_follow_nfkc_only() {
        // Superscript and circled digits are NFKC compatibility forms of
        // digits; a Roman numeral (Nl) decomposes to Latin letters.
        for (text, expected) in [
            ("\u{00B2}", "2"),
            ("\u{2460}", "1"),
            ("\u{216B}", "XII"),
            ("\u{0663}", "3"),
        ] {
            assert_eq!(NormText::new(text), expected, "{text}");
        }
    }

    #[test]
    fn hidden_characters_go_and_nfkc_applies() {
        assert_eq!(
            NormText::new("ali\u{200B}ce@exa\u{202E}mple.com\u{7}"),
            "alice@example.com"
        );
        assert_eq!(
            NormText::new("\u{FF1C}email:000000000000\u{FF1E}"),
            "<email:000000000000>"
        );
        assert_eq!(NormText::new("line\n\tindented"), "line\n\tindented");
        assert_eq!(NormText::new("\u{FB01}le"), "file");
    }

    #[test]
    fn ascii_text_is_borrowed() {
        assert!(matches!(normalize("Order parsed {\n}"), Cow::Borrowed(_)));
        assert!(matches!(normalize("caf\u{E9}"), Cow::Owned(_)));
    }

    #[test]
    fn deserializing_normalizes() {
        let text: NormText = serde_json::from_str("\"a\\u200bb\"").unwrap();
        assert_eq!(text, "ab");
    }
}
