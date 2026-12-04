//! `ConfigText`: a string written in the config or a profile, printed as is.
//! Only loading builds one (its `Deserialize` and code in this crate), so a
//! string taken from a log cannot pass for it; the sanitizer turns it into
//! output text unchanged. What it may hold is checked at load (`problem`).

use std::fmt;
use std::ops::Deref;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Deserializer};

#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConfigText(String);

impl ConfigText {
    pub(crate) fn new(text: &str) -> Self {
        Self(text.to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Deref for ConfigText {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl std::borrow::Borrow<str> for ConfigText {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for ConfigText {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ConfigText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for ConfigText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl PartialEq<str> for ConfigText {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for ConfigText {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl<'de> Deserialize<'de> for ConfigText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self(String::deserialize(deserializer)?))
    }
}

static TOKEN_LIKE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)<(?:[a-z][a-z0-9_]{0,31}:[0-9a-f]{12}(?:[0-9a-f]{4})?|key|invalid|omitted|hidden)>",
    )
    .unwrap()
});

/// Why `text` cannot be printed as is, if it cannot: a hidden character, or
/// something that reads as a token. A template copied from a log must not
/// carry either into output.
pub fn problem(text: &str) -> Option<&'static str> {
    let hidden = text.chars().any(|c| {
        (c.is_control() && c != '\n' && c != '\t')
            || matches!(c,
                '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{061C}'
                | '\u{FEFF}')
    });
    if hidden {
        Some("holds a control, bidi or zero-width character")
    } else if TOKEN_LIKE.is_match(text) {
        Some("holds text that reads as a token or <key>")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_characters_and_token_shapes_are_problems() {
        assert_eq!(problem("stored for {key}"), None);
        assert_eq!(problem("a < b > c"), None);
        assert!(problem("stored\u{200B}").is_some());
        assert!(problem("rtl \u{202E}x").is_some());
        assert!(problem("bell\u{7}").is_some());
        assert!(problem("by <email:3fa91c0e7b2d>").is_some());
        assert!(problem("<KEY> done").is_some());
        assert!(problem("<invalid>").is_some());
        assert!(problem("<omitted>").is_some());
        assert!(problem("<hidden>").is_some());
    }
}
