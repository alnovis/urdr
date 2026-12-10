//! The name of a key in message text, as `quoted_values` reads it and
//! `text_keys` names it (obfuscation.md, "Quoted values"); where a key
//! starts and how its value is quoted is the sanitizer's.

use std::sync::LazyLock;

use regex::Regex;

/// A key name: a letter or `_`, then letters, digits, `_`, `.` and `-`.
pub const NAME: &str = r"[A-Za-z_][A-Za-z0-9_.-]*";

static WHOLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!("^{NAME}$")).unwrap());

/// Whether `name` is a key name whole.
pub fn is_name(name: &str) -> bool {
    WHOLE.is_match(name)
}
