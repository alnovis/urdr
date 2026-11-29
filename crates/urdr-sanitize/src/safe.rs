//! `SafeText`, the only text the renderer accepts (architecture.md,
//! "Enforced invariants"). Only this crate can make one from a string;
//! elsewhere there are string literals, which cannot come from logs, and
//! concatenation of what is already safe.

use std::fmt;

use jiff::Timestamp;
use urdr_config::text::ConfigText;
use urdr_model::id::ExternalId;

/// Text that went through the sanitizer, or a literal of the program.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SafeText(String);

impl SafeText {
    pub(crate) fn new(text: String) -> Self {
        Self(text)
    }

    /// Template text written in the program.
    pub fn literal(text: &'static str) -> Self {
        Self(text.to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn push(&mut self, other: &SafeText) {
        self.0.push_str(&other.0);
    }

    /// For `safe_format!`; not meant to be called directly.
    #[doc(hidden)]
    pub fn push_literal(&mut self, text: &'static str) {
        self.0.push_str(text);
    }
}

/// Text written in the config or a profile: only loading builds a
/// `ConfigText`, and loading checked it (`urdr_config::text::problem`).
impl From<ConfigText> for SafeText {
    fn from(text: ConfigText) -> Self {
        Self(text.as_str().to_string())
    }
}

/// Numbers and ids carry no text of a log.
impl From<u64> for SafeText {
    fn from(n: u64) -> Self {
        Self(n.to_string())
    }
}

impl From<i64> for SafeText {
    fn from(n: i64) -> Self {
        Self(n.to_string())
    }
}

impl From<usize> for SafeText {
    fn from(n: usize) -> Self {
        Self(n.to_string())
    }
}

impl From<&serde_json::Number> for SafeText {
    fn from(n: &serde_json::Number) -> Self {
        Self(n.to_string())
    }
}

impl From<ExternalId> for SafeText {
    fn from(id: ExternalId) -> Self {
        Self(id.to_string())
    }
}

impl SafeText {
    /// A time in UTC by a format written in the program.
    pub fn time(time: Timestamp, format: &'static str) -> Self {
        Self(time.strftime(format).to_string())
    }

    /// At most `chars` characters of this text.
    pub fn truncated(&self, chars: usize) -> Self {
        Self(self.0.chars().take(chars).collect())
    }

    /// Newlines written as the two characters `\n`, so text on one line
    /// cannot start a line of its own.
    pub fn escaped_newlines(&self) -> Self {
        Self(self.0.replace('\r', "\\r").replace('\n', "\\n"))
    }
}

impl fmt::Display for SafeText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Concatenates string literals and `SafeText` values into a `SafeText`;
/// anything else does not compile.
///
/// ```
/// use urdr_sanitize::{safe::SafeText, safe_format};
/// let name = SafeText::literal("order-api");
/// assert_eq!(safe_format!("service ", name, ": ok").as_str(), "service order-api: ok");
/// ```
///
/// A `String`, even one in a variable, is refused:
///
/// ```compile_fail
/// use urdr_sanitize::safe_format;
/// let from_logs = String::from("alice@example.com");
/// let _ = safe_format!("buyer ", from_logs);
/// ```
///
/// So is a `&'static str` that is not a literal:
///
/// ```compile_fail
/// use urdr_sanitize::safe_format;
/// let leaked: &'static str = String::from("alice@example.com").leak();
/// let _ = safe_format!("buyer ", leaked);
/// ```
#[macro_export]
macro_rules! safe_format {
    (@push $out:ident;) => {};
    (@push $out:ident; $text:literal $(, $($rest:tt)*)?) => {
        $out.push_literal($text);
        $crate::safe_format!(@push $out; $($($rest)*)?);
    };
    (@push $out:ident; $safe:expr $(, $($rest:tt)*)?) => {
        $crate::safe::SafeText::push(&mut $out, &$safe);
        $crate::safe_format!(@push $out; $($($rest)*)?);
    };
    ($($parts:tt)*) => {{
        #[allow(unused_mut)]
        let mut out = $crate::safe::SafeText::default();
        $crate::safe_format!(@push out; $($parts)*);
        out
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_and_safe_text_concatenate() {
        let a = SafeText::literal("a");
        let b = SafeText::new("<email:3fa91c0e7b2d>".into());
        assert_eq!(
            safe_format!(a, " to ", b, ".").as_str(),
            "a to <email:3fa91c0e7b2d>."
        );
        assert_eq!(safe_format!().as_str(), "");
        assert_eq!(safe_format!("only").to_string(), "only");
    }

    #[test]
    fn numbers_times_and_transforms() {
        assert_eq!(SafeText::from(42usize).as_str(), "42");
        assert_eq!(SafeText::from(-3i64).as_str(), "-3");
        assert_eq!(
            SafeText::from(ExternalId::from_position(11)).as_str(),
            "m12"
        );
        let at: Timestamp = "2026-11-25T10:04:12.345Z".parse().unwrap();
        assert_eq!(SafeText::time(at, "%H:%M:%S%.3f").as_str(), "10:04:12.345");
        let text = SafeText::new("a\nm13 b\r".into());
        assert_eq!(text.escaped_newlines().as_str(), "a\\nm13 b\\r");
        assert_eq!(text.truncated(3).as_str(), "a\nm");
    }
}
