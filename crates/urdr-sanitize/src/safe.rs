//! `SafeText`, the only text the renderer accepts (architecture.md,
//! "Enforced invariants"). Only this crate can make one from a string;
//! elsewhere there are string literals, which cannot come from logs, and
//! concatenation of what is already safe.

use std::fmt;

use urdr_config::text::ConfigText;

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
}
