//! Canonical forms (obfuscation.md, "Tokens"): spellings of one value give
//! one token. Values come after the Unicode step, so digits are ASCII.
//! E.164 for phone numbers comes with the phone detector.

/// Email and config categories with `canonical = "lower"`.
pub fn lower(value: &str) -> String {
    value.to_lowercase()
}

/// A person's name or id: lower case, words apart by one space.
pub fn words(value: &str) -> String {
    value
        .split_whitespace()
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Card numbers and config categories with `canonical = "digits"`.
pub fn digits(value: &str) -> String {
    value.chars().filter(char::is_ascii_digit).collect()
}

/// IBAN: upper case, letters and digits only.
pub fn iban(value: &str) -> String {
    value
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::{Tokenizer, Widths};

    #[test]
    fn spelling_variants_give_one_token() {
        let tokens = Tokenizer::new(b"master", [1; 8]);
        let text = |category: &str, canonical: String| {
            let token = tokens.token(category, &canonical);
            let mut widths = Widths::default();
            widths.add(&token);
            widths.text(&token)
        };
        assert_eq!(
            text("email", lower("Alice@Example.COM")),
            text("email", lower("alice@example.com"))
        );
        assert_eq!(
            text("card", digits("4111 1111-1111 1111")),
            text("card", digits("4111111111111111"))
        );
        assert_eq!(
            text("iban", iban("gb82 west 1234 5698 7654 32")),
            text("iban", iban("GB82WEST12345698765432"))
        );
    }

    #[test]
    fn forms() {
        assert_eq!(lower("\u{10C}ED@X.Org"), "\u{10D}ed@x.org");
        assert_eq!(digits("+49 (30) 1234-56"), "4930123456");
        assert_eq!(iban("de89 3704-0044"), "DE8937040044");
    }
}
