//! Patterns run over untrusted log text, so every one is built with size
//! limits (profiles.md, "Regexes").

use regex::{Regex, RegexBuilder};

pub const SIZE_LIMIT: usize = 1 << 20;
pub const DFA_SIZE_LIMIT: usize = 2 << 20;

pub fn compile(pattern: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(pattern)
        .size_limit(SIZE_LIMIT)
        .dfa_size_limit(DFA_SIZE_LIMIT)
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_pattern_is_refused() {
        assert!(compile(r"[a-z]{1000}").is_ok());
        assert!(compile(r"\w{1000}").is_err());
    }
}
