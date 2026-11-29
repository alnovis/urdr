//! Tokens (obfuscation.md, "Tokens"): `<category:hex>`, where hex is the
//! start of HMAC-SHA256(epoch_key, canonical value), and
//! `epoch_key = HMAC-SHA256(master, epoch_id)`. Twelve hex digits, sixteen
//! for values whose twelve collide within one response.

use std::collections::{BTreeSet, HashMap};

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::safe::SafeText;

/// The token scheme version printed as `tokens N` in the header: it goes up
/// when Unicode normalization, canonical forms or category priorities change.
pub const TOKEN_SCHEME: u32 = 1;

/// Turns canonical values into tokens of one epoch. No `Debug`: it holds
/// the epoch key.
pub struct Tokenizer {
    epoch_id: [u8; 8],
    epoch_key: [u8; 32],
}

impl Tokenizer {
    pub fn new(master: &[u8], epoch_id: [u8; 8]) -> Self {
        Self {
            epoch_id,
            epoch_key: hmac(master, &epoch_id),
        }
    }

    /// A random master and a random epoch: tokens hold for this process
    /// only, and no token can be revealed. A stored master comes with the
    /// key store (docs/plan.md, phase 5); only the source of `master`
    /// changes then.
    pub fn for_process() -> Result<Self, getrandom::Error> {
        let mut master = [0; 32];
        let mut epoch_id = [0; 8];
        getrandom::fill(&mut master)?;
        getrandom::fill(&mut epoch_id)?;
        Ok(Self::new(&master, epoch_id))
    }

    pub fn epoch(&self) -> SafeText {
        SafeText::new(hex(&self.epoch_id))
    }

    /// The category is only the label; the HMAC covers the canonical value
    /// alone. `category` is a built-in name or one checked by the config.
    pub fn token(&self, category: &str, canonical: &str) -> Token {
        let digest = hmac(&self.epoch_key, canonical.as_bytes());
        Token {
            category: category.to_string(),
            digest: digest[..8].try_into().expect("8 of 32 bytes"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Token {
    category: String,
    digest: [u8; 8],
}

impl Token {
    pub fn category(&self) -> &str {
        &self.category
    }
}

/// The widths of the tokens of one response: every token goes through
/// `add` before any is written.
#[derive(Debug, Default)]
pub struct Widths {
    by_prefix: HashMap<[u8; 6], BTreeSet<[u8; 8]>>,
}

impl Widths {
    pub fn add(&mut self, token: &Token) {
        self.by_prefix
            .entry(prefix(&token.digest))
            .or_default()
            .insert(token.digest);
    }

    pub fn text(&self, token: &Token) -> SafeText {
        let shared = self
            .by_prefix
            .get(&prefix(&token.digest))
            .is_some_and(|digests| digests.len() > 1);
        let digest = if shared {
            &token.digest[..]
        } else {
            &token.digest[..6]
        };
        SafeText::new(format!("<{}:{}>", token.category, hex(digest)))
    }
}

fn prefix(digest: &[u8; 8]) -> [u8; 6] {
    digest[..6].try_into().expect("6 of 8 bytes")
}

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(token: &Token) -> String {
        let mut widths = Widths::default();
        widths.add(token);
        widths.text(token).to_string()
    }

    #[test]
    fn a_token_is_stable_within_an_epoch() {
        let tokens = Tokenizer::new(b"master", [1; 8]);
        let token = tokens.token("email", "a@example.com");
        assert_eq!(token, tokens.token("email", "a@example.com"));
        assert_eq!(text(&token).len(), "<email:>".len() + 12);
        assert_ne!(token, tokens.token("email", "b@example.com"));
    }

    #[test]
    fn the_epoch_key_is_derived_from_master_and_epoch() {
        // HMAC-SHA256(HMAC-SHA256(master, epoch_id), value), computed apart.
        let token = Tokenizer::new(b"master", [0; 8]).token("email", "a@example.com");
        let epoch_key = hmac(b"master", &[0; 8]);
        let expected = hmac(&epoch_key, b"a@example.com");
        assert_eq!(text(&token), format!("<email:{}>", hex(&expected[..6])));
    }

    #[test]
    fn epochs_and_masters_give_different_tokens() {
        let a = Tokenizer::new(b"master", [1; 8]).token("email", "a@example.com");
        let b = Tokenizer::new(b"master", [2; 8]).token("email", "a@example.com");
        let c = Tokenizer::new(b"other", [1; 8]).token("email", "a@example.com");
        assert_ne!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn the_category_is_not_hashed() {
        let tokens = Tokenizer::new(b"master", [1; 8]);
        let email = text(&tokens.token("email", "x"));
        let phone = text(&tokens.token("phone", "x"));
        assert_eq!(email["<email:".len()..], phone["<phone:".len()..]);
    }

    #[test]
    fn colliding_prefixes_widen_both_tokens_in_that_response_only() {
        let a = Token {
            category: "email".into(),
            digest: [1, 2, 3, 4, 5, 6, 7, 8],
        };
        let b = Token {
            category: "phone".into(),
            digest: [1, 2, 3, 4, 5, 6, 9, 9],
        };
        let c = Token {
            category: "email".into(),
            digest: [9, 2, 3, 4, 5, 6, 7, 8],
        };
        let mut widths = Widths::default();
        for token in [&a, &b, &c, &a] {
            widths.add(token);
        }
        assert_eq!(widths.text(&a).as_str(), "<email:0102030405060708>");
        assert_eq!(widths.text(&b).as_str(), "<phone:0102030405060909>");
        assert_eq!(widths.text(&c).as_str(), "<email:090203040506>");
        assert_eq!(text(&a), "<email:010203040506>");
    }

    #[test]
    fn a_process_draws_its_own_epoch() {
        let a = Tokenizer::for_process().unwrap();
        let b = Tokenizer::for_process().unwrap();
        assert_eq!(a.epoch().as_str().len(), 16);
        assert_ne!(a.epoch(), b.epoch());
        assert_eq!(
            Tokenizer::new(b"master", [0xab; 8]).epoch().as_str(),
            "abababababababab"
        );
    }
}
