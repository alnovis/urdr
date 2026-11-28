use hmac::{Hmac, Mac};
use sha2::Sha256;

/// Turns canonical values into tokens of one epoch (docs/obfuscation.md, "Tokens").
/// No `Debug`: it holds the epoch key.
pub struct Tokenizer {
    epoch_id: [u8; 8],
    epoch_key: [u8; 32],
}

impl Tokenizer {
    pub fn new(master: &[u8], epoch_id: [u8; 8]) -> Self {
        let epoch_key = hmac(master, &epoch_id);
        Self {
            epoch_id,
            epoch_key,
        }
    }

    /// A random epoch, drawn once per process.
    pub fn random_epoch(master: &[u8]) -> Result<Self, getrandom::Error> {
        let mut epoch_id = [0; 8];
        getrandom::fill(&mut epoch_id)?;
        Ok(Self::new(master, epoch_id))
    }

    pub fn epoch(&self) -> String {
        hex(&self.epoch_id)
    }

    /// The category is only the label; the HMAC covers the canonical value alone.
    pub fn token(&self, category: &str, canonical: &str) -> String {
        let digest = hmac(&self.epoch_key, canonical.as_bytes());
        format!("<{category}:{}>", hex(&digest[..6]))
    }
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

    #[test]
    fn token_is_stable_within_an_epoch() {
        let tokens = Tokenizer::new(b"master", [1; 8]);
        let token = tokens.token("email", "a@example.com");
        assert_eq!(token, tokens.token("email", "a@example.com"));
        assert_eq!(token.len(), "<email:>".len() + 12);
        assert_ne!(token, tokens.token("email", "b@example.com"));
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
    fn category_is_not_hashed() {
        let tokens = Tokenizer::new(b"master", [1; 8]);
        let email = tokens.token("email", "x");
        let phone = tokens.token("phone", "x");
        assert_eq!(email["<email:".len()..], phone["<phone:".len()..]);
    }

    #[test]
    fn epoch_is_printed_as_hex() {
        assert_eq!(
            Tokenizer::new(b"master", [0xab; 8]).epoch(),
            "abababababababab"
        );
    }
}
