//! Tokens (obfuscation.md, "Tokens"): `<category:hex>`, where hex is the
//! start of HMAC-SHA256(epoch_key, canonical value), and
//! `epoch_key = HMAC-SHA256(master, epoch_id)`. Twelve hex digits, sixteen
//! for values whose twelve collide within one response, or, for remembered
//! categories, with a token the session issued before.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Mutex;

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::safe::SafeText;

/// The token scheme version printed as `tokens N` in the header: it goes up
/// when Unicode normalization, canonical forms or category priorities change.
pub const TOKEN_SCHEME: u32 = 2;

/// Values a session remembers for its tokens, and evicted tokens it still
/// tells apart from unknown ones.
pub const HELD: usize = 4096;
pub const EVICTED: usize = 1024;

/// Turns canonical values into tokens of one epoch. No `Debug`: it holds
/// the epoch key and, for remembered categories, the values.
pub struct Tokenizer {
    epoch_id: [u8; 8],
    epoch_key: [u8; 32],
    memory: Option<Mutex<Memory>>,
    watch: Option<Watch>,
}

/// One token `urd reveal` looks for: the canonical values that give it,
/// and nothing else of what passes.
struct Watch {
    category: String,
    digits: Vec<u8>,
    found: Mutex<BTreeSet<String>>,
}

/// The values behind the tokens of remembered categories (mcp.md, "Tokens
/// as input"): in memory only, used to resolve input, never output.
struct Memory {
    categories: BTreeSet<String>,
    held: HashMap<[u8; 8], Held>,
    /// Use order: the smallest stamp goes first.
    order: BTreeMap<u64, [u8; 8]>,
    stamp: u64,
    evicted: VecDeque<[u8; 8]>,
    /// Digests held or evicted, by their first six bytes.
    by_prefix: HashMap<[u8; 6], BTreeSet<[u8; 8]>>,
}

struct Held {
    category: String,
    canonical: String,
    stamp: u64,
    /// Printed with sixteen digits: its twelve were taken when it came.
    long: bool,
}

/// What a token given as input stands for.
#[derive(Debug, PartialEq, Eq)]
pub struct Resolved {
    pub category: String,
    pub canonical: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Unresolved {
    /// The text does not read as a token.
    NotAToken,
    /// Issued here, and no longer held.
    Evicted,
    /// Not issued in this session: another epoch, another session, a typo.
    Unknown,
}

/// The tokens a session prints with sixteen digits in every response.
#[derive(Debug, Default, Clone)]
pub struct LongTokens(BTreeSet<[u8; 8]>);

impl Memory {
    fn new(categories: BTreeSet<String>) -> Self {
        Self {
            categories,
            held: HashMap::new(),
            order: BTreeMap::new(),
            stamp: 0,
            evicted: VecDeque::new(),
            by_prefix: HashMap::new(),
        }
    }

    fn record(&mut self, digest: [u8; 8], category: &str, canonical: &str) {
        self.stamp += 1;
        let stamp = self.stamp;
        if let Some(held) = self.held.get_mut(&digest) {
            self.order.remove(&held.stamp);
            held.stamp = stamp;
            self.order.insert(stamp, digest);
            return;
        }
        if let Some(i) = self.evicted.iter().position(|d| *d == digest) {
            self.evicted.remove(i);
            self.forget_prefix(digest);
        }
        let others = self.by_prefix.entry(prefix(&digest)).or_default();
        let long = !others.is_empty();
        others.insert(digest);
        self.held.insert(
            digest,
            Held {
                category: category.to_string(),
                canonical: canonical.to_string(),
                stamp,
                long,
            },
        );
        self.order.insert(stamp, digest);
        while self.held.len() > HELD {
            let (_, oldest) = self.order.pop_first().expect("more held than zero");
            self.held.remove(&oldest);
            self.evicted.push_back(oldest);
            if self.evicted.len() > EVICTED {
                let gone = self.evicted.pop_front().expect("more evicted than zero");
                self.forget_prefix(gone);
            }
        }
    }

    fn forget_prefix(&mut self, digest: [u8; 8]) {
        if let Some(digests) = self.by_prefix.get_mut(&prefix(&digest)) {
            digests.remove(&digest);
            if digests.is_empty() {
                self.by_prefix.remove(&prefix(&digest));
            }
        }
    }

    fn resolve(&self, category: &str, digits: &[u8]) -> Result<Resolved, Unresolved> {
        let found = match digits.len() {
            8 => {
                let digest: [u8; 8] = digits.try_into().expect("8 bytes");
                if self.evicted.contains(&digest) {
                    return Err(Unresolved::Evicted);
                }
                self.held.get(&digest)
            }
            _ => {
                let start: [u8; 6] = digits.try_into().expect("6 bytes");
                let digests = self.by_prefix.get(&start);
                // Twelve digits name the one value printed with twelve.
                let short = digests
                    .into_iter()
                    .flatten()
                    .find_map(|d| self.held.get(d).filter(|held| !held.long));
                if short.is_none()
                    && digests.is_some_and(|ds| ds.iter().any(|d| self.evicted.contains(d)))
                {
                    return Err(Unresolved::Evicted);
                }
                short
            }
        };
        match found {
            Some(held) if held.category == category => Ok(Resolved {
                category: held.category.clone(),
                canonical: held.canonical.clone(),
            }),
            _ => Err(Unresolved::Unknown),
        }
    }
}

impl Tokenizer {
    pub fn new(master: &[u8], epoch_id: [u8; 8]) -> Self {
        Self {
            epoch_id,
            epoch_key: hmac(master, &epoch_id),
            memory: None,
            watch: None,
        }
    }

    /// A stored master and a random epoch of this process: tokens hold for
    /// this process and can be revealed with the master and the epoch.
    pub fn with_master(master: &[u8; 32]) -> Result<Self, getrandom::Error> {
        let mut epoch_id = [0; 8];
        getrandom::fill(&mut epoch_id)?;
        Ok(Self::new(master, epoch_id))
    }

    /// Looks for the values behind `token` (`<category:hex>`, twelve or
    /// sixteen digits) among everything tokenized; None when it is not a
    /// token.
    pub fn watching(mut self, token: &str) -> Option<Self> {
        let (category, digits) = parse(token)?;
        self.watch = Some(Watch {
            category: category.to_string(),
            digits,
            found: Mutex::new(BTreeSet::new()),
        });
        Some(self)
    }

    /// The canonical values that gave the watched token so far.
    pub fn watched(&self) -> Vec<String> {
        self.watch.as_ref().map_or_else(Vec::new, |watch| {
            watch
                .found
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .iter()
                .cloned()
                .collect()
        })
    }

    /// Remembers the values behind tokens of `categories`, so that a token
    /// of one can come back as input.
    pub fn remembering(mut self, categories: impl IntoIterator<Item = String>) -> Self {
        let categories: BTreeSet<String> = categories.into_iter().collect();
        self.memory = (!categories.is_empty()).then(|| Mutex::new(Memory::new(categories)));
        self
    }

    /// The value behind a token this session issued, from its text with
    /// twelve or sixteen digits.
    pub fn resolve(&self, text: &str) -> Result<Resolved, Unresolved> {
        let (category, digits) = parse(text).ok_or(Unresolved::NotAToken)?;
        match &self.memory {
            Some(memory) => lock(memory).resolve(category, &digits),
            None => Err(Unresolved::Unknown),
        }
    }

    /// The tokens to print with sixteen digits in every response.
    pub fn long_tokens(&self) -> LongTokens {
        let Some(memory) = &self.memory else {
            return LongTokens::default();
        };
        let memory = lock(memory);
        LongTokens(
            memory
                .held
                .iter()
                .filter(|(_, held)| held.long)
                .map(|(digest, _)| *digest)
                .collect(),
        )
    }

    /// A random master and a random epoch: tokens hold for this process
    /// only, and no token can be revealed. The fallback when the stored
    /// master cannot be had.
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
        let digest: [u8; 8] = hmac(&self.epoch_key, canonical.as_bytes())[..8]
            .try_into()
            .expect("8 of 32 bytes");
        if let Some(memory) = &self.memory {
            let mut memory = lock(memory);
            if memory.categories.contains(category) {
                memory.record(digest, category, canonical);
            }
        }
        if let Some(watch) = &self.watch
            && watch.category == category
            && digest.starts_with(&watch.digits)
        {
            watch
                .found
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(canonical.to_string());
        }
        Token {
            category: category.to_string(),
            digest,
        }
    }
}

/// A short lock; each critical section is one record or one lookup.
fn lock(memory: &Mutex<Memory>) -> std::sync::MutexGuard<'_, Memory> {
    memory
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Whether the whole text is token-shaped, `<category:hex>` with twelve or
/// sixteen digits: it carries no value, whoever wrote it.
pub fn is_token(text: &str) -> bool {
    parse(text).is_some()
}

/// The category and the six or eight bytes of `<category:hex>`.
fn parse(text: &str) -> Option<(&str, Vec<u8>)> {
    let (category, hex) = text.strip_prefix('<')?.strip_suffix('>')?.split_once(':')?;
    let named = category
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_lowercase())
        && category
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !named || !matches!(hex.len(), 12 | 16) {
        return None;
    }
    let digits = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    hex.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        .then_some((category, digits))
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
    long: LongTokens,
}

impl Widths {
    /// With the session's long tokens, printed with sixteen digits whatever
    /// this response holds.
    pub fn with_long(long: LongTokens) -> Self {
        Self {
            by_prefix: HashMap::new(),
            long,
        }
    }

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
        let digest = if shared || self.long.0.contains(&token.digest) {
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
    fn a_remembered_token_resolves_by_twelve_or_sixteen_digits() {
        let tokens = Tokenizer::new(b"master", [1; 8]).remembering(["phone".to_string()]);
        let phone = tokens.token("phone", "+49301234567");
        let email = tokens.token("email", "a@example.com");
        let short = text(&phone);
        let full = format!("<phone:{}>", hex(&phone.digest));
        let found = Resolved {
            category: "phone".into(),
            canonical: "+49301234567".into(),
        };
        assert_eq!(tokens.resolve(&short), Ok(found));
        assert_eq!(tokens.resolve(&full).unwrap().canonical, "+49301234567");
        // Only remembered categories, and the category must be the token's.
        assert_eq!(tokens.resolve(&text(&email)), Err(Unresolved::Unknown));
        let relabelled = short.replace("phone", "email");
        assert_eq!(tokens.resolve(&relabelled), Err(Unresolved::Unknown));
        for not in [
            "phone",
            "<phone:xyz>",
            "<Phone:010203040506>",
            "<phone:0102030405>",
        ] {
            assert_eq!(tokens.resolve(not), Err(Unresolved::NotAToken), "{not}");
        }
        let other = Tokenizer::new(b"master", [2; 8]).remembering(["phone".to_string()]);
        assert_eq!(other.resolve(&short), Err(Unresolved::Unknown));
    }

    #[test]
    fn a_taken_prefix_makes_the_newcomer_long_and_twelve_digits_name_the_first() {
        let mut memory = Memory::new(["phone".to_string()].into());
        let first = [1, 2, 3, 4, 5, 6, 7, 8];
        let second = [1, 2, 3, 4, 5, 6, 9, 9];
        memory.record(first, "phone", "+111");
        memory.record(second, "phone", "+222");
        assert!(!memory.held[&first].long);
        assert!(memory.held[&second].long);
        let twelve = &first[..6];
        assert_eq!(memory.resolve("phone", twelve).unwrap().canonical, "+111");
        assert_eq!(memory.resolve("phone", &second).unwrap().canonical, "+222");

        let long = LongTokens([second].into());
        let mut widths = Widths::with_long(long);
        let token = Token {
            category: "phone".into(),
            digest: second,
        };
        widths.add(&token);
        assert_eq!(widths.text(&token).as_str(), "<phone:0102030405060909>");
    }

    #[test]
    fn an_evicted_token_is_told_apart_and_its_prefix_stays_taken() {
        let mut memory = Memory::new(["phone".to_string()].into());
        let first = [7, 7, 7, 7, 7, 7, 0, 0];
        memory.record(first, "phone", "+111");
        for n in 0..HELD {
            let bytes = (n as u64).to_be_bytes();
            memory.record(bytes, "phone", "+0");
        }
        assert!(!memory.held.contains_key(&first));
        assert_eq!(
            memory.resolve("phone", &first[..6]),
            Err(Unresolved::Evicted)
        );
        assert_eq!(memory.resolve("phone", &first), Err(Unresolved::Evicted));
        // A newcomer with the evicted token's twelve digits is printed long,
        // so those twelve keep meaning the evicted one.
        let newcomer = [7, 7, 7, 7, 7, 7, 1, 1];
        memory.record(newcomer, "phone", "+333");
        assert!(memory.held[&newcomer].long);
        assert_eq!(
            memory.resolve("phone", &first[..6]),
            Err(Unresolved::Evicted)
        );
    }

    #[test]
    fn a_watched_token_collects_only_the_values_that_give_it() {
        let made = Tokenizer::new(b"master", [3; 8]);
        let short = text(&made.token("email", "a@example.com"));
        let long = {
            let token = made.token("email", "a@example.com");
            let mut widths = Widths::with_long(LongTokens([token.digest].into()));
            widths.add(&token);
            widths.text(&token).to_string()
        };
        assert_eq!(long.len(), short.len() + 4);
        for watched in [&short, &long] {
            let again = Tokenizer::new(b"master", [3; 8]).watching(watched).unwrap();
            again.token("email", "b@example.com");
            again.token("opaque", "a@example.com");
            again.token("email", "a@example.com");
            assert_eq!(again.watched(), ["a@example.com"]);
        }
        // Another epoch gives other tokens: nothing is found.
        let other = Tokenizer::new(b"master", [4; 8]).watching(&short).unwrap();
        other.token("email", "a@example.com");
        assert!(other.watched().is_empty());
        assert!(
            Tokenizer::new(b"master", [3; 8])
                .watching("<email:xyz>")
                .is_none()
        );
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
