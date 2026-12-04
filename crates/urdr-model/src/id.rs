//! Message ids (docs/architecture.md, "Data model").

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::message::Message;

/// A hash of the canonical content of a message and a suffix that tells
/// identical messages apart. It orders messages of equal time and never
/// leaves the process: `Debug` does not print it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InternalId {
    hash: [u8; 16],
    occurrence: u32,
}

impl fmt::Debug for InternalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InternalId(..)")
    }
}

/// `m<N>`: the position of a message in its handle, counted from 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExternalId(u32);

impl ExternalId {
    pub fn from_position(index: usize) -> Self {
        Self(u32::try_from(index + 1).expect("a handle holds fewer than 2^32 messages"))
    }

    pub fn position(self) -> usize {
        self.0 as usize - 1
    }
}

impl fmt::Display for ExternalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "m{}", self.0)
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("not a message id: expected m followed by a number from 1")]
pub struct ParseExternalIdError;

impl FromStr for ExternalId {
    type Err = ParseExternalIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let digits = s.strip_prefix('m').ok_or(ParseExternalIdError)?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ParseExternalIdError);
        }
        match digits.parse() {
            Ok(n) if n > 0 => Ok(Self(n)),
            _ => Err(ParseExternalIdError),
        }
    }
}

/// The content of a message as its id hashes it, taken before the message
/// changes: a record keeps the id of what the source returned. `Debug` is
/// left out, as for `InternalId`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Content([u8; 16]);

impl Content {
    pub fn of(message: &Message) -> Self {
        Self(content_hash(message))
    }
}

/// The ids of one set of messages: identical contents are told apart by
/// the order they come in.
#[derive(Default)]
pub struct Scope {
    seen: HashMap<[u8; 16], u32>,
}

impl Scope {
    pub fn id(&mut self, content: Content) -> InternalId {
        let count = self.seen.entry(content.0).or_default();
        let id = InternalId {
            hash: content.0,
            occurrence: *count,
        };
        *count += 1;
        id
    }
}

/// Gives every message its internal id and sorts by time, then by id. The
/// same messages in any order give the same result, so a message's position
/// in it can serve as its external id.
pub fn identify(messages: Vec<Message>) -> Vec<(InternalId, Message)> {
    let mut scope = Scope::default();
    let mut identified: Vec<(InternalId, Message)> = messages
        .into_iter()
        .map(|message| (scope.id(Content::of(&message)), message))
        .collect();
    sort(&mut identified);
    identified
}

/// The order of `identify`: by time, then by id.
pub fn sort(identified: &mut [(InternalId, Message)]) {
    identified.sort_by_key(|(id, message)| order(*id, message));
}

/// The key of that order, for anything that carries a message with its id.
pub fn order(id: InternalId, message: &Message) -> (jiff::Timestamp, InternalId) {
    (message.time, id)
}

/// Time in UTC nanoseconds, service, level, text and fields, each length-
/// prefixed; object keys are sorted here rather than trusting the map type,
/// whose order a `preserve_order` feature elsewhere in the build would change.
fn content_hash(message: &Message) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(message.time.as_nanosecond().to_be_bytes());
    put_str(&mut hasher, &message.service);
    hasher.update([message.level as u8]);
    put_str(&mut hasher, &message.text);
    put_len(&mut hasher, message.fields.len());
    let mut fields: Vec<_> = message.fields.iter().collect();
    fields.sort_by_key(|(key, _)| *key);
    for (key, value) in fields {
        put_str(&mut hasher, key);
        put_value(&mut hasher, value);
    }
    let digest = hasher.finalize();
    let mut hash = [0; 16];
    hash.copy_from_slice(&digest[..16]);
    hash
}

fn put_len(hasher: &mut Sha256, len: usize) {
    hasher.update((len as u64).to_be_bytes());
}

fn put_str(hasher: &mut Sha256, s: &str) {
    put_len(hasher, s.len());
    hasher.update(s.as_bytes());
}

fn put_value(hasher: &mut Sha256, value: &Value) {
    match value {
        Value::Null => hasher.update(b"n"),
        Value::Bool(b) => hasher.update(if *b { b"t" } else { b"f" }),
        Value::Number(n) => {
            hasher.update(b"#");
            put_str(hasher, &n.to_string());
        }
        Value::String(s) => {
            hasher.update(b"s");
            put_str(hasher, s);
        }
        Value::Array(items) => {
            hasher.update(b"[");
            put_len(hasher, items.len());
            for item in items {
                put_value(hasher, item);
            }
        }
        Value::Object(object) => {
            hasher.update(b"{");
            put_len(hasher, object.len());
            let mut entries: Vec<_> = object.iter().collect();
            entries.sort_by_key(|(key, _)| *key);
            for (key, item) in entries {
                put_str(hasher, key);
                put_value(hasher, item);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::Level;

    fn message(time: &str, service: &str, text: &str, fields: &str) -> Message {
        Message {
            time: time.parse().unwrap(),
            service: service.into(),
            level: Level::Info,
            text: text.into(),
            fields: serde_json::from_str(fields).unwrap(),
        }
    }

    fn batch() -> Vec<Message> {
        vec![
            message("2026-11-28T10:00:01Z", "b", "second", "{}"),
            message("2026-11-28T10:00:00Z", "a", "tie one", "{}"),
            message("2026-11-28T10:00:00Z", "a", "tie two", r#"{"k": 1}"#),
            message("2026-11-28T10:00:00Z", "a", "tie one", "{}"),
        ]
    }

    #[test]
    fn fetch_order_does_not_change_ids_or_order() {
        let forward = identify(batch());
        let mut reversed_input = batch();
        reversed_input.reverse();
        assert_eq!(identify(reversed_input), forward);
        let times: Vec<_> = forward.iter().map(|(_, m)| m.time.to_string()).collect();
        assert_eq!(times[3], "2026-11-28T10:00:01Z");
    }

    #[test]
    fn identical_messages_stay_apart() {
        let identified = identify(batch());
        let ties: Vec<_> = identified
            .iter()
            .filter(|(_, m)| m.text == "tie one")
            .map(|(id, _)| *id)
            .collect();
        assert_eq!(ties.len(), 2);
        assert_ne!(ties[0], ties[1]);
    }

    #[test]
    fn key_order_of_fields_does_not_matter() {
        let a = message(
            "2026-11-28T10:00:00Z",
            "a",
            "x",
            r#"{"p": {"x": 1, "y": [true, null]}, "q": "s"}"#,
        );
        let b = message(
            "2026-11-28T10:00:00Z",
            "a",
            "x",
            r#"{"q": "s", "p": {"y": [true, null], "x": 1}}"#,
        );
        assert_eq!(content_hash(&a), content_hash(&b));
    }

    #[test]
    fn any_part_of_the_content_changes_the_hash() {
        let base = message("2026-11-28T10:00:00Z", "a", "x", r#"{"k": "v"}"#);
        let variants = [
            message("2026-11-28T10:00:00.000000001Z", "a", "x", r#"{"k": "v"}"#),
            message("2026-11-28T10:00:00Z", "b", "x", r#"{"k": "v"}"#),
            message("2026-11-28T10:00:00Z", "a", "y", r#"{"k": "v"}"#),
            message("2026-11-28T10:00:00Z", "a", "x", r#"{"k": "w"}"#),
            message("2026-11-28T10:00:00Z", "a", "x", r#"{"kv": ""}"#),
        ];
        for variant in &variants {
            assert_ne!(content_hash(variant), content_hash(&base));
        }
        let mut level = base.clone();
        level.level = Level::Error;
        assert_ne!(content_hash(&level), content_hash(&base));
    }

    #[test]
    fn internal_id_is_not_printed() {
        let (id, _) = identify(batch())[0].clone();
        assert_eq!(format!("{id:?}"), "InternalId(..)");
    }

    #[test]
    fn external_id_round_trips() {
        let id = ExternalId::from_position(16);
        assert_eq!(id.to_string(), "m17");
        assert_eq!("m17".parse(), Ok(id));
        assert_eq!(id.position(), 16);
        for bad in ["17", "m", "m0", "m-1", "m+1", "m1x", "M1"] {
            assert_eq!(
                bad.parse::<ExternalId>(),
                Err(ParseExternalIdError),
                "{bad}"
            );
        }
    }
}
