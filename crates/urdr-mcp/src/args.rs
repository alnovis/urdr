//! Tool arguments checked for their JSON type before serde sees them: a
//! wrong type gives a fixed text naming the argument, never the value.
//! serde's own text would echo it (`invalid type: string "...", expected
//! u64`), and a model may have put anything there.

use serde::Deserializer;
use serde::de::{Deserialize, Error};
use serde_json::Value;

/// An optional string argument, null as missing.
pub fn text<'de, D: Deserializer<'de>>(field: &str, d: D) -> Result<Option<String>, D::Error> {
    match Value::deserialize(d)? {
        Value::String(text) => Ok(Some(text)),
        Value::Null => Ok(None),
        _ => Err(D::Error::custom(format!(
            "argument {field}: expected a string"
        ))),
    }
}

/// A required string argument.
pub fn required<'de, D: Deserializer<'de>>(field: &str, d: D) -> Result<String, D::Error> {
    text(field, d)?.ok_or_else(|| D::Error::custom(format!("argument {field}: expected a string")))
}

/// An optional count, null as missing.
pub fn count<'de, D: Deserializer<'de>>(field: &str, d: D) -> Result<Option<usize>, D::Error> {
    let wrong = || D::Error::custom(format!("argument {field}: expected a non-negative integer"));
    match Value::deserialize(d)? {
        Value::Number(number) => number
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .map(Some)
            .ok_or_else(wrong),
        Value::Null => Ok(None),
        _ => Err(wrong()),
    }
}

/// `deserialize_with` functions, one per argument, each naming its field.
macro_rules! checked {
    ($($name:ident: $kind:ident -> $out:ty),* $(,)?) => {
        $(
            pub fn $name<'de, D: Deserializer<'de>>(d: D) -> Result<$out, D::Error> {
                $kind(stringify!($name), d)
            }
        )*
    };
}

checked! {
    profile: text -> Option<String>,
    key: text -> Option<String>,
    source: text -> Option<String>,
    from: text -> Option<String>,
    to: text -> Option<String>,
    filter: text -> Option<String>,
    handle: text -> Option<String>,
    row: text -> Option<String>,
    service: text -> Option<String>,
    level: text -> Option<String>,
    contains: text -> Option<String>,
    offset: count -> Option<usize>,
    limit: count -> Option<usize>,
}

/// The required `handle` of messages and message.
pub fn handle_required<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    required("handle", d)
}

/// The required `id` of message.
pub fn id<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    required("id", d)
}
