//! One record as a message by a source's `[mapping]` (docs/sources.md,
//! "Mapping"): the HTTP source reads each output of its `records` with it,
//! and the parity runner each saved record. Problems name the part, never
//! a value or a key the data brought.

use std::collections::BTreeMap;

use jiff::tz::TimeZone;
use serde_json::{Map, Value};
use urdr_config::http::{Mapping, TimeUnit};
use urdr_model::message::{Level, Message};
use urdr_model::norm::NormText;

use crate::time::record_time;

/// The message of one record. Each part takes the first of its fields that
/// holds a value, a string not blank or a number; the level is read from
/// that one field, so an unknown value is `unknown` and the next field is
/// not tried. Every field but `drop` and `drop_prefixes` stays in `fields`.
pub fn read(
    record: &Value,
    mapping: &Mapping,
    unit: Option<TimeUnit>,
    tz: &TimeZone,
) -> Result<Message, &'static str> {
    let Value::Object(object) = record else {
        return Err("not an object");
    };
    let time = object
        .get(&mapping.time)
        .filter(|v| !v.is_null())
        .ok_or("no time")?;
    let mut service = first(object, &mapping.service).unwrap_or_else(|| "unknown".into());
    if let Some(rest) = mapping
        .strip_service_prefix
        .as_deref()
        .and_then(|prefix| service.strip_prefix(prefix))
    {
        service = rest.to_string();
    }
    let level = first(object, &mapping.level).map_or(Level::Unknown, |l| Level::from_source(&l));
    let text = first(object, &mapping.text).unwrap_or_default();
    let fields: BTreeMap<String, Value> = object
        .iter()
        .filter(|(key, _)| {
            !mapping.drop.contains(key)
                && !mapping
                    .drop_prefixes
                    .iter()
                    .any(|prefix| key.starts_with(prefix.as_str()))
        })
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    Ok(Message {
        time: record_time(time, unit, tz)?,
        service: NormText::new(&service),
        level,
        text: NormText::new(&text),
        fields,
    })
}

/// The value of the first of `names` that holds one: a string, kept as it
/// is, when it is not blank; a number as written.
fn first(object: &Map<String, Value>, names: &[String]) -> Option<String> {
    names.iter().find_map(|name| match object.get(name) {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    })
}

#[cfg(test)]
mod tests;
