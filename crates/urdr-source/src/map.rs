//! The `map` of an HTTP source: one jq expression (jaq) from a response to
//! normalized messages (docs/sources.md, "Mapping"). The expression is
//! config and may be quoted in errors; the response is log data and never
//! is: runtime errors of jq quote values, so they are replaced by the
//! number of the output that failed.

use std::collections::BTreeMap;

use jaq_core::data::JustLut;
use jaq_core::load::{Arena, File, Loader};
use jaq_core::{Compiler, Ctx, Vars};
use jaq_json::Val;
use jiff::tz::TimeZone;
use serde_json::Value;
use urdr_config::http::{Mapping, TimeUnit};
use urdr_model::message::{Level, Message};
use urdr_model::norm::NormText;

use crate::record;
use crate::time::record_time;

/// Filters left out of the expression's library: the environment holds the
/// sources' secrets, `halt` ends the program, and `debug` and `stderr`
/// print values, which are log data. Native ones, then the definitions
/// built on them.
const LEFT_OUT: &[&str] = &["env", "halt", "debug_empty", "stderr_empty"];
const LEFT_OUT_DEFS: &[&str] = &["halt", "halt_error", "debug", "stderr"];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MapError {
    #[error("the response is not JSON at byte {at}")]
    NotJson { at: usize },
    #[error("map failed at output {output}")]
    Failed { output: usize },
    #[error("map output {output}: {problem}")]
    Output {
        output: usize,
        problem: &'static str,
    },
    #[error("fetch refused: more than max_messages {max} messages; narrow the window")]
    TooMany { max: usize },
    #[error("paging cursor failed")]
    Cursor,
    #[error("{field} did not give a count")]
    Count { field: &'static str },
    #[error("the backend reported {count} errors in its answer")]
    Reported { count: usize },
}

/// A compiled jq expression: a source's `map`, its `records` with the
/// `[mapping]` that reads each output, or its paging `cursor`.
pub struct Map {
    filter: jaq_core::Filter<JustLut<Val>>,
    mapping: Option<Mapping>,
}

/// How a source writes time, for the output of `map`.
pub struct Times<'a> {
    pub unit: Option<TimeUnit>,
    pub tz: &'a TimeZone,
}

impl Map {
    /// The expression compiled, or what is wrong with it and where.
    pub fn compile(code: &str) -> Result<Self, String> {
        let defs = jaq_core::defs()
            .chain(jaq_std::defs())
            .chain(jaq_json::defs())
            .filter(|def| !LEFT_OUT_DEFS.contains(&def.name));
        let funs = jaq_core::funs()
            .chain(jaq_std::funs())
            .chain(jaq_json::funs())
            .filter(|(name, _, _)| !LEFT_OUT.contains(name));
        let arena = Arena::default();
        let modules = Loader::new(defs)
            .load(&arena, File { code, path: () })
            .map_err(|errors| {
                let (expected, found) = errors
                    .into_iter()
                    .find_map(|(_, error)| match error {
                        jaq_core::load::Error::Lex(e) => {
                            e.into_iter().next().map(|(x, s)| (x.as_str(), Some(s)))
                        }
                        jaq_core::load::Error::Parse(e) => {
                            e.into_iter().next().map(|(x, s)| (x.as_str(), Some(s)))
                        }
                        jaq_core::load::Error::Io(_) => Some(("no modules", None)),
                    })
                    .unwrap_or(("valid jq", None));
                let place = found.map(|s| at(code, s)).unwrap_or_default();
                format!("expected {expected}{place}")
            })?;
        let filter = Compiler::default()
            .with_funs(funs)
            .compile(modules)
            .map_err(|errors| {
                let undefined = errors.into_iter().flat_map(|(_, e)| e).next();
                match undefined {
                    Some((name, kind)) => {
                        format!("undefined {} {name}{}", kind.as_str(), at(code, name))
                    }
                    None => "does not compile".into(),
                }
            })?;
        Ok(Self {
            filter,
            mapping: None,
        })
    }

    /// `records` compiled, each of its outputs read by `mapping`.
    pub fn records(code: &str, mapping: Mapping) -> Result<Self, String> {
        let mut map = Self::compile(code)?;
        map.mapping = Some(mapping);
        Ok(map)
    }

    /// The messages `map` makes of a response body: at most `max`, more is
    /// a refusal.
    pub fn run(
        &self,
        body: &[u8],
        max: usize,
        times: &Times<'_>,
    ) -> Result<Vec<Message>, MapError> {
        self.messages(parse(body)?, max, times)
    }

    /// The continuation a paging `cursor` takes from a parsed response: its
    /// first output, none when it gives nothing or `null`.
    pub(crate) fn cursor(&self, input: Val) -> Result<Option<Value>, MapError> {
        let ctx = Ctx::<JustLut<Val>>::new(&self.filter.lut, Vars::new([]));
        let Some(out) = self.filter.id.run((ctx, input)).next() else {
            return Ok(None);
        };
        let value = jaq_core::unwrap_valr(out).map_err(|_| MapError::Cursor)?;
        let value: Value =
            serde_json::from_str(&value.to_string()).map_err(|_| MapError::Cursor)?;
        Ok((!value.is_null()).then_some(value))
    }

    /// A count from a parsed response: the first output, a whole number not
    /// below zero; nothing counts as zero.
    pub(crate) fn count(&self, input: Val, field: &'static str) -> Result<usize, MapError> {
        let ctx = Ctx::<JustLut<Val>>::new(&self.filter.lut, Vars::new([]));
        let Some(out) = self.filter.id.run((ctx, input)).next() else {
            return Ok(0);
        };
        let value = jaq_core::unwrap_valr(out).map_err(|_| MapError::Count { field })?;
        value
            .to_string()
            .parse::<usize>()
            .map_err(|_| MapError::Count { field })
    }

    pub(crate) fn messages(
        &self,
        input: Val,
        max: usize,
        times: &Times<'_>,
    ) -> Result<Vec<Message>, MapError> {
        let ctx = Ctx::<JustLut<Val>>::new(&self.filter.lut, Vars::new([]));
        let mut messages = Vec::new();
        for (index, out) in self.filter.id.run((ctx, input)).enumerate() {
            let output = index + 1;
            if messages.len() == max {
                return Err(MapError::TooMany { max });
            }
            let value = jaq_core::unwrap_valr(out).map_err(|_| MapError::Failed { output })?;
            let problem = |problem| MapError::Output { output, problem };
            let read = |value: Value| match &self.mapping {
                None => message(value, times),
                Some(mapping) => record::read(&value, mapping, times.unit, times.tz),
            };
            messages.push(json(&value).and_then(read).map_err(problem)?);
        }
        Ok(messages)
    }
}

/// A response body parsed for jq. serde_json stops at 128 levels of
/// nesting; a parser without a limit would overflow the stack and end the
/// process.
pub(crate) fn parse(body: &[u8]) -> Result<Val, MapError> {
    serde_json::from_slice(body).map_err(|e| MapError::NotJson {
        at: byte(body, e.line(), e.column()),
    })
}

/// `value` without the keys `dropped` names, in objects at any depth; a
/// string value stays as it is. The depth is the parser's, at most 128.
pub(crate) fn drop_keys(value: &mut Val, dropped: fn(&str) -> bool) {
    match value {
        Val::Obj(object) => {
            let object = std::rc::Rc::make_mut(object);
            object.retain(|key, _| match key {
                Val::TStr(bytes) => !std::str::from_utf8(bytes).is_ok_and(dropped),
                _ => true,
            });
            for inner in object.values_mut() {
                drop_keys(inner, dropped);
            }
        }
        Val::Arr(items) => {
            for inner in std::rc::Rc::make_mut(items).iter_mut() {
                drop_keys(inner, dropped);
            }
        }
        _ => {}
    }
}

/// ` at line L, column C` of a slice of the expression, or nothing when the
/// slice is elsewhere (a library definition).
fn at(code: &str, slice: &str) -> String {
    let start = code.as_ptr() as usize;
    let offset = (slice.as_ptr() as usize).wrapping_sub(start);
    if offset > code.len() || !code.is_char_boundary(offset) {
        return String::new();
    }
    let before = &code[..offset];
    let line = before.matches('\n').count() + 1;
    let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    format!(" at line {line}, column {column}")
}

/// The byte offset of serde_json's line and column (1-based).
fn byte(body: &[u8], line: usize, column: usize) -> usize {
    let start: usize = body
        .split(|&b| b == b'\n')
        .take(line.saturating_sub(1))
        .map(|l| l.len() + 1)
        .sum();
    start + column.saturating_sub(1)
}

const KEYS: &[&str] = &["time", "service", "level", "text", "fields"];

/// One output of jq as JSON. The JSON writer and reader of the two crates
/// agree; serde_json's nesting limit applies to the output as to the
/// response.
fn json(value: &Val) -> Result<Value, &'static str> {
    serde_json::from_str(&value.to_string())
        .map_err(|_| "not JSON (nested deeper than 128, a non-string key or not a number)")
}

/// One output of `map` in its fixed form as a message; problems name the
/// field, never its value or a key the data brought.
fn message(value: Value, times: &Times<'_>) -> Result<Message, &'static str> {
    let Value::Object(mut object) = value else {
        return Err("not an object");
    };
    if object.keys().any(|k| !KEYS.contains(&k.as_str())) {
        return Err("a key other than time, service, level, text, fields");
    }
    let mut take = |key| object.remove(key).filter(|v| !v.is_null());
    let time = take("time").ok_or("no time")?;
    let service = match take("service").ok_or("no service")? {
        Value::String(s) => s,
        _ => return Err("service is not a string"),
    };
    let text = match take("text").ok_or("no text")? {
        Value::String(s) => s,
        _ => return Err("text is not a string"),
    };
    let level = match take("level") {
        None => Level::Unknown,
        Some(Value::String(s)) => Level::from_source(&s),
        Some(Value::Number(n)) => Level::from_source(&n.to_string()),
        Some(_) => return Err("level is not a string or a number"),
    };
    let fields: BTreeMap<String, Value> = match take("fields") {
        None => BTreeMap::new(),
        Some(Value::Object(map)) => map.into_iter().collect(),
        Some(_) => return Err("fields is not an object"),
    };
    Ok(Message {
        time: record_time(&time, times.unit, times.tz)?,
        service: NormText::new(&service),
        level,
        text: NormText::new(&text),
        fields,
    })
}

#[cfg(test)]
mod tests;
