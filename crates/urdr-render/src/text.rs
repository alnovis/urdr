//! Pieces of output: values, tokens at the widths of the response,
//! durations, times, padding, block fences. Everything is built from
//! `SafeText`, literals and numbers.

use jiff::{SignedDuration, Timestamp};
use urdr_model::message::Level;
use urdr_sanitize::detect::Piece;
use urdr_sanitize::report::SafeValue;
use urdr_sanitize::safe::SafeText;
use urdr_sanitize::safe_format;
use urdr_sanitize::sanitize::{SafeKey, SafeNode};
use urdr_sanitize::token::Widths;

pub(crate) fn width(text: &SafeText) -> usize {
    text.as_str().chars().count()
}

/// `text` followed by spaces up to `columns` characters.
pub(crate) fn padded(text: &SafeText, columns: usize) -> SafeText {
    let mut out = text.clone();
    for _ in width(text)..columns {
        out.push(&SafeText::literal(" "));
    }
    out
}

pub(crate) fn joined(
    parts: impl IntoIterator<Item = SafeText>,
    separator: &'static str,
) -> SafeText {
    let mut out = SafeText::default();
    for (i, part) in parts.into_iter().enumerate() {
        if i > 0 {
            out.push(&SafeText::literal(separator));
        }
        out.push(&part);
    }
    out
}

pub(crate) fn pieces(pieces: &[Piece], widths: &Widths) -> SafeText {
    let mut out = SafeText::default();
    for piece in pieces {
        match piece {
            Piece::Text(text) => out.push(text),
            Piece::Token(token) => out.push(&widths.text(token)),
            Piece::Key => out.push(&SafeText::literal("<key>")),
        }
    }
    out
}

pub(crate) fn value(value: &SafeValue, widths: &Widths) -> SafeText {
    match value {
        SafeValue::Text {
            pieces: parts,
            quoted,
            cut,
        } => {
            let text = pieces(parts, widths);
            let ellipsis = if *cut {
                SafeText::literal("...")
            } else {
                SafeText::default()
            };
            if *quoted {
                safe_format!("\"", text.escaped_for_quotes(), ellipsis, "\"")
            } else {
                safe_format!(text, ellipsis)
            }
        }
        SafeValue::Token(token) => widths.text(token),
        SafeValue::Key => SafeText::literal("<key>"),
        SafeValue::Invalid => SafeText::literal("<invalid>"),
        SafeValue::Omitted => SafeText::literal("<omitted>"),
        SafeValue::Hidden => SafeText::literal("<hidden>"),
        SafeValue::Untyped => SafeText::default(),
    }
}

/// A sanitized tree on one line: objects as `{key: value, hidden 2}`.
pub(crate) fn node(node: &SafeNode, widths: &Widths) -> SafeText {
    match node {
        SafeNode::Object { entries, hidden } => {
            let mut parts: Vec<SafeText> = entries
                .iter()
                .map(|(k, v)| safe_format!(key(k, widths), ": ", self::node(v, widths)))
                .collect();
            if *hidden > 0 {
                parts.push(safe_format!("hidden ", SafeText::from(*hidden)));
            }
            safe_format!("{", joined(parts, ", "), "}")
        }
        SafeNode::Array(items) => safe_format!(
            "[",
            joined(items.iter().map(|i| self::node(i, widths)), ", "),
            "]"
        ),
        SafeNode::Text(parts) => pieces(parts, widths),
        SafeNode::Join(parts) => joined(parts.iter().map(|p| self::node(p, widths)), ""),
        SafeNode::Number(n) => SafeText::from(n),
        SafeNode::Bool(true) => SafeText::literal("true"),
        SafeNode::Bool(false) => SafeText::literal("false"),
        SafeNode::Null => SafeText::literal("null"),
        SafeNode::Token(token) => widths.text(token),
        SafeNode::Key => SafeText::literal("<key>"),
    }
}

pub(crate) fn key(key: &SafeKey, widths: &Widths) -> SafeText {
    match key {
        SafeKey::Name(name) => name.clone(),
        SafeKey::Token(token) => widths.text(token),
        SafeKey::Key => SafeText::literal("<key>"),
    }
}

pub(crate) fn level(level: Level) -> SafeText {
    SafeText::literal(match level {
        Level::Error => "error",
        Level::Warn => "warn",
        Level::Info => "info",
        Level::Debug => "debug",
        Level::Unknown => "unknown",
    })
}

/// A delay: `80 ms` below a second, `1.1 s` below a minute, `2m 05s` below
/// an hour, `3h 12m` above; signed, a negative one marked `skew?`.
pub(crate) fn delay(delay: SignedDuration) -> SafeText {
    let amount = duration(delay);
    if delay.is_negative() {
        safe_format!("-", amount, " skew?")
    } else {
        safe_format!("+", amount)
    }
}

/// The length of a duration, without a sign, at the scales of `delay`.
pub fn duration(duration: SignedDuration) -> SafeText {
    let ms = duration.as_millis().unsigned_abs();
    let ms = u64::try_from(ms).unwrap_or(u64::MAX);
    let two = |n: u64| {
        if n < 10 {
            safe_format!("0", SafeText::from(n))
        } else {
            SafeText::from(n)
        }
    };
    if ms < 1_000 {
        safe_format!(SafeText::from(ms), " ms")
    } else if ms < 60_000 {
        let tenths = (ms + 50) / 100;
        safe_format!(
            SafeText::from(tenths / 10),
            ".",
            SafeText::from(tenths % 10),
            " s"
        )
    } else if ms < 3_600_000 {
        let s = ms / 1_000;
        safe_format!(SafeText::from(s / 60), "m ", two(s % 60), "s")
    } else {
        let m = ms / 60_000;
        safe_format!(SafeText::from(m / 60), "h ", two(m % 60), "m")
    }
}

/// A time of day, with the date when `dated`.
pub(crate) fn time(time: Timestamp, dated: bool) -> SafeText {
    if dated {
        SafeText::time(time, "%Y-%m-%d %H:%M:%S")
    } else {
        SafeText::time(time, "%H:%M:%S")
    }
}

/// The days (UTC) the messages of a handle fall on, which decide whether
/// their times carry a date; the window asked for decides nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Days {
    /// No message.
    None,
    /// Every message on one day, given by one of its moments: the date is
    /// said once, times are times of day.
    One(Timestamp),
    /// Messages on several days: every absolute time has its date.
    Many,
}

impl Days {
    pub fn of(times: impl IntoIterator<Item = Timestamp>) -> Self {
        let day = |t: Timestamp| t.strftime("%Y-%m-%d").to_string();
        let mut days = Days::None;
        for time in times {
            days = match days {
                Days::None => Days::One(time),
                Days::One(first) if day(first) == day(time) => days,
                _ => return Days::Many,
            };
        }
        days
    }

    /// Whether an absolute time needs its date.
    pub(crate) fn dated(self) -> bool {
        self == Days::Many
    }

    /// The one day, as `2026-12-05`.
    pub fn date(self) -> Option<SafeText> {
        match self {
            Days::One(moment) => Some(SafeText::time(moment, "%Y-%m-%d")),
            Days::None | Days::Many => None,
        }
    }
}

/// A fence of backticks longer than any run of backticks in `content`, so
/// the closing fence cannot occur inside it.
pub(crate) fn fence(content: &SafeText) -> SafeText {
    let longest = content
        .as_str()
        .split(|c| c != '`')
        .map(str::len)
        .max()
        .unwrap_or(0);
    let mut out = SafeText::default();
    for _ in 0..(longest + 1).max(3) {
        out.push(&SafeText::literal("`"));
    }
    out
}

/// `content` inside a data block.
pub(crate) fn block(content: &SafeText) -> SafeText {
    let fence = fence(content);
    safe_format!(fence, "\n", content, "\n", fence)
}
