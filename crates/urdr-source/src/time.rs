//! Timestamps as backends and log files write them (docs/sources.md,
//! "Normalized message").

use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::TimeZone;
use serde_json::Value;
use urdr_config::http::TimeUnit;

/// RFC 3339 with an offset; a date and time without a zone, read in `tz`; or
/// an epoch number in seconds, milliseconds, microseconds or nanoseconds,
/// told apart by magnitude.
pub fn parse_time(text: &str, tz: &TimeZone) -> Option<Timestamp> {
    let text = text.trim();
    if let Ok(timestamp) = text.parse::<Timestamp>() {
        return Some(timestamp);
    }
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        return epoch(text.parse().ok()?);
    }
    let civil: DateTime = text.parse().ok()?;
    tz.to_timestamp(civil).ok()
}

/// The time of a record as a source gives it: RFC 3339 or a date and time
/// read in `tz`; a number, or a string of digits, in `unit`, which numeric
/// time needs: no guess by magnitude.
pub(crate) fn record_time(
    value: &Value,
    unit: Option<TimeUnit>,
    tz: &TimeZone,
) -> Result<Timestamp, &'static str> {
    let number = match value {
        Value::Number(n) => n.to_string(),
        Value::String(s) if numeric(s.trim()) => s.trim().to_string(),
        Value::String(s) => return parse_time(s, tz).ok_or("time is not a timestamp"),
        _ => return Err("time is not a timestamp"),
    };
    let unit = unit.ok_or("numeric time needs time_unit")?;
    epoch_in(&number, unit).ok_or("time is not a timestamp")
}

fn numeric(text: &str) -> bool {
    let mut parts = text.splitn(2, '.');
    let whole = parts.next().unwrap_or_default();
    !whole.is_empty()
        && whole.bytes().all(|b| b.is_ascii_digit())
        && parts
            .next()
            .is_none_or(|f| f.bytes().all(|b| b.is_ascii_digit()))
}

/// A non-negative number in `unit` since the epoch; digits are exact, an
/// exponent goes through f64.
fn epoch_in(text: &str, unit: TimeUnit) -> Option<Timestamp> {
    let per = unit.nanoseconds();
    let nanos = if numeric(text) {
        let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
        let fraction = &fraction[..fraction.len().min(18)];
        let scaled = if fraction.is_empty() {
            0
        } else {
            fraction.parse::<i128>().ok()? * per / 10_i128.pow(fraction.len() as u32)
        };
        whole.parse::<i128>().ok()?.checked_mul(per)? + scaled
    } else {
        let f: f64 = text.parse().ok()?;
        if !f.is_finite() || f < 0.0 {
            return None;
        }
        (f * per as f64) as i128
    };
    Timestamp::from_nanosecond(nanos).ok()
}

/// Seconds reach the year 5138 below 1e11, so larger numbers are finer units.
fn epoch(n: i128) -> Option<Timestamp> {
    if n < 100_000_000_000 {
        Timestamp::from_second(n as i64).ok()
    } else if n < 100_000_000_000_000 {
        Timestamp::from_millisecond(n as i64).ok()
    } else if n < 100_000_000_000_000_000 {
        Timestamp::from_microsecond(n as i64).ok()
    } else {
        Timestamp::from_nanosecond(n).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str, tz: &str) -> Option<String> {
        parse_time(text, &TimeZone::get(tz).unwrap()).map(|t| t.to_string())
    }

    #[test]
    fn offset_wins_over_the_source_zone() {
        assert_eq!(
            at("2026-11-28T13:00:00+03:00", "Asia/Tokyo").as_deref(),
            Some("2026-11-28T10:00:00Z")
        );
    }

    #[test]
    fn time_without_zone_is_read_in_the_source_zone() {
        for text in ["2026-11-28T13:00:00", "2026-11-28 13:00:00.250"] {
            assert!(
                at(text, "Asia/Tokyo")
                    .unwrap()
                    .starts_with("2026-11-28T04:00:00"),
                "{text}"
            );
        }
    }

    #[test]
    fn epoch_units_by_magnitude() {
        let expected = Some("2026-11-28T10:00:00Z".to_string());
        assert_eq!(at("1795860000", "UTC"), expected);
        assert_eq!(at("1795860000000", "UTC"), expected);
        assert_eq!(at("1795860000000000", "UTC"), expected);
        assert_eq!(at("1795860000000000000", "UTC"), expected);
    }

    #[test]
    fn garbage_is_none() {
        for text in ["", "yesterday", "2026-13-01T00:00:00", "12:00"] {
            assert_eq!(at(text, "UTC"), None, "{text}");
        }
    }
}
