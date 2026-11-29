//! Level names and syslog numbers mapped to the normalized level. A source
//! will be able to override the mapping in config; this is the default.

use urdr_model::message::Level;

pub fn level(text: &str) -> Level {
    match text.trim().to_ascii_lowercase().as_str() {
        "0" | "1" | "2" | "3" | "emerg" | "emergency" | "alert" | "crit" | "critical" | "fatal"
        | "panic" | "err" | "error" | "e" | "f" => Level::Error,
        "4" | "warn" | "warning" | "w" => Level::Warn,
        "5" | "6" | "notice" | "info" | "information" | "informational" | "i" => Level::Info,
        "7" | "debug" | "trace" | "verbose" | "d" | "t" | "v" => Level::Debug,
        _ => Level::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_syslog_numbers() {
        assert_eq!(level("ERR"), Level::Error);
        assert_eq!(level("3"), Level::Error);
        assert_eq!(level(" Warning "), Level::Warn);
        assert_eq!(level("6"), Level::Info);
        assert_eq!(level("TRACE"), Level::Debug);
        assert_eq!(level("loud"), Level::Unknown);
    }
}
