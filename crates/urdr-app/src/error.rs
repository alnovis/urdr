//! Errors of the use cases. Their text is built from fixed templates and
//! `SafeText` and says what to do next (mcp.md, "Errors"); a name nobody
//! configured is not echoed, and a backend's own error text is never passed
//! on (architecture.md, "Errors").

use jiff::SignedDuration;
use urdr_config::text::ConfigText;
use urdr_sanitize::safe::SafeText;
use urdr_sanitize::safe_format;

#[derive(Debug, Clone, PartialEq)]
pub enum AppError {
    UnknownProfile {
        known: Vec<ConfigText>,
    },
    UnknownSource {
        known: Vec<ConfigText>,
    },
    /// A profile with `key_category`: its key comes only from a person.
    KeyFromUser {
        profile: ConfigText,
    },
    /// A token given to a profile without `key_category`.
    KeyAsWritten {
        profile: ConfigText,
    },
    /// A token of another category than the profile's `key_category`.
    TokenCategory {
        profile: ConfigText,
        category: ConfigText,
    },
    /// A key the user gave that does not pass the category's detector, or
    /// whose canonical form does not match the profile's key.
    KeyFromUserFormat {
        profile: ConfigText,
        format: ConfigText,
    },
    /// A profile keyed by a credential category: asked only on a server
    /// page, which local mode does not have yet.
    KeyNotLocal {
        profile: ConfigText,
    },
    /// A profile with `field_names = "logical"`, which this version checks
    /// but does not apply to a fetch yet.
    LogicalNotApplied {
        profile: ConfigText,
    },
    /// A profile naming logical fields the source does not give as it
    /// needs them; refused before any request.
    FieldsNotGiven {
        profile: ConfigText,
        source: ConfigText,
    },
    /// A sensitive key on the command line, where it stays in the shell
    /// history and shows in `ps`.
    KeyOnCommandLine {
        profile: ConfigText,
    },
    /// A sensitive key to ask at a prompt, with no terminal to ask at.
    KeyNeedsTerminal {
        profile: ConfigText,
    },
    /// No `--key` for a profile that takes its key as written.
    KeyMissing {
        profile: ConfigText,
    },
    /// A token this session issued and no longer holds.
    TokenGone,
    /// A token this session did not issue.
    TokenUnknown,
    KeyFormat {
        profile: ConfigText,
        format: ConfigText,
        /// The example, or None for a profile with `key_category`, whose
        /// example is described instead of shown.
        example: Option<ConfigText>,
    },
    /// The profile does not load together with config.toml.
    ProfileConfig {
        profile: ConfigText,
    },
    EmptyWindow,
    /// A window the caller set wider than the source's `max_window`.
    WindowTooWide {
        source: ConfigText,
        asked: SignedDuration,
        max: SignedDuration,
    },
    /// `from` or `to` is not an ISO-8601 time.
    Time {
        name: &'static str,
    },
    /// The window holds another number of messages than the caller saw, so
    /// message numbers may point elsewhere.
    MessagesChanged {
        now: usize,
        expected: usize,
    },
    /// `filters`: the profile's row filters, offered as a way to narrow.
    TooMany {
        count: usize,
        max: usize,
        filters: Vec<ConfigText>,
    },
    /// More than `max` messages, counted up to one over the limit.
    MoreThanMax {
        max: usize,
        filters: Vec<ConfigText>,
    },
    /// The source's secrets were looked for and not found: `missing` names
    /// each place looked (environment variables; the key store in v1.x).
    NoCredentials {
        source: ConfigText,
        missing: Vec<ConfigText>,
    },
    /// The filter's group is none of the profile's `row.filters`.
    UnknownFilter {
        profile: ConfigText,
        filters: Vec<ConfigText>,
    },
    /// The filter's value is not of its group's type.
    FilterValue {
        group: ConfigText,
        kind: &'static str,
    },
    /// A fetch stopped by a limit, with what to do; a fixed template.
    Refused {
        reason: SafeText,
    },
    /// The source failed; `step` says where, never what the backend said.
    Source {
        source: ConfigText,
        step: SafeText,
    },
    UnknownHandle,
    HandleExpired {
        handle: SafeText,
        rerun: SafeText,
    },
    NoRow {
        rows: usize,
    },
    NoMessage {
        messages: usize,
    },
    Level,
    /// Parameters a tool call cannot be made with; a fixed text.
    Call {
        reason: &'static str,
    },
}

/// A length as days, hours, minutes and seconds, the units that are not
/// zero: `7d`, `1d 12h`, `45m`.
pub(crate) fn span(length: SignedDuration) -> SafeText {
    let mut left = length.as_secs().max(0).unsigned_abs();
    let mut out = SafeText::default();
    for (unit, size) in [("d", 86_400), ("h", 3_600), ("m", 60), ("s", 1)] {
        let count = left / size;
        left %= size;
        if count > 0 {
            if !out.as_str().is_empty() {
                out.push(&SafeText::literal(" "));
            }
            out.push(&safe_format!(
                SafeText::from(count),
                SafeText::literal(unit)
            ));
        }
    }
    if out.as_str().is_empty() {
        out = SafeText::literal("0s");
    }
    out
}

/// What to do about too many messages: a narrower window, or a filter when
/// the profile has some.
fn narrow(filters: &[ConfigText]) -> SafeText {
    if filters.is_empty() {
        SafeText::literal("; narrow the window")
    } else {
        safe_format!(
            "; narrow the window or use a filter (filters: ",
            names(filters),
            ")"
        )
    }
}

impl AppError {
    /// A refusal for too many messages with the profile's filters offered.
    pub(crate) fn with_filters(self, profile_filters: &[ConfigText]) -> Self {
        match self {
            AppError::TooMany { count, max, .. } => AppError::TooMany {
                count,
                max,
                filters: profile_filters.to_vec(),
            },
            AppError::MoreThanMax { max, .. } => AppError::MoreThanMax {
                max,
                filters: profile_filters.to_vec(),
            },
            other => other,
        }
    }
}

fn names(known: &[ConfigText]) -> SafeText {
    let mut out = SafeText::default();
    for (i, name) in known.iter().enumerate() {
        if i > 0 {
            out.push(&SafeText::literal(", "));
        }
        out.push(&SafeText::from(name.clone()));
    }
    out
}

impl AppError {
    pub fn text(&self) -> SafeText {
        match self {
            AppError::UnknownProfile { known } => {
                safe_format!("unknown profile; profiles: ", names(known))
            }
            AppError::UnknownSource { known } => {
                safe_format!("unknown source; sources: ", names(known))
            }
            AppError::KeyFromUser { profile } => safe_format!(
                "profile ",
                SafeText::from(profile.clone()),
                " has a sensitive key (key_category), which urdr takes only as a token from this session's output or from the user; asking the user for it comes in a later version"
            ),
            AppError::KeyAsWritten { profile } => safe_format!(
                "profile ",
                SafeText::from(profile.clone()),
                " takes its key as written, not as a token"
            ),
            AppError::TokenCategory { profile, category } => safe_format!(
                "profile ",
                SafeText::from(profile.clone()),
                " takes a ",
                SafeText::from(category.clone()),
                " token as its key"
            ),
            AppError::KeyFromUserFormat { profile, format } => safe_format!(
                "the value the user gave does not match the format of profile ",
                SafeText::from(profile.clone()),
                ": ",
                SafeText::from(format.clone())
            ),
            AppError::FieldsNotGiven { profile, source } => safe_format!(
                "profile ",
                SafeText::from(profile.clone()),
                " names fields source ",
                SafeText::from(source.clone()),
                " does not give as it needs them: run urd profile check --source ",
                SafeText::from(source.clone())
            ),
            AppError::LogicalNotApplied { profile } => safe_format!(
                "profile ",
                SafeText::from(profile.clone()),
                " uses field_names = \"logical\", which this version checks (urd profile check --source) but does not apply to a fetch yet; it is refused rather than searched by the collector's names"
            ),
            AppError::KeyNotLocal { profile } => safe_format!(
                "profile ",
                SafeText::from(profile.clone()),
                " takes its key through a page of the server, which comes in a later version; it is not available in local mode"
            ),
            AppError::KeyOnCommandLine { profile } => safe_format!(
                "profile ",
                SafeText::from(profile.clone()),
                " takes its key at a prompt, never on the command line: a value there stays in the shell history and shows in ps"
            ),
            AppError::KeyNeedsTerminal { profile } => safe_format!(
                "profile ",
                SafeText::from(profile.clone()),
                " asks for its key at a terminal; run urd timeline in one"
            ),
            AppError::KeyMissing { profile } => {
                safe_format!("profile ", SafeText::from(profile.clone()), " needs --key")
            }
            AppError::TokenGone => SafeText::literal(
                "the token is no longer held by this session; rerun the timeline that showed it",
            ),
            AppError::TokenUnknown => SafeText::literal(
                "the token was not issued in this session (another epoch, another session, or a typo); take it from this session's output",
            ),
            AppError::KeyFormat {
                profile,
                format,
                example,
            } => {
                let example = match example {
                    Some(example) => safe_format!("example: ", SafeText::from(example.clone())),
                    None => SafeText::literal("key: sensitive, accepted only from the user"),
                };
                safe_format!(
                    "key does not match the format of profile ",
                    SafeText::from(profile.clone()),
                    ": ",
                    SafeText::from(format.clone()),
                    " (",
                    example,
                    ")"
                )
            }
            AppError::ProfileConfig { profile } => safe_format!(
                "profile ",
                SafeText::from(profile.clone()),
                " does not fit config.toml: run urd profile check"
            ),
            AppError::WindowTooWide { source, asked, max } => safe_format!(
                "window ",
                span(*asked),
                " is wider than max_window ",
                span(*max),
                " of source ",
                SafeText::from(source.clone()),
                "; narrow it"
            ),
            AppError::EmptyWindow => {
                SafeText::literal("the window is empty: from must be before to")
            }
            AppError::Time { name } => safe_format!(
                SafeText::literal(name),
                ": not an ISO-8601 time (example: 2026-11-25T10:00:00Z)"
            ),
            AppError::MessagesChanged { now, expected } => safe_format!(
                "the window now holds ",
                SafeText::from(*now),
                " messages, not ",
                SafeText::from(*expected),
                ": numbers changed; rerun timeline"
            ),
            AppError::TooMany {
                count,
                max,
                filters,
            } => safe_format!(
                "fetch refused: ",
                SafeText::from(*count),
                " messages > max_messages ",
                SafeText::from(*max),
                narrow(filters)
            ),
            AppError::MoreThanMax { max, filters } => safe_format!(
                "fetch refused: more than max_messages ",
                SafeText::from(*max),
                " messages",
                narrow(filters)
            ),
            AppError::UnknownFilter { profile, filters } if filters.is_empty() => safe_format!(
                "profile ",
                SafeText::from(profile.clone()),
                " has no row filters"
            ),
            AppError::UnknownFilter { profile, filters } => safe_format!(
                "unknown filter for profile ",
                SafeText::from(profile.clone()),
                "; filters: ",
                names(filters)
            ),
            AppError::NoCredentials { source, missing } => {
                let mut looked = SafeText::default();
                for (i, place) in missing.iter().enumerate() {
                    if i > 0 {
                        looked.push_literal(", ");
                    }
                    looked.push(&SafeText::from(place.clone()));
                }
                safe_format!(
                    "no credentials for source ",
                    SafeText::from(source.clone()),
                    " (",
                    looked,
                    " not in the key store, systemd credentials or the environment): see urd secret list"
                )
            }
            AppError::FilterValue { group, kind } => safe_format!(
                "filter ",
                SafeText::from(group.clone()),
                " takes ",
                SafeText::literal(kind)
            ),
            AppError::Refused { reason } => reason.clone(),
            AppError::Source { source, step } => safe_format!(
                "source ",
                SafeText::from(source.clone()),
                " failed at ",
                step.clone(),
                "; check its configuration"
            ),
            AppError::UnknownHandle => {
                SafeText::literal("unknown handle: a handle comes from timeline")
            }
            AppError::HandleExpired { handle, rerun } => {
                safe_format!("handle ", handle.clone(), " expired: rerun ", rerun.clone())
            }
            AppError::NoRow { rows } => {
                safe_format!("no such row: rows are r1 to r", SafeText::from(*rows))
            }
            AppError::NoMessage { messages } => safe_format!(
                "no such message: ids are m1 to m",
                SafeText::from(*messages)
            ),
            AppError::Level => {
                SafeText::literal("level is one of error, warn, info, debug, unknown")
            }
            AppError::Call { reason } => SafeText::literal(reason),
        }
    }
}
