//! What the `sources` and `profiles` tools show the model (mcp.md,
//! "Tools"): names, types, limits and key formats from the config. Never a
//! url, auth or the internal names behind them: they would reach the model
//! provider.

use jiff::SignedDuration;
use urdr_config::catalog::Catalog;
use urdr_config::config::Class;
use urdr_config::profile::{Profile, WindowMode};
use urdr_config::source::{Source, Span};
use urdr_sanitize::safe::SafeText;
use urdr_sanitize::safe_format;

use crate::error::span;

/// One line per source: `remote: http, max_window 7d, retention 30d`; the
/// limits only when set.
pub fn sources(catalog: &Catalog) -> SafeText {
    if catalog.sources.is_empty() {
        return SafeText::literal("no sources configured");
    }
    let mut out = SafeText::default();
    for (name, source) in &catalog.sources {
        let kind = match source {
            Source::File(_) => "file",
            Source::Http(_) => "http",
        };
        let mut line = safe_format!(SafeText::from(name.clone()), ": ", SafeText::literal(kind));
        if let Some(max) = source.max_window() {
            line = safe_format!(line, ", max_window ", length(max));
        }
        if let Some(kept) = source.retention() {
            line = safe_format!(line, ", retention ", length(kept));
        }
        push_line(&mut out, line);
    }
    out
}

/// A block per profile: its name and description, then how to call it.
pub fn profiles(catalog: &Catalog) -> SafeText {
    if catalog.profiles.is_empty() {
        return SafeText::literal("no profiles configured");
    }
    let mut out = SafeText::default();
    for (name, profile) in &catalog.profiles {
        let mut head = SafeText::from(name.clone());
        if let Some(description) = &profile.description {
            head = safe_format!(head, ": ", SafeText::from(description.clone()));
        }
        push_line(&mut out, head);
        push_line(&mut out, safe_format!("  key: ", key(catalog, profile)));
        if profile.window == WindowMode::Explicit {
            push_line(
                &mut out,
                SafeText::literal("  window: from and to required"),
            );
        }
        if !profile.row.filters.is_empty() {
            push_line(
                &mut out,
                safe_format!("  filters: ", joined(&profile.row.filters)),
            );
        }
        let targets: Vec<_> = profile.links.iter().map(|l| l.profile.clone()).collect();
        if !targets.is_empty() {
            push_line(&mut out, safe_format!("  links to: ", joined(&targets)));
        }
    }
    out
}

/// The key's format and example; a sensitive key says how it is asked
/// instead, so the model does not try to supply the value itself.
fn key(catalog: &Catalog, profile: &Profile) -> SafeText {
    let Some(category) = &profile.key_category else {
        return safe_format!(
            SafeText::from(profile.key.clone()),
            " (example: ",
            SafeText::from(profile.example.clone()),
            ")"
        );
    };
    let category_text = SafeText::from(category.clone());
    match catalog.config.class_of(category) {
        Some(Class::Contact) => safe_format!(
            category_text,
            ", asked from the user by the client; call timeline without key"
        ),
        _ => safe_format!(category_text, ", not available in local mode"),
    }
}

fn joined(names: &[urdr_config::text::ConfigText]) -> SafeText {
    let mut out = SafeText::default();
    for (i, name) in names.iter().enumerate() {
        if i > 0 {
            out.push(&SafeText::literal(", "));
        }
        out.push(&SafeText::from(name.clone()));
    }
    out
}

fn push_line(out: &mut SafeText, line: SafeText) {
    if !out.as_str().is_empty() {
        out.push(&SafeText::literal("\n"));
    }
    out.push(&line);
}

fn length(length: Span) -> SafeText {
    span(SignedDuration::try_from(length.0).unwrap_or(SignedDuration::MAX))
}
