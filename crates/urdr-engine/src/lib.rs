//! The profile engine: rules, rows, binding, expansion values, trace, checks,
//! row links, follow-up links. Produces `Report<Raw>`.
//!
//! Depends on `urdr-model`, `urdr-config` and `urdr-decode`. Must not depend
//! on `urdr-sanitize`, `urdr-source`, `urdr-render` or any network crate.
