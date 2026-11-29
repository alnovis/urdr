//! The built-in source presets (docs/sources.md, "Presets"), compiled into
//! the binary from `presets/`.

use urdr_config::preset::Presets;

const PRESETS: &[(&str, &str)] = &[
    ("clickhouse", include_str!("../presets/clickhouse.toml")),
    ("files", include_str!("../presets/files.toml")),
    ("grafana-loki", include_str!("../presets/grafana-loki.toml")),
    ("graylog", include_str!("../presets/graylog.toml")),
    ("loki", include_str!("../presets/loki.toml")),
    ("opensearch", include_str!("../presets/opensearch.toml")),
];

/// Every built-in preset.
pub fn all() -> Presets {
    Presets::new(PRESETS).expect("the built-in presets are TOML, checked by their tests")
}

#[cfg(test)]
mod tests;
