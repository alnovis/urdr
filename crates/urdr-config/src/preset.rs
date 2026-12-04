//! Source presets (docs/sources.md, "Presets"): a source names one with
//! `preset = "<name>"`, the preset's table is merged under the source's (the
//! source wins, tables merge by key, everything else is replaced), and the
//! preset's parameters are filled in. The presets themselves come from the
//! caller, so this crate names no backend.

use std::collections::BTreeMap;

use crate::source::{Kind, Origins};

/// Presets by name, as TOML tables.
#[derive(Debug, Clone, Default)]
pub struct Presets(BTreeMap<String, toml::Table>);

impl Presets {
    /// Presets from `(name, TOML text)` pairs.
    pub fn new(entries: &[(&str, &str)]) -> Result<Self, String> {
        let mut presets = BTreeMap::new();
        for &(name, text) in entries {
            let table: toml::Table =
                toml::from_str(text).map_err(|e| format!("preset {name}: {e}"))?;
            presets.insert(name.to_string(), table);
        }
        Ok(Self(presets))
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    pub fn get(&self, name: &str) -> Option<&toml::Table> {
        self.0.get(name)
    }
}

/// A source's table with its preset applied, or the source's table as it
/// is when it names none, with where each node of the result came from.
pub(crate) fn apply(
    source: &str,
    mut table: toml::Table,
    presets: &Presets,
) -> Result<(toml::Table, Origins), Vec<String>> {
    let Some(named) = table.remove("preset") else {
        let mut origins = Origins::default();
        mark(&mut Vec::new(), &table, Kind::Source, &mut origins.nodes);
        return Ok((table, origins));
    };
    let at = format!("source {source}");
    let Some(name) = named.as_str() else {
        return Err(vec![format!("{at}: preset must be a name")]);
    };
    let Some(preset) = presets.get(name) else {
        let known: Vec<&str> = presets.names().collect();
        return Err(vec![format!(
            "{at}: unknown preset '{name}'; presets: {}",
            known.join(", ")
        )]);
    };
    let mut base = preset.clone();
    let declared = match base.remove("parameters") {
        Some(toml::Value::Table(declared)) => declared,
        _ => toml::Table::new(),
    };
    let mut problems = Vec::new();
    let mut values = BTreeMap::new();
    let mut origins = Origins {
        preset: Some(name.to_string()),
        ..Origins::default()
    };
    for (parameter, spec) in &declared {
        let given = table.remove(parameter);
        origins.parameters.push((
            parameter.clone(),
            if given.is_some() {
                Kind::Source
            } else {
                Kind::Preset
            },
        ));
        let value = match given {
            Some(toml::Value::String(value)) => Some(value),
            Some(_) => {
                problems.push(format!("{at}: parameter '{parameter}' must be a string"));
                continue;
            }
            None => spec
                .get("default")
                .and_then(toml::Value::as_str)
                .map(str::to_string),
        };
        match value {
            Some(value) => {
                values.insert(parameter.clone(), value);
            }
            None => {
                let help = spec.get("help").and_then(toml::Value::as_str).unwrap_or("");
                problems.push(format!(
                    "{at}: preset {name} needs parameter '{parameter}' ({help})"
                ));
            }
        }
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    mark(&mut Vec::new(), &base, Kind::Preset, &mut origins.nodes);
    merge(&mut base, table, &mut Vec::new(), &mut origins.nodes);
    fill(&mut base, &values);
    let mut left = Vec::new();
    strings(&toml::Value::Table(base.clone()), &mut |text| {
        if let Some(start) = text.find("{param.") {
            let rest = &text[start..];
            let end = rest.find('}').map_or(rest.len(), |i| i + 1);
            left.push(rest[..end].to_string());
        }
    });
    if let Some(unknown) = left.first() {
        return Err(vec![format!(
            "{at}: preset {name} declares no parameter for {unknown}"
        )]);
    }
    Ok((base, origins))
}

/// Every node of `table` under `path`, marked `kind`.
fn mark(
    path: &mut Vec<String>,
    table: &toml::Table,
    kind: Kind,
    nodes: &mut BTreeMap<Vec<String>, Kind>,
) {
    for (key, value) in table {
        path.push(key.clone());
        nodes.insert(path.clone(), kind);
        if let toml::Value::Table(inner) = value {
            mark(path, inner, kind, nodes);
        }
        path.pop();
    }
}

/// `over` merged into `base`: tables by key, anything else replaced. A
/// node the source sets is the source's; a node it replaces takes what was
/// under it along.
fn merge(
    base: &mut toml::Table,
    over: toml::Table,
    path: &mut Vec<String>,
    nodes: &mut BTreeMap<Vec<String>, Kind>,
) {
    for (key, value) in over {
        path.push(key.clone());
        nodes.insert(path.clone(), Kind::Source);
        match (base.get_mut(&key), value) {
            (Some(toml::Value::Table(inner)), toml::Value::Table(value)) => {
                merge(inner, value, path, nodes);
            }
            (_, value) => {
                nodes.retain(|node, _| node.len() <= path.len() || !node.starts_with(path));
                if let toml::Value::Table(inner) = &value {
                    mark(path, inner, Kind::Source, nodes);
                }
                base.insert(key, value);
            }
        }
        path.pop();
    }
}

/// `{param.<name>}` replaced in every string. In the request's parameters
/// and body, which are templates, a value's braces are doubled so that it
/// stays literal text.
fn fill(table: &mut toml::Table, values: &BTreeMap<String, String>) {
    for (key, value) in table.iter_mut() {
        if key == "request" {
            if let toml::Value::Table(request) = value {
                for (part, value) in request.iter_mut() {
                    let template = part == "params" || part == "body";
                    replace(value, values, template);
                }
            }
        } else {
            replace(value, values, false);
        }
    }
}

fn replace(value: &mut toml::Value, values: &BTreeMap<String, String>, template: bool) {
    match value {
        toml::Value::String(text) => {
            for (name, given) in values {
                let given = if template {
                    given.replace('{', "{{").replace('}', "}}")
                } else {
                    given.clone()
                };
                *text = text.replace(&format!("{{param.{name}}}"), &given);
            }
        }
        toml::Value::Array(items) => {
            for item in items {
                replace(item, values, template);
            }
        }
        toml::Value::Table(table) => {
            for (_, value) in table.iter_mut() {
                replace(value, values, template);
            }
        }
        _ => {}
    }
}

fn strings(value: &toml::Value, visit: &mut impl FnMut(&str)) {
    match value {
        toml::Value::String(text) => visit(text),
        toml::Value::Array(items) => items.iter().for_each(|v| strings(v, visit)),
        toml::Value::Table(table) => table.values().for_each(|v| strings(v, visit)),
        _ => {}
    }
}

#[cfg(test)]
mod tests;
