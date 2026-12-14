//! Source presets (docs/sources.md, "Presets"): a source names one with
//! `preset = "<name>"`, the preset's table is merged under the source's (the
//! source wins, tables merge by key, everything else is replaced), and the
//! preset's parameters are filled in. A preset of the config directory may
//! name a built-in preset as its base: one level, so a merge is always
//! built-in, then the user's, then the source. The built-in presets come
//! from the caller, so this crate names no backend.

use std::collections::BTreeMap;

use crate::source::{Kind, Origins};

/// Presets by name, as TOML tables: built in, and of the config directory.
#[derive(Debug, Clone, Default)]
pub struct Presets {
    built_in: BTreeMap<String, toml::Table>,
    user: BTreeMap<String, toml::Table>,
}

/// What a parameter declaration may hold.
const DECLARATION: [&str; 3] = ["default", "help", "required"];

impl Presets {
    /// Built-in presets from `(name, TOML text)` pairs.
    pub fn new(entries: &[(&str, &str)]) -> Result<Self, String> {
        let mut built_in = BTreeMap::new();
        for &(name, text) in entries {
            let table: toml::Table =
                toml::from_str(text).map_err(|e| format!("preset {name}: {e}"))?;
            built_in.insert(name.to_string(), table);
        }
        Ok(Self {
            built_in,
            user: BTreeMap::new(),
        })
    }

    /// With the presets of a config directory, `(name, TOML text)`. A name
    /// must not be a built-in one; a base, if any, must be built in; a
    /// parameter of the base takes a new default in `[parameters]`, never a
    /// value of its own. The fields themselves are checked with each source
    /// that names the preset: a template may leave out what every source
    /// sets, such as `url`.
    pub fn with_user(mut self, entries: &[(&str, &str)]) -> Result<Self, Vec<String>> {
        let mut problems = Vec::new();
        for &(name, text) in entries {
            let at = format!("presets/{name}.toml");
            if self.built_in.contains_key(name) {
                problems.push(format!("{at}: '{name}' is a built-in preset; rename it"));
                continue;
            }
            let table: toml::Table = match toml::from_str(text) {
                Ok(table) => table,
                Err(e) => {
                    problems.push(format!("{at}: {e}"));
                    continue;
                }
            };
            let base = match table.get("preset") {
                None => None,
                Some(toml::Value::String(base)) if self.built_in.contains_key(base) => {
                    self.built_in.get(base)
                }
                Some(toml::Value::String(base)) => {
                    problems.push(format!(
                        "{at}: preset '{base}' is not built in; a preset can build on a built-in one only: {}",
                        self.built_in.keys().cloned().collect::<Vec<_>>().join(", ")
                    ));
                    continue;
                }
                Some(_) => {
                    problems.push(format!("{at}: preset must be a name"));
                    continue;
                }
            };
            declarations(&at, table.get("parameters"), &mut problems);
            for parameter in base.map(parameters).unwrap_or_default() {
                if table.contains_key(&parameter) {
                    problems.push(format!(
                        "{at}: '{parameter}' is a parameter of its base; give it a default in [parameters]"
                    ));
                }
            }
            self.user.insert(name.to_string(), table);
        }
        if problems.is_empty() {
            Ok(self)
        } else {
            Err(problems)
        }
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.built_in
            .keys()
            .chain(self.user.keys())
            .map(String::as_str)
    }

    /// A built-in preset.
    pub fn get(&self, name: &str) -> Option<&toml::Table> {
        self.built_in.get(name)
    }
}

/// The names a preset table declares in `[parameters]`.
fn parameters(table: &toml::Table) -> Vec<String> {
    table
        .get("parameters")
        .and_then(toml::Value::as_table)
        .map(|t| t.keys().cloned().collect())
        .unwrap_or_default()
}

/// `[parameters]`: a table of declarations with `default`, `help` and
/// `required` only.
fn declarations(at: &str, declared: Option<&toml::Value>, problems: &mut Vec<String>) {
    let Some(declared) = declared else {
        return;
    };
    let Some(declared) = declared.as_table() else {
        problems.push(format!("{at}: parameters must be a table"));
        return;
    };
    for (name, spec) in declared {
        match spec.as_table() {
            Some(spec) => {
                for key in spec.keys().filter(|k| !DECLARATION.contains(&k.as_str())) {
                    problems.push(format!(
                        "{at}: parameter '{name}': unknown key '{key}' (default, help, required)"
                    ));
                }
            }
            None => problems.push(format!(
                "{at}: parameter '{name}' must be a table such as {{ default = \"...\" }}"
            )),
        }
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
        mark(&mut Vec::new(), &table, &Kind::Source, &mut origins.nodes);
        return Ok((table, origins));
    };
    let at = format!("source {source}");
    let Some(name) = named.as_str() else {
        return Err(vec![format!("{at}: preset must be a name")]);
    };
    let mut layers = layers(presets, name, &at)?;
    // Values are chosen first and filled in once, after every layer is
    // merged.
    let declared = declared(&mut layers);
    let mut origins = Origins {
        preset: Some(name.to_string()),
        base: (layers.len() > 1).then(|| layers[0].0.clone()),
        ..Origins::default()
    };
    let values = values(&declared, &mut table, &at, name, &mut origins.parameters)?;
    let mut base = merged(layers, table, &at, &mut origins.nodes)?;
    fill(&mut base, &values);
    if let Some(unknown) = unfilled(&base) {
        return Err(vec![format!(
            "{at}: preset {name} declares no parameter for {unknown}"
        )]);
    }
    Ok((base, origins))
}

/// The layers under a source, the base first: a preset of the config
/// directory over the built-in one it names, or a built-in one alone.
fn layers(
    presets: &Presets,
    name: &str,
    at: &str,
) -> Result<Vec<(String, toml::Table)>, Vec<String>> {
    if let Some(user) = presets.user.get(name) {
        let mut user = user.clone();
        let mut layers = Vec::new();
        if let Some(toml::Value::String(base)) = user.remove("preset") {
            let built = presets.built_in.get(&base).expect("checked at load");
            layers.push((base, built.clone()));
        }
        layers.push((name.to_string(), user));
        Ok(layers)
    } else if let Some(built) = presets.built_in.get(name) {
        Ok(vec![(name.to_string(), built.clone())])
    } else {
        let known: Vec<&str> = presets.names().collect();
        Err(vec![format!(
            "{at}: unknown preset '{name}'; presets: {}",
            known.join(", ")
        )])
    }
}

/// The parameters every layer declares, taken out of the layers, each
/// with the layer its default comes from; a later layer sets the default
/// anew.
fn declared(layers: &mut [(String, toml::Table)]) -> BTreeMap<String, (toml::Table, String)> {
    let mut declared: BTreeMap<String, (toml::Table, String)> = BTreeMap::new();
    for (layer, preset) in layers {
        if let Some(toml::Value::Table(found)) = preset.remove("parameters") {
            for (parameter, spec) in found {
                let spec = spec.as_table().cloned().unwrap_or_default();
                match declared.get_mut(&parameter) {
                    // The default's origin moves only with the default:
                    // a new help alone leaves it with the layer below.
                    Some((known, by)) => {
                        if spec.contains_key("default") {
                            *by = layer.clone();
                        }
                        known.extend(spec);
                    }
                    None => {
                        declared.insert(parameter, (spec, layer.clone()));
                    }
                }
            }
        }
    }
    declared
}

/// The value of every declared parameter, from the source's table, which
/// gives them up, or the default; every problem at once, before anything
/// is merged.
fn values(
    declared: &BTreeMap<String, (toml::Table, String)>,
    table: &mut toml::Table,
    at: &str,
    name: &str,
    parameters: &mut Vec<(String, Kind)>,
) -> Result<BTreeMap<String, String>, Vec<String>> {
    let mut problems = Vec::new();
    let mut values = BTreeMap::new();
    for (parameter, (spec, by)) in declared {
        let given = table.remove(parameter);
        parameters.push((
            parameter.clone(),
            if given.is_some() {
                Kind::Source
            } else {
                Kind::Preset(by.clone())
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
    if problems.is_empty() {
        Ok(values)
    } else {
        Err(problems)
    }
}

/// The layers merged from the base up, then the source's own table; the
/// first layer that sets two ways to read the answer stops it.
fn merged(
    layers: Vec<(String, toml::Table)>,
    table: toml::Table,
    at: &str,
    nodes: &mut BTreeMap<Vec<String>, Kind>,
) -> Result<toml::Table, Vec<String>> {
    let mut layers = layers.into_iter();
    let (first, mut base) = layers.next().expect("one layer at least");
    one_way(&base).map_err(|both| vec![format!("{at}: preset {first} {both}")])?;
    mark(&mut Vec::new(), &base, &Kind::Preset(first), nodes);
    for (layer, preset) in layers {
        switch(&mut base, &preset, nodes)
            .map_err(|both| vec![format!("{at}: preset {layer} {both}")])?;
        merge(
            &mut base,
            preset,
            &Kind::Preset(layer),
            &mut Vec::new(),
            nodes,
        );
    }
    switch(&mut base, &table, nodes).map_err(|both| vec![format!("{at}: its own table {both}")])?;
    merge(&mut base, table, &Kind::Source, &mut Vec::new(), nodes);
    Ok(base)
}

/// The first `{param.NAME}` no value replaced, in the order of the table.
fn unfilled(table: &toml::Table) -> Option<String> {
    let mut first = None;
    for value in table.values() {
        strings(value, &mut |text| {
            if first.is_none()
                && let Some(start) = text.find("{param.")
            {
                let rest = &text[start..];
                let end = rest.find('}').map_or(rest.len(), |i| i + 1);
                first = Some(rest[..end].to_string());
            }
        });
    }
    first
}

/// The way a source reads its answer is one: a layer that sets `map`
/// takes the `records` and `[mapping]` below it away, and one that sets
/// `records` the `map`; `[mapping]` alone adds to the records below,
/// tables by key, lists whole. A layer with `map` and either of the others
/// is refused.
fn switch(
    base: &mut toml::Table,
    over: &toml::Table,
    nodes: &mut BTreeMap<Vec<String>, Kind>,
) -> Result<(), &'static str> {
    one_way(over)?;
    let gone: &[&str] = if over.contains_key("map") {
        &["records", "mapping"]
    } else if over.contains_key("records") {
        &["map"]
    } else {
        &[]
    };
    for key in gone {
        base.remove(*key);
        nodes.retain(|node, _| node.first().map(String::as_str) != Some(key));
    }
    Ok(())
}

/// One layer reads the answer one way: `map`, or `records` and
/// `[mapping]`, never both. Checked on every layer, the first included,
/// so a layer above cannot hide the conflict.
fn one_way(layer: &toml::Table) -> Result<(), &'static str> {
    if layer.contains_key("map") && (layer.contains_key("records") || layer.contains_key("mapping"))
    {
        return Err("sets map with records or [mapping]; a source reads its answer one way");
    }
    Ok(())
}

/// Every node of `table` under `path`, marked `kind`.
fn mark(
    path: &mut Vec<String>,
    table: &toml::Table,
    kind: &Kind,
    nodes: &mut BTreeMap<Vec<String>, Kind>,
) {
    for (key, value) in table {
        path.push(key.clone());
        nodes.insert(path.clone(), kind.clone());
        if let toml::Value::Table(inner) = value {
            mark(path, inner, kind, nodes);
        }
        path.pop();
    }
}

/// `over` merged into `base`: tables by key, anything else replaced. A
/// node `over` sets is marked `kind`; a node it replaces takes what was
/// under it along. The `search` of a logical field is one value: a layer
/// switches `{ field }` and `{ text }` with one line.
fn merge(
    base: &mut toml::Table,
    over: toml::Table,
    kind: &Kind,
    path: &mut Vec<String>,
    nodes: &mut BTreeMap<Vec<String>, Kind>,
) {
    for (key, value) in over {
        path.push(key.clone());
        nodes.insert(path.clone(), kind.clone());
        let whole = path.len() == 3 && path[0] == "fields" && path[2] == "search";
        match (base.get_mut(&key), value) {
            (Some(toml::Value::Table(inner)), toml::Value::Table(value)) if !whole => {
                merge(inner, value, kind, path, nodes);
            }
            (_, value) => {
                nodes.retain(|node, _| node.len() <= path.len() || !node.starts_with(path));
                if let toml::Value::Table(inner) = &value {
                    mark(path, inner, kind, nodes);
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
