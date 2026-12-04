//! Values of the profile's `service_values` per service (profiles.md,
//! "Services"): a pure function of the sanitized messages, whose
//! projections hold each value as output shows it.

use std::collections::HashMap;

use urdr_render::{FieldValues, More, ValueSpan};
use urdr_sanitize::sanitize::{SafeMessage, SafeNode};

/// Values shown from the start and from the end when there are more.
const FIRST: usize = 3;
const LAST: usize = 7;

/// `services[i]` is the index of message `i`'s service in the report;
/// `fields` is how many paths `service_values` has. Messages come in time
/// order, so values come in order of first appearance.
pub(crate) fn service_values(
    messages: &[SafeMessage],
    services: &[usize],
    fields: usize,
) -> Vec<FieldValues> {
    let mut found: Vec<Field> = Vec::new();
    let mut at: HashMap<(usize, usize), usize> = HashMap::new();
    for (message, &service) in messages.iter().zip(services) {
        for field in 0..fields {
            let index = *at.entry((service, field)).or_insert_with(|| {
                found.push(Field::new(service, field));
                found.len() - 1
            });
            let entry = &mut found[index];
            let mut seen: Vec<&SafeNode> = Vec::new();
            for projected in message.projected.iter().filter(|p| p.projection == field) {
                let node = &projected.node;
                if matches!(node, SafeNode::Object { .. } | SafeNode::Array(_)) {
                    entry.not_scalar += 1;
                } else if !seen.contains(&node) {
                    seen.push(node);
                    entry.add(node, message);
                }
            }
            if !message.projected.iter().any(|p| p.projection == field) {
                entry.no_field += 1;
            }
        }
    }
    let mut values: Vec<FieldValues> = found.into_iter().map(Field::finish).collect();
    values.sort_by_key(|v| (v.service, v.field));
    values
}

struct Field {
    service: usize,
    field: usize,
    values: Vec<ValueSpan>,
    /// A value's place in `values`, by its derived debug form, which holds
    /// every part of the node (a token's whole digest): two values are one
    /// only when they are equal in full. The key never reaches output.
    at: HashMap<String, usize>,
    no_field: usize,
    not_scalar: usize,
}

impl Field {
    fn new(service: usize, field: usize) -> Self {
        Self {
            service,
            field,
            values: Vec::new(),
            at: HashMap::new(),
            no_field: 0,
            not_scalar: 0,
        }
    }

    fn add(&mut self, node: &SafeNode, message: &SafeMessage) {
        let key = format!("{node:?}");
        match self.at.get(&key) {
            Some(&i) => {
                let span = &mut self.values[i];
                span.last = message.time;
                span.messages += 1;
            }
            None => {
                self.at.insert(key, self.values.len());
                self.values.push(ValueSpan {
                    node: node.clone(),
                    first: message.time,
                    last: message.time,
                    messages: 1,
                });
            }
        }
    }

    /// Cut to the first and the last values when that leaves out two or
    /// more: one left out would cost a line as long as the value itself.
    fn finish(self) -> FieldValues {
        let mut values = self.values;
        let mut more = None;
        if values.len() > FIRST + LAST + 1 {
            let left: Vec<ValueSpan> = values.drain(FIRST..values.len() - LAST).collect();
            more = Some(More {
                after: FIRST,
                values: left.len(),
                first: left.iter().map(|v| v.first).min().expect("two or more"),
                last: left.iter().map(|v| v.last).max().expect("two or more"),
            });
        }
        FieldValues {
            service: self.service,
            field: self.field,
            values,
            more,
            no_field: self.no_field,
            not_scalar: self.not_scalar,
        }
    }
}

#[cfg(test)]
mod tests;
