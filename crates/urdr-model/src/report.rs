//! The result of a timeline, generic over its text type: the engine builds
//! `Report<Raw>`, the sanitizer maps it to `Report<SafeText>`. It grows with
//! the engine; every `map` destructures without `..`, so a new field does not
//! compile until it is mapped.

use std::collections::BTreeMap;

use crate::id::ExternalId;

#[derive(Debug, Clone, PartialEq)]
pub struct Report<T> {
    pub rows: Vec<Row<T>>,
    pub services: Vec<ServiceCount<T>>,
}

/// A row of the trace: the group values of the message that created it (its
/// identity is the subset named by the profile's `row.identity`) and the
/// messages that belong to it, by position in the sorted batch.
#[derive(Debug, Clone, PartialEq)]
pub struct Row<T> {
    pub values: BTreeMap<String, T>,
    pub messages: Vec<ExternalId>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ServiceCount<T> {
    pub service: T,
    pub messages: usize,
}

impl<T> Report<T> {
    pub fn map<U>(self, mut f: impl FnMut(T) -> U) -> Report<U> {
        let Report { rows, services } = self;
        Report {
            rows: rows.into_iter().map(|row| row.map(&mut f)).collect(),
            services: services.into_iter().map(|s| s.map(&mut f)).collect(),
        }
    }
}

impl<T> Row<T> {
    fn map<U>(self, f: &mut impl FnMut(T) -> U) -> Row<U> {
        let Row { values, messages } = self;
        Row {
            values: values
                .into_iter()
                .map(|(group, value)| (group, f(value)))
                .collect(),
            messages,
        }
    }
}

impl<T> ServiceCount<T> {
    fn map<U>(self, f: &mut impl FnMut(T) -> U) -> ServiceCount<U> {
        let ServiceCount { service, messages } = self;
        ServiceCount {
            service: f(service),
            messages,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_changes_texts_only() {
        let report = Report {
            rows: vec![Row {
                values: BTreeMap::from([("seq".to_string(), "418")]),
                messages: vec![ExternalId::from_position(0), ExternalId::from_position(4)],
            }],
            services: vec![ServiceCount {
                service: "order-api",
                messages: 3,
            }],
        };
        let mapped = report.map(|s| s.to_uppercase());
        assert_eq!(mapped.rows[0].values["seq"], "418");
        assert_eq!(
            mapped.rows[0].messages,
            [ExternalId::from_position(0), ExternalId::from_position(4)]
        );
        assert_eq!(mapped.services[0].service, "ORDER-API");
        assert_eq!(mapped.services[0].messages, 3);
    }
}
