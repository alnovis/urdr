//! Row identity (profiles.md, "Row identity").

use std::borrow::Cow;
use std::collections::BTreeMap;

use urdr_config::profile::{GroupType, SimpleType};

/// The form values are compared in: an `int` group without leading zeros.
pub(crate) fn canonical<'a>(value: &'a str, group_type: Option<&GroupType>) -> Cow<'a, str> {
    match group_type {
        Some(GroupType::Simple(SimpleType::Int)) => value
            .parse::<i128>()
            .map_or(Cow::Borrowed(value), |n| Cow::Owned(n.to_string())),
        _ => Cow::Borrowed(value),
    }
}

/// Two sets of group values name the same entity when they agree on every
/// identity group both have, and both have at least one: a value absent on
/// either side matches any, but nothing in common matches nothing.
pub(crate) fn same<V: AsRef<str>>(
    a: &BTreeMap<String, V>,
    b: &BTreeMap<String, V>,
    identity: &[String],
    types: &BTreeMap<String, GroupType>,
) -> bool {
    let mut shared = false;
    for group in identity {
        if let (Some(x), Some(y)) = (a.get(group), b.get(group)) {
            let group_type = types.get(group);
            if canonical(x.as_ref(), group_type) != canonical(y.as_ref(), group_type) {
                return false;
            }
            shared = true;
        }
    }
    shared
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn same_as_row(event: &[(&str, &str)]) -> bool {
        let identity = ["till".to_string(), "seq".to_string()];
        let types = BTreeMap::from([("seq".to_string(), GroupType::Simple(SimpleType::Int))]);
        same(
            &values(&[("till", "7"), ("seq", "418")]),
            &values(event),
            &identity,
            &types,
        )
    }

    #[test]
    fn absent_matches_any_but_conflicts_and_nothing_shared_do_not() {
        assert!(same_as_row(&[("seq", "418")]));
        assert!(same_as_row(&[("till", "7"), ("seq", "0418")]));
        assert!(!same_as_row(&[("till", "8"), ("seq", "418")]));
        assert!(!same_as_row(&[("kind", "SALE")]));
        assert!(!same_as_row(&[]));
    }
}
