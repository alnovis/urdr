//! What protects a field's value, apart from how the card is built: the
//! categories of the paths reaching it, the names of the keys on the way,
//! and for a logical field what its collector's keys asked for. The card
//! applies the decision node by node; `field_protection` answers it for a
//! value a rule's group read.

use urdr_config::logical;
use urdr_config::path::{Part, Path, State, Step, enters, under_root, value_text};
use urdr_model::norm::NormText;
use urdr_model::raw::FieldRef;
use urdr_model::tree::Tree;

use super::{Sanitizer, Shape, Target, shape, value_string};
use crate::detect::{is_secret_key, is_unset};

/// What protects a field's value, whatever shows it: the categories of the
/// paths reaching it, the names of the keys on the way, and for a logical
/// field what its collector's keys asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Protection {
    Open,
    Category(String),
    Secret,
    Person,
    /// Not shown: a key above the value keeps its whole subtree, or two
    /// categories ask for one value.
    Hidden,
}

/// What the report may do with a value read from a field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldDecision {
    pub protection: Protection,
    /// For a protection a token shows: the whole value as a group reads it
    /// and as the card tokenizes it.
    pub whole: Option<Whole>,
}

/// A field's whole value: as written, which a group holding all of it
/// equals, and as the card makes its token, past any decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Whole {
    pub read: NormText,
    pub card: String,
}

impl Sanitizer<'_> {
    /// The policy of a logical field's value from its collector's `keys`,
    /// one per level: the categories and key names a walk of the record
    /// under them would have met.
    pub(super) fn policy(&self, keys: &[String]) -> Protection {
        let mut states = self.start();
        for (i, key) in keys.iter().enumerate() {
            // Each key as the walk of the record gets it, normalized.
            let key = NormText::new(key);
            let key = key.as_str();
            states = self.matcher().key(&states, &[key], key).states;
            let chosen = self.choose(&states, key, None);
            if i + 1 < keys.len() {
                // That walk would have kept the whole subtree here.
                if matches!(chosen, Protection::Category(_) | Protection::Secret) {
                    return Protection::Hidden;
                }
            } else {
                return chosen;
            }
        }
        Protection::Open
    }

    /// What protects the value under `key`, reached by `states`: the
    /// category of a path, then the key's name; a logical field's
    /// `carried` protection comes first, and one value takes one category,
    /// never the order of a walk. Whether the value itself takes it (a
    /// person key only on a scalar, nothing on an unset value) is decided
    /// where it is applied.
    pub(super) fn choose(
        &self,
        states: &[State],
        key: &str,
        carried: Option<&Protection>,
    ) -> Protection {
        let category = states.iter().find_map(|s| match &self.targets[s.path()] {
            Target::Category(c) if self.complete(s) => Some(c.as_str()),
            _ => None,
        });
        match carried {
            Some(Protection::Hidden) => return Protection::Hidden,
            Some(Protection::Category(carried)) => {
                return if category.is_some_and(|own| own != carried) {
                    Protection::Hidden
                } else {
                    Protection::Category(carried.clone())
                };
            }
            _ => {}
        }
        if let Some(category) = category {
            return Protection::Category(category.to_string());
        }
        if is_secret_key(key) || carried == Some(&Protection::Secret) {
            return Protection::Secret;
        }
        if self.detectors.is_person_key(key) || carried == Some(&Protection::Person) {
            return Protection::Person;
        }
        Protection::Open
    }

    /// What protects the value a rule's group read at `read`, found the way
    /// the engine finds it, on the keys it actually took; the protection of
    /// its collector's keys too when the record is under logical names.
    /// None when the engine reads no value there; Hidden when showing it
    /// would show a part of a protected subtree. Whether a group is shown
    /// at all is still the report's to decide.
    pub fn field_protection(
        &self,
        fields: &Tree<NormText>,
        text: &Tree<NormText>,
        read: &FieldRef,
        carried: Option<&logical::Carried>,
    ) -> Option<Protection> {
        self.field_decision(fields, text, read, carried)
            .map(|decision| decision.protection)
    }

    /// `field_protection`, and for a protection a token shows, what the
    /// token of the whole value is made of, so the report's token is the
    /// card's.
    pub fn field_decision(
        &self,
        fields: &Tree<NormText>,
        text: &Tree<NormText>,
        read: &FieldRef,
        carried: Option<&logical::Carried>,
    ) -> Option<FieldDecision> {
        let path = Path::parse(&read.path).ok()?;
        let named: Tree<NormText>;
        let tree = if read.in_text {
            let Some(Part::Key { name, .. }) = path.parts().first() else {
                return None;
            };
            named = under_root(NormText::new(name), text)?;
            &named
        } else {
            fields
        };
        let found = path.find(tree)?;
        let read_as = value_text(found.node)?;
        let protection = if composite(found.node) {
            Protection::Hidden
        } else {
            self.walked(&found.steps, read, carried)?
        };
        let whole = match protection {
            Protection::Category(_) | Protection::Secret | Protection::Person => Some(Whole {
                read: NormText::new(&read_as),
                card: value_string(found.node),
            }),
            Protection::Open | Protection::Hidden => None,
        };
        Some(FieldDecision { protection, whole })
    }

    /// The protection the steps a path took ask for, as the walk of the
    /// record meets them.
    fn walked(
        &self,
        steps: &[Step<'_, NormText>],
        read: &FieldRef,
        carried: Option<&logical::Carried>,
    ) -> Option<Protection> {
        let mut states = self.start();
        let last = steps.len().checked_sub(1)?;
        for (i, step) in steps.iter().enumerate() {
            states = self.matcher().key(&states, &step.keys, step.key).states;
            // The root of JSON in the text only starts the paths, as the
            // card starts them: its name is no key of the record.
            if read.in_text && i == 0 {
                continue;
            }
            // A logical field is a key of the record's fields.
            let carried = match (i, read.in_text, carried) {
                (0, false, Some(carried)) => carried.keys(step.key).map(|keys| self.policy(keys)),
                _ => None,
            };
            let chosen = self.choose(&states, step.key, carried.as_ref());
            if i < last {
                // The walk of the record keeps the whole subtree here.
                if matches!(
                    chosen,
                    Protection::Category(_) | Protection::Secret | Protection::Hidden
                ) {
                    return Some(Protection::Hidden);
                }
                continue;
            }
            let unset = matches!(step.node, Tree::Text(text) if is_unset(text));
            let scalar = matches!(shape(step.node), Shape::Scalar);
            return Some(match chosen {
                Protection::Secret | Protection::Person if unset => Protection::Open,
                Protection::Person if !scalar => Protection::Open,
                chosen => chosen,
            });
        }
        None
    }
}

/// Whether a value read whole, as its original string, would show a part
/// the card replaces or protects on its own: a JWT, Basic credentials, an
/// opaque payload or a decoded object or array, inside a join or under
/// another decoding as well. A decoded scalar is no such part.
fn composite(node: &Tree<NormText>) -> bool {
    match node {
        Tree::Opaque { .. } => true,
        Tree::Decoded { layer, .. } if !enters(*layer) => true,
        Tree::Decoded { decoded, .. } => {
            !matches!(shape(decoded), Shape::Scalar) || composite(decoded)
        }
        Tree::Join(parts) => parts.iter().any(composite),
        _ => false,
    }
}
