//! Strings of the analysis lane.

use crate::id::ExternalId;
use crate::norm::NormText;

/// A raw string with its origin. The sanitizer needs the origin to apply a
/// group's type or category (profiles.md, "Group values in output").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raw {
    pub text: NormText,
    pub origin: Origin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// A named group of a profile rule.
    Group(String),
    /// A group whose value was read from a field of one message, or cut
    /// from such a value: the sanitizer can apply what protects that field.
    Field { group: String, field: FieldRef },
    /// The service name of a message.
    Service,
    /// The requested key, written as `<key>` in output.
    Key,
}

/// A field of one message a value was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldRef {
    /// The message, as the report's events and rows name it.
    pub message: ExternalId,
    /// The path as the rule wrote it.
    pub path: String,
    /// Whether the path goes into JSON inside the text, under the rule's
    /// root, rather than into the structured fields.
    pub in_text: bool,
}
