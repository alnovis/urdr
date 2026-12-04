//! Strings of the analysis lane.

use crate::id::InternalId;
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
    /// A group whose value was read from a field, or cut from such a value:
    /// the sanitizer can apply what protects that field. A value standing
    /// for several rows, as a link or a check does, names in `reads` every
    /// field those rows read it from, which decide whether and as what it
    /// shows; `own` is the read of the value shown itself, none when that
    /// one came from the text, which decides what a token is made of.
    Field {
        group: String,
        reads: Vec<FieldRef>,
        own: Option<FieldRef>,
    },
    /// The service name of a message.
    Service,
    /// The requested key, written as `<key>` in output.
    Key,
}

/// A range a gaps check found missing, as the engine builds it: its
/// numbers, and every field the numbers just below and above it were read
/// from, in all the rows holding them. The sanitizer keeps the numbers only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gap {
    pub first: i128,
    pub last: i128,
    pub reads: Vec<FieldRef>,
}

/// A field of one message a value was read from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FieldRef {
    /// The record the message was made of, by its content: it stays the
    /// same through sorting, and never goes out.
    pub message: InternalId,
    /// The path as the rule wrote it.
    pub path: String,
    /// Whether the path goes into JSON inside the text, under the rule's
    /// root, rather than into the structured fields.
    pub in_text: bool,
}
