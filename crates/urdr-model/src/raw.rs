//! Strings of the analysis lane.

/// A raw string with its origin. The sanitizer needs the origin to apply a
/// group's type or category (profiles.md, "Group values in output").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raw {
    pub text: String,
    pub origin: Origin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// A named group of a profile rule.
    Group(String),
    /// A field of the normalized message, or a path into a decoded tree.
    Field(String),
    /// The service name of a message.
    Service,
    /// The requested key, written as `<key>` in output.
    Key,
}
