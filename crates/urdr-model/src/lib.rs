//! Data model of urdr: messages, trees, paths, `Report<T>`, ids. Construction
//! and traversal only, no logic.
//!
//! Must not depend on any other crate of the workspace.

pub mod id;
pub mod message;
pub mod norm;
pub mod raw;
pub mod report;
pub mod tree;
