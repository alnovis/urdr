//! The way of a fetch through the app (sources.md, "Logical fields"): the
//! terms the backend is asked for apart from those every message is checked
//! against exactly, the same for the first fetch, a row filter's search,
//! every expansion batch and the data probe.

use urdr_config::http::{FieldSearch, HttpSource, QueryLanguage};
use urdr_config::logical;
use urdr_config::profile::{FieldNames, Profile};
use urdr_config::source::Source as SourceConfig;
use urdr_source::{Notice, Term};

/// How one profile's terms go to one source.
pub(crate) struct Terms<'a> {
    /// The source whose logical fields the profile names, if it does.
    logical: Option<&'a HttpSource>,
}

/// The terms of one fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Prepared {
    /// What the backend is asked for.
    pub backend: Vec<Term>,
    /// What every message returned is checked against exactly.
    pub local: Vec<Term>,
    /// Logical fields looked for in the text, by name, each once.
    pub as_text: Vec<String>,
}

impl<'a> Terms<'a> {
    /// The terms of `profile` on source `name`, after the pair is checked,
    /// before any request: the problems `urd profile check --source` names
    /// when the profile asks for logical fields the source does not give.
    pub(crate) fn new(
        profile: &Profile,
        name: &str,
        source: &'a SourceConfig,
    ) -> Result<Self, Vec<String>> {
        let problems = logical::check(profile, name, source);
        if !problems.is_empty() {
            return Err(problems);
        }
        let logical = match (profile.field_names, source) {
            (Some(FieldNames::Logical), SourceConfig::Http(http)) => Some(http.as_ref()),
            _ => None,
        };
        Ok(Self { logical })
    }

    /// The backend's terms and the exact ones; a profile naming the
    /// collector's fields sends what it checks.
    pub(crate) fn prepare(&self, terms: Vec<Term>) -> Prepared {
        let Some(http) = self.logical else {
            return Prepared {
                backend: terms.clone(),
                local: terms,
                as_text: Vec::new(),
            };
        };
        let mut as_text: Vec<String> = Vec::new();
        let backend = terms
            .iter()
            .map(|term| {
                let Term::Field { path, value } = term else {
                    return term.clone();
                };
                match http
                    .fields
                    .get(path)
                    .and_then(|field| field.search.as_ref())
                {
                    Some(FieldSearch::Field(backend)) => Term::Field {
                        path: backend.clone(),
                        value: value.clone(),
                    },
                    Some(FieldSearch::Text) => {
                        if !as_text.contains(path) {
                            as_text.push(path.clone());
                        }
                        Term::Contains(value.clone())
                    }
                    // Refused by the pair check: a field a fetch selects
                    // by has a search.
                    None => term.clone(),
                }
            })
            .collect();
        Prepared {
            backend,
            local: terms,
            as_text,
        }
    }

    /// The notices of logical fields looked for in the text, `fields`
    /// named as the profile names them, each once.
    pub(crate) fn notices(&self, fields: &[String]) -> Vec<Notice> {
        let Some(http) = self.logical else {
            return Vec::new();
        };
        let language: QueryLanguage = http.query;
        fields
            .iter()
            .map(|field| Notice::FieldAsText {
                field: field.clone(),
                language,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
