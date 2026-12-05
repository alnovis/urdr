//! The way of a fetch through the app (sources.md, "Logical fields"): the
//! terms the backend is asked for apart from those every message is checked
//! against exactly, the same for the first fetch, a row filter's search,
//! every expansion batch and the data probe.

use urdr_config::config::Config;
use urdr_config::http::{FieldSearch, Filter, HttpSource};
use urdr_config::logical::{self, Carried};
use urdr_config::profile::{FieldNames, Profile};
use urdr_config::source::Source as SourceConfig;
use urdr_model::id::{Content, InternalId, Scope};
use urdr_model::message::Message;
use urdr_source::file::{matches, passes};
use urdr_source::{Notice, Term};

/// How one profile's terms go to one source.
pub(crate) struct Terms<'a> {
    /// The source whose logical fields the profile names, if it does.
    logical: Option<&'a HttpSource>,
}

/// A logical field a fetch would select by, which the source gives no
/// search for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NotSearched(pub String);

/// The notices of a second fetch joined to the first's: a text search is
/// named once for the whole call, whichever fetch made it.
pub(crate) fn join_notices(notices: &mut Vec<Notice>, more: Vec<Notice>) {
    for notice in more {
        let repeated = matches!(
            notice,
            Notice::FieldAsText { .. } | Notice::FieldDeclaredText { .. }
        ) && notices.contains(&notice);
        if !repeated {
            notices.push(notice);
        }
    }
}

/// A message a fetch keeps, under the id of what the source returned.
#[derive(Debug, Clone)]
pub(crate) struct Record {
    pub id: InternalId,
    /// With only the declared fields, under their logical names, for a
    /// profile naming them; as returned otherwise.
    pub message: Message,
    /// Declared fields left out of it as objects or arrays, by logical
    /// name.
    pub dropped: Vec<String>,
    /// The collector's keys each logical field was read by, for a profile
    /// naming them: the field keeps the protection they gave it.
    pub carried: Option<Carried>,
}

/// Records in the order of `identify`, by the ids they carry: whole, so
/// what a record holds beside its message stays with it.
pub(crate) fn sort(records: &mut [Record]) {
    records.sort_by_key(|r| urdr_model::id::order(r.id, &r.message));
}

/// The pairs the engine takes, from sorted records.
pub(crate) fn pairs(records: &[Record]) -> Vec<(InternalId, Message)> {
    records.iter().map(|r| (r.id, r.message.clone())).collect()
}

/// The records of a fetch and what the header says of it.
#[derive(Debug, Default)]
pub(crate) struct Page {
    pub records: Vec<Record>,
    pub notices: Vec<Notice>,
}

/// One page of a source after the app's checks.
#[derive(Debug, Default)]
pub(crate) struct Kept {
    pub records: Vec<Record>,
    /// Failed the source's filter.
    pub filtered: usize,
    /// Failed the exact check of the terms.
    pub unmatched: usize,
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
    /// for the pair.
    pub(crate) fn new(
        config: &Config,
        profile: &Profile,
        name: &str,
        source: &'a SourceConfig,
    ) -> Result<Self, Vec<String>> {
        let problems = logical::pair(config, profile, name, source);
        if !problems.is_empty() {
            return Err(problems);
        }
        let logical = match (profile.field_names, source) {
            (Some(FieldNames::Logical), SourceConfig::Http(http)) => Some(http.as_ref()),
            _ => None,
        };
        Ok(Self { logical })
    }

    /// The logical fields the source declares, by name, for a profile
    /// naming them.
    pub(crate) fn declared(&self) -> Option<impl Iterator<Item = &'a str>> {
        self.logical
            .map(|http| http.fields.keys().map(String::as_str))
    }

    /// The backend's terms and the exact ones; a profile naming the
    /// collector's fields sends what it checks. A logical field without a
    /// search the source declares is an error, never sent as it is: the
    /// terms may come from anywhere, not only what the pair check saw.
    pub(crate) fn prepare(&self, terms: Vec<Term>) -> Result<Prepared, NotSearched> {
        let Some(http) = self.logical else {
            return Ok(Prepared {
                backend: terms.clone(),
                local: terms,
                as_text: Vec::new(),
            });
        };
        let mut as_text: Vec<String> = Vec::new();
        let backend = terms
            .iter()
            .map(|term| {
                let Term::Field { path, value } = term else {
                    return Ok(term.clone());
                };
                match http
                    .fields
                    .get(path)
                    .and_then(|field| field.search.as_ref())
                {
                    Some(FieldSearch::Field(backend)) => Ok(Term::Field {
                        path: backend.clone(),
                        value: value.clone(),
                    }),
                    Some(FieldSearch::Text) => {
                        if !as_text.contains(path) {
                            as_text.push(path.clone());
                        }
                        Ok(Term::Contains(value.clone()))
                    }
                    Some(FieldSearch::Entry { field, entry }) => Ok(Term::Map {
                        column: field.clone(),
                        entry: entry.clone(),
                        value: value.clone(),
                    }),
                    Some(FieldSearch::Json(at)) => Ok(Term::Json {
                        path: at.clone(),
                        value: value.clone(),
                    }),
                    None => Err(NotSearched(path.clone())),
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        // One query joins a JSON field with another JSON field only.
        let json = |term: &Term| matches!(term, Term::Json { .. });
        if backend.iter().any(json) && !backend.iter().all(json) {
            let named = terms.iter().find_map(|term| match term {
                Term::Field { path, .. } => Some(path.clone()),
                _ => None,
            });
            return Err(NotSearched(named.unwrap_or_default()));
        }
        Ok(Prepared {
            backend,
            local: terms,
            as_text,
        })
    }

    /// What a page of the source gives: the source's filter on the fields
    /// as the collector names them, the id of the message as returned,
    /// the logical fields alone for a profile naming them, then the exact
    /// check of `local`. Identical messages are counted in `scope` only
    /// when kept, so one left out by a batch's terms does not move the id
    /// of its copy another batch keeps.
    pub(crate) fn keep(
        &self,
        messages: Vec<Message>,
        filter: Option<&Filter>,
        local: &[Term],
        scope: &mut Scope,
    ) -> Kept {
        let mut kept = Kept::default();
        for message in messages {
            if !passes(&message, filter) {
                kept.filtered += 1;
                continue;
            }
            let content = Content::of(&message);
            let (message, dropped, carried) = match self.logical {
                Some(http) => {
                    let normalized = logical::normalize(&http.fields, message);
                    (
                        normalized.message,
                        normalized.dropped,
                        Some(normalized.carried),
                    )
                }
                None => (message, Vec::new(), None),
            };
            if !matches(&message, local) {
                kept.unmatched += 1;
                continue;
            }
            kept.records.push(Record {
                id: scope.id(content),
                message,
                dropped,
                carried,
            });
        }
        kept
    }

    /// The notices of logical fields looked for in the text, `fields`
    /// named as the profile names them, each once.
    pub(crate) fn notices(&self, fields: &[String]) -> Vec<Notice> {
        if self.logical.is_none() {
            return Vec::new();
        }
        fields
            .iter()
            .map(|field| Notice::FieldDeclaredText {
                field: field.clone(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
