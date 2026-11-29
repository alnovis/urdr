//! The profile's search terms in a backend's query language, escaped for
//! that language (sources.md, "Declarative HTTP source"). The place a value
//! goes to adds its own layer: URL encoding for parameters, a JSON string
//! for the body.

use urdr_config::http::QueryLanguage;

use crate::Term;

/// `{query}` for a request, and the fields a field search fell back from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    /// None for `sql`: the key goes as a parameter instead.
    pub query: Option<String>,
    /// Field searches this language cannot do, done as `contains`.
    pub fallbacks: Vec<String>,
}

/// The terms joined with OR, each escaped for `language`.
pub fn render(language: QueryLanguage, terms: &[Term]) -> Rendered {
    let mut fallbacks = Vec::new();
    let query = match language {
        QueryLanguage::Lucene => {
            let parts: Vec<String> = terms
                .iter()
                .map(|term| match term {
                    Term::Contains(value) => phrase(value),
                    Term::Prefix(value) => format!("{}*", lucene_term(value)),
                    Term::Field { path, value } => format!("{path}:{}", phrase(value)),
                })
                .collect();
            Some(match parts.len() {
                1 => parts[0].clone(),
                _ => format!("({})", parts.join(" OR ")),
            })
        }
        QueryLanguage::Logql => {
            let alternatives: Vec<String> = terms
                .iter()
                .map(|term| match term {
                    Term::Contains(value) | Term::Prefix(value) => regex::escape(value),
                    Term::Field { path, value } => {
                        fallbacks.push(path.clone());
                        regex::escape(value)
                    }
                })
                .collect();
            Some(format!("|~ {}", logql_string(&alternatives.join("|"))))
        }
        QueryLanguage::Sql => {
            fallbacks.extend(terms.iter().filter_map(|term| match term {
                Term::Field { path, .. } => Some(path.clone()),
                _ => None,
            }));
            None
        }
    };
    Rendered { query, fallbacks }
}

/// `{key}`: a Lucene term, the body of a LogQL string, or the plain value
/// for `sql`, where it goes only as a parameter.
pub fn key(language: QueryLanguage, key: &str) -> String {
    match language {
        QueryLanguage::Lucene => lucene_term(key),
        QueryLanguage::Logql => {
            let quoted = logql_string(key);
            quoted[1..quoted.len() - 1].to_string()
        }
        QueryLanguage::Sql => key.to_string(),
    }
}

/// A Lucene phrase: quotes and backslashes escaped inside quotes.
fn phrase(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

/// A Lucene term: every character of the query syntax and whitespace
/// escaped with a backslash.
fn lucene_term(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if c.is_whitespace() || "+-=&|><!(){}[]^\"~*?:\\/".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A LogQL double-quoted string.
fn logql_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key with characters every language must escape.
    const NASTY: &str = r#"a"b\c|d.e"#;

    fn terms() -> Vec<Term> {
        vec![
            Term::Contains(NASTY.into()),
            Term::Prefix(format!("{NASTY}_")),
            Term::Field {
                path: "store.id".into(),
                value: NASTY.into(),
            },
        ]
    }

    #[test]
    fn lucene_quotes_phrases_and_escapes_terms() {
        let rendered = render(QueryLanguage::Lucene, &terms());
        assert_eq!(
            rendered.query.as_deref(),
            Some(r#"("a\"b\\c|d.e" OR a\"b\\c\|d.e_* OR store.id:"a\"b\\c|d.e")"#)
        );
        assert!(rendered.fallbacks.is_empty());
        assert_eq!(key(QueryLanguage::Lucene, NASTY), r#"a\"b\\c\|d.e"#);
    }

    #[test]
    fn logql_escapes_the_regex_then_the_string_and_falls_back_from_fields() {
        let rendered = render(QueryLanguage::Logql, &terms());
        // RE2: \ | . escaped; then the LogQL string doubles every backslash
        // and escapes the quote.
        assert_eq!(
            rendered.query.as_deref(),
            Some(r#"|~ "a\"b\\\\c\\|d\\.e|a\"b\\\\c\\|d\\.e_|a\"b\\\\c\\|d\\.e""#)
        );
        assert_eq!(rendered.fallbacks, ["store.id"]);
        assert_eq!(key(QueryLanguage::Logql, NASTY), r#"a\"b\\c|d.e"#);
    }

    #[test]
    fn sql_builds_no_query_and_passes_the_key_as_it_is() {
        let rendered = render(QueryLanguage::Sql, &terms());
        assert_eq!(rendered.query, None);
        assert_eq!(rendered.fallbacks, ["store.id"]);
        assert_eq!(key(QueryLanguage::Sql, NASTY), NASTY);
    }

    #[test]
    fn one_term_needs_no_parentheses() {
        let one = render(QueryLanguage::Lucene, &[Term::Contains("1042".into())]);
        assert_eq!(one.query.as_deref(), Some("\"1042\""));
    }
}
