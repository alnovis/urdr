//! The profile's search terms in a backend's query language, escaped for
//! that language (sources.md, "Declarative HTTP source"). The place a value
//! goes to adds its own layer: URL encoding for parameters, a JSON string
//! for the body.

use urdr_config::http::{Filter, QueryLanguage, SQL_BINDING, sql_identifier};

use crate::Term;

/// `{query}` for a request, the fields a field search fell back from, and
/// the values a SQL search binds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    /// None for `sql` without `{query}`: the key goes as a parameter
    /// instead.
    pub query: Option<String>,
    /// Field searches this language cannot do, done as `contains`.
    pub fallbacks: Vec<String>,
    /// Name and value of each parameter the query binds, `urdr_q0` on.
    pub bindings: Vec<(String, String)>,
}

/// Terms no query can carry: a JSON field outside LogQL, or one joined
/// with another kind of term, which LogQL cannot join with OR; a map entry
/// or a column that is no identifier outside a SQL search with `{query}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unrenderable;

/// The terms joined with OR, each escaped for `language`, and the source's
/// filter joined to them with AND. Loading allows a filter with Lucene
/// only. A SQL template with `{query}` takes [`sql`] instead.
pub fn render(
    language: QueryLanguage,
    terms: &[Term],
    filter: Option<&Filter>,
) -> Result<Rendered, Unrenderable> {
    let json = terms
        .iter()
        .filter(|term| matches!(term, Term::Json { .. }))
        .count();
    if json > 0 && (language != QueryLanguage::Logql || json < terms.len()) {
        return Err(Unrenderable);
    }
    if terms.iter().any(|term| matches!(term, Term::Map { .. })) {
        return Err(Unrenderable);
    }
    let mut fallbacks = Vec::new();
    let query = match language {
        QueryLanguage::Logql if json > 0 => Some(logql_json(terms)),
        QueryLanguage::Lucene => {
            let parts: Vec<String> = terms
                .iter()
                .map(|term| match term {
                    Term::Contains(value) => phrase(value),
                    Term::Prefix(value) => format!("{}*", lucene_term(value)),
                    Term::Field { path, value } => format!("{path}:{}", phrase(value)),
                    Term::Json { .. } | Term::Map { .. } => unreachable!("refused above"),
                })
                .collect();
            let search = match parts.len() {
                1 => parts[0].clone(),
                _ => format!("({})", parts.join(" OR ")),
            };
            Some(match filter {
                None => search,
                Some(filter) => {
                    let condition = format!("{}:{}", filter.field, phrase(&filter.equals));
                    if parts.is_empty() {
                        condition
                    } else {
                        format!("{search} AND {condition}")
                    }
                }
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
                    Term::Json { .. } => unreachable!("rendered apart"),
                    Term::Map { .. } => unreachable!("refused above"),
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
    Ok(Rendered {
        query,
        fallbacks,
        bindings: Vec::new(),
    })
}

/// `{query}` of a SQL template: the terms joined with OR inside
/// parentheses, so an AND around it keeps every branch, `(true)` for none.
/// Every value, and every key of a map, is bound as a parameter, never
/// written into the query. A column is an identifier, its value compared
/// as text as the core compares a field; a map entry must be present, its
/// type's default value never matching. Text is looked for in `Body`, the
/// column of the OpenTelemetry schema; a prefix as a substring, which
/// keeps everything the core's check keeps.
pub fn sql(terms: &[Term]) -> Result<Rendered, Unrenderable> {
    let mut bindings: Vec<(String, String)> = Vec::new();
    let mut bind = |value: &str| {
        let name = format!("{SQL_BINDING}{}", bindings.len());
        let placeholder = format!("{{{name}:String}}");
        bindings.push((name, value.to_string()));
        placeholder
    };
    let mut parts = Vec::new();
    for term in terms {
        parts.push(match term {
            Term::Contains(value) | Term::Prefix(value) => {
                format!("position(Body, {}) > 0", bind(value))
            }
            Term::Field { path, value } if sql_identifier(path) => {
                format!("toString({path}) = {}", bind(value))
            }
            Term::Map {
                column,
                entry,
                value,
            } if sql_identifier(column) => {
                let key = bind(entry);
                format!(
                    "(mapContains({column}, {key}) AND toString({column}[{key}]) = {})",
                    bind(value)
                )
            }
            Term::Field { .. } | Term::Map { .. } | Term::Json { .. } => {
                return Err(Unrenderable);
            }
        });
    }
    let query = match parts.is_empty() {
        true => "(true)".to_string(),
        false => format!("({})", parts.join(" OR ")),
    };
    Ok(Rendered {
        query: Some(query),
        fallbacks: Vec::new(),
        bindings,
    })
}

/// Whether `name` is a label the JSON search keeps for itself,
/// `urdr_search_N` or `urdr_search_N_extracted`: such a query drops it
/// from its streams, so every LogQL answer loses it before the map.
pub fn reserved_label(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("urdr_search_") else {
        return false;
    };
    let n = rest.strip_suffix("_extracted").unwrap_or(rest);
    !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
}

/// JSON fields of the line, joined with OR: each path extracted under a
/// label of its own, `urdr_search_N`, then compared. No line filter
/// before: the raw line may write a value with JSON escapes. A stream
/// label of that name would win over the extracted one, which Loki then
/// names `urdr_search_N_extracted`: both are dropped first, and both
/// compared. Dropped again after, so the answer carries neither and a
/// message has the fields a text search would give it.
fn logql_json(terms: &[Term]) -> String {
    let mut paths: Vec<&str> = Vec::new();
    let mut compared: Vec<String> = Vec::new();
    for term in terms {
        let Term::Json { path, value } = term else {
            continue;
        };
        let n = match paths.iter().position(|p| p == path) {
            Some(n) => n,
            None => {
                paths.push(path);
                paths.len() - 1
            }
        };
        let value = logql_string(value);
        compared.push(format!(
            "urdr_search_{n} = {value} or urdr_search_{n}_extracted = {value}"
        ));
    }
    let dropped: Vec<String> = (0..paths.len())
        .map(|n| format!("urdr_search_{n}, urdr_search_{n}_extracted"))
        .collect();
    let extracted: Vec<String> = paths
        .iter()
        .enumerate()
        .map(|(n, path)| format!("urdr_search_{n}={}", logql_string(path)))
        .collect();
    let dropped = dropped.join(", ");
    format!(
        "| drop {dropped} | json {} | {} | drop {dropped}",
        extracted.join(", "),
        compared.join(" or ")
    )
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
        let rendered = render(QueryLanguage::Lucene, &terms(), None).unwrap();
        assert_eq!(
            rendered.query.as_deref(),
            Some(r#"("a\"b\\c|d.e" OR a\"b\\c\|d.e_* OR store.id:"a\"b\\c|d.e")"#)
        );
        assert!(rendered.fallbacks.is_empty());
        assert_eq!(key(QueryLanguage::Lucene, NASTY), r#"a\"b\\c\|d.e"#);
    }

    #[test]
    fn logql_escapes_the_regex_then_the_string_and_falls_back_from_fields() {
        let rendered = render(QueryLanguage::Logql, &terms(), None).unwrap();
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
        let rendered = render(QueryLanguage::Sql, &terms(), None).unwrap();
        assert_eq!(rendered.query, None);
        assert_eq!(rendered.fallbacks, ["store.id"]);
        assert_eq!(key(QueryLanguage::Sql, NASTY), NASTY);
    }

    #[test]
    fn one_term_needs_no_parentheses() {
        let one = render(
            QueryLanguage::Lucene,
            &[Term::Contains("1042".into())],
            None,
        )
        .unwrap();
        assert_eq!(one.query.as_deref(), Some("\"1042\""));
    }

    #[test]
    fn a_filter_joins_the_search_with_and_and_stands_alone_without_one() {
        let filter = Filter {
            field: "env".into(),
            equals: NASTY.into(),
        };
        let one = render(
            QueryLanguage::Lucene,
            &[Term::Contains("1042".into())],
            Some(&filter),
        )
        .unwrap();
        assert_eq!(
            one.query.as_deref(),
            Some(r#""1042" AND env:"a\"b\\c|d.e""#)
        );
        let all = render(QueryLanguage::Lucene, &terms(), Some(&filter)).unwrap();
        assert!(
            all.query
                .as_deref()
                .unwrap()
                .ends_with(r#") AND env:"a\"b\\c|d.e""#)
        );
        let alone = render(QueryLanguage::Lucene, &[], Some(&filter)).unwrap();
        assert_eq!(alone.query.as_deref(), Some(r#"env:"a\"b\\c|d.e""#));
    }

    fn json(path: &str, value: &str) -> Term {
        Term::Json {
            path: path.into(),
            value: value.into(),
        }
    }

    #[test]
    fn logql_extracts_each_json_path_once_under_both_names_with_no_line_filter() {
        let one = render(QueryLanguage::Logql, &[json("order.id", "1042")], None).unwrap();
        assert_eq!(
            one.query.as_deref(),
            Some(
                r#"| drop urdr_search_0, urdr_search_0_extracted | json urdr_search_0="order.id" | urdr_search_0 = "1042" or urdr_search_0_extracted = "1042" | drop urdr_search_0, urdr_search_0_extracted"#
            )
        );
        assert!(one.fallbacks.is_empty());
        // A batch of values of one path, and a second path.
        let many = render(
            QueryLanguage::Logql,
            &[
                json("trace", "t1"),
                json("trace", NASTY),
                json("order.id", "7"),
            ],
            None,
        )
        .unwrap();
        assert_eq!(
            many.query.as_deref(),
            Some(concat!(
                r#"| drop urdr_search_0, urdr_search_0_extracted, urdr_search_1, urdr_search_1_extracted"#,
                r#" | json urdr_search_0="trace", urdr_search_1="order.id""#,
                r#" | urdr_search_0 = "t1" or urdr_search_0_extracted = "t1""#,
                r#" or urdr_search_0 = "a\"b\\c|d.e" or urdr_search_0_extracted = "a\"b\\c|d.e""#,
                r#" or urdr_search_1 = "7" or urdr_search_1_extracted = "7""#,
                r#" | drop urdr_search_0, urdr_search_0_extracted, urdr_search_1, urdr_search_1_extracted"#,
            ))
        );
    }

    fn map(column: &str, entry: &str, value: &str) -> Term {
        Term::Map {
            column: column.into(),
            entry: entry.into(),
            value: value.into(),
        }
    }

    #[test]
    fn sql_binds_every_value_and_key_and_keeps_its_terms_in_parentheses() {
        let rendered = sql(&[
            Term::Contains(NASTY.into()),
            Term::Prefix("1042".into()),
            Term::Field {
                path: "TraceId".into(),
                value: "t1".into(),
            },
            map("LogAttributes", "order.id", NASTY),
        ])
        .unwrap();
        assert_eq!(
            rendered.query.as_deref(),
            Some(concat!(
                "(position(Body, {urdr_q0:String}) > 0",
                " OR position(Body, {urdr_q1:String}) > 0",
                " OR toString(TraceId) = {urdr_q2:String}",
                " OR (mapContains(LogAttributes, {urdr_q3:String})",
                " AND toString(LogAttributes[{urdr_q3:String}]) = {urdr_q4:String}))",
            ))
        );
        let bound = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect()
        };
        assert_eq!(
            rendered.bindings,
            bound(&[
                ("urdr_q0", NASTY),
                ("urdr_q1", "1042"),
                ("urdr_q2", "t1"),
                ("urdr_q3", "order.id"),
                ("urdr_q4", NASTY),
            ])
        );
        assert!(rendered.fallbacks.is_empty());
        // One term is in parentheses too: an AND around it keeps it.
        let one = sql(&[Term::Contains("1042".into())]).unwrap();
        assert_eq!(
            one.query.as_deref(),
            Some("(position(Body, {urdr_q0:String}) > 0)")
        );
        let none = sql(&[]).unwrap();
        assert_eq!(none.query.as_deref(), Some("(true)"));
        assert!(none.bindings.is_empty());
    }

    #[test]
    fn sql_refuses_a_column_that_is_no_identifier_and_a_json_field() {
        for term in [
            Term::Field {
                path: "a.b".into(),
                value: "1".into(),
            },
            Term::Field {
                path: "x) OR (1".into(),
                value: "1".into(),
            },
            map("Log-Attributes", "k", "v"),
            json("order.id", "1042"),
        ] {
            assert_eq!(
                sql(std::slice::from_ref(&term)),
                Err(Unrenderable),
                "{term:?}"
            );
        }
        // A map entry outside a SQL search with {query}.
        for language in [
            QueryLanguage::Lucene,
            QueryLanguage::Logql,
            QueryLanguage::Sql,
        ] {
            assert_eq!(
                render(language, &[map("LogAttributes", "k", "v")], None),
                Err(Unrenderable)
            );
        }
    }

    #[test]
    fn the_labels_of_the_json_search_are_its_numbered_names_alone() {
        for name in ["urdr_search_0", "urdr_search_17", "urdr_search_0_extracted"] {
            assert!(reserved_label(name), "{name}");
        }
        for name in [
            "urdr_search_",
            "urdr_search__extracted",
            "urdr_search_x",
            "urdr_search_0_extracted_extracted",
            "urdr_search_1a",
            "my_urdr_search_0",
        ] {
            assert!(!reserved_label(name), "{name}");
        }
    }

    #[test]
    fn a_json_field_outside_logql_or_beside_another_term_is_never_rendered() {
        for language in [QueryLanguage::Lucene, QueryLanguage::Sql] {
            assert_eq!(
                render(language, &[json("order.id", "1042")], None),
                Err(Unrenderable)
            );
        }
        let mixed = [json("order.id", "1042"), Term::Contains("1042".into())];
        assert_eq!(
            render(QueryLanguage::Logql, &mixed, None),
            Err(Unrenderable)
        );
    }
}
