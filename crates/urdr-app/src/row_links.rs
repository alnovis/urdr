//! Row links (profiles.md, "Row links"): tokens of the `correlate`
//! categories that occur in two rows or more, a pure function of the
//! sanitized messages and the rows' membership.

use std::collections::{BTreeMap, BTreeSet};

use urdr_render::RowLink;
use urdr_sanitize::detect::Piece;
use urdr_sanitize::sanitize::{SafeKey, SafeMessage, SafeNode};
use urdr_sanitize::token::Token;

/// At most this many links, each with at most this many rows.
const LIMIT: usize = 10;

pub(crate) fn row_links(
    messages: &[SafeMessage],
    rows: &[Vec<usize>],
    correlate: &[String],
) -> Vec<RowLink> {
    let mut found: BTreeMap<Token, BTreeSet<usize>> = BTreeMap::new();
    for (row, members) in rows.iter().enumerate() {
        for &position in members {
            let Some(message) = messages.get(position) else {
                continue;
            };
            let mut tokens = Vec::new();
            collect(&message.service, &mut tokens);
            message.text.iter().for_each(|t| collect(t, &mut tokens));
            message.fields.iter().for_each(|f| collect(f, &mut tokens));
            for token in tokens {
                if correlate.iter().any(|c| c == token.category()) {
                    found.entry(token).or_default().insert(row);
                }
            }
        }
    }
    let mut links: Vec<RowLink> = found
        .into_iter()
        .filter(|(_, rows)| rows.len() > 1)
        .map(|(token, rows)| RowLink {
            token,
            rows: rows.into_iter().collect(),
        })
        .collect();
    // The most widespread first; the sort is stable over token order.
    links.sort_by_key(|link| std::cmp::Reverse(link.rows.len()));
    links.truncate(LIMIT);
    for link in &mut links {
        link.rows.truncate(LIMIT);
    }
    links
}

fn collect(node: &SafeNode, out: &mut Vec<Token>) {
    match node {
        SafeNode::Object { entries, .. } => {
            for (key, value) in entries {
                if let SafeKey::Token(token) = key {
                    out.push(token.clone());
                }
                collect(value, out);
            }
        }
        SafeNode::Array(items) | SafeNode::Join(items) => {
            items.iter().for_each(|i| collect(i, out));
        }
        SafeNode::Text(pieces) => out.extend(pieces.iter().filter_map(|p| match p {
            Piece::Token(token) => Some(token.clone()),
            _ => None,
        })),
        SafeNode::Token(token) => out.push(token.clone()),
        SafeNode::Number(_) | SafeNode::Bool(_) | SafeNode::Null | SafeNode::Key => {}
    }
}
