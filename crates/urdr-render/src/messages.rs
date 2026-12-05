//! `messages` and `message` (mcp.md, "Budget"): text of a log appears only
//! inside a data block. A page of cards is one block, a card one line with
//! its newlines written as `\n`, so a log line cannot pass for another
//! card.

use urdr_model::id::ExternalId;
use urdr_sanitize::safe::SafeText;
use urdr_sanitize::safe_format;
use urdr_sanitize::sanitize::{SafeMessage, SafeNode};
use urdr_sanitize::token::{LongTokens, Widths};

use crate::text::{Days, block, level, node, width};

/// The most characters of a card line.
pub const CARD: usize = 200;
/// The most characters of the text of one `message`.
pub const MESSAGE: usize = 20_000;

pub(crate) fn add_tokens(node: &SafeNode, widths: &mut Widths) {
    match node {
        SafeNode::Object { entries, .. } => {
            for (key, value) in entries {
                if let urdr_sanitize::sanitize::SafeKey::Token(token) = key {
                    widths.add(token);
                }
                add_tokens(value, widths);
            }
        }
        SafeNode::Array(items) | SafeNode::Join(items) => {
            items.iter().for_each(|i| add_tokens(i, widths));
        }
        SafeNode::Text(pieces) => {
            for piece in pieces {
                if let urdr_sanitize::detect::Piece::Token(token) = piece {
                    widths.add(token);
                }
            }
        }
        SafeNode::Token(token) => widths.add(token),
        SafeNode::Number(_) | SafeNode::Bool(_) | SafeNode::Null | SafeNode::Key => {}
    }
}

fn widths<'a>(messages: impl IntoIterator<Item = &'a SafeMessage>, long: &LongTokens) -> Widths {
    let mut widths = Widths::with_long(long.clone());
    for message in messages {
        add_tokens(&message.service, &mut widths);
        message.text.iter().for_each(|t| add_tokens(t, &mut widths));
        message
            .fields
            .iter()
            .for_each(|f| add_tokens(f, &mut widths));
    }
    widths
}

fn head(id: ExternalId, message: &SafeMessage, widths: &Widths, format: &'static str) -> SafeText {
    safe_format!(
        SafeText::from(id),
        " ",
        SafeText::time(message.time, format),
        " ",
        node(&message.service, widths),
        " ",
        level(message.level)
    )
}

/// A page of cards; `next` is the handle, the filters of the request
/// (`, row=r2, level=error`) and the offset to go on with when `total`
/// cards exist past this page. `days`: those of all the handle's messages,
/// whatever a filter leaves, so a page never changes how times read: one
/// day is said above the cards, several put the date in each. `long`: the
/// session's tokens printed with sixteen digits.
pub fn cards(
    cards: &[(ExternalId, &SafeMessage)],
    total: usize,
    handle: &SafeText,
    filters: &SafeText,
    offset: usize,
    days: Days,
    long: &LongTokens,
) -> SafeText {
    if cards.is_empty() {
        return SafeText::literal("no messages match");
    }
    let format = if days.dated() {
        "%Y-%m-%d %H:%M:%S%.3f"
    } else {
        "%H:%M:%S%.3f"
    };
    let widths = widths(cards.iter().map(|(_, m)| *m), long);
    let lines = cards.iter().map(|(id, message)| {
        let mut line = head(*id, message, &widths, format);
        if let Some(text) = &message.text {
            line = safe_format!(line, " | ", node(text, &widths).escaped_newlines());
        }
        if width(&line) > CARD {
            line = safe_format!(line.truncated(CARD - 3), "...");
        }
        line
    });
    let body = crate::text::joined(lines, "\n");
    // In rules-only mode there is no text, so no block is needed.
    let has_text = cards.iter().any(|(_, m)| m.text.is_some());
    let mut out = if has_text { block(&body) } else { body };
    if let Some(date) = days.date() {
        out = safe_format!("messages on ", date, " UTC\n", out);
    }
    if offset + cards.len() < total {
        out = safe_format!(
            out,
            "\nshown ",
            SafeText::from(cards.len()),
            " of ",
            SafeText::from(total),
            ", next: messages(",
            handle.clone(),
            filters.clone(),
            ", offset=",
            SafeText::from(offset + cards.len()),
            ")"
        );
    }
    out
}

/// One message: its head outside, its text and fields inside a block, the
/// text cut at `MESSAGE` characters.
pub fn message(id: ExternalId, message: &SafeMessage, long: &LongTokens) -> SafeText {
    let widths = widths([message], long);
    let head = head(id, message, &widths, "%Y-%m-%d %H:%M:%S%.3f");
    let Some(text) = &message.text else {
        return head;
    };
    let mut body = node(text, &widths);
    let cut = width(&body) > MESSAGE;
    if cut {
        body = body.truncated(MESSAGE);
    }
    if let Some(fields) = &message.fields {
        body = safe_format!(body, "\n\nfields: ", node(fields, &widths));
    }
    let mut out = safe_format!(head, "\n", block(&body));
    if cut {
        out = safe_format!(
            out,
            "\ntext cut at ",
            SafeText::from(MESSAGE),
            " characters"
        );
    }
    out
}
