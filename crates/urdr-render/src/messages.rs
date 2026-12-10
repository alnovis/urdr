//! `messages` and `message` (mcp.md, "Budget"): text of a log appears only
//! inside a data block. A page of cards is one block, a card one line with
//! its newlines written as `\n`, so a log line cannot pass for another
//! card.

use std::ops::Range;

use urdr_model::id::ExternalId;
use urdr_sanitize::safe::SafeText;
use urdr_sanitize::safe_format;
use urdr_sanitize::sanitize::{SafeMessage, SafeNode};
use urdr_sanitize::token::{LongTokens, Widths};

use crate::fold::{self, Folder};
use crate::text::{Days, block, fence, joined, level, node, width};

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

/// The filters of a `messages` request: as the next page repeats them
/// (`, row=r2, level=error`), and the text `contains` asked for, so a card
/// that does not show it says where it matched.
#[derive(Debug, Clone, Default)]
pub struct Filters<'a> {
    pub repeated: SafeText,
    pub contains: Option<&'a str>,
}

/// A page of cards; `next` is the handle, the filters of the request and
/// the offset to go on with when `total` cards exist past this page.
/// `days`: those of all the handle's messages, whatever a filter leaves, so
/// a page never changes how times read: one day is said above the cards,
/// several put the date in each. `long`: the session's tokens printed with
/// sixteen digits. `card_width`: the profile's, which cuts a card before a
/// token; without it a card is cut at [`CARD`] characters.
#[allow(clippy::too_many_arguments)]
pub fn cards(
    cards: &[(ExternalId, &SafeMessage)],
    total: usize,
    handle: &SafeText,
    filters: &Filters,
    offset: usize,
    days: Days,
    long: &LongTokens,
    card_width: Option<usize>,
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
        match card_width {
            Some(card_width) => line = cut(&line, card_width),
            None if width(&line) > CARD => {
                line = safe_format!(line.truncated(CARD - 3), "...");
            }
            None => {}
        }
        let reason = filters.contains.and_then(|c| {
            matched(
                &line,
                &rendered(*id, message, &self::widths([*message], long)),
                c,
            )
        });
        match reason {
            Some(reason) => safe_format!(line, "\n", reason),
            None => line,
        }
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
            filters.repeated.clone(),
            ", offset=",
            SafeText::from(offset + cards.len()),
            ")"
        );
    }
    out
}

/// The cards `timeline` shows for a small handle (profiles.md, "Messages in
/// the timeline"): the head and the first line of the text, ending with
/// one `...` when the text goes on or the line is cut at `card_width`,
/// never inside a token. In the order and with the ids of `messages`.
pub(crate) fn inline_cards(
    messages: &[SafeMessage],
    days: Days,
    widths: &Widths,
    card_width: usize,
) -> Vec<SafeText> {
    let format = if days.dated() {
        "%Y-%m-%d %H:%M:%S%.3f"
    } else {
        "%H:%M:%S%.3f"
    };
    messages
        .iter()
        .enumerate()
        .map(|(i, message)| {
            let mut line = head(ExternalId::from_position(i), message, widths, format);
            if let Some(text) = &message.text {
                let text = node(text, widths);
                let first = text.lines().next().unwrap_or_default();
                line = safe_format!(line, " | ", first.escaped_newlines());
                // A cut below drops this `...` with the rest of the line.
                if first.as_str().len() < text.as_str().len() {
                    line = safe_format!(line, "...");
                }
            }
            cut(&line, card_width)
        })
        .collect()
}

/// One message: its head outside, its text and fields inside a block, the
/// text cut at `MESSAGE` characters.
pub fn message(id: ExternalId, message: &SafeMessage, long: &LongTokens) -> SafeText {
    rendered(id, message, &widths([message], long)).text
}

/// [`message`] with the values `folders` select folded before the text is
/// cut, and a line under it that counts the folded frames and ends with
/// `unfold`, how to get the message unfolded; without a folded frame,
/// [`message`] as it is.
pub fn folded_message(
    id: ExternalId,
    message: &SafeMessage,
    long: &LongTokens,
    folders: &[Folder],
    unfold: &SafeText,
) -> SafeText {
    // Tokens print as in the whole message, folded frames included.
    let widths = widths([message], long);
    let (folded, counts) = fold::fold(message, folders, &widths);
    let text = rendered(id, &folded, &widths).text;
    if counts.is_empty() {
        return text;
    }
    let counted = counts.iter().map(|c| {
        safe_format!(
            c.name.clone(),
            " ",
            SafeText::from(c.hidden),
            " of ",
            SafeText::from(c.frames)
        )
    });
    safe_format!(
        text,
        "\nfolded frames: ",
        joined(counted, ", "),
        "; full: ",
        unfold.clone()
    )
}

/// One message as [`message`] prints it, the text the filter `contains`
/// searches, with the bytes of its head, its text and its fields.
struct Rendered {
    text: SafeText,
    parts: Vec<(Range<usize>, &'static str)>,
}

const FIELDS: &str = "\n\nfields: ";

fn rendered(id: ExternalId, message: &SafeMessage, widths: &Widths) -> Rendered {
    let head = head(id, message, widths, "%Y-%m-%d %H:%M:%S%.3f");
    let mut parts = vec![(0..head.as_str().len(), "match: ")];
    let Some(text) = &message.text else {
        return Rendered { text: head, parts };
    };
    let mut body = node(text, widths);
    let cut = width(&body) > MESSAGE;
    if cut {
        body = body.truncated(MESSAGE);
    }
    let text_end = body.as_str().len();
    if let Some(fields) = &message.fields {
        body = safe_format!(body, "\n\nfields: ", node(fields, widths));
    }
    // The block opens with its fence and a newline after the head's.
    let start = head.as_str().len() + 1 + fence(&body).as_str().len() + 1;
    parts.push((start..start + text_end, "match: "));
    if message.fields.is_some() {
        parts.push((
            start + text_end + FIELDS.len()..start + body.as_str().len(),
            "match in fields: ",
        ));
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
    Rendered { text: out, parts }
}

/// Characters around a match on the line that shows it, on each side.
const AROUND: usize = 40;
/// The most characters of the match itself on that line.
const MATCHED: usize = 120;

/// The line under a card that does not show what `contains` matched in
/// the message as [`message`] prints it: the first match, with up to
/// `AROUND` characters of its part (head, text or fields) on each side,
/// a token never cut, on one line.
fn matched(card: &SafeText, rendered: &Rendered, contains: &str) -> Option<SafeText> {
    if contains.is_empty() || card.as_str().contains(contains) {
        return None;
    }
    let full = rendered.text.as_str();
    let at = full.find(contains)?;
    let (part, label) = rendered
        .parts
        .iter()
        .find(|(range, _)| range.contains(&at))
        .cloned()
        .unwrap_or((0..full.len(), "match: "));
    let chars = |bytes: usize| full[..bytes].chars().count();
    let (first, last) = (chars(part.start), chars(part.end));
    let start = chars(at);
    let length = contains.chars().count();
    let long = length > MATCHED;
    let (mut from, mut to) = if long {
        (start, start + MATCHED)
    } else {
        (
            start.saturating_sub(AROUND).max(first),
            (start + length + AROUND).min(last.max(start + length)),
        )
    };
    let all: Vec<char> = full.chars().collect();
    if let Some((token, _)) = token_around(&all, from) {
        from = token;
    }
    if let Some((_, token)) = token_around(&all, to) {
        to = token;
    }
    let mut line = safe_format!("  ", SafeText::literal(label));
    if from > first {
        line.push(&SafeText::literal("..."));
    }
    line.push(&rendered.text.chars_between(from, to).escaped_newlines());
    if long {
        line = safe_format!(
            line,
            "... (match cut at ",
            SafeText::from(MATCHED),
            " characters)"
        );
    } else if to < last {
        line.push(&SafeText::literal("..."));
    }
    Some(line)
}

/// At most `chars` characters of `line`, ending with `...` when cut, and
/// cut before a token rather than inside it.
pub(crate) fn cut(line: &SafeText, chars: usize) -> SafeText {
    let all: Vec<char> = line.as_str().chars().collect();
    if all.len() <= chars {
        return line.clone();
    }
    let mut at = chars.saturating_sub(3);
    if let Some((token, _)) = token_around(&all, at) {
        at = token;
    }
    safe_format!(line.chars_between(0, at), "...")
}

/// The characters of a token `<category:hex>` that position `i` of `chars`
/// falls strictly inside, so a cut there would split it.
fn token_around(chars: &[char], i: usize) -> Option<(usize, usize)> {
    if i == 0 || i >= chars.len() {
        return None;
    }
    let start = (i.saturating_sub(48)..i).rev().find(|&j| chars[j] == '<')?;
    let end = (i..chars.len().min(start + 48)).find(|&j| chars[j] == '>')? + 1;
    let inner: String = chars[start + 1..end - 1].iter().collect();
    let (category, hex) = inner.split_once(':')?;
    let token = category.starts_with(|c: char| c.is_ascii_lowercase())
        && category
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && matches!(hex.len(), 12 | 16)
        && hex.chars().all(|c| c.is_ascii_hexdigit());
    token.then_some((start, end))
}
