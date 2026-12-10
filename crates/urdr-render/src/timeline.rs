//! The `timeline` response (mcp.md, "Output"): header, then checks, trace,
//! rows, events that found no row, row links and services in that fixed
//! order, which is also the order they give way to the budget.

use std::collections::BTreeSet;

use jiff::{SignedDuration, Timestamp};
use urdr_config::profile::{Check, Create, Format, Profile, Role, Section as Layout};
use urdr_config::template;
use urdr_model::id::ExternalId;
use urdr_model::report::{Cell, Event, EventRef, Finding, Outcome, Part, Row};
use urdr_sanitize::detect::Piece;
use urdr_sanitize::report::{SafeReport, SafeValue, TEXT_LIMIT};
use urdr_sanitize::safe::SafeText;
use urdr_sanitize::safe_format;
use urdr_sanitize::sanitize::{SafeMessage, SafeNode};
use urdr_sanitize::token::{LongTokens, Token, Widths};

use crate::text::{Days, block, delay, duration, fence, joined, padded, time, value, width};

/// What a `timeline` page shows.
pub struct Timeline<'a> {
    /// The header lines, built by the app (handle, epoch, key, window).
    pub header: SafeText,
    pub report: &'a SafeReport,
    pub profile: &'a Profile,
    /// The handle, for continuation hints (`h-3fa91c0e7b2d4f18`).
    pub handle: SafeText,
    /// Tokens of `correlate` categories found in two rows or more.
    pub row_links: Vec<RowLink>,
    /// Values of the profile's `service_values`, by service and field.
    pub service_values: Vec<FieldValues>,
    /// The days of the handle's messages, which decide whether times carry
    /// their date.
    pub days: Days,
    /// The first row shown in the trace and rows.
    pub offset: usize,
    /// A page of events that found no row, from this one (from 0), and
    /// nothing else; none for the report.
    pub unattached: Option<usize>,
    /// The most characters of the response.
    pub budget: usize,
    /// The session's tokens printed with sixteen digits.
    pub long: LongTokens,
    /// The handle's messages, for the cards of `inline_messages`.
    pub messages: &'a [SafeMessage],
}

/// A token that occurs in several rows (profiles.md, "Row links").
#[derive(Debug, Clone, PartialEq)]
pub struct RowLink {
    pub token: Token,
    pub rows: Vec<usize>,
}

/// The values one field of `service_values` had in the messages of one
/// service (profiles.md, "Services").
#[derive(Debug, Clone, PartialEq)]
pub struct FieldValues {
    /// The index of the service in the report's services.
    pub service: usize,
    /// The index of the path in the profile's `service_values`.
    pub field: usize,
    /// In order of first appearance; when there are too many, the first
    /// and the last ones, with `more` for those between.
    pub values: Vec<ValueSpan>,
    pub more: Option<More>,
    /// Messages of the service without the field.
    pub no_field: usize,
    /// Values that were an object or an array, which output shows empty.
    pub not_scalar: usize,
}

/// One value: when it was seen first and last, and in how many messages.
#[derive(Debug, Clone, PartialEq)]
pub struct ValueSpan {
    pub node: SafeNode,
    pub first: Timestamp,
    pub last: Timestamp,
    pub messages: usize,
}

/// Values left out, and the time they span.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct More {
    /// How many shown values come before them.
    pub after: usize,
    pub values: usize,
    pub first: Timestamp,
    pub last: Timestamp,
}

type SafeRow = Row<SafeValue, SafeText>;
type SafeEvent = Event<SafeValue, SafeText>;

/// A section before the budget: its lines, and for row sections the rows
/// they show, so a cut can say where to continue.
struct Section {
    title: &'static str,
    lines: Vec<SafeText>,
    /// Header lines that stay when rows are cut (the table head).
    head: usize,
    /// For each line after the head, the row it belongs to.
    rows: Option<Vec<usize>>,
    /// For each line after the head, the service it belongs to.
    services: Option<Vec<usize>>,
    /// For the events that found no row: the index of the first line's
    /// event, so a cut can say where to continue.
    unattached: Option<usize>,
}

pub fn timeline(page: &Timeline) -> SafeText {
    let mut widths = widths(page.report, &page.long);
    for link in &page.row_links {
        widths.add(&link.token);
    }
    for field in &page.service_values {
        for value in &field.values {
            crate::messages::add_tokens(&value.node, &mut widths);
        }
    }
    if let Some(from) = page.unattached {
        return unattached_page(page, from, &widths);
    }
    let inline = inline(page);
    if inline {
        // The cards' tokens print at the width of this response too.
        for message in page.messages {
            add_message_tokens(message, &mut widths);
        }
    }
    let card_width = page.profile.card_width.unwrap_or(crate::messages::CARD);
    let cards = |widths: &Widths| {
        let all: Vec<(ExternalId, &SafeMessage)> = page
            .messages
            .iter()
            .enumerate()
            .map(|(i, m)| (ExternalId::from_position(i), m))
            .collect();
        crate::messages::inline_cards(&all, page.days, widths, card_width)
    };
    // The page without the first and last message: when the cards of
    // `inline_messages` all fit, it is the page.
    let (out, used, full) = budgeted(page, page.header.clone(), sections(page, &widths));
    let (out, whole) = if inline {
        inline_section(page, out, used, full, &cards(&widths))
    } else {
        (out, false)
    };
    if whole || !edges(page) {
        return out;
    }
    // The first and the last message after the header, never cut: the
    // rest is laid out again in the budget they leave.
    let n = page.messages.len();
    let ends = [0, n - 1];
    for &i in ends.iter().take(if n == 1 { 1 } else { 2 }) {
        add_message_tokens(&page.messages[i], &mut widths);
    }
    let header = safe_format!(
        page.header.clone(),
        "\n\n",
        edge_block(page, &widths, card_width)
    );
    let (out, used, full) = budgeted(page, header, sections(page, &widths));
    if inline {
        inline_section(page, out, used, full, &cards(&widths)).0
    } else {
        out
    }
}

fn add_message_tokens(message: &SafeMessage, widths: &mut Widths) {
    crate::messages::add_tokens(&message.service, widths);
    message
        .text
        .iter()
        .for_each(|t| crate::messages::add_tokens(t, widths));
}

/// Whether the profile's `edge_messages` asks for the first and the last
/// message and the handle has a message with text.
fn edges(page: &Timeline) -> bool {
    page.profile.edge_messages && page.messages.iter().any(|m| m.text.is_some())
}

/// `first and last of N messages` (`the only message`) and their cards in
/// a data block, with their ids in the handle.
fn edge_block(page: &Timeline, widths: &Widths, card_width: usize) -> SafeText {
    let n = page.messages.len();
    let mut picked = vec![(ExternalId::from_position(0), &page.messages[0])];
    if n > 1 {
        picked.push((ExternalId::from_position(n - 1), &page.messages[n - 1]));
    }
    let cards = crate::messages::inline_cards(&picked, page.days, widths, card_width);
    let label = if n == 1 {
        SafeText::literal("the only message")
    } else {
        safe_format!("first and last of ", SafeText::from(n), " messages")
    };
    safe_format!(label, "\n", block(&joined(cards, "\n")))
}

/// The sections of the report page in their fixed order, as the layout
/// asks for them.
fn sections(page: &Timeline, widths: &Widths) -> Vec<Section> {
    let shown =
        |section: Layout| page.profile.layout.is_empty() || page.profile.layout.contains(&section);
    let made = !page.report.report.rows.is_empty();
    let visible_rows = visible(page).next().is_some();
    let mut sections = Vec::new();
    if shown(Layout::Checks) {
        sections.push(checks(page, widths));
    }
    // With no row on the page the trace and the rows would be table heads
    // alone: one line says why, under the rows, or the trace without them.
    if visible_rows && shown(Layout::Trace) {
        sections.push(trace(page, widths));
    }
    if shown(Layout::Rows) {
        sections.push(if visible_rows {
            rows(page, widths)
        } else {
            no_rows(page, "Rows")
        });
    } else if !visible_rows && shown(Layout::Trace) {
        sections.push(no_rows(page, "Trace"));
    }
    // Events that found no row go with the rows, made or not.
    if shown(Layout::Rows) {
        sections.push(unattached(page, 0, widths));
    }
    if made && shown(Layout::RowLinks) {
        sections.push(row_links(page, widths));
    }
    if shown(Layout::Services) {
        sections.push(services(page, widths));
    }
    sections
}

/// Whether the profile's `inline_messages` takes the handle: 1 to N
/// messages, which carry text.
fn inline(page: &Timeline) -> bool {
    page.profile.inline_messages.is_some_and(|n| {
        (1..=n).contains(&page.messages.len()) && page.messages.iter().any(|m| m.text.is_some())
    })
}

/// `## Messages`, last: the date of a one-day handle, then the cards in a
/// data block. Within the budget the block is always closed: the fences
/// and the line that says how to go on count as the section's own. With
/// whether every card was shown.
fn inline_section(
    page: &Timeline,
    mut out: SafeText,
    used: usize,
    full: bool,
    cards: &[SafeText],
) -> (SafeText, bool) {
    let title = heading("Messages");
    let total = cards.len();
    let next = |from: usize| {
        safe_format!(
            "messages(",
            page.handle.clone(),
            ", offset=",
            SafeText::from(from),
            ")"
        )
    };
    let fence = fence(&joined(cards.iter().cloned(), "\n"));
    let date = page
        .days
        .date()
        .map(|date| safe_format!("messages on ", date, " UTC\n"));
    let mut fixed = width(&title) + 2 + 2 * (width(&fence) + 1);
    fixed += date.as_ref().map_or(0, width);
    let sizes: Vec<usize> = cards.iter().map(|c| width(c) + 1).collect();
    let all: usize = sizes.iter().sum();
    let shown = if !full {
        0
    } else if used + fixed + all <= page.budget {
        total
    } else {
        let tail = |k: usize| {
            width(&safe_format!(
                "\nMessages: shown ",
                SafeText::from(k),
                " of ",
                SafeText::from(total),
                ", next: ",
                next(k)
            ))
        };
        let mut room = used + fixed;
        let mut k = 0;
        while k < total && room + sizes[k] + tail(k + 1) <= page.budget {
            room += sizes[k];
            k += 1;
        }
        k
    };
    if shown == 0 {
        let out = safe_format!(
            out,
            "\n\n",
            title,
            " -- omitted, ",
            SafeText::from(total),
            " lines\nMessages: next: ",
            next(0)
        );
        return (out, false);
    }
    let body = joined(cards[..shown].iter().cloned(), "\n");
    out = safe_format!(out, "\n\n", title, "\n");
    if let Some(date) = date {
        out.push(&date);
    }
    out = safe_format!(out, fence.clone(), "\n", body, "\n", fence);
    if shown < total {
        out = safe_format!(
            out,
            "\nMessages: shown ",
            SafeText::from(shown),
            " of ",
            SafeText::from(total),
            ", next: ",
            next(shown)
        );
    }
    (out, shown == total)
}

/// Every token of the report, so each is written at the width of this
/// response.
fn widths(report: &SafeReport, long: &LongTokens) -> Widths {
    let mut widths = Widths::with_long(long.clone());
    let mut add = |v: &SafeValue| match v {
        SafeValue::Token(token) => widths.add(token),
        SafeValue::Text { pieces, .. } => {
            for piece in pieces {
                if let urdr_sanitize::detect::Piece::Token(token) = piece {
                    widths.add(token);
                }
            }
        }
        _ => {}
    };
    let report = &report.report;
    report.columns.iter().for_each(&mut add);
    let events = report
        .rows
        .iter()
        .flat_map(|r| &r.events)
        .chain(&report.unattached);
    for row in &report.rows {
        row.values.values().for_each(&mut add);
    }
    for event in events {
        for part in &event.label {
            if let Part::Value(v) = part {
                add(v);
            }
        }
    }
    for finding in &report.findings {
        match finding {
            Finding::Duplicate { group, value, .. } => {
                group.iter().for_each(&mut add);
                add(value);
            }
            Finding::Gaps { group, .. } => group.iter().for_each(&mut add),
            _ => {}
        }
    }
    report.links.iter().for_each(|l| add(&l.value));
    report.services.iter().for_each(|s| add(&s.service));
    widths
}

fn row_id(row: usize) -> SafeText {
    safe_format!("r", SafeText::from(row + 1))
}

fn row_list(rows: &[usize]) -> SafeText {
    joined(rows.iter().map(|&r| row_id(r)), ", ")
}

fn label(event: &SafeEvent, widths: &Widths) -> SafeText {
    let mut out = SafeText::default();
    for part in &event.label {
        match part {
            Part::Text(text) => out.push(text),
            Part::Value(v) => out.push(&value(v, widths)),
        }
    }
    out
}

fn event_ref(report: &SafeReport, at: &EventRef, widths: &Widths) -> SafeText {
    let (row, event) = match *at {
        EventRef::Row { row, event } => (Some(row), &report.report.rows[row].events[event]),
        EventRef::Unattached(i) => (None, &report.report.unattached[i]),
    };
    let row = row.map_or(SafeText::literal("unattached"), row_id);
    safe_format!(
        row,
        " ",
        SafeText::from(event.message),
        " ",
        label(event, widths),
        ambiguous(event)
    )
}

fn ambiguous(event: &SafeEvent) -> SafeText {
    if event.ambiguous {
        SafeText::literal(" (ambiguous)")
    } else {
        SafeText::default()
    }
}

/// The check's own title, else one by its kind.
fn title(profile: &Profile, check: usize, fallback: &'static str) -> SafeText {
    match profile.checks.get(check) {
        Some(check) => match (check.title(), check) {
            (Some(title), _) => SafeText::from(title.clone()),
            (None, Check::Tag { tag, .. }) => SafeText::from(tag.clone()),
            (None, _) => SafeText::literal(fallback),
        },
        None => SafeText::literal(fallback),
    }
}

fn stages(profile: &Profile, check: usize) -> (SafeText, SafeText) {
    match profile.checks.get(check) {
        Some(Check::Missing { from, to, .. } | Check::Latency { from, to, .. }) => {
            (SafeText::from(from.clone()), SafeText::from(to.clone()))
        }
        _ => (SafeText::default(), SafeText::default()),
    }
}

fn checks(page: &Timeline, widths: &Widths) -> Section {
    let report = page.report;
    let profile = page.profile;
    let lines = report
        .report
        .findings
        .iter()
        .map(|finding| match finding {
            Finding::Duplicate {
                check,
                group,
                value: repeated,
                rows,
                differ,
            } => {
                let group = group.as_ref().map_or(SafeText::default(), |g| {
                    safe_format!(" (", value(g, widths), ")")
                });
                let differ = if differ.is_empty() {
                    SafeText::default()
                } else {
                    safe_format!("; differ: ", joined(differ.iter().cloned(), ", "))
                };
                safe_format!(
                    title(profile, *check, "Duplicates"),
                    ": ",
                    value(repeated, widths),
                    group,
                    " in ",
                    row_list(rows),
                    differ
                )
            }
            Finding::Gaps {
                check,
                group,
                missing,
            } => {
                let ranges = joined(
                    missing.iter().map(|&(a, b)| {
                        let (a, b) = (as_i64(a), as_i64(b));
                        if a == b {
                            SafeText::from(a)
                        } else {
                            safe_format!(SafeText::from(a), "..", SafeText::from(b))
                        }
                    }),
                    ", ",
                );
                let group = group.as_ref().map_or(SafeText::default(), |g| {
                    safe_format!(" (", value(g, widths), ")")
                });
                safe_format!(title(profile, *check, "Gaps"), ": missing ", ranges, group)
            }
            Finding::Tag { check, events } => safe_format!(
                title(profile, *check, "Tag"),
                ": ",
                joined(events.iter().map(|e| event_ref(report, e, widths)), "; ")
            ),
            Finding::Missing { check, rows } => {
                let (from, to) = stages(profile, *check);
                safe_format!(
                    title(profile, *check, "Missing"),
                    ": ",
                    row_list(rows),
                    " reached ",
                    from,
                    ", not ",
                    to
                )
            }
            Finding::Latency {
                check,
                row,
                delay: d,
            } => {
                let (from, to) = stages(profile, *check);
                let max = match profile.checks.get(*check) {
                    Some(Check::Latency { max, .. }) => SignedDuration::try_from(max.0)
                        .map_or(SafeText::default(), |m| {
                            safe_format!(" (max ", duration(m), ")")
                        }),
                    _ => SafeText::default(),
                };
                safe_format!(
                    title(profile, *check, "Latency"),
                    ": ",
                    row_id(*row),
                    " ",
                    from,
                    " -> ",
                    to,
                    " ",
                    delay(*d),
                    max
                )
            }
            Finding::Rejected { events } => safe_format!(
                "Rejected: ",
                joined(events.iter().map(|e| event_ref(report, e, widths)), "; ")
            ),
            Finding::Levels { errors, warnings } => {
                let counts = safe_format!(
                    "Errors and warnings: errors ",
                    SafeText::from(errors.len()),
                    ", warnings ",
                    SafeText::from(warnings.len())
                );
                // The hint follows the data: errors first, then warnings.
                let level = if !errors.is_empty() {
                    Some("error")
                } else if !warnings.is_empty() {
                    Some("warn")
                } else {
                    None
                };
                match level {
                    Some(level) => safe_format!(
                        counts,
                        ", next: messages(",
                        page.handle.clone(),
                        ", level=",
                        SafeText::literal(level),
                        ")"
                    ),
                    None => counts,
                }
            }
        })
        .collect::<Vec<_>>();
    let lines = if lines.is_empty() {
        vec![SafeText::literal("no findings")]
    } else {
        lines
    };
    Section {
        title: "Checks",
        lines,
        head: 0,
        rows: None,
        services: None,
        unattached: None,
    }
}

fn as_i64(n: i128) -> i64 {
    i64::try_from(n).unwrap_or(if n < 0 { i64::MIN } else { i64::MAX })
}

fn cell(cell: &Cell) -> SafeText {
    match cell {
        Cell::Absent => SafeText::literal("-"),
        Cell::Start => SafeText::literal("start"),
        Cell::Seen {
            delay: d,
            rejected: true,
        } => safe_format!("rejected ", delay(*d)),
        Cell::Seen {
            delay: d,
            rejected: false,
        } => delay(*d),
    }
}

/// A table with its columns padded to their widest cell.
fn table(rows: Vec<Vec<SafeText>>) -> Vec<SafeText> {
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    let widths: Vec<usize> = (0..columns)
        .map(|c| {
            rows.iter()
                .filter_map(|r| r.get(c))
                .map(width)
                .max()
                .unwrap_or(0)
        })
        .collect();
    rows.into_iter()
        .map(|row| {
            let last = row.len().saturating_sub(1);
            let cells = row.into_iter().enumerate().map(|(i, text)| {
                if i == last {
                    text
                } else {
                    padded(&text, widths[i])
                }
            });
            joined(cells, "  ")
        })
        .collect()
}

fn visible<'r>(page: &Timeline<'r>) -> impl Iterator<Item = (usize, &'r SafeRow)> {
    page.report.report.rows.iter().enumerate().skip(page.offset)
}

/// Why section `title` shows no row: a page past the last one, or what the
/// profile makes rows from, as far as the profile itself says.
fn no_rows(page: &Timeline, title: &'static str) -> Section {
    let made = page.report.report.rows.len();
    let profile = page.profile;
    let line = if made > 0 {
        safe_format!(
            "no rows from offset ",
            SafeText::from(page.offset),
            ": the handle has ",
            SafeText::from(made)
        )
    } else {
        let origin = profile.rules.iter().any(|r| r.role == Some(Role::Origin));
        SafeText::literal(match profile.row.create {
            Create::Origin if origin => "no rows: no origin event created a row",
            Create::Mention if profile.entity.is_some() => {
                "no rows: no entity mention created a row"
            }
            _ => "no rows: the profile does not create rows",
        })
    };
    Section {
        title,
        lines: vec![line],
        head: 0,
        rows: None,
        services: None,
        unattached: None,
    }
}

fn trace(page: &Timeline, widths: &Widths) -> Section {
    let dated = page.days.dated();
    let mut head = vec![SafeText::literal("row"), SafeText::literal("received")];
    head.extend(page.report.report.columns.iter().map(|c| value(c, widths)));
    let mut table_rows = vec![head];
    let mut owners = Vec::new();
    for (i, row) in visible(page) {
        let mut line = vec![row_id(i), time(row.start, dated)];
        line.extend(row.cells.iter().map(cell));
        table_rows.push(line);
        owners.push(i);
    }
    Section {
        title: "Trace",
        lines: table(table_rows),
        head: 1,
        rows: Some(owners),
        services: None,
        unattached: None,
    }
}

/// One column of one row by its template: text of the profile and values
/// by their types, with the column's format; its default when the template
/// found no value at all.
fn column(column: &urdr_config::profile::Column, row: &SafeRow, widths: &Widths) -> SafeText {
    let mut out = SafeText::default();
    let mut found = false;
    let mut names = false;
    for part in template::parts(&column.value) {
        match part {
            template::Part::Text(text) => out.push(&SafeText::from(text)),
            template::Part::Name(name) if name == "key" => {
                names = true;
                found = true;
                out.push(&SafeText::literal("<key>"));
            }
            template::Part::Name(name) => {
                names = true;
                let Some(raw) = row.values.get(&name) else {
                    continue;
                };
                if matches!(raw, SafeValue::Untyped) {
                    continue;
                }
                found = true;
                let formatted = match &column.format {
                    Some(Format::Money(places)) => raw.clone().money(*places),
                    Some(Format::Enum(labels)) => raw.clone().map_enum(labels),
                    None => raw.clone(),
                };
                out.push(&value(&formatted, widths));
            }
        }
    }
    match (&column.default, names && !found) {
        (Some(default), true) => SafeText::from(default.clone()),
        (None, true) => SafeText::default(),
        _ => out,
    }
}

fn outcome(outcome: Outcome) -> SafeText {
    SafeText::literal(match outcome {
        Outcome::Passed => "passed",
        Outcome::Rejected => "rejected",
        Outcome::Note => "note",
    })
}

fn rows(page: &Timeline, widths: &Widths) -> Section {
    let profile = page.profile;
    let mut head = vec![SafeText::literal("row")];
    head.extend(
        profile
            .columns
            .iter()
            .map(|c| SafeText::from(c.title.clone())),
    );
    let mut table_rows = vec![head];
    let mut owners = Vec::new();
    let mut events = Vec::new();
    for (i, row) in visible(page) {
        let mut line = vec![row_id(i)];
        line.extend(profile.columns.iter().map(|c| column(c, row, widths)));
        table_rows.push(line);
        owners.push(i);
        events.push(
            row.events
                .iter()
                .map(|e| {
                    safe_format!(
                        "  ",
                        SafeText::from(e.message),
                        " ",
                        outcome(e.outcome),
                        " ",
                        label(e, widths),
                        ambiguous(e)
                    )
                })
                .collect::<Vec<_>>(),
        );
    }
    let mut lines = Vec::new();
    let mut line_rows = Vec::new();
    let mut laid = table(table_rows).into_iter();
    lines.extend(laid.next());
    for ((row_line, row), row_events) in laid.zip(owners).zip(events) {
        lines.push(row_line);
        line_rows.push(row);
        for event in row_events {
            lines.push(event);
            line_rows.push(row);
        }
    }
    Section {
        title: "Rows",
        lines,
        head: 1,
        rows: Some(line_rows),
        services: None,
        unattached: None,
    }
}

/// Events that found no row (profiles.md, "Mechanisms"), from event
/// `from`, one line each, as a row's events are written under it.
fn unattached(page: &Timeline, from: usize, widths: &Widths) -> Section {
    let lines = page
        .report
        .report
        .unattached
        .iter()
        .skip(from)
        .map(|e| {
            safe_format!(
                SafeText::from(e.message),
                " ",
                outcome(e.outcome),
                " ",
                label(e, widths),
                ambiguous(e)
            )
        })
        .collect();
    Section {
        title: "Unattached",
        lines,
        head: 0,
        rows: None,
        services: None,
        unattached: Some(from),
    }
}

/// A page of the events that found no row, from event `from`, and nothing
/// else, so going on always moves: the first event is shown even when its
/// line alone is over the budget, cut where no token is split.
fn unattached_page(page: &Timeline, from: usize, widths: &Widths) -> SafeText {
    let total = page.report.report.unattached.len();
    if total == 0 {
        return safe_format!(
            page.header.clone(),
            "\n\n",
            heading("Unattached"),
            "\nno events without a row; messages that make no event are not counted"
        );
    }
    if from >= total {
        return safe_format!(
            page.header.clone(),
            "\n\n",
            heading("Unattached"),
            "\nno events from ",
            SafeText::from(from),
            ": the handle has ",
            SafeText::from(total)
        );
    }
    let mut section = unattached(page, from, widths);
    let room = page
        .budget
        .saturating_sub(width(&page.header) + width(&heading("Unattached")) + 4);
    if let Some(first) = section.lines.first_mut()
        && width(first) > room
    {
        // The message number stays, so its card can be opened.
        let id = first.as_str().find(' ').unwrap_or(0);
        *first = crate::messages::cut(first, room.max(id + 4));
    }
    section.head = 1;
    budgeted(page, page.header.clone(), vec![section]).0
}

fn row_links(page: &Timeline, widths: &Widths) -> Section {
    let shared = page.row_links.iter().map(|link| {
        safe_format!(
            widths.text(&link.token),
            " appears in ",
            row_list(&link.rows)
        )
    });
    let follow = page.report.report.links.iter().map(|link| {
        safe_format!(
            "follow: timeline(profile=",
            link.profile.clone(),
            ", key=",
            value(&link.value, widths),
            ") for ",
            row_list(&link.rows)
        )
    });
    let mut lines: Vec<SafeText> = shared.chain(follow).collect();
    // Said only where the profile asked for shared tokens.
    if lines.is_empty() && !page.profile.correlate.is_empty() {
        lines.push(SafeText::literal("no tokens shared between rows"));
    }
    Section {
        title: "Row links",
        lines,
        head: 0,
        rows: None,
        services: None,
        unattached: None,
    }
}

/// The count of each service on one line, then a line per service and
/// field of `service_values`, in the same order of services.
fn services(page: &Timeline, widths: &Widths) -> Section {
    let services = &page.report.report.services;
    let mut lines = Vec::new();
    let mut owners = Vec::new();
    if !services.is_empty() {
        lines.push(joined(
            services
                .iter()
                .map(|s| safe_format!(value(&s.service, widths), " ", SafeText::from(s.messages))),
            " | ",
        ));
        let dated = page.days.dated();
        for field in &page.service_values {
            let (Some(service), Some(name)) = (
                services.get(field.service),
                page.profile.service_values.get(field.field),
            ) else {
                continue;
            };
            lines.push(safe_format!(
                value(&service.service, widths),
                " ",
                SafeText::from(name.clone()),
                ": ",
                field_values(field, widths, dated)
            ));
            owners.push(field.service);
        }
    }
    // With fields, the counts stay as the head of the section.
    let fields = !owners.is_empty();
    Section {
        title: "Services",
        lines,
        head: usize::from(fields),
        rows: None,
        services: fields.then_some(owners),
        unattached: None,
    }
}

/// `1.2 07:10:02..07:34:20 (120) | ... | no field 3`.
fn field_values(field: &FieldValues, widths: &Widths, dated: bool) -> SafeText {
    let mut parts: Vec<SafeText> = field
        .values
        .iter()
        .map(|v| {
            safe_format!(
                shown_value(&v.node, widths),
                " ",
                interval(v.first, v.last, dated),
                " (",
                SafeText::from(v.messages),
                ")"
            )
        })
        .collect();
    if let Some(more) = field.more {
        parts.insert(
            more.after.min(parts.len()),
            safe_format!(
                "+",
                SafeText::from(more.values),
                " more ",
                interval(more.first, more.last, dated)
            ),
        );
    }
    if field.no_field > 0 {
        parts.push(safe_format!("no field ", SafeText::from(field.no_field)));
    }
    if field.not_scalar > 0 {
        parts.push(safe_format!(
            "not scalar ",
            SafeText::from(field.not_scalar),
            " (message shows it empty; a deeper path?)"
        ));
    }
    joined(parts, " | ")
}

/// `first..last`, or one time when they are one. With dates, the second
/// time has its own only when the day (UTC) changed.
pub(crate) fn interval(first: Timestamp, last: Timestamp, dated: bool) -> SafeText {
    if first == last {
        return time(first, dated);
    }
    let day = |t: Timestamp| t.strftime("%Y-%m-%d").to_string();
    let end = time(last, dated && day(first) != day(last));
    safe_format!(time(first, dated), "..", end)
}

/// What a long value keeps of its start and of its end, around `...`: the
/// end of an identifier, a path or an image (a tag, a file name, a number)
/// tells values apart.
const VALUE_HEAD: usize = 40;
const VALUE_TAIL: usize = TEXT_LIMIT - VALUE_HEAD - "...".len();

/// A value on one line: text in quotes with quotes and newlines escaped,
/// at most `TEXT_LIMIT` characters inside the quotes; a longer one keeps
/// its start and its end around `...`, never cutting a token or an escape.
/// Text with decoded payloads goes whole: its tokens sit inside nested
/// nodes.
fn shown_value(node: &SafeNode, widths: &Widths) -> SafeText {
    let pieces = match node {
        SafeNode::Text(pieces) => pieces,
        SafeNode::Join(_) => {
            return safe_format!(
                "\"",
                crate::text::node(node, widths).escaped_for_quotes(),
                "\""
            );
        }
        other => return crate::text::node(other, widths),
    };
    let units = units(pieces, widths);
    let size = |units: &[SafeText]| units.iter().map(width).sum::<usize>();
    if size(&units) <= TEXT_LIMIT {
        return safe_format!("\"", joined(units, ""), "\"");
    }
    // Each side takes whole units while they fit; room one side leaves,
    // as before a token too wide for it, goes to the other.
    let room = VALUE_HEAD + VALUE_TAIL;
    let fits = |used: usize, i: usize, limit: usize| used + width(&units[i]) <= limit;
    let (mut head, mut head_used) = (0, 0);
    while head < units.len() && fits(head_used, head, VALUE_HEAD) {
        head_used += width(&units[head]);
        head += 1;
    }
    let (mut tail, mut tail_used) = (units.len(), 0);
    while tail > head && fits(tail_used, tail - 1, room - head_used) {
        tail -= 1;
        tail_used += width(&units[tail]);
    }
    while head < tail && fits(head_used, head, room - tail_used) {
        head_used += width(&units[head]);
        head += 1;
    }
    safe_format!(
        "\"",
        joined(units[..head].iter().cloned(), ""),
        "...",
        joined(units[tail..].iter().cloned(), ""),
        "\""
    )
}

/// The inside of a quoted value in parts that are never split: a
/// character, an escape, a token.
fn units(pieces: &[Piece], widths: &Widths) -> Vec<SafeText> {
    let mut units = Vec::new();
    for piece in pieces {
        match piece {
            Piece::Text(text) => {
                let escaped = text.escaped_for_quotes();
                let mut chars = escaped.as_str().chars();
                while let Some(c) = chars.next() {
                    let mut unit = c.to_string();
                    if c == '\\' {
                        unit.extend(chars.next());
                    }
                    units.push(escaped.part(&unit).expect("a part of the escaped text"));
                }
            }
            Piece::Token(token) => units.push(widths.text(token)),
            Piece::Key => units.push(SafeText::literal("<key>")),
        }
    }
    units
}

/// Where the events that found no row go on, from event `from`.
fn unattached_next(page: &Timeline, from: usize) -> SafeText {
    safe_format!(
        "\nUnattached: next: timeline(handle=",
        page.handle.clone(),
        ", unattached=",
        SafeText::from(from),
        ")"
    )
}

fn heading(title: &'static str) -> SafeText {
    safe_format!("## ", SafeText::literal(title))
}

/// The page within the budget: whole sections while they fit, then the
/// lines of the next one that fit with a line saying how to go on, then
/// only the titles of the rest with their size. Nothing goes silently.
/// With the characters used and whether every section fit whole.
/// `header` counts against the budget and is never cut.
fn budgeted(page: &Timeline, header: SafeText, sections: Vec<Section>) -> (SafeText, usize, bool) {
    let mut out = header;
    let mut used = width(&out);
    let mut full = true;
    for section in sections {
        if section.lines.is_empty() {
            continue;
        }
        let title = heading(section.title);
        let size: usize =
            width(&title) + section.lines.iter().map(|l| width(l) + 1).sum::<usize>() + 2;
        if full && used + size <= page.budget {
            out.push(&SafeText::literal("\n\n"));
            out.push(&title);
            for line in &section.lines {
                out.push(&SafeText::literal("\n"));
                out.push(line);
            }
            used += size;
            continue;
        }
        if !full {
            out.push(&safe_format!(
                "\n\n",
                title,
                " -- omitted, ",
                SafeText::from(section.lines.len()),
                " lines"
            ));
            // Events that found no row are in no other section.
            if let Some(from) = section.unattached {
                out.push(&unattached_next(page, from));
            }
            continue;
        }
        full = false;
        out.push(&SafeText::literal("\n\n"));
        out.push(&title);
        used += width(&title) + 2;
        let mut kept = 0;
        for line in &section.lines {
            if used + width(line) + 1 > page.budget && kept >= section.head {
                break;
            }
            out.push(&SafeText::literal("\n"));
            out.push(line);
            used += width(line) + 1;
            kept += 1;
        }
        let total = section.lines.len();
        let next = match &section.rows {
            Some(owners) => {
                // A row whose lines were cut part way is not shown: going
                // on starts with it.
                let total_rows = page.report.report.rows.len() - page.offset;
                let shown_rows = owners
                    .get(kept.saturating_sub(section.head))
                    .map_or(total_rows, |&first_cut| first_cut - page.offset);
                safe_format!(
                    "\n",
                    SafeText::literal(section.title),
                    ": shown ",
                    SafeText::from(shown_rows),
                    " of ",
                    SafeText::from(total_rows),
                    " rows, next: timeline(handle=",
                    page.handle.clone(),
                    ", offset=",
                    SafeText::from(page.offset + shown_rows),
                    ")"
                )
            }
            None if section.unattached.is_some() => {
                let from = section.unattached.unwrap_or(0);
                safe_format!(
                    "\n",
                    SafeText::literal(section.title),
                    ": shown ",
                    SafeText::from(kept),
                    " of ",
                    SafeText::from(total),
                    " events, next: timeline(handle=",
                    page.handle.clone(),
                    ", unattached=",
                    SafeText::from(from + kept),
                    ")"
                )
            }
            // No way on: the values are in the handle's messages.
            None if section.services.is_some() => {
                let cut: BTreeSet<usize> = section
                    .services
                    .iter()
                    .flatten()
                    .skip(kept.saturating_sub(section.head))
                    .copied()
                    .collect();
                safe_format!(
                    "\n",
                    SafeText::literal(section.title),
                    ": fields omitted for ",
                    SafeText::from(cut.len()),
                    SafeText::literal(if cut.len() == 1 {
                        " service"
                    } else {
                        " services"
                    })
                )
            }
            _ => safe_format!(
                "\n",
                SafeText::literal(section.title),
                ": shown ",
                SafeText::from(kept.saturating_sub(section.head)),
                " of ",
                SafeText::from(total - section.head),
                " lines"
            ),
        };
        out.push(&next);
    }
    (out, used, full)
}
