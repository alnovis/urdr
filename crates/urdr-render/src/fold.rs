//! Stack frames folded in `message` (profiles.md, "Folded stack traces"):
//! a run of frames becomes one line with their count. Folding reads the
//! sanitized text as `message` prints it and only drops lines.

use regex::Regex;
use urdr_config::path::{Part, Path};
use urdr_config::pattern;
use urdr_config::profile::Fold;
use urdr_sanitize::detect::Piece;
use urdr_sanitize::safe::SafeText;
use urdr_sanitize::safe_format;
use urdr_sanitize::sanitize::{SafeKey, SafeMessage, SafeNode};
use urdr_sanitize::token::Widths;

use crate::text::pieces;

/// One `[[fold]]` of a profile, its patterns compiled.
#[derive(Debug, Clone)]
pub struct Folder {
    /// `text`, or the field as the profile writes it.
    name: SafeText,
    /// The names of the field's path; none for the text.
    path: Option<Vec<String>>,
    frame: Regex,
    cause: Option<Regex>,
    keep: Vec<Regex>,
    head: usize,
}

impl Folder {
    /// The profile was checked at load: one selector, a literal path,
    /// patterns that compile.
    pub fn new(fold: &Fold) -> Self {
        let compile = |p: &str| pattern::compile(p).expect("fold patterns are checked at load");
        Self {
            name: match &fold.field {
                Some(field) => SafeText::from(field.clone()),
                None => SafeText::literal("text"),
            },
            path: fold.path().as_ref().map(names),
            frame: compile(&fold.frame),
            cause: fold.cause.as_deref().map(compile),
            keep: fold.keep.iter().map(|k| compile(k)).collect(),
            head: fold.head,
        }
    }
}

fn names(path: &Path) -> Vec<String> {
    path.parts()
        .iter()
        .map(|part| match part {
            Part::Key { name, .. } => name.clone(),
            Part::Any => unreachable!("fold fields are checked at load: no '*'"),
        })
        .collect()
}

/// What one folder did to one message.
pub(crate) struct Count {
    pub name: SafeText,
    pub hidden: usize,
    pub frames: usize,
}

/// `message` with the values `folders` select folded, rendered with
/// `widths`; the counts of the folders that hid a frame.
pub(crate) fn fold(
    message: &SafeMessage,
    folders: &[Folder],
    widths: &Widths,
) -> (SafeMessage, Vec<Count>) {
    let mut folded = message.clone();
    let mut counts = Vec::new();
    for folder in folders {
        let node = match &folder.path {
            None => folded.text.as_mut(),
            Some(names) => folded.fields.as_mut().and_then(|f| find(f, names)),
        };
        // An absent value, an object, an array or text with decoded
        // payloads prints as it is.
        let Some(node) = node else { continue };
        let SafeNode::Text(parts) = node else {
            continue;
        };
        let (text, hidden, frames) = lines(&pieces(parts, widths), folder);
        if hidden > 0 {
            *node = SafeNode::Text(vec![Piece::Text(text)]);
            counts.push(Count {
                name: folder.name.clone(),
                hidden,
                frames,
            });
        }
    }
    (folded, counts)
}

/// The node at `names` in `node`: at every level the longest key that
/// exists, as allow-list paths take it.
fn find<'n>(node: &'n mut SafeNode, names: &[String]) -> Option<&'n mut SafeNode> {
    if names.is_empty() {
        return Some(node);
    }
    let SafeNode::Object { entries, .. } = node else {
        return None;
    };
    let (taken, at) = (1..=names.len()).rev().find_map(|taken| {
        let key = names[..taken].join(".");
        entries
            .iter()
            .position(|(k, _)| matches!(k, SafeKey::Name(n) if n.as_str() == key))
            .map(|at| (taken, at))
    })?;
    find(&mut entries[at].1, &names[taken..])
}

/// The text with runs of folded frames as one line each; how many frames
/// were hidden, of how many.
fn lines(text: &SafeText, folder: &Folder) -> (SafeText, usize, usize) {
    let mut out: Vec<SafeText> = Vec::new();
    let mut run: Vec<SafeText> = Vec::new();
    let (mut hidden, mut frames, mut in_cause) = (0, 0, 0);
    for (i, line) in text.lines().enumerate() {
        let s = line.as_str();
        let is_frame = i > 0 && folder.frame.is_match(s);
        if is_frame {
            frames += 1;
            let kept = in_cause < folder.head || folder.keep.iter().any(|k| k.is_match(s));
            in_cause += 1;
            if !kept {
                run.push(line);
                continue;
            }
        } else if i > 0 && folder.cause.as_ref().is_some_and(|c| c.is_match(s)) {
            in_cause = 0;
        }
        hidden += flush(&mut run, &mut out);
        out.push(line);
    }
    hidden += flush(&mut run, &mut out);
    let mut text = SafeText::default();
    for (i, line) in out.iter().enumerate() {
        if i > 0 {
            text.push(&SafeText::literal("\n"));
        }
        text.push(line);
    }
    (text, hidden, frames)
}

/// The run as one line, `... N frames` with the indent of its first frame;
/// a single frame stays as it is, since its line says more than a count.
/// How many frames the line hides.
fn flush(run: &mut Vec<SafeText>, out: &mut Vec<SafeText>) -> usize {
    let hidden = match run.len() {
        0 => 0,
        1 => {
            out.push(run[0].clone());
            0
        }
        n => {
            let first = &run[0];
            let indent = first
                .as_str()
                .chars()
                .take_while(|c| c.is_whitespace())
                .count();
            out.push(safe_format!(
                first.chars_between(0, indent),
                "... ",
                SafeText::from(n),
                " frames"
            ));
            n
        }
    };
    run.clear();
    hidden
}
