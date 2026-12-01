//! The session of `urd timeline --interactive` (mcp.md, "CLI parity"): one
//! process for many commands, so handles, message numbers and the epoch
//! live from one command to the next and nothing is fetched again.

use std::io::{self, BufRead, Write};

use clap::{Parser, Subcommand};
use tokio::runtime::Runtime;
use urdr_app::{App, AppError, MessagesRequest};

use crate::{Filters, RequestArgs, command_line_key, group_value, open_on};

/// One line at the session prompt: the subcommands and flags of the CLI,
/// without the fetch arguments the session already has.
#[derive(Parser)]
#[command(
    no_binary_name = true,
    name = "urd",
    override_usage = "<COMMAND> [OPTIONS]",
    disable_version_flag = true,
    disable_help_flag = true
)]
struct Line {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// The report again from the cache, rows from --offset; with a profile,
    /// key, source, window or filter a new fetch, the rest as before.
    Timeline {
        /// The fetch to show; the last one by default.
        #[arg(long)]
        handle: Option<String>,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        #[arg(long, value_name = "GROUP=VALUE", value_parser = group_value)]
        filter: Option<(String, String)>,
    },
    /// Message cards of a fetch, filtered on sanitized text.
    Messages {
        /// The fetch to show; the last one by default.
        #[arg(long)]
        handle: Option<String>,
        #[command(flatten)]
        filters: Filters,
    },
    /// One message in full, m<N>.
    Message {
        id: String,
        /// The fetch it is in; the last one by default.
        #[arg(long)]
        handle: Option<String>,
    },
    /// Ends the session, as quit and Ctrl-D do.
    #[command(alias = "quit")]
    Exit,
}

/// What the session holds between commands.
struct Session<'a> {
    app: &'a mut App,
    runtime: Runtime,
    /// The arguments of the last fetch, for the next one to start from; its
    /// key is the one searched, a token for a sensitive key, so the person
    /// types it once.
    request: RequestArgs,
    /// The handle of the last fetch.
    current: String,
}

/// Runs the session: the first fetch, its page from `offset`, then one
/// command per line of `input` until `exit`, `quit` or the end of input.
/// An error of the first fetch ends the session; later ones are printed and
/// the prompt comes back.
pub fn run(
    app: &mut App,
    request: RequestArgs,
    offset: usize,
    mut input: impl BufRead,
    mut output: impl Write,
) -> io::Result<Result<(), AppError>> {
    let runtime = crate::runtime();
    // The first key comes from the command line, under its rules.
    let first = command_line_key(app, &request)
        .and_then(|key| open_on(&runtime, app, &request, &key).map(|handle| (handle, key)));
    let (current, key) = match first {
        Ok(opened) => opened,
        Err(error) => return Ok(Err(error)),
    };
    let mut session = Session {
        app,
        runtime,
        request: RequestArgs {
            key: Some(key),
            ..request
        },
        current,
    };
    match session.page(None, offset) {
        Ok(page) => writeln!(output, "{}", session.with_hints(page))?,
        Err(error) => return Ok(Err(error)),
    }
    let mut line = String::new();
    loop {
        write!(output, "urd> ")?;
        output.flush()?;
        line.clear();
        if input.read_line(&mut line)? == 0 {
            writeln!(output)?;
            return Ok(Ok(()));
        }
        let words = match shell_words::split(&line) {
            Ok(words) if words.is_empty() => continue,
            Ok(words) => words,
            Err(error) => {
                writeln!(output, "error: {error}")?;
                continue;
            }
        };
        let command = match Line::try_parse_from(words) {
            Ok(parsed) => parsed.command,
            Err(error) => {
                write!(output, "{}", error.render())?;
                continue;
            }
        };
        if matches!(command, Command::Exit) {
            return Ok(Ok(()));
        }
        match session.command(command) {
            Ok(text) => writeln!(output, "{}", session.with_hints(text))?,
            Err(error) => writeln!(output, "error: {}", error.text())?,
        }
    }
}

impl Session<'_> {
    fn command(&mut self, command: Command) -> Result<String, AppError> {
        match command {
            Command::Timeline {
                handle,
                offset,
                profile,
                key,
                source,
                from,
                to,
                filter,
            } => {
                let anew = profile.is_some()
                    || key.is_some()
                    || source.is_some()
                    || from.is_some()
                    || to.is_some()
                    || filter.is_some();
                if !anew {
                    return self.page(handle.as_deref(), offset);
                }
                let profile = profile.unwrap_or_else(|| self.request.profile.clone());
                // The key of another profile means nothing to this one.
                let same = profile == self.request.profile;
                let mut request = RequestArgs {
                    key: key.or_else(|| same.then(|| self.request.key.clone()).flatten()),
                    profile,
                    source: source.unwrap_or_else(|| self.request.source.clone()),
                    from: from.or_else(|| self.request.from.clone()),
                    to: to.or_else(|| self.request.to.clone()),
                    filter: filter.or_else(|| self.request.filter.clone()),
                    expect_messages: None,
                };
                // A key given here is taken as written: for a sensitive key
                // only a token of this session passes, as in MCP, and a
                // line at this prompt is in no shell history.
                let key = match &request.key {
                    Some(key) => key.clone(),
                    None => command_line_key(self.app, &request)?,
                };
                self.current = open_on(&self.runtime, self.app, &request, &key)?;
                request.key = Some(key);
                self.request = request;
                self.page(None, offset)
            }
            Command::Messages { handle, filters } => {
                let handle = handle.unwrap_or_else(|| self.current.clone());
                Ok(self
                    .app
                    .messages(&MessagesRequest {
                        handle: &handle,
                        row: filters.row.as_deref(),
                        service: filters.service.as_deref(),
                        level: filters.level.as_deref(),
                        contains: filters.contains.as_deref(),
                        offset: filters.offset,
                        limit: filters.limit,
                    })?
                    .to_string())
            }
            Command::Message { id, handle } => {
                let handle = handle.unwrap_or_else(|| self.current.clone());
                Ok(self.app.message(&handle, &id)?.to_string())
            }
            Command::Exit => unreachable!("the loop ends the session on exit"),
        }
    }

    /// `text` and, after it, the ways on it offers in the syntax of this
    /// prompt, one `session: ...` line each.
    fn with_hints(&self, text: String) -> String {
        let lines: Vec<String> = hints(&text, &self.current)
            .into_iter()
            .map(|hint| format!("session: {hint}"))
            .collect();
        if lines.is_empty() {
            return text;
        }
        format!("{text}\n\n{}", lines.join("\n"))
    }

    /// A page of a fetch already made: the first one of the last fetch
    /// without a handle and an offset, as `opened_page` has it.
    fn page(&self, handle: Option<&str>, offset: usize) -> Result<String, AppError> {
        Ok(match (handle, offset) {
            (None, 0) => self.app.opened_page(&self.current)?,
            (handle, offset) => self
                .app
                .timeline_page(handle.unwrap_or(&self.current), offset)?,
        }
        .to_string())
    }
}

/// The calls a page offers to go on with (`next: messages(h-1, level=warn)`,
/// `follow: timeline(profile=p, key=v)`) as commands of this prompt, each
/// once, in page order; the handle is left out when it is `current`.
fn hints(page: &str, current: &str) -> Vec<String> {
    let mut starts: Vec<usize> = ["next: ", "follow: "]
        .iter()
        .flat_map(|marker| page.match_indices(marker).map(|(at, m)| at + m.len()))
        .collect();
    starts.sort_unstable();
    let mut out: Vec<String> = Vec::new();
    for start in starts {
        let Some((name, args)) = call(&page[start..]) else {
            continue;
        };
        let mut words = vec![name.to_string()];
        let mut flags = Vec::new();
        for (key, value) in args {
            match key.as_deref() {
                Some("handle") | None if value.starts_with("h-") => {
                    if value != current {
                        words.extend(["--handle".to_string(), value]);
                    }
                }
                None => words.push(shell_words::quote(&value).into_owned()),
                Some(key) => {
                    flags.push(format!("--{key}"));
                    flags.push(shell_words::quote(&value).into_owned());
                }
            }
        }
        words.extend(flags);
        let hint = words.join(" ");
        if !out.contains(&hint) {
            out.push(hint);
        }
    }
    out
}

/// An argument of a call: its name when it has one, and its value unquoted.
type Arg = (Option<String>, String);

/// A call at the start of `text`, `name(a, b=c, d="e, f")`: its name and
/// its arguments. None when `text` holds no such call.
fn call(text: &str) -> Option<(&str, Vec<Arg>)> {
    let (name, rest) = text.split_once('(')?;
    if !matches!(name, "messages" | "message" | "timeline") {
        return None;
    }
    let mut args = Vec::new();
    let (mut key, mut value) = (None, String::new());
    let (mut quoted, mut escaped) = (false, false);
    for c in rest.chars() {
        if escaped {
            value.push(match c {
                'n' => '\n',
                't' => '\t',
                'r' => '\r',
                c => c,
            });
            escaped = false;
            continue;
        }
        match c {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            _ if quoted => value.push(c),
            '=' if key.is_none() => key = Some(std::mem::take(&mut value).trim().to_string()),
            ',' | ')' => {
                let value = std::mem::take(&mut value);
                args.push((key.take(), value.trim().to_string()));
                if c == ')' {
                    return Some((name, args));
                }
            }
            c => value.push(c),
        }
    }
    None
}

#[cfg(test)]
mod tests;
