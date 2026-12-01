//! The session of `urd timeline --interactive` (mcp.md, "CLI parity"): one
//! process for many commands, so handles, message numbers and the epoch
//! live from one command to the next and nothing is fetched again.

use std::io::{self, BufRead, Write};

use clap::{Parser, Subcommand};
use tokio::runtime::Runtime;
use urdr_app::{App, AppError, MessagesRequest};

use crate::{Filters, RequestArgs, group_value, open_on};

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
    /// The arguments of the last fetch, for the next one to start from.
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
    let current = match open_on(&runtime, app, &request) {
        Ok(handle) => handle,
        Err(error) => return Ok(Err(error)),
    };
    let mut session = Session {
        app,
        runtime,
        request,
        current,
    };
    match session.page(None, offset) {
        Ok(page) => writeln!(output, "{page}")?,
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
            Ok(text) => writeln!(output, "{text}")?,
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
                let request = RequestArgs {
                    profile: profile.unwrap_or_else(|| self.request.profile.clone()),
                    key: key.or_else(|| self.request.key.clone()),
                    source: source.unwrap_or_else(|| self.request.source.clone()),
                    from: from.or_else(|| self.request.from.clone()),
                    to: to.or_else(|| self.request.to.clone()),
                    filter: filter.or_else(|| self.request.filter.clone()),
                    expect_messages: None,
                };
                self.current = open_on(&self.runtime, self.app, &request)?;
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

#[cfg(test)]
mod tests;
