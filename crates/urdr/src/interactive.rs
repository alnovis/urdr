//! The session of `urd timeline --interactive` (mcp.md, "CLI parity"): one
//! process for many commands, so handles, message numbers and the epoch
//! live from one command to the next and nothing is fetched again.

use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::path::Path;

use clap::{Parser, Subcommand};
use tokio::runtime::Runtime;
use tokio::sync::mpsc::{self, UnboundedReceiver};
use urdr_app::{App, AppError, MessagesRequest, Unfold};

use crate::{Filters, RequestArgs, RevealArgs, command_line_key, group_value, open_async};

/// Where interrupts come from: Ctrl-C at the terminal, or a channel in
/// tests. One cancels a fetch under way; at the prompt it ends nothing.
pub enum Interrupts {
    CtrlC,
    #[cfg(test)]
    From(UnboundedReceiver<()>),
}

/// One line at the session prompt: the subcommands and flags of the CLI,
/// without the fetch arguments the session already has.
#[derive(Parser)]
#[command(
    no_binary_name = true,
    name = "urd",
    override_usage = "<COMMAND> [OPTIONS]",
    disable_version_flag = true,
    disable_help_flag = true,
    after_help = "Handles, message numbers and tokens live until the session ends. After that \
                  its tokens are revealed only with urd reveal, the epoch and the rerun line of \
                  the header. Ctrl-C cancels a fetch; exit, quit or Ctrl-D end the session."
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
        /// The events that found no row, from this one (from 0), and
        /// nothing else.
        #[arg(long, conflicts_with = "offset")]
        unattached: Option<usize>,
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
        /// The stack frames the profile folds, unfolded.
        #[arg(long)]
        full: bool,
    },
    /// The value behind a token of this session, shown at the terminal
    /// only: the fetch that showed it is made again, as urd reveal does.
    Reveal {
        /// The token as the page shows it, <category:hex>.
        token: String,
        /// Also reveal a credential: card, iban, jwt, bearer, connection,
        /// secret, opaque, and config categories not of class contact.
        #[arg(long)]
        credential: bool,
        /// The fetch that showed it; the last one by default.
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
    dir: Option<&'a Path>,
    runtime: Runtime,
    interrupts: UnboundedReceiver<()>,
    /// The arguments of the last fetch, for the next one to start from; its
    /// key is the one searched, a token for a sensitive key, so the person
    /// types it once.
    request: RequestArgs,
    /// The handle of the last fetch.
    current: String,
    /// The arguments of every fetch by handle, for `reveal` to make it again.
    requests: HashMap<String, RequestArgs>,
}

/// Runs the session: the first fetch, its page from `offset`, then one
/// command per line of `input` until `exit`, `quit` or the end of input.
/// An error of the first fetch ends the session; later ones are printed and
/// the prompt comes back. `input` is read on a thread of its own, so an
/// interrupt is heard while the prompt waits.
pub fn run(
    app: &mut App,
    dir: Option<&Path>,
    request: RequestArgs,
    offset: usize,
    input: impl BufRead + Send + 'static,
    mut output: impl Write,
    interrupts: Interrupts,
) -> io::Result<Result<(), AppError>> {
    let runtime = crate::runtime();
    let mut interrupts = match interrupts {
        #[cfg(test)]
        Interrupts::From(receiver) => receiver,
        Interrupts::CtrlC => {
            // From here on Ctrl-C no longer ends the process.
            let (sender, receiver) = mpsc::unbounded_channel();
            runtime.spawn(async move {
                while tokio::signal::ctrl_c().await.is_ok() {
                    if sender.send(()).is_err() {
                        break;
                    }
                }
            });
            receiver
        }
    };
    // The first key comes from the command line, under its rules.
    let first = command_line_key(app, &request).and_then(|key| {
        fetch(&runtime, &mut interrupts, app, &request, &key).map(|handle| (handle, key))
    });
    let (current, key) = match first {
        Ok(opened) => opened,
        Err(error) => return Ok(Err(error)),
    };
    let request = RequestArgs {
        key: Some(key),
        ..request
    };
    let mut session = Session {
        app,
        dir,
        runtime,
        interrupts,
        requests: HashMap::from([(current.clone(), request.clone())]),
        request,
        current,
    };
    match session.page(None, offset, None) {
        Ok(page) => writeln!(output, "{}", session.with_hints(page))?,
        Err(error) => return Ok(Err(error)),
    }
    let mut lines = Lines::new(input);
    loop {
        write!(output, "urd> ")?;
        output.flush()?;
        let Session {
            runtime,
            interrupts,
            ..
        } = &mut session;
        let line = runtime.block_on(async {
            tokio::select! {
                line = lines.next() => Some(line),
                Some(()) = interrupts.recv() => None,
            }
        });
        let line = match line {
            None => {
                writeln!(output)?;
                writeln!(output, "to end the session: exit or Ctrl-D")?;
                continue;
            }
            Some(None) => {
                writeln!(output)?;
                return Ok(Ok(()));
            }
            Some(Some(line)) => line?,
        };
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
            // A reveal answers at the terminal, not here.
            Ok(text) if text.is_empty() => {}
            Ok(text) => writeln!(output, "{}", session.with_hints(text))?,
            Err(Failure::App(error)) => writeln!(output, "error: {}", error.text())?,
            Err(Failure::Reveal(text)) if text.is_empty() => {}
            Err(Failure::Reveal(text)) => writeln!(output, "error: {text}")?,
        }
    }
}

/// Lines of `input`, read on a thread of their own, one for each request
/// and only then: while a command runs nothing reads the terminal, so a
/// key typed at a prompt of the command (`reveal`) reaches that prompt and
/// never becomes a line of the session. A read error comes as the last
/// line; the end of input closes the channel.
struct Lines {
    requests: std::sync::mpsc::Sender<()>,
    lines: UnboundedReceiver<io::Result<String>>,
    /// A line was asked for and has not come yet.
    pending: bool,
}

impl Lines {
    fn new(mut input: impl BufRead + Send + 'static) -> Self {
        let (requests, asked) = std::sync::mpsc::channel::<()>();
        let (sender, lines) = mpsc::unbounded_channel();
        std::thread::spawn(move || {
            while asked.recv().is_ok() {
                let mut line = String::new();
                match input.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        if sender.send(Ok(line)).is_err() {
                            break;
                        }
                    }
                    Err(error) => {
                        let _ = sender.send(Err(error));
                        break;
                    }
                }
            }
        });
        Self {
            requests,
            lines,
            pending: false,
        }
    }

    /// The next line, asked for unless an earlier ask is still open; None
    /// at the end of input.
    async fn next(&mut self) -> Option<io::Result<String>> {
        if !self.pending {
            self.pending = self.requests.send(()).is_ok();
        }
        let line = self.lines.recv().await;
        self.pending = false;
        line
    }
}

/// A fetch that an interrupt cancels: its future is dropped, so it holds
/// no source and leaves no handle. Interrupts from before it are dropped.
fn fetch(
    runtime: &Runtime,
    interrupts: &mut UnboundedReceiver<()>,
    app: &App,
    request: &RequestArgs,
    key: &str,
) -> Result<String, AppError> {
    while interrupts.try_recv().is_ok() {}
    runtime.block_on(async {
        tokio::select! {
            opened = open_async(app, request, key) => opened,
            Some(()) = interrupts.recv() => Err(AppError::Call {
                reason: "the fetch was interrupted",
            }),
        }
    })
}

/// Why a command of the session failed.
enum Failure {
    App(AppError),
    /// The text of `urd reveal`'s refusal, empty when it was printed.
    Reveal(String),
}

impl From<AppError> for Failure {
    fn from(error: AppError) -> Self {
        Failure::App(error)
    }
}

impl Session<'_> {
    fn command(&mut self, command: Command) -> Result<String, Failure> {
        match command {
            Command::Timeline {
                handle,
                offset,
                unattached,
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
                    return Ok(self.page(handle.as_deref(), offset, unattached)?);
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
                self.current = fetch(
                    &self.runtime,
                    &mut self.interrupts,
                    self.app,
                    &request,
                    &key,
                )?;
                request.key = Some(key);
                self.requests.insert(self.current.clone(), request.clone());
                self.request = request;
                Ok(self.page(None, offset, unattached)?)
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
            Command::Message { id, handle, full } => {
                let handle = handle.unwrap_or_else(|| self.current.clone());
                Ok(self
                    .app
                    .message_with(&handle, &id, full, Unfold::Flag)?
                    .to_string())
            }
            Command::Reveal {
                token,
                credential,
                handle,
            } => {
                let handle = handle.unwrap_or_else(|| self.current.clone());
                self.reveal(&handle, token, credential)?;
                Ok(String::new())
            }
            Command::Exit => unreachable!("the loop ends the session on exit"),
        }
    }

    /// `urd reveal` with what the session knows: its epoch, and the request
    /// of `handle` with its window exact and its number of messages, so the
    /// same messages come again. A sensitive key is typed again and must
    /// give the token the timeline was made with.
    fn reveal(&self, handle: &str, token: String, credential: bool) -> Result<(), Failure> {
        let ((from, to), count) = self.app.handle_window(handle)?;
        let request = self
            .requests
            .get(handle)
            .cloned()
            .ok_or(AppError::UnknownHandle)?;
        let sensitive = self.app.asked_key(&request.profile)?.is_some();
        let key_token = if sensitive { request.key.clone() } else { None };
        let args = RevealArgs {
            token,
            epoch: self.app.epoch().to_string(),
            tokens: None,
            credential,
            request: RequestArgs {
                key: if sensitive { None } else { request.key },
                from: Some(from.to_string()),
                to: Some(to.to_string()),
                expect_messages: Some(count),
                ..request
            },
        };
        crate::reveal::in_session(self.dir, &args, key_token.as_deref()).map_err(Failure::Reveal)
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
    fn page(
        &self,
        handle: Option<&str>,
        offset: usize,
        unattached: Option<usize>,
    ) -> Result<String, AppError> {
        let current = handle.unwrap_or(&self.current);
        Ok(match (handle, offset, unattached) {
            (_, _, Some(from)) => self.app.unattached_page(current, from)?,
            (None, 0, None) => self.app.opened_page(&self.current)?,
            (_, offset, None) => self.app.timeline_page(current, offset)?,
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
