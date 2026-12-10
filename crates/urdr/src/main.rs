//! The `urd` binary: the CLI, `urd mcp` over stdio, profile author tools,
//! the TTY check for `reveal`, the key prompt with echo off.
//!
//! Depends on `urdr-app`, `urdr-mcp` and `urdr-config`.

mod interactive;
mod reveal;
mod store;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use jiff::Timestamp;
use tokio::runtime::Runtime;
use urdr_app::audit::{Audit, Field};
use urdr_app::golden::{self, GoldenError, Layout};
use urdr_app::secrets::{self, MasterSource};
use urdr_app::sources::Probe;
use urdr_app::{App, AppError, MessagesRequest, TimelineRequest, Unfold, check, parse_time};
use urdr_config::catalog::Catalog;
use urdr_config::config::{Config, ConfigError};
use urdr_config::error::TomlError;
use urdr_config::place::{Place, Positions, Problem, item};
use urdr_config::profile::{KeyShown, Profile, ProfileError};

#[derive(Parser)]
#[command(name = "urd", version, about = "Prepares log data for an LLM")]
struct Cli {
    /// The config directory: config.toml, sources/, profiles/; by default
    /// urdr in the user's config directory.
    #[arg(long, global = true)]
    config_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// The summary of a key: checks, trace, rows, row links, services.
    Timeline {
        #[command(flatten)]
        request: RequestArgs,
        /// Rows from this one, as a cut page's `next: timeline(handle=...,
        /// offset=N)` asks; the window is fetched again.
        #[arg(long, default_value_t = 0)]
        offset: usize,
        /// The events that found no row, from this one (from 0), and nothing
        /// else, as a page's `next: timeline(handle=..., unattached=N)`
        /// asks; the window is fetched again.
        #[arg(long, conflicts_with_all = ["offset", "interactive"])]
        unattached: Option<usize>,
        /// Stay open and take messages, message and timeline at a prompt, so
        /// handles, numbers and tokens live from one command to the next.
        #[arg(short, long)]
        interactive: bool,
    },
    /// Message cards of a timeline, filtered on sanitized text.
    Messages {
        #[command(flatten)]
        request: RequestArgs,
        #[command(flatten)]
        filters: Filters,
    },
    /// One message of a timeline in full, m<N>.
    Message {
        id: String,
        #[command(flatten)]
        request: RequestArgs,
        /// The stack frames the profile folds, unfolded.
        #[arg(long)]
        full: bool,
    },
    /// The value behind a token, shown at the terminal only: fetches the
    /// messages of the output that showed it again (obfuscation.md,
    /// "Revealing").
    Reveal(RevealArgs),
    /// Tools for profile authors.
    Profile {
        #[command(subcommand)]
        command: ProfileCommand,
    },
    /// The configured sources and what each needs: secrets by name, never
    /// their values. Exits 1 when one of them fails.
    Sources {
        /// Only this source.
        name: Option<String>,
        /// Also send each source one request that matches nothing:
        /// connection, TLS, auth and the shape of its answer.
        #[arg(long)]
        check: bool,
        /// With a source name: send the profile's example key over the last
        /// hour and count what the map makes of the messages.
        #[arg(long, requires = "name", requires = "check")]
        profile: Option<String>,
        /// With a source name: the settings it runs with and where each
        /// comes from (source file, preset, default), offline, without
        /// the key store.
        #[arg(long, requires = "name", conflicts_with = "check")]
        show: bool,
    },
    /// Source secrets in the system key store; values are read at the
    /// terminal and never printed.
    Secret {
        #[command(subcommand)]
        command: SecretCommand,
    },
    /// The MCP server over stdin and stdout, for an MCP client to start.
    Mcp,
}

#[derive(Subcommand)]
enum SecretCommand {
    /// Where each secret comes from: key store, systemd credential,
    /// environment, or missing; and the master secret.
    List,
    /// Put a secret of a configured source in the key store, asked at the
    /// terminal with echo off; of its set of credentials when it names one.
    Set {
        /// A source, or with --credentials a set of credentials.
        name: String,
        what: SecretKind,
        /// NAME is a set of credentials sources share.
        #[arg(long)]
        credentials: bool,
    },
    /// Take a secret out of the key store; the source need not be
    /// configured any more.
    Remove {
        /// A source, or with --credentials a set of credentials.
        name: String,
        what: SecretKind,
        /// NAME is a set of credentials sources share.
        #[arg(long, conflicts_with = "own")]
        credentials: bool,
        /// The source's own secret, even when it names a set of
        /// credentials: what it read before it moved to one.
        #[arg(long)]
        own: bool,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum SecretKind {
    Token,
    User,
    Password,
}

impl SecretKind {
    fn as_str(self) -> &'static str {
        match self {
            SecretKind::Token => "token",
            SecretKind::User => "user",
            SecretKind::Password => "password",
        }
    }
}

/// The request of `timeline`, repeated by `messages` and `message`: each
/// command is its own process with its own epoch (mcp.md, "CLI parity").
#[derive(Args, Clone)]
struct RequestArgs {
    #[arg(long)]
    profile: String,
    /// The key as written. A profile with a key_category takes none: it
    /// asks at the terminal with echo off.
    #[arg(long)]
    key: Option<String>,
    #[arg(long)]
    source: String,
    /// ISO-8601; UTC when written without a zone.
    #[arg(long)]
    from: Option<String>,
    #[arg(long)]
    to: Option<String>,
    /// A row filter of the profile, GROUP=VALUE (till=7).
    #[arg(long, value_name = "GROUP=VALUE", value_parser = group_value)]
    filter: Option<(String, String)>,
    /// The number of messages the window held before; refuses when it holds
    /// another, since message numbers would point elsewhere.
    #[arg(long)]
    expect_messages: Option<usize>,
}

#[derive(Args)]
struct RevealArgs {
    /// The token as the output shows it, <category:hex>.
    token: String,
    /// The epoch in the header of that output.
    #[arg(long)]
    epoch: String,
    /// The token scheme version in that header; this urd's when left out.
    #[arg(long)]
    tokens: Option<u32>,
    /// Also reveal a credential: card, iban, jwt, bearer, connection,
    /// secret, opaque, and config categories not of class contact.
    #[arg(long)]
    credential: bool,
    /// The request of that output, as its rerun line has it.
    #[command(flatten)]
    request: RequestArgs,
}

#[derive(Args)]
struct Filters {
    /// Messages of a row, r<N>.
    #[arg(long)]
    row: Option<String>,
    #[arg(long)]
    service: Option<String>,
    /// error, warn, info, debug or unknown.
    #[arg(long)]
    level: Option<String>,
    /// Text the sanitized message contains.
    #[arg(long)]
    contains: Option<String>,
    #[arg(long, default_value_t = 0)]
    offset: usize,
    #[arg(long)]
    limit: Option<usize>,
}

#[derive(Subcommand)]
enum ProfileCommand {
    /// Check a profile file with the config: schema, patterns, the example
    /// key, group types, categories.
    Check {
        file: PathBuf,
        /// Exit with 1 on warnings too.
        #[arg(long)]
        deny_warnings: bool,
        /// Also check the profile's logical field names against this
        /// source's [fields] (field_names = "logical").
        #[arg(long)]
        source: Option<String>,
    },
    /// Run the profile in a directory over its synthetic fixture and compare
    /// with the expected output (profile.toml, fixture.jsonl, expected.txt);
    /// with scenario.toml instead, the profile it names from --config-dir.
    Test {
        dir: PathBuf,
        /// Write the output to expected.txt instead of comparing.
        #[arg(long)]
        update: bool,
    },
}

/// urdr's own logs go to stderr (stdout is the MCP channel in stdio mode),
/// at the level of `URDR_LOG`, by default `warn`.
fn logs() {
    let mut filter = tracing_subscriber::EnvFilter::try_from_env("URDR_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    // The HTTP stack logs requests at debug and trace, and rmcp every
    // message of the client, a key the user gave included; whatever
    // URDR_LOG says, they stay at warn, so neither headers nor values
    // reach the logs.
    for directive in [
        "reqwest=warn",
        "hyper=warn",
        "hyper_util=warn",
        "h2=warn",
        "rustls=warn",
        "rmcp=warn",
    ] {
        filter = filter.add_directive(directive.parse().expect("a fixed directive"));
    }
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
}

fn main() -> ExitCode {
    logs();
    let cli = Cli::parse();
    let dir = cli.config_dir.as_deref();
    match cli.command {
        Command::Timeline {
            request,
            offset,
            interactive: true,
            ..
        } => session(dir, request, offset),
        Command::Timeline {
            request,
            offset,
            unattached,
            ..
        } => timeline(dir, &request, offset, unattached),
        Command::Messages { request, filters } => messages(dir, &request, &filters),
        Command::Message { id, request, full } => message(dir, &request, &id, full),
        Command::Reveal(args) => reveal::reveal(dir, &args),
        Command::Profile {
            command:
                ProfileCommand::Check {
                    file,
                    deny_warnings,
                    source,
                },
        } => profile_check(dir, &file, deny_warnings, source.as_deref()),
        Command::Profile {
            command: ProfileCommand::Test { dir: test, update },
        } => profile_test(dir, &test, update),
        Command::Sources {
            name: Some(name),
            show: true,
            ..
        } => show_source(dir, &name),
        Command::Sources {
            name,
            check,
            profile,
            ..
        } => sources(dir, name.as_deref(), check, profile.as_deref()),
        Command::Secret { command } => secret(dir, &command),
        Command::Mcp => mcp(dir),
    }
}

/// `urd secret set`: the value asked at the terminal into the key store;
/// the text to print, with the places it now shadows.
fn secret_set(
    secrets: &secrets::Secrets,
    target: &secrets::Target,
    what: SecretKind,
) -> Result<String, String> {
    let name = &target.name;
    secrets.store_state().map_err(|e| {
        format!(
            "the key store is unavailable ({}); give {name} as a systemd credential or in the environment",
            e.reason()
        )
    })?;
    let whose = match &target.set {
        Some(set) => format!("credentials {set}"),
        None => format!("source {}", target.users.join(", ")),
    };
    // A shared set says first which sources the value reaches.
    if let Some(shared) = target.shared() {
        eprintln!("{name}: {shared}");
    }
    let value = prompt_hidden(&format!("{} for {whose}: ", what.as_str()))
        .ok_or_else(|| "urd secret set reads the value at a terminal; run it in one".to_string())?;
    if value.is_empty() {
        return Err(format!("nothing entered; {name} is unchanged"));
    }
    secrets
        .store()
        .set(name.as_str(), &value)
        .map_err(|e| format!("the key store did not take {name} ({})", e.reason()))?;
    let mut text = format!("{name} is in the key store");
    if let Some(shared) = target.shared() {
        text.push_str(&format!(" ({shared})"));
    }
    for place in secrets.find(name.as_str()).shadowed {
        text.push_str(&format!(
            "\nnote: {name} in the {} is now shadowed",
            place.text()
        ));
    }
    Ok(text)
}

/// `urd secret`: 0 when done, 1 when refused, 2 when the config is wrong.
fn secret(dir: Option<&Path>, command: &SecretCommand) -> ExitCode {
    let run = || -> Result<(), ExitCode> {
        let dir = config_dir(dir)?;
        let catalog = catalog(&dir)?;
        let secrets = store::secrets();
        // Set and remove go to the audit log by the variable's name, never
        // the value.
        let (action, done) = match command {
            SecretCommand::List => {
                print!("{}", secrets::list(&catalog, &secrets, &dir));
                return Ok(());
            }
            SecretCommand::Set {
                name,
                what,
                credentials,
            } => {
                let address = if *credentials {
                    secrets::Address::Credentials(name)
                } else {
                    secrets::Address::Source(name)
                };
                let target = secrets::remove_target(&catalog, address, what.as_str());
                let done = secrets::set_target(&catalog, address, what.as_str())
                    .and_then(|target| secret_set(&secrets, &target, *what));
                (("set", target.name), done)
            }
            SecretCommand::Remove {
                name,
                what,
                credentials,
                own,
            } => {
                let address = match (*credentials, *own) {
                    (true, _) => secrets::Address::Credentials(name),
                    (_, true) => secrets::Address::Own(name),
                    _ => secrets::Address::Source(name),
                };
                let name = secrets::remove_target(&catalog, address, what.as_str()).name;
                let done =
                    secrets::removable(&catalog, address, what.as_str()).and_then(|target| {
                        let shared = target
                            .shared()
                            .map_or(String::new(), |shared| format!(" ({shared})"));
                        match secrets.store().delete(name.as_str()) {
                            Ok(true) => Ok(format!("{name} is removed from the key store{shared}")),
                            Ok(false) => Err(format!("the key store holds no {name}{shared}")),
                            Err(e) => Err(format!(
                                "the key store did not remove {name} ({})",
                                e.reason()
                            )),
                        }
                    });
                (("remove", name), done)
            }
        };
        let (verb, name) = action;
        let mut fields = vec![
            ("action", Field::text(verb)),
            ("name", Field::text(name.as_str())),
        ];
        if let Err(text) = &done {
            fields.push(("refused", Field::long(text.as_str())));
        }
        audit(&dir, &catalog, "cli").record("secret", fields);
        match done {
            Ok(text) => {
                println!("{text}");
                Ok(())
            }
            Err(text) => {
                eprintln!("error: {text}");
                Err(ExitCode::FAILURE)
            }
        }
    };
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => code,
    }
}

/// Serves until the client disconnects; 1 when the transport fails, 2 when
/// the config cannot be loaded.
fn mcp(dir: Option<&Path>) -> ExitCode {
    let app = match app(dir, "mcp") {
        Ok(app) => app,
        Err(code) => return code,
    };
    match block_on(urdr_mcp::serve(app)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mcp: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `$XDG_CONFIG_HOME/urdr`, else `~/.config/urdr`.
fn default_dir() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .map(|dir| dir.join("urdr"))
}

/// The config directory, or exit code 2 when there is none to use.
fn config_dir(explicit: Option<&Path>) -> Result<PathBuf, ExitCode> {
    let dir = match explicit {
        Some(dir) => dir.to_path_buf(),
        None => default_dir().ok_or_else(|| {
            eprintln!("no config directory: set --config-dir, XDG_CONFIG_HOME or HOME");
            ExitCode::from(2)
        })?,
    };
    if explicit.is_some() && !dir.is_dir() {
        eprintln!("{}: not a directory", dir.display());
        return Err(ExitCode::from(2));
    }
    Ok(dir)
}

fn catalog(dir: &Path) -> Result<Catalog, ExitCode> {
    Catalog::load(dir, &urdr_app::presets()).map_err(|problems| {
        for problem in problems {
            eprintln!("{problem}");
        }
        ExitCode::from(2)
    })
}

/// The audit log of the config in `dir` (threat-model.md, "Audit log"):
/// `audit_log` of config.toml, else `urdr/audit.jsonl` in
/// `$XDG_STATE_HOME`, else in `~/.local/state`.
fn audit(dir: &Path, catalog: &Catalog, interface: &'static str) -> Arc<Audit> {
    let path = match &catalog.config.audit_log {
        Some(path) => Some(dir.join(path)),
        None => std::env::var_os("XDG_STATE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|home| PathBuf::from(home).join(".local/state"))
            })
            .map(|state| state.join("urdr/audit.jsonl")),
    };
    Arc::new(match path {
        Some(path) => Audit::open(&path, interface),
        None => Audit::missing(interface, "no state directory"),
    })
}

fn app(explicit: Option<&Path>, interface: &'static str) -> Result<App, ExitCode> {
    let dir = config_dir(explicit)?;
    let catalog = catalog(&dir)?;
    let audit = audit(&dir, &catalog, interface);
    let secrets = store::secrets();
    let master = match secrets.master(&dir) {
        Ok((master, from)) => {
            note_master_file(&dir, from);
            Ok(master)
        }
        Err(e) => {
            eprintln!(
                "warning: tokens of this run cannot be revealed: {}",
                e.text()
            );
            Err(e.reason())
        }
    };
    let app = App::for_process(catalog, master).map_err(|e| {
        eprintln!("{e}");
        ExitCode::from(2)
    })?;
    Ok(app.with_secrets(Arc::new(secrets)).with_audit(audit))
}

/// A master in a file is the fallback of a host without a key store.
fn note_master_file(dir: &Path, from: MasterSource) {
    if let MasterSource::File { .. } = from {
        eprintln!(
            "note: the master secret is in {}, not in a key store",
            secrets::master_file(dir).display()
        );
    }
}

/// 0 when every source passes, 1 when one fails, 2 when the config or a
/// name is wrong.
fn sources(dir: Option<&Path>, name: Option<&str>, check: bool, profile: Option<&str>) -> ExitCode {
    let run = || -> Result<ExitCode, ExitCode> {
        let catalog = catalog(&config_dir(dir)?)?;
        let probe = match (check, profile) {
            (_, Some(profile)) => Probe::Data { profile },
            (true, None) => Probe::Connection,
            (false, None) => Probe::None,
        };
        let report = block_on(urdr_app::sources::sources(
            &catalog,
            name,
            probe,
            &store::secrets(),
        ))
        .map_err(|e| {
            eprintln!("error: {}", e.text());
            ExitCode::from(2)
        })?;
        print!("{}", report.text);
        Ok(if report.ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        })
    };
    run().unwrap_or_else(|code| code)
}

/// 0 with the settings shown, 2 when the config or the name is wrong. No
/// key store is opened: the secrets are named, never looked up.
fn show_source(dir: Option<&Path>, name: &str) -> ExitCode {
    let run = || -> Result<ExitCode, ExitCode> {
        let catalog = catalog(&config_dir(dir)?)?;
        let text = urdr_app::sources::show(&catalog, name).map_err(|e| {
            eprintln!("error: {}", e.text());
            ExitCode::from(2)
        })?;
        print!("{text}");
        Ok(ExitCode::SUCCESS)
    };
    run().unwrap_or_else(|code| code)
}

fn refused(error: &AppError) -> ExitCode {
    eprintln!("error: {}", error.text());
    ExitCode::FAILURE
}

/// Runs a use case to the end on a single-threaded runtime: one CLI command
/// is one request.
fn block_on<T>(future: impl Future<Output = T>) -> T {
    runtime().block_on(future)
}

fn runtime() -> Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime for one command")
}

/// A sensitive key read at the controlling terminal with echo off; None
/// when the process has no terminal. Never from stdin: a value piped in
/// would look taken while the prompt waits elsewhere.
fn prompt_key(category: &str, profile: &str) -> Option<String> {
    prompt_hidden(&format!("{category} for profile {profile}: "))
}

/// A value read at the controlling terminal with echo off, never stdin.
fn prompt_hidden(prompt: &str) -> Option<String> {
    if !controlling_terminal() {
        return None;
    }
    rpassword::prompt_password(prompt).ok()
}

#[cfg(unix)]
fn controlling_terminal() -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .is_ok()
}

#[cfg(not(unix))]
fn controlling_terminal() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal()
}

fn group_value(text: &str) -> Result<(String, String), String> {
    text.split_once('=')
        .map(|(group, value)| (group.to_string(), value.to_string()))
        .ok_or_else(|| "expected GROUP=VALUE, such as till=7".to_string())
}

/// Runs `timeline` in this process and returns its handle.
fn open(app: &mut App, request: &RequestArgs) -> Result<String, ExitCode> {
    command_line_key(app, request)
        .and_then(|key| open_on(&runtime(), app, request, &key))
        .map_err(|e| refused(&e))
}

/// The key of a command: `--key`, or for a sensitive key what the person
/// types at the terminal, turned into a token.
fn command_line_key(app: &App, request: &RequestArgs) -> Result<String, AppError> {
    app.command_line_key(&request.profile, request.key.as_deref(), |category| {
        prompt_key(category, &request.profile)
    })
}

/// `open` with the key decided, on a given runtime: a session keeps one for
/// all its commands, since an HTTP client's connections belong to the
/// runtime that made them.
fn open_on(
    runtime: &Runtime,
    app: &App,
    request: &RequestArgs,
    key: &str,
) -> Result<String, AppError> {
    runtime.block_on(open_async(app, request, key))
}

/// The fetch of `open_on`; dropping the future cancels it and leaves no
/// handle.
async fn open_async(app: &App, request: &RequestArgs, key: &str) -> Result<String, AppError> {
    let from = request
        .from
        .as_deref()
        .map(|t| parse_time("from", t))
        .transpose()?;
    let to = request
        .to
        .as_deref()
        .map(|t| parse_time("to", t))
        .transpose()?;
    let handle = app
        .open(&TimelineRequest {
            profile: &request.profile,
            key,
            source: &request.source,
            from,
            to,
            now: Timestamp::now(),
            filter: request
                .filter
                .as_ref()
                .map(|(group, value)| (group.as_str(), value.as_str())),
        })
        .await?;
    if let Some(expected) = request.expect_messages {
        app.expect_messages(&handle, expected)?;
    }
    Ok(handle)
}

fn timeline(
    dir: Option<&Path>,
    request: &RequestArgs,
    offset: usize,
    unattached: Option<usize>,
) -> ExitCode {
    let run = || -> Result<(), ExitCode> {
        if unattached.is_some() {
            fixed_window(request, "event")?;
        } else if offset > 0 {
            fixed_window(request, "row")?;
        }
        let mut app = app(dir, "cli")?;
        let handle = open(&mut app, request)?;
        let page = match unattached {
            Some(from) => app.unattached_page(&handle, from),
            None if offset > 0 => app.timeline_page(&handle, offset),
            None => app.opened_page(&handle),
        }
        .map_err(|e| refused(&e))?;
        let next = app.continuation(&handle).map_err(|e| refused(&e))?;
        println!("{page}\n\n{next}");
        Ok(())
    };
    run().err().unwrap_or(ExitCode::SUCCESS)
}

/// `urd timeline --interactive`: for a person at a terminal only; an agent
/// has the same session in MCP.
fn session(dir: Option<&Path>, request: RequestArgs, offset: usize) -> ExitCode {
    use std::io::IsTerminal;
    if !(std::io::stdin().is_terminal() && controlling_terminal()) {
        eprintln!(
            "error: interactive mode needs a terminal; use separate urd commands or the MCP server"
        );
        return ExitCode::FAILURE;
    }
    let mut app = match app(dir, "cli") {
        Ok(app) => app,
        Err(code) => return code,
    };
    let input = std::io::BufReader::new(std::io::stdin());
    match interactive::run(
        &mut app,
        dir,
        request,
        offset,
        input,
        std::io::stdout().lock(),
        interactive::Interrupts::CtrlC,
    ) {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(error)) => refused(&error),
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// `messages`, `message` and `timeline --offset` refuse an open window:
/// without `--to` new messages shift the numbers.
fn fixed_window(request: &RequestArgs, what: &str) -> Result<(), ExitCode> {
    if request.to.is_none() {
        eprintln!("error: --to is required: {what} numbers depend on the window");
        return Err(ExitCode::FAILURE);
    }
    Ok(())
}

fn messages(dir: Option<&Path>, request: &RequestArgs, filters: &Filters) -> ExitCode {
    let run = || -> Result<(), ExitCode> {
        fixed_window(request, "message")?;
        let mut app = app(dir, "cli")?;
        let handle = open(&mut app, request)?;
        let cards = app
            .messages(&MessagesRequest {
                handle: &handle,
                row: filters.row.as_deref(),
                service: filters.service.as_deref(),
                level: filters.level.as_deref(),
                contains: filters.contains.as_deref(),
                offset: filters.offset,
                limit: filters.limit,
            })
            .map_err(|e| refused(&e))?;
        println!("{}\n{cards}", app.epoch_line());
        Ok(())
    };
    run().err().unwrap_or(ExitCode::SUCCESS)
}

fn message(dir: Option<&Path>, request: &RequestArgs, id: &str, full: bool) -> ExitCode {
    let run = || -> Result<(), ExitCode> {
        fixed_window(request, "message")?;
        let mut app = app(dir, "cli")?;
        let handle = open(&mut app, request)?;
        let card = app
            .message_with(&handle, id, full, Unfold::Flag)
            .map_err(|e| refused(&e))?;
        println!("{}\n{card}", app.epoch_line());
        Ok(())
    };
    run().err().unwrap_or(ExitCode::SUCCESS)
}

/// `path:line:column: message` when the error has a place, else
/// `path: message`.
fn toml_line(path: &Path, text: &str, error: &TomlError) -> String {
    let shown = path.display();
    match error.position(text) {
        Some((line, column)) => format!("{shown}:{line}:{column}: {error}"),
        None => format!("{shown}: {error}"),
    }
}

/// The path and text of config.toml in the config directory, or None with a
/// note when there is none; exit code 2 when it cannot be read.
fn config_text(explicit: Option<&Path>) -> Result<Option<(PathBuf, String)>, ExitCode> {
    let dir = match explicit {
        Some(_) => Some(config_dir(explicit)?),
        None => default_dir(),
    };
    match dir.map(|dir| dir.join("config.toml")) {
        Some(path) if path.exists() => match std::fs::read_to_string(&path) {
            Ok(text) => Ok(Some((path, text))),
            Err(e) => {
                eprintln!("{}: cannot read: {e}", path.display());
                Err(ExitCode::from(2))
            }
        },
        other => {
            let shown = other.map_or("the config directory".to_string(), |p| {
                p.display().to_string()
            });
            println!("note: no config at {shown}, checked against built-in defaults");
            Ok(None)
        }
    }
}

/// The config to check against, or the exit code when it cannot be read;
/// errors in it go to `problems`.
fn load_config(
    explicit: Option<&Path>,
    problems: &mut Vec<String>,
) -> Result<Option<Config>, ExitCode> {
    let Some((path, text)) = config_text(explicit)? else {
        return Ok(Some(Config::default()));
    };
    match Config::from_toml(&text) {
        Ok(config) => Ok(Some(config)),
        Err(ConfigError::Toml(error)) => {
            problems.push(toml_line(&path, &text, &error));
            Ok(None)
        }
        Err(ConfigError::Invalid(found)) => {
            let shown = path.display();
            problems.extend(found.into_iter().map(|p| format!("{shown}: {p}")));
            Ok(None)
        }
    }
}

/// A problem `urd profile check` prints: a line about another file, as it
/// prints, or a problem of the profile with its place.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Found {
    Line(String),
    Profile(Problem),
}

/// 0 when valid, 1 with every problem on its own line (and on warnings
/// with `--deny-warnings`), 2 when a file cannot be read. A problem of the
/// profile starts with `path:line:column:` when the file has its place.
fn profile_check(
    dir: Option<&Path>,
    file: &Path,
    deny_warnings: bool,
    source: Option<&str>,
) -> ExitCode {
    let shown = file.display();
    let text = match std::fs::read_to_string(file) {
        Ok(text) => text,
        Err(e) => {
            eprintln!("{shown}: cannot read: {e}");
            return ExitCode::from(2);
        }
    };
    let mut problems: Vec<Found> = Vec::new();
    let mut warnings: Vec<Problem> = Vec::new();
    let mut lines = Vec::new();
    let config = load_config(dir, &mut lines);
    problems.extend(lines.into_iter().map(Found::Line));
    let config = match config {
        Ok(config) => config,
        Err(code) => return code,
    };
    let profile = match Profile::from_toml(&text) {
        Ok(profile) => Some(profile),
        Err(ProfileError::Toml(error)) => {
            problems.push(Found::Line(toml_line(file, &text, &error)));
            None
        }
        Err(ProfileError::Invalid(found)) => {
            problems.extend(found.into_iter().map(Found::Profile));
            None
        }
    };
    if let Some(profile) = &profile {
        let mut linked = Vec::new();
        link_targets(dir, file, profile, &mut linked, &mut warnings);
        problems.extend(linked.into_iter().map(Found::Profile));
    }
    if let (Some(profile), Some(source)) = (&profile, source) {
        let dir = match config_dir(dir) {
            Ok(dir) => dir,
            Err(code) => return code,
        };
        match Catalog::load_sources(&dir, &urdr_app::presets()) {
            Err(found) => problems.extend(found.into_iter().map(Found::Line)),
            Ok(catalog) => match catalog.sources.get(source) {
                None => {
                    let known: Vec<&str> = catalog.sources.keys().map(|k| k.as_str()).collect();
                    problems.push(Found::Line(format!(
                        "--source: unknown source {source}; sources: {}",
                        known.join(", ")
                    )));
                }
                Some(found) => {
                    // What timeline and the data probe refuse the pair on;
                    // the rest is checked on every record.
                    let paired = match &config {
                        Some(config) => {
                            urdr_config::logical::placed_pair(config, profile, source, found)
                        }
                        None => urdr_config::logical::placed_check(profile, source, found),
                    };
                    problems.extend(paired.into_iter().map(Found::Profile));
                }
            },
        }
    }
    if let (Some(config), Some(profile)) = (&config, &profile) {
        let checked = check::placed_check(config, profile);
        problems.extend(checked.problems.into_iter().map(Found::Profile));
        warnings.extend(checked.warnings);
    }
    // The pair and the profile's own check both find a wrong category: the
    // same place and text, kept once. The same text at two places stays.
    let mut seen: Vec<Found> = Vec::new();
    problems.retain(|p| {
        let new = !seen.contains(p);
        if new {
            seen.push(p.clone());
        }
        new
    });
    let positions = Positions::new(&text);
    let placed = |problem: &Problem, kind: &str| match positions.position(&problem.at) {
        Some((line, column)) => format!("{shown}:{line}:{column}: {kind}{problem}"),
        None => format!("{shown}: {kind}{problem}"),
    };
    for found in &problems {
        match found {
            Found::Line(line) => eprintln!("{line}"),
            Found::Profile(problem) => eprintln!("{}", placed(problem, "")),
        }
    }
    for warning in &warnings {
        eprintln!("{}", placed(warning, "warning: "));
    }
    if !problems.is_empty() || (deny_warnings && !warnings.is_empty()) {
        return ExitCode::FAILURE;
    }
    println!("{shown}: ok");
    ExitCode::SUCCESS
}

/// Link targets missing from `profiles/` of the config directory: an error
/// for a file inside it, which is the configuration as it runs; a warning
/// for a file checked before it is put there.
fn link_targets(
    explicit: Option<&Path>,
    file: &Path,
    profile: &Profile,
    problems: &mut Vec<Problem>,
    warnings: &mut Vec<Problem>,
) {
    let Some(profiles) = config_dir(explicit).ok().map(|dir| dir.join("profiles")) else {
        return;
    };
    let names: Vec<String> = std::fs::read_dir(&profiles)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "toml"))
                .filter_map(|p| p.file_stem()?.to_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let inside = file
        .canonicalize()
        .ok()
        .and_then(|f| f.parent().map(Path::to_path_buf))
        .zip(profiles.canonicalize().ok())
        .is_some_and(|(parent, dir)| parent == dir);
    for (k, link) in profile.links.iter().enumerate() {
        if names.iter().any(|n| n == link.profile.as_str()) {
            let target = std::fs::read_to_string(profiles.join(format!("{}.toml", link.profile)))
                .ok()
                .and_then(|text| Profile::from_toml(&text).ok());
            if target.is_some_and(|t| t.key_shown == KeyShown::Scanned) {
                warnings.push(Problem::new(
                    Place::new("links", item(&["links"], k, &["profile"])),
                    format!(
                        "target profile '{}' shows its key scanned, so the link is dropped",
                        link.profile
                    ),
                ));
            }
            continue;
        }
        let problem = Problem::new(
            Place::new("links", item(&["links"], k, &["profile"])),
            format!(
                "target profile '{}' not found in {}",
                link.profile,
                profiles.display()
            ),
        );
        if inside {
            problems.push(problem);
        } else {
            warnings.push(problem);
        }
    }
}

/// 0 when the output equals expected.txt (or was written with `--update`),
/// 1 with the first line that differs, 2 when the directory cannot be used.
/// The directory holds profile.toml or scenario.toml, not both; a scenario
/// takes its profile from `--config-dir`, never from the default directory.
fn profile_test(dir: Option<&Path>, test: &Path, update: bool) -> ExitCode {
    let layout = Layout::of(test);
    let scenario = match (layout.profile.exists(), layout.scenario.exists()) {
        (true, false) => false,
        (false, true) => true,
        (both, _) => {
            let holds = if both { "both" } else { "neither" };
            eprintln!(
                "{}: holds {holds} of profile.toml and scenario.toml; a golden test takes one",
                test.display()
            );
            return ExitCode::from(2);
        }
    };
    if scenario && dir.is_none() {
        eprintln!(
            "{}: a scenario takes its profile from --config-dir, which is not set",
            layout.scenario.display()
        );
        return ExitCode::from(2);
    }
    let config = match config_text(dir) {
        Ok(found) => found.map(|(_, text)| text).unwrap_or_default(),
        Err(code) => return code,
    };
    let page = match dir {
        Some(dir) if scenario => {
            block_on(golden::scenario_test(test, &config, &dir.join("profiles")))
        }
        _ => block_on(golden::profile_test(test, &config)),
    };
    let actual = match page {
        Ok(page) => format!("{page}\n"),
        Err(GoldenError::Read(problem)) => {
            eprintln!("{problem}");
            return ExitCode::from(2);
        }
        Err(GoldenError::Load(problems)) => {
            for problem in problems {
                eprintln!("{problem}");
            }
            return ExitCode::from(2);
        }
        Err(GoldenError::App(error)) => return refused(&error),
    };
    let expected_path = layout.expected;
    let shown = expected_path.display();
    if update {
        return match std::fs::write(&expected_path, &actual) {
            Ok(()) => {
                println!("{shown}: written");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{shown}: cannot write: {e}");
                ExitCode::from(2)
            }
        };
    }
    let expected = match std::fs::read_to_string(&expected_path) {
        Ok(text) => text,
        Err(e) => {
            eprintln!("{shown}: cannot read: {e}; --update writes it");
            return ExitCode::FAILURE;
        }
    };
    match first_difference(&expected, &actual) {
        None => {
            println!("{}: ok", test.display());
            ExitCode::SUCCESS
        }
        Some((line, want, got)) => {
            eprintln!(
                "{shown}:{line}: differs\n  expected: {want}\n  actual:   {got}\n--update accepts the actual output"
            );
            ExitCode::FAILURE
        }
    }
}

/// The first line, counted from 1, where the texts differ, with both lines.
fn first_difference<'a>(expected: &'a str, actual: &'a str) -> Option<(usize, &'a str, &'a str)> {
    const END: &str = "<end of file>";
    let mut want = expected.lines();
    let mut got = actual.lines();
    for line in 1.. {
        match (want.next(), got.next()) {
            (None, None) => return None,
            (w, g) if w == g => {}
            (w, g) => return Some((line, w.unwrap_or(END), g.unwrap_or(END))),
        }
    }
    None
}
