//! The `urd` binary: the CLI, `urd mcp` over stdio, profile author tools,
//! the TTY check for `reveal`, the key prompt with echo off.
//!
//! Depends on `urdr-app`, `urdr-mcp` and `urdr-config`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use urdr_app::check;
use urdr_config::config::{Config, ConfigError};
use urdr_config::error::TomlError;
use urdr_config::profile::{Profile, ProfileError};

#[derive(Parser)]
#[command(name = "urd", version, about = "Prepares log data for an LLM")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Tools for profile authors.
    Profile {
        #[command(subcommand)]
        command: ProfileCommand,
    },
}

#[derive(Subcommand)]
enum ProfileCommand {
    /// Check a profile file with the config: schema, patterns, the example
    /// key, group types, categories.
    Check {
        file: PathBuf,
        /// The config; by default urdr/config.toml in the config directory.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Exit with 1 on warnings too.
        #[arg(long)]
        deny_warnings: bool,
    },
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Profile {
            command:
                ProfileCommand::Check {
                    file,
                    config,
                    deny_warnings,
                },
        } => profile_check(&file, config.as_deref(), deny_warnings),
    }
}

/// `$XDG_CONFIG_HOME/urdr/config.toml`, else `~/.config/urdr/config.toml`.
fn default_config() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .map(|dir| dir.join("urdr").join("config.toml"))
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

/// The config to check against, or the exit code when it cannot be read;
/// errors in it go to `problems`.
fn load_config(
    explicit: Option<&Path>,
    problems: &mut Vec<String>,
) -> Result<Option<Config>, ExitCode> {
    let (path, text) = match explicit {
        Some(path) => match std::fs::read_to_string(path) {
            Ok(text) => (path.to_path_buf(), text),
            Err(e) => {
                eprintln!("{}: cannot read: {e}", path.display());
                return Err(ExitCode::from(2));
            }
        },
        None => match default_config() {
            Some(path) if path.exists() => match std::fs::read_to_string(&path) {
                Ok(text) => (path, text),
                Err(e) => {
                    eprintln!("{}: cannot read: {e}", path.display());
                    return Err(ExitCode::from(2));
                }
            },
            other => {
                let shown = other.map_or("the config directory".to_string(), |p| {
                    p.display().to_string()
                });
                println!("note: no config at {shown}, checked against built-in defaults");
                return Ok(Some(Config::default()));
            }
        },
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

/// 0 when valid, 1 with every problem on its own line (and on warnings
/// with `--deny-warnings`), 2 when a file cannot be read.
fn profile_check(file: &Path, config: Option<&Path>, deny_warnings: bool) -> ExitCode {
    let shown = file.display();
    let text = match std::fs::read_to_string(file) {
        Ok(text) => text,
        Err(e) => {
            eprintln!("{shown}: cannot read: {e}");
            return ExitCode::from(2);
        }
    };
    let mut problems = Vec::new();
    let mut warnings = Vec::new();
    let config = match load_config(config, &mut problems) {
        Ok(config) => config,
        Err(code) => return code,
    };
    let profile = match Profile::from_toml(&text) {
        Ok(profile) => Some(profile),
        Err(ProfileError::Toml(error)) => {
            problems.push(toml_line(file, &text, &error));
            None
        }
        Err(ProfileError::Invalid(found)) => {
            problems.extend(found.into_iter().map(|p| format!("{shown}: {p}")));
            None
        }
    };
    if let (Some(config), Some(profile)) = (&config, &profile) {
        let checked = check::check(config, profile);
        problems.extend(
            checked
                .problems
                .into_iter()
                .map(|p| format!("{shown}: {p}")),
        );
        warnings.extend(
            checked
                .warnings
                .into_iter()
                .map(|w| format!("{shown}: warning: {w}")),
        );
    }
    for line in problems.iter().chain(&warnings) {
        eprintln!("{line}");
    }
    if !problems.is_empty() || (deny_warnings && !warnings.is_empty()) {
        return ExitCode::FAILURE;
    }
    println!("{shown}: ok");
    ExitCode::SUCCESS
}
