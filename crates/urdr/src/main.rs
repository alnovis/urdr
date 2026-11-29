//! The `urd` binary: the CLI, `urd mcp` over stdio, profile author tools,
//! the TTY check for `reveal`, the key prompt with echo off.
//!
//! Depends on `urdr-app`, `urdr-mcp` and `urdr-config`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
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
    /// Check a profile file: schema, patterns, the example key, group types.
    Check { file: PathBuf },
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Profile {
            command: ProfileCommand::Check { file },
        } => check(&file),
    }
}

/// 0 when valid, 1 with every problem on its own line, 2 when unreadable.
fn check(file: &Path) -> ExitCode {
    let shown = file.display();
    let text = match std::fs::read_to_string(file) {
        Ok(text) => text,
        Err(e) => {
            eprintln!("{shown}: cannot read: {e}");
            return ExitCode::from(2);
        }
    };
    match Profile::from_toml(&text) {
        Ok(_) => {
            println!("{shown}: ok");
            ExitCode::SUCCESS
        }
        Err(ProfileError::Invalid(problems)) => {
            for problem in problems {
                eprintln!("{shown}: {problem}");
            }
            ExitCode::FAILURE
        }
        Err(ProfileError::Toml(error)) => {
            eprintln!("{shown}: {error}");
            ExitCode::FAILURE
        }
    }
}
