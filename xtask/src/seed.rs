//! `cargo xtask seed-loki` (docs/e2e.md): a normalized JSONL fixture into
//! Loki, moved so its last message is a minute ago, under a label of its
//! own run. Prints the label, the window and the source selector to ask
//! with, so seeds of other runs never join it.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args as ClapArgs;
use jiff::{SignedDuration, Timestamp};

#[derive(ClapArgs)]
pub struct Args {
    /// Loki's base URL, such as http://127.0.0.1:31000.
    #[arg(long)]
    url: String,
    /// The fixture: one JSON object per line with time, service, level and
    /// text, such as profiles/store/fixture.jsonl.
    #[arg(long)]
    fixture: PathBuf,
}

pub fn run(args: &Args) -> Result<ExitCode, String> {
    let text = std::fs::read_to_string(&args.fixture)
        .map_err(|e| format!("{}: {e}", args.fixture.display()))?;
    let lines =
        urdr_seed::read_jsonl(&text).map_err(|e| format!("{}: {e}", args.fixture.display()))?;
    let now = Timestamp::now();
    let lines = urdr_seed::shifted(&lines, now - SignedDuration::from_secs(60));
    let (Some(first), Some(last)) = (
        lines.iter().map(|l| l.time).min(),
        lines.iter().map(|l| l.time).max(),
    ) else {
        return Err(format!("{}: no lines", args.fixture.display()));
    };
    let run = format!("{:x}", now.as_nanosecond());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(urdr_seed::loki_push(
        &urdr_seed::client(),
        &args.url,
        &[("job", "urdr-seed"), ("urdr_seed", &run)],
        &lines,
    ))?;
    println!("seeded {} lines into {}", lines.len(), args.url);
    println!("selector = '{{job=\"urdr-seed\", urdr_seed=\"{run}\"}}'");
    println!(
        "--from {} --to {}",
        first,
        last + SignedDuration::from_secs(1)
    );
    Ok(ExitCode::SUCCESS)
}
