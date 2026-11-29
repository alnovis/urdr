//! A local run of the decoder over a directory of normalized JSONL samples
//! (docs/plan.md, phase 3). It prints counts only: no text or value of a
//! sample reaches the output; with `--sanitize`, top-level field names do,
//! except names that look like values or occur rarely.

mod sanitize;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::Args as ClapArgs;
use urdr_decode::tree::{self, Parsed};
use urdr_model::norm::NormText;
use urdr_model::tree::{OpaqueReason, Tree};
use urdr_source::file::read_jsonl;

#[derive(ClapArgs)]
pub struct Args {
    /// A directory of `*.jsonl` files in the normalized form.
    #[arg(long)]
    dir: PathBuf,
    /// Also sanitize every message with all top-level fields allowed, and
    /// count tokens by category per field name.
    #[arg(long)]
    sanitize: bool,
}

#[derive(Default)]
struct Counts {
    messages: usize,
    layers: BTreeMap<String, usize>,
    opaque: BTreeMap<String, usize>,
    binary: usize,
    runs: usize,
    redecoded: usize,
    slowest: Duration,
}

impl Counts {
    fn add(&mut self, parsed: &Parsed) {
        for layer in parsed.tree.layers() {
            *self.layers.entry(format!("{layer:?}")).or_default() += 1;
        }
        opaque(&parsed.tree, &mut self.opaque);
        self.binary += parsed.binary.len();
        self.runs += parsed.binary.iter().map(Vec::len).sum::<usize>();
        self.redecoded += parsed
            .tree
            .texts()
            .into_iter()
            .filter(|leaf| tree::text(leaf).tree != Tree::Text((*leaf).clone()))
            .count();
    }

    fn line(&self, name: &str) -> String {
        let join = |map: &BTreeMap<String, usize>| {
            map.iter()
                .map(|(k, v)| format!("{k} {v}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        format!(
            "sample: {name}: messages {}; layers [{}]; opaque [{}]; binary {} with {} printable runs; decoded again {}; slowest {} ms",
            self.messages,
            join(&self.layers),
            join(&self.opaque),
            self.binary,
            self.runs,
            self.redecoded,
            self.slowest.as_millis(),
        )
    }
}

fn opaque(node: &Tree<NormText>, out: &mut BTreeMap<String, usize>) {
    match node {
        Tree::Opaque { reason, .. } => {
            let name = match reason {
                OpaqueReason::Unparsed(layer) => format!("Unparsed({layer:?})"),
                other => format!("{other:?}"),
            };
            *out.entry(name).or_default() += 1;
        }
        Tree::Object(entries) => entries.iter().for_each(|(_, v)| opaque(v, out)),
        Tree::Array(items) | Tree::Join(items) => items.iter().for_each(|i| opaque(i, out)),
        Tree::Decoded { decoded, .. } => opaque(decoded, out),
        Tree::Text(_) | Tree::Number(_) | Tree::Bool(_) | Tree::Null => {}
    }
}

pub fn run(args: &Args) -> Result<ExitCode, String> {
    let shown = args.dir.display();
    let mut paths: Vec<PathBuf> = std::fs::read_dir(&args.dir)
        .map_err(|e| format!("{shown}: {e}"))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
        .collect();
    paths.sort();
    let mut total = Counts::default();
    for (i, path) in paths.iter().enumerate() {
        let messages = read_jsonl(path).map_err(|e| format!("file {}: {e}", i + 1))?;
        let mut counts = Counts::default();
        for message in &messages {
            let start = Instant::now();
            let text = tree::text(&message.text);
            let fields = tree::fields(&message.fields);
            counts.slowest = counts.slowest.max(start.elapsed());
            counts.messages += 1;
            counts.add(&text);
            counts.add(&fields);
        }
        println!("{}", counts.line(&format!("file {}", i + 1)));
        total.messages += counts.messages;
        total.binary += counts.binary;
        total.runs += counts.runs;
        total.redecoded += counts.redecoded;
        total.slowest = total.slowest.max(counts.slowest);
        for (k, v) in counts.layers {
            *total.layers.entry(k).or_default() += v;
        }
        for (k, v) in counts.opaque {
            *total.opaque.entry(k).or_default() += v;
        }
    }
    println!("{}", total.line("all"));
    if args.sanitize {
        sanitize::run(&paths)?;
    }
    Ok(if total.redecoded == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
