//! Repository checks run in CI (`cargo xtask check-deps`, `cargo xtask
//! check-names`), the local parity run against the prototype or a baseline
//! (`cargo xtask parity`) and the local decoder run over log samples
//! (`cargo xtask sample`).

mod parity;
mod publish;
mod record;
mod sample;
mod seed;

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::process::{Command, ExitCode};

use clap::{Parser, Subcommand};
use serde_json::Value;

#[derive(Parser)]
#[command(name = "xtask")]
struct Cli {
    #[command(subcommand)]
    task: Task,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant, reason = "parsed once per run")]
enum Task {
    /// The crate table of docs/architecture.md over cargo metadata.
    CheckDeps,
    /// No backend names outside urdr-source and the code that seeds
    /// engines with fixtures.
    CheckNames,
    /// The engine against the prototype on one fixture.
    Parity(parity::Args),
    /// The decoder over a directory of JSONL samples; counts only.
    Sample(sample::Args),
    /// A JSONL fixture into Loki, moved to now, under a label of its own.
    SeedLoki(seed::Args),
    /// The workspace's crates to crates.io, those already there skipped.
    Publish(publish::Args),
    /// The messages of one key from a configured source, as a golden
    /// fixture.
    Record(record::Args),
}

const NETWORK: &[&str] = &[
    "axum",
    "curl",
    "h2",
    "hyper",
    "isahc",
    "mio",
    "native-tls",
    "openssl",
    "reqwest",
    "rmcp",
    "rustls",
    "socket2",
    "tokio",
    "ureq",
];

/// One row of the crate table in docs/architecture.md: the workspace crates a
/// crate may depend on directly, and external crates it must not reach at all.
struct Rule {
    name: &'static str,
    depends_on: &'static [&'static str],
    banned: &'static [&'static str],
}

const RULES: &[Rule] = &[
    Rule {
        name: "urdr-model",
        depends_on: &[],
        banned: NETWORK,
    },
    Rule {
        name: "urdr-config",
        depends_on: &["urdr-model"],
        banned: NETWORK,
    },
    Rule {
        name: "urdr-decode",
        depends_on: &["urdr-model", "urdr-config"],
        banned: NETWORK,
    },
    Rule {
        name: "urdr-sanitize",
        depends_on: &["urdr-model", "urdr-config"],
        banned: NETWORK,
    },
    Rule {
        name: "urdr-source",
        depends_on: &["urdr-model", "urdr-config"],
        banned: &[],
    },
    Rule {
        name: "urdr-engine",
        depends_on: &["urdr-model", "urdr-config", "urdr-decode"],
        banned: NETWORK,
    },
    Rule {
        name: "urdr-render",
        depends_on: &["urdr-model", "urdr-sanitize", "urdr-config"],
        banned: NETWORK,
    },
    Rule {
        name: "urdr-app",
        depends_on: &[
            "urdr-model",
            "urdr-config",
            "urdr-decode",
            "urdr-sanitize",
            "urdr-source",
            "urdr-engine",
            "urdr-render",
        ],
        banned: &["rmcp", "clap"],
    },
    Rule {
        name: "urdr-mcp",
        depends_on: &["urdr-app"],
        banned: &[],
    },
    Rule {
        name: "urdr",
        depends_on: &["urdr-app", "urdr-mcp", "urdr-config"],
        banned: &[],
    },
    Rule {
        name: "xtask",
        depends_on: &[
            "urdr-model",
            "urdr-config",
            "urdr-decode",
            "urdr-sanitize",
            "urdr-source",
            "urdr-engine",
            "urdr-seed",
        ],
        banned: &[],
    },
    Rule {
        name: "urdr-seed",
        depends_on: &[],
        banned: &[],
    },
];

fn main() -> ExitCode {
    let (name, result) = match Cli::parse().task {
        Task::CheckDeps => (
            "check-deps",
            metadata()
                .and_then(|m| check_deps(&m))
                .map(|v| report("check-deps", &v)),
        ),
        Task::CheckNames => {
            let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
            (
                "check-names",
                check_names(&root.join("crates"), NAMES_ALLOWED).map(|v| report("check-names", &v)),
            )
        }
        Task::Parity(args) => ("parity", parity::run(&args)),
        Task::Sample(args) => ("sample", sample::run(&args)),
        Task::SeedLoki(args) => ("seed-loki", seed::run(&args)),
        Task::Publish(args) => ("publish", publish::run(&args)),
        Task::Record(args) => ("record", record::run(&args)),
    };
    result.unwrap_or_else(|error| {
        eprintln!("{name}: {error}");
        ExitCode::from(2)
    })
}

/// The paths under `crates` that may name a backend: the crate that talks
/// to backends, and test code that puts fixtures into them.
const NAMES_ALLOWED: &[&str] = &[
    "urdr-source",
    "urdr-seed",
    "urdr-app/src/session/tests/stand.rs",
];

/// Backend names in the core (acceptance check 3): every file under `crates`
/// outside the paths `allowed`, each a crate or a file under `crates`.
fn check_names(crates: &Path, allowed: &[&str]) -> Result<Vec<String>, String> {
    let mut files = Vec::new();
    collect(crates, &mut files)?;
    files.retain(|file| {
        let path = file.strip_prefix(crates).unwrap_or(file);
        !allowed.iter().any(|a| path.starts_with(a))
    });
    files.sort();
    let mut violations = Vec::new();
    for file in files {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        for (number, line) in text.lines().enumerate() {
            let lower = line.to_lowercase();
            if lower.contains("graylog") || lower.contains("grafana") {
                let shown = file.strip_prefix(crates).unwrap_or(&file).display();
                violations.push(format!(
                    "crates/{shown}:{}: backend name outside urdr-source and fixture code",
                    number + 1
                ));
            }
        }
    }
    Ok(violations)
}

fn read_dir(dir: &Path) -> Result<Vec<std::fs::DirEntry>, String> {
    std::fs::read_dir(dir)
        .and_then(|entries| entries.collect())
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))
}

fn collect(path: &Path, files: &mut Vec<std::path::PathBuf>) -> Result<(), String> {
    if path.is_dir() {
        for entry in read_dir(path)? {
            collect(&entry.path(), files)?;
        }
    } else {
        files.push(path.to_path_buf());
    }
    Ok(())
}

fn report(check: &str, violations: &[String]) -> ExitCode {
    if violations.is_empty() {
        println!("{check}: ok");
        return ExitCode::SUCCESS;
    }
    for violation in violations {
        eprintln!("{check}: {violation}");
    }
    ExitCode::FAILURE
}

fn metadata() -> Result<Value, String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let output = Command::new(cargo)
        .args(["metadata", "--format-version", "1"])
        .output()
        .map_err(|e| format!("cannot run cargo metadata: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    serde_json::from_slice(&output.stdout).map_err(|e| format!("cargo metadata: {e}"))
}

/// Violations of RULES in the output of `cargo metadata`. Only normal
/// dependencies count: dev and build dependencies never reach a binary.
fn check_deps(metadata: &Value) -> Result<Vec<String>, String> {
    let shape = || "unexpected cargo metadata shape".to_string();
    let mut names = HashMap::new();
    for package in metadata["packages"].as_array().ok_or_else(shape)? {
        names.insert(
            package["id"].as_str().ok_or_else(shape)?,
            package["name"].as_str().ok_or_else(shape)?,
        );
    }
    let mut edges: HashMap<&str, Vec<&str>> = HashMap::new();
    for node in metadata["resolve"]["nodes"].as_array().ok_or_else(shape)? {
        let id = node["id"].as_str().ok_or_else(shape)?;
        let deps = edges.entry(id).or_default();
        for dep in node["deps"].as_array().ok_or_else(shape)? {
            let normal = dep["dep_kinds"]
                .as_array()
                .ok_or_else(shape)?
                .iter()
                .any(|k| k["kind"].is_null());
            if normal {
                deps.push(dep["pkg"].as_str().ok_or_else(shape)?);
            }
        }
    }
    let members: HashSet<&str> = metadata["workspace_members"]
        .as_array()
        .ok_or_else(shape)?
        .iter()
        .map(|m| m.as_str().ok_or_else(shape))
        .collect::<Result<_, _>>()?;
    let mut sorted: Vec<&str> = members.iter().copied().collect();
    sorted.sort_by_key(|id| name_of(&names, id));
    let mut violations = Vec::new();
    for member in sorted {
        let crate_name = name_of(&names, member);
        let Some(rule) = RULES.iter().find(|r| r.name == crate_name) else {
            violations.push(format!(
                "{crate_name} has no rule: add it to RULES in xtask and to docs/architecture.md"
            ));
            continue;
        };
        for dep in edges.get(member).into_iter().flatten() {
            let dep_name = name_of(&names, dep);
            if members.contains(dep) && !rule.depends_on.contains(&dep_name) {
                violations.push(format!(
                    "{crate_name} -> {dep_name}: not allowed by docs/architecture.md (allowed: {})",
                    allowed(rule)
                ));
            }
        }
        for (banned, path) in reached(member, &edges, rule.banned, &names) {
            violations.push(format!(
                "{crate_name} reaches {banned}: {}",
                path.join(" -> ")
            ));
        }
    }
    Ok(violations)
}

fn name_of<'a>(names: &HashMap<&'a str, &'a str>, id: &'a str) -> &'a str {
    names.get(id).copied().unwrap_or(id)
}

fn allowed(rule: &Rule) -> String {
    if rule.depends_on.is_empty() {
        "none".into()
    } else {
        rule.depends_on.join(", ")
    }
}

/// Banned crates reachable from `start`, each with the shortest path to it.
fn reached<'a>(
    start: &'a str,
    edges: &HashMap<&'a str, Vec<&'a str>>,
    banned: &[&str],
    names: &HashMap<&'a str, &'a str>,
) -> Vec<(&'a str, Vec<&'a str>)> {
    let name = |id: &'a str| name_of(names, id);
    let mut parent: HashMap<&str, &str> = HashMap::new();
    let mut queue = VecDeque::from([start]);
    let mut found = Vec::new();
    while let Some(id) = queue.pop_front() {
        for &dep in edges.get(id).into_iter().flatten() {
            if dep == start || parent.contains_key(dep) {
                continue;
            }
            parent.insert(dep, id);
            if banned.contains(&name(dep)) {
                let mut path = vec![name(dep)];
                let mut at = dep;
                while let Some(&up) = parent.get(at) {
                    path.push(name(up));
                    at = up;
                }
                path.reverse();
                found.push((name(dep), path));
            }
            queue.push_back(dep);
        }
    }
    found.sort();
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A `cargo metadata` document whose package ids are the crate names.
    fn metadata(members: &[&str], edges: &[(&str, &str, Option<&str>)]) -> Value {
        let mut all: Vec<&str> = members.to_vec();
        for (from, to, _) in edges {
            all.extend([*from, *to]);
        }
        all.sort();
        all.dedup();
        let packages: Vec<Value> = all.iter().map(|n| json!({"id": n, "name": n})).collect();
        let nodes: Vec<Value> = all
            .iter()
            .map(|n| {
                let deps: Vec<Value> = edges
                    .iter()
                    .filter(|(from, _, _)| from == n)
                    .map(|(_, to, kind)| json!({"pkg": to, "dep_kinds": [{"kind": kind}]}))
                    .collect();
                json!({"id": n, "deps": deps})
            })
            .collect();
        json!({"packages": packages, "workspace_members": members, "resolve": {"nodes": nodes}})
    }

    fn violations(members: &[&str], edges: &[(&str, &str, Option<&str>)]) -> Vec<String> {
        check_deps(&metadata(members, edges)).unwrap()
    }

    #[test]
    fn allowed_graph_passes() {
        let members = ["urdr-model", "urdr-config", "urdr-decode", "urdr-engine"];
        let edges = [
            ("urdr-config", "urdr-model", None),
            ("urdr-decode", "urdr-config", None),
            ("urdr-decode", "urdr-model", None),
            ("urdr-engine", "urdr-decode", None),
            ("urdr-engine", "regex", None),
        ];
        assert_eq!(violations(&members, &edges), Vec::<String>::new());
    }

    #[test]
    fn banned_direct_edge_fails() {
        let members = ["urdr-engine", "urdr-source"];
        let found = violations(&members, &[("urdr-engine", "urdr-source", None)]);
        assert_eq!(found.len(), 1);
        assert!(found[0].starts_with("urdr-engine -> urdr-source: not allowed"));
    }

    #[test]
    fn banned_crate_is_found_through_a_chain() {
        let members = ["urdr-engine", "urdr-decode"];
        let edges = [
            ("urdr-engine", "urdr-decode", None),
            ("urdr-decode", "some-client", None),
            ("some-client", "tokio", None),
        ];
        assert_eq!(
            violations(&members, &edges),
            [
                "urdr-decode reaches tokio: urdr-decode -> some-client -> tokio",
                "urdr-engine reaches tokio: urdr-engine -> urdr-decode -> some-client -> tokio",
            ]
        );
    }

    #[test]
    fn dev_and_build_edges_do_not_count() {
        let edges = [
            ("urdr-engine", "tokio", Some("dev")),
            ("urdr-engine", "hyper", Some("build")),
        ];
        assert!(violations(&["urdr-engine"], &edges).is_empty());
    }

    #[test]
    fn app_must_not_reach_rmcp() {
        let members = ["urdr-app", "urdr-source"];
        let edges = [
            ("urdr-app", "urdr-source", None),
            ("urdr-source", "rmcp", None),
        ];
        assert_eq!(
            violations(&members, &edges),
            ["urdr-app reaches rmcp: urdr-app -> urdr-source -> rmcp"]
        );
    }

    #[test]
    fn crate_without_rule_fails() {
        let found = violations(&["urdr-extra"], &[]);
        assert!(found[0].starts_with("urdr-extra has no rule"));
    }

    #[test]
    fn backend_names_are_found_outside_the_source_crate() {
        let crates = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../target/xtask-test")
            .join(format!("names-{}", std::process::id()));
        let write = |path: &str, text: &str| {
            let path = crates.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        write("urdr-source/src/lib.rs", "// Graylog preset\n");
        write(
            "urdr-engine/src/lib.rs",
            "fn a() {}\n// reads GRAFANA frames\n",
        );
        write("urdr-engine/Cargo.toml", "description = \"rules\"\n");
        // One file of a crate is allowed, the file beside it is not.
        write("urdr-app/src/stand.rs", "// seeds Graylog\n");
        write("urdr-app/src/standing.rs", "// seeds Graylog\n");
        let found = check_names(&crates, &["urdr-source", "urdr-app/src/stand.rs"]).unwrap();
        std::fs::remove_dir_all(&crates).unwrap();
        assert_eq!(
            found,
            [
                "crates/urdr-app/src/standing.rs:1: backend name outside urdr-source and fixture code",
                "crates/urdr-engine/src/lib.rs:2: backend name outside urdr-source and fixture code",
            ]
        );
    }
}
