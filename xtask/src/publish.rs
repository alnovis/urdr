//! `cargo xtask publish`: the workspace's crates to crates.io one by one, in
//! the order of their dependencies, each skipped when its version is
//! already in the index. A run that stopped half way is run again, and
//! goes on from where it stopped (docs/releasing.md).

use std::collections::{BTreeMap, BTreeSet};
use std::process::{Command, ExitCode};
use std::time::Duration;

use serde_json::Value;

/// No options: the index read and the registry cargo publishes to are
/// crates.io's both, so they can never part.
#[derive(clap::Args)]
pub struct Args {}

/// The sparse index of crates.io, the registry `cargo publish` uploads to.
const INDEX: &str = "https://index.crates.io";

/// How long a version may take to appear in the index after an upload,
/// or after an upload that failed half way.
const ATTEMPTS: usize = 24;
const DELAY: Duration = Duration::from_secs(5);

/// A version as the index has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    Absent,
    Available,
    Yanked,
}

/// Where the crates go: the index read, and the upload of one crate.
pub trait Registry {
    fn version(&mut self, name: &str, version: &str) -> Result<Presence, String>;
    fn upload(&mut self, name: &str) -> Result<(), String>;
}

/// What a run did, crate by crate, in order.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Done {
    pub skipped: Vec<String>,
    pub published: Vec<String>,
}

/// Where a run stopped: what it did, the crate it stopped at and why, and
/// the crates left after it.
#[derive(Debug, PartialEq, Eq)]
pub struct Stopped {
    pub done: Done,
    pub at: String,
    pub reason: String,
    pub left: Vec<String>,
}

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let list = |names: &[String]| {
            if names.is_empty() {
                "none".to_string()
            } else {
                names.join(", ")
            }
        };
        write!(
            f,
            "stopped at {}: {}\n  already published: {}\n  published now: {}\n  left: {}\n  \
             run it again once the cause is fixed: it goes on from {}",
            self.at,
            self.reason,
            list(&self.done.skipped),
            list(&self.done.published),
            list(&self.left),
            self.at
        )
    }
}

/// `crates`, `(name, version)` in the order of their dependencies, put in
/// the registry: a version there already is skipped, a yanked one stops
/// the run, since the crates after it need it as a dependency; an upload
/// counts only once the index has the version, `attempts` checks `delay`
/// apart, whatever the upload said.
pub fn publish(
    crates: &[(String, String)],
    registry: &mut dyn Registry,
    attempts: usize,
    delay: Duration,
) -> Result<Done, Stopped> {
    let mut done = Done::default();
    for (i, (name, version)) in crates.iter().enumerate() {
        let stop = |done: Done, reason: String| Stopped {
            done,
            at: name.clone(),
            reason,
            left: crates[i + 1..].iter().map(|(n, _)| n.clone()).collect(),
        };
        match registry.version(name, version) {
            Ok(Presence::Available) => {
                done.skipped.push(name.clone());
                continue;
            }
            Ok(Presence::Yanked) => {
                return Err(stop(
                    done,
                    format!("{version} is yanked, so the crates after it cannot depend on it"),
                ));
            }
            Ok(Presence::Absent) => {}
            Err(e) => return Err(stop(done, format!("the index could not be read: {e}"))),
        }
        let uploaded = registry.upload(name);
        let mut seen = Ok(Presence::Absent);
        for attempt in 0..attempts {
            if attempt > 0 {
                std::thread::sleep(delay);
            }
            seen = registry.version(name, version);
            if !matches!(seen, Ok(Presence::Absent)) {
                break;
            }
        }
        match (seen, uploaded) {
            (Ok(Presence::Available), _) => done.published.push(name.clone()),
            (Ok(Presence::Yanked), _) => {
                return Err(stop(
                    done,
                    format!("{version} is yanked right after the upload"),
                ));
            }
            (Ok(Presence::Absent), Err(e)) => return Err(stop(done, e)),
            (Ok(Presence::Absent), Ok(())) => {
                return Err(stop(
                    done,
                    format!("{version} was uploaded but is not in the index yet"),
                ));
            }
            (Err(e), _) => return Err(stop(done, format!("the index could not be read: {e}"))),
        }
    }
    Ok(done)
}

/// The path of `name` in a sparse index.
pub fn index_path(name: &str) -> String {
    let name = name.to_lowercase();
    match name.len() {
        1 => format!("1/{name}"),
        2 => format!("2/{name}"),
        3 => format!("3/{}/{name}", &name[..1]),
        _ => format!("{}/{}/{name}", &name[..2], &name[2..4]),
    }
}

/// `version` in the index file of a crate, one JSON entry per line.
pub fn presence(file: &str, version: &str) -> Result<Presence, String> {
    for line in file.lines().filter(|l| !l.trim().is_empty()) {
        let entry: Value = serde_json::from_str(line).map_err(|e| format!("an index line: {e}"))?;
        if entry["vers"].as_str() == Some(version) {
            return Ok(match entry["yanked"].as_bool() {
                Some(true) => Presence::Yanked,
                Some(false) => Presence::Available,
                None => return Err("an index line without yanked".into()),
            });
        }
    }
    Ok(Presence::Absent)
}

/// The workspace's crates that are published, with their versions, each
/// after the workspace crates it depends on (normal and build
/// dependencies: dev ones are left out of a published crate); ties by
/// name.
pub fn order(metadata: &Value) -> Result<Vec<(String, String)>, String> {
    let shape = || "unexpected cargo metadata shape".to_string();
    let members: BTreeSet<&str> = metadata["workspace_members"]
        .as_array()
        .ok_or_else(shape)?
        .iter()
        .map(|m| m.as_str().ok_or_else(shape))
        .collect::<Result<_, _>>()?;
    let mut published: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    for package in metadata["packages"].as_array().ok_or_else(shape)? {
        if !members.contains(package["id"].as_str().ok_or_else(shape)?) {
            continue;
        }
        // publish = false is an empty list.
        if package["publish"].as_array().is_some_and(Vec::is_empty) {
            continue;
        }
        let name = package["name"].as_str().ok_or_else(shape)?.to_string();
        let version = package["version"].as_str().ok_or_else(shape)?.to_string();
        let mut deps = Vec::new();
        for dep in package["dependencies"].as_array().ok_or_else(shape)? {
            if dep["kind"].as_str() != Some("dev") && dep["path"].is_string() {
                deps.push(dep["name"].as_str().ok_or_else(shape)?.to_string());
            }
        }
        published.insert(name, (version, deps));
    }
    let mut ordered: Vec<(String, String)> = Vec::new();
    let mut placed: BTreeSet<String> = BTreeSet::new();
    while placed.len() < published.len() {
        let next = published.iter().find(|(name, (_, deps))| {
            !placed.contains(*name)
                && deps
                    .iter()
                    .all(|d| placed.contains(d) || !published.contains_key(d))
        });
        let Some((name, (version, _))) = next else {
            return Err("the published crates depend on each other in a cycle".into());
        };
        placed.insert(name.clone());
        ordered.push((name.clone(), version.clone()));
    }
    Ok(ordered)
}

/// crates.io's sparse index over HTTP: a crate it has not is absent, any
/// other answer but success is an error, never taken for absent.
struct Index {
    url: String,
    client: reqwest::Client,
    runtime: tokio::runtime::Runtime,
}

impl Registry for Index {
    fn version(&mut self, name: &str, version: &str) -> Result<Presence, String> {
        let url = format!("{}/{}", self.url.trim_end_matches('/'), index_path(name));
        self.runtime.block_on(async {
            let response = self
                .client
                .get(&url)
                .header("Cache-Control", "no-cache")
                .send()
                .await
                .map_err(|e| format!("{url}: {e}"))?;
            let status = response.status();
            if status.as_u16() == 404 {
                return Ok(Presence::Absent);
            }
            if !status.is_success() {
                return Err(format!("{url}: {status}"));
            }
            let file = response.text().await.map_err(|e| format!("{url}: {e}"))?;
            presence(&file, version)
        })
    }

    /// `cargo publish` of one crate, its output on the terminal.
    fn upload(&mut self, name: &str) -> Result<(), String> {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let status = Command::new(cargo)
            .args(["publish", "--locked", "-p", name])
            .status()
            .map_err(|e| format!("cannot run cargo publish: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("cargo publish -p {name} failed ({status})"))
        }
    }
}

pub fn run(_args: &Args) -> Result<ExitCode, String> {
    let crates = order(&crate::metadata()?)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start a runtime: {e}"))?;
    let mut index = Index {
        url: INDEX.into(),
        client: urdr_seed::client(),
        runtime,
    };
    match publish(&crates, &mut index, ATTEMPTS, DELAY) {
        Ok(done) => {
            for name in &done.skipped {
                println!("{name}: already published");
            }
            for name in &done.published {
                println!("{name}: published");
            }
            println!(
                "publish: ok, {} published, {} already there",
                done.published.len(),
                done.skipped.len()
            );
            Ok(ExitCode::SUCCESS)
        }
        Err(stopped) => {
            eprintln!("publish: {stopped}");
            Ok(ExitCode::FAILURE)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An index in memory, `(name, version) -> yanked`, whose uploads show
    /// in it but for the crates in `refused`; every upload asked is
    /// counted.
    #[derive(Default)]
    struct Memory {
        versions: BTreeMap<(String, String), bool>,
        refused: BTreeSet<String>,
        broken: bool,
        uploads: Vec<String>,
    }

    impl Registry for Memory {
        fn version(&mut self, name: &str, version: &str) -> Result<Presence, String> {
            if self.broken {
                return Err("503 Service Unavailable".into());
            }
            Ok(
                match self.versions.get(&(name.to_string(), version.to_string())) {
                    None => Presence::Absent,
                    Some(true) => Presence::Yanked,
                    Some(false) => Presence::Available,
                },
            )
        }

        fn upload(&mut self, name: &str) -> Result<(), String> {
            self.uploads.push(name.to_string());
            if self.refused.contains(name) {
                return Err(format!("403 Forbidden for {name}"));
            }
            self.versions
                .insert((name.to_string(), "0.3.1".to_string()), false);
            Ok(())
        }
    }

    fn run_on(memory: &mut Memory) -> Result<Done, Stopped> {
        publish(&crates(), memory, 2, Duration::ZERO)
    }

    const NAMES: [&str; 10] = [
        "urdr-model",
        "urdr-config",
        "urdr-decode",
        "urdr-engine",
        "urdr-sanitize",
        "urdr-source",
        "urdr-render",
        "urdr-app",
        "urdr-mcp",
        "urdr",
    ];

    fn crates() -> Vec<(String, String)> {
        NAMES
            .iter()
            .map(|n| (n.to_string(), "0.3.1".to_string()))
            .collect()
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn a_run_stopped_half_way_goes_on_from_there_and_a_finished_one_uploads_nothing() {
        // Five out, as 0.3.0 and 0.3.1 were left; the sixth refused.
        let mut memory = Memory::default();
        for name in &NAMES[..5] {
            memory
                .versions
                .insert((name.to_string(), "0.3.1".into()), false);
        }
        memory.refused.insert("urdr-source".into());
        let stopped = run_on(&mut memory).unwrap_err();
        assert_eq!(stopped.at, "urdr-source");
        assert_eq!(stopped.reason, "403 Forbidden for urdr-source");
        assert_eq!(stopped.done.skipped, names(&NAMES[..5]));
        assert!(stopped.done.published.is_empty());
        assert_eq!(stopped.left, names(&NAMES[6..]));
        assert_eq!(memory.uploads, ["urdr-source"]);
        let said = stopped.to_string();
        assert!(
            said.contains("left: urdr-render, urdr-app, urdr-mcp, urdr")
                && said.contains("goes on from urdr-source"),
            "{said}"
        );
        // The cause fixed, it goes on from the crate it stopped at.
        memory.refused.clear();
        memory.uploads.clear();
        let done = run_on(&mut memory).unwrap();
        assert_eq!(done.skipped, names(&NAMES[..5]));
        assert_eq!(done.published, names(&NAMES[5..]));
        assert_eq!(memory.uploads, names(&NAMES[5..]));
        // Run once more, it uploads nothing.
        memory.uploads.clear();
        let again = run_on(&mut memory).unwrap();
        assert_eq!(again.skipped, names(&NAMES));
        assert!(memory.uploads.is_empty());
    }

    #[test]
    fn a_yanked_version_or_an_unread_index_stops_before_any_upload() {
        let mut yanked = Memory::default();
        yanked
            .versions
            .insert(("urdr-model".into(), "0.3.1".into()), true);
        let stopped = run_on(&mut yanked).unwrap_err();
        assert_eq!(stopped.at, "urdr-model");
        assert_eq!(
            stopped.reason,
            "0.3.1 is yanked, so the crates after it cannot depend on it"
        );
        assert!(yanked.uploads.is_empty());
        let mut broken = Memory {
            broken: true,
            ..Memory::default()
        };
        let stopped = run_on(&mut broken).unwrap_err();
        assert_eq!(
            stopped.reason,
            "the index could not be read: 503 Service Unavailable"
        );
        assert!(broken.uploads.is_empty());
    }

    #[test]
    fn the_index_is_read_by_its_path_and_the_exact_version() {
        assert_eq!(index_path("a"), "1/a");
        assert_eq!(index_path("ab"), "2/ab");
        assert_eq!(index_path("abc"), "3/a/abc");
        assert_eq!(index_path("urdr-source"), "ur/dr/urdr-source");
        assert_eq!(index_path("URDR"), "ur/dr/urdr");
        let file = "{\"name\":\"urdr\",\"vers\":\"0.3.0\",\"yanked\":false}\n\
                    {\"name\":\"urdr\",\"vers\":\"0.3.1\",\"yanked\":true}\n";
        assert_eq!(presence(file, "0.3.0"), Ok(Presence::Available));
        assert_eq!(presence(file, "0.3.1"), Ok(Presence::Yanked));
        assert_eq!(presence(file, "0.3.10"), Ok(Presence::Absent));
        assert!(presence("not json", "0.3.0").is_err());
    }

    /// Reads the public index of crates.io; no upload, no token.
    #[test]
    #[ignore = "reads index.crates.io"]
    fn the_crates_io_index_tells_a_published_version_from_one_never_made() {
        let mut index = Index {
            url: INDEX.into(),
            client: urdr_seed::client(),
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap(),
        };
        assert_eq!(
            index.version("urdr-model", "0.3.0"),
            Ok(Presence::Available)
        );
        assert_eq!(index.version("urdr-model", "0.0.1"), Ok(Presence::Absent));
        assert_eq!(
            index.version("urdr-no-such-crate-xyz", "0.1.0"),
            Ok(Presence::Absent)
        );
    }

    #[test]
    fn the_order_is_the_workspaces_published_crates_after_their_dependencies() {
        let order = order(&crate::metadata().unwrap()).unwrap();
        let names: Vec<&str> = order.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names.len(), 10, "{names:?}");
        for unpublished in ["xtask", "urdr-seed"] {
            assert!(!names.contains(&unpublished), "{names:?}");
        }
        let at = |name: &str| names.iter().position(|n| *n == name).unwrap();
        assert_eq!(names.first(), Some(&"urdr-model"));
        assert_eq!(names.last(), Some(&"urdr"));
        assert!(at("urdr-config") < at("urdr-source"), "{names:?}");
        assert!(at("urdr-source") < at("urdr-app"), "{names:?}");
        assert!(at("urdr-render") < at("urdr-app"), "{names:?}");
        assert!(at("urdr-app") < at("urdr-mcp"), "{names:?}");
    }
}
