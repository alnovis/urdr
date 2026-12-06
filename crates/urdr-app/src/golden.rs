//! `urd profile test` (profiles.md, "Golden tests"): a profile over its
//! synthetic fixture, with the example key, the whole fixture as the window
//! and a master everyone knows, so the output is the same on every run. A
//! scenario names a profile of the config directory instead, with its own
//! key and, when given, its own window.

use std::path::{Path, PathBuf};

use jiff::{SignedDuration, Timestamp};
use urdr_config::catalog::{Catalog, name};
use urdr_config::scenario::{Scenario, ScenarioError};
use urdr_config::source::{FileFormat, FileSource as FileConfig, Source as SourceConfig};
use urdr_sanitize::safe::SafeText;
use urdr_sanitize::token::Tokenizer;
use urdr_source::file::FileSource;
use urdr_source::{Request, Source};

use crate::error::AppError;
use crate::session::{App, MAX_MESSAGES, TimelineRequest, source_error};

/// Public on purpose: tokens in expected output can be recomputed by anyone,
/// which is why golden fixtures must be synthetic. The epoch is all zeros,
/// and the header shows it.
const MASTER: &[u8] = b"urd profile test: synthetic fixtures only";
const EPOCH: [u8; 8] = [0; 8];
const SOURCE: &str = "fixture";

#[derive(Debug)]
pub enum GoldenError {
    /// A file of the directory cannot be read or has no messages.
    Read(String),
    /// The profile or the config does not load.
    Load(Vec<String>),
    App(AppError),
}

/// The paths of a golden test directory.
pub struct Layout {
    pub profile: PathBuf,
    pub scenario: PathBuf,
    pub fixture: PathBuf,
    pub expected: PathBuf,
}

impl Layout {
    pub fn of(dir: &Path) -> Self {
        Self {
            profile: dir.join("profile.toml"),
            scenario: dir.join("scenario.toml"),
            fixture: dir.join("fixture.jsonl"),
            expected: dir.join("expected.txt"),
        }
    }
}

/// An app with the master, epoch and handle numbers of golden output: the
/// same tokens and handles in every run, whatever the source.
pub fn app(catalog: Catalog) -> Result<App, String> {
    Ok(App::new(catalog, Tokenizer::new(MASTER, EPOCH))?.counted_ids())
}

/// The first `timeline` page of the profile in `dir` over its fixture;
/// `config` is the text of config.toml, empty for the defaults.
pub async fn profile_test(dir: &Path, config: &str) -> Result<SafeText, GoldenError> {
    let layout = Layout::of(dir);
    let profile_text = read(&layout.profile)?;
    let profile_name = dir
        .canonicalize()
        .ok()
        .and_then(|d| d.file_name().and_then(|n| n.to_str()).map(str::to_string))
        .unwrap_or_default();
    let catalog = Catalog::from_texts(config, "", &[(&profile_name, &profile_text)])
        .map_err(GoldenError::Load)?;
    let key = catalog
        .profiles
        .values()
        .next()
        .map(|p| p.example.as_str().to_string())
        .unwrap_or_default();
    page(catalog, &profile_name, &key, &layout.fixture, None).await
}

/// The first `timeline` page of the scenario in `dir`: the profile it names
/// from `profiles` (the config directory's profiles/), its key, and its
/// window, or the whole fixture without one.
pub async fn scenario_test(
    dir: &Path,
    config: &str,
    profiles: &Path,
) -> Result<SafeText, GoldenError> {
    let layout = Layout::of(dir);
    let text = read(&layout.scenario)?;
    let shown = layout.scenario.display();
    let scenario = Scenario::from_toml(&text).map_err(|e| {
        let at = match &e {
            ScenarioError::Toml(toml) => toml.position(&text),
            _ => None,
        };
        GoldenError::Load(vec![match at {
            Some((line, column)) => format!("{shown}:{line}:{column}: {e}"),
            None => format!("{shown}: {e}"),
        }])
    })?;
    let profile_text = read(&profiles.join(format!("{}.toml", scenario.profile)))?;
    let catalog = Catalog::from_texts(config, "", &[(&scenario.profile, &profile_text)])
        .map_err(GoldenError::Load)?;
    page(
        catalog,
        &scenario.profile,
        &scenario.key,
        &layout.fixture,
        scenario.window,
    )
    .await
}

fn read(path: &Path) -> Result<String, GoldenError> {
    std::fs::read_to_string(path).map_err(|e| GoldenError::Read(format!("{}: {e}", path.display())))
}

/// The page over `fixture` with `now` at the end of the window; without a
/// window, the whole fixture.
async fn page(
    mut catalog: Catalog,
    profile: &str,
    key: &str,
    fixture: &Path,
    window: Option<(Timestamp, Timestamp)>,
) -> Result<SafeText, GoldenError> {
    let source_name = name(SOURCE).expect("a fixed name of the right shape");
    let source = FileConfig {
        path: fixture.to_path_buf(),
        format: FileFormat::Jsonl,
        pattern: None,
        tz: "UTC".into(),
        max_messages: MAX_MESSAGES,
        max_window: None,
        retention: None,
        preset: None,
    };
    let window = match window {
        Some(window) => window,
        None => whole(&source_name, &source)
            .await?
            .ok_or_else(|| GoldenError::Read(format!("{}: no messages", fixture.display())))?,
    };
    catalog
        .sources
        .insert(source_name, SourceConfig::File(source));
    let app = app(catalog).map_err(|e| GoldenError::Load(vec![e]))?;
    app.timeline(&TimelineRequest {
        profile,
        key,
        source: SOURCE,
        from: Some(window.0),
        to: Some(window.1),
        now: window.1,
        filter: None,
    })
    .await
    .map_err(GoldenError::App)
}

/// From the first message to a second after the last, or None without
/// messages.
async fn whole(
    name: &urdr_config::text::ConfigText,
    config: &FileConfig,
) -> Result<Option<(Timestamp, Timestamp)>, GoldenError> {
    let failed = |e| GoldenError::App(source_error(name, e));
    let source = FileSource::new(config).map_err(|e| failed(e.into()))?;
    let all = source
        .fetch(&Request {
            terms: Vec::new(),
            key: String::new(),
            from: Timestamp::MIN,
            to: Timestamp::MAX,
            max_messages: MAX_MESSAGES,
            budget: urdr_source::Budget::unlimited(),
        })
        .await
        .map_err(failed)?
        .messages;
    let first = all.iter().map(|m| m.time).min();
    let last = all.iter().map(|m| m.time).max();
    Ok(first
        .zip(last)
        .map(|(first, last)| (first, last + SignedDuration::from_secs(1))))
}
