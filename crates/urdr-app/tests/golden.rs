//! Golden scenarios (profiles.md, "Golden tests"): a scenario.toml naming a
//! profile of the config directory, over the store profile's fixture.

use std::path::{Path, PathBuf};

use urdr_app::golden::{self, GoldenError};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A config directory with profiles/store.toml and a scenario directory
/// with the store fixture and `scenario`, under `name`.
fn scenario_dir(name: &str, scenario: &str) -> (PathBuf, PathBuf) {
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("golden")
        .join(name);
    let profiles = base.join("config/profiles");
    let dir = base.join("fixtures/one");
    std::fs::create_dir_all(&profiles).unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    let store = root().join("profiles/store");
    std::fs::copy(store.join("profile.toml"), profiles.join("store.toml")).unwrap();
    std::fs::copy(store.join("fixture.jsonl"), dir.join("fixture.jsonl")).unwrap();
    std::fs::write(dir.join("scenario.toml"), scenario).unwrap();
    (dir, profiles)
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

// Check that a scenario without a window gives the page of the old test:
// the same profile, key and whole fixture.
#[test]
fn a_scenario_without_a_window_gives_the_page_of_the_profile_test() {
    let (dir, profiles) = scenario_dir("whole", "profile = \"store\"\nkey = \"1042\"\n");
    let scenario = block_on(golden::scenario_test(&dir, "", &profiles)).unwrap();
    let old = block_on(golden::profile_test(&root().join("profiles/store"), "")).unwrap();
    assert_eq!(scenario.to_string(), old.to_string());
    let expected = std::fs::read_to_string(root().join("profiles/store/expected.txt")).unwrap();
    assert_eq!(format!("{scenario}\n"), expected);
}

// Check that an explicit window is used as written, not fitted to the
// fixture, both narrower and wider than its messages.
#[test]
fn an_explicit_window_is_used_as_written() {
    let (dir, profiles) = scenario_dir(
        "narrow",
        "profile = \"store\"\nkey = \"1042\"\n\
         from = \"2026-11-25T10:00:00Z\"\nto = \"2026-11-25T10:03:00Z\"\n",
    );
    let narrow = block_on(golden::scenario_test(&dir, "", &profiles))
        .unwrap()
        .to_string();
    let header = narrow.lines().nth(1).unwrap();
    assert!(
        header.contains("| 2026-11-25 10:00:00..10:03:00 UTC |"),
        "{header}"
    );
    assert!(!header.contains("19 messages"), "{header}");
    let (dir, profiles) = scenario_dir(
        "wide",
        "profile = \"store\"\nkey = \"1042\"\n\
         from = \"2026-11-25T09:00:00Z\"\nto = \"2026-11-25T11:00:00Z\"\n",
    );
    let wide = block_on(golden::scenario_test(&dir, "", &profiles))
        .unwrap()
        .to_string();
    let header = wide.lines().nth(1).unwrap();
    assert!(
        header.contains("| 2026-11-25 09:00:00..11:00:00 UTC |"),
        "{header}"
    );
    assert!(header.contains("19 messages"), "{header}");
}

// Check that a scenario that does not read, or names a profile the config
// directory lacks, is refused with the file it is about.
#[test]
fn a_bad_scenario_or_a_missing_profile_is_refused() {
    let (dir, profiles) = scenario_dir("bad", "profile = \"store\"\nkey = \"1042\"\nwindow = 5\n");
    match block_on(golden::scenario_test(&dir, "", &profiles)) {
        Err(GoldenError::Load(problems)) => {
            let shown = dir.join("scenario.toml").display().to_string();
            assert_eq!(problems.len(), 1);
            assert!(
                problems[0].starts_with(&format!("{shown}:3:1: ")),
                "{problems:?}"
            );
        }
        other => panic!("{other:?}"),
    }
    let (dir, profiles) = scenario_dir("absent", "profile = \"shop\"\nkey = \"1042\"\n");
    match block_on(golden::scenario_test(&dir, "", &profiles)) {
        Err(GoldenError::Read(problem)) => {
            assert!(problem.starts_with(&profiles.join("shop.toml").display().to_string()));
        }
        other => panic!("{other:?}"),
    }
}
