//! `urd profile check` as a person runs it.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A directory of this test process under target/.
fn scratch() -> PathBuf {
    let dir = root()
        .join("target/urd-cli-test")
        .join(std::process::id().to_string());
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `urd` with an empty home and config directory, so the checks never read
/// the config of the machine they run on.
fn urd_in(config_home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_urd"))
        .args(args)
        .env("HOME", config_home)
        .env("XDG_CONFIG_HOME", config_home)
        .output()
        .unwrap()
}

fn urd(args: &[&str]) -> Output {
    let empty = scratch().join("empty-home");
    std::fs::create_dir_all(&empty).unwrap();
    urd_in(&empty, args)
}

/// A file with `text`, under target/.
fn file(name: &str, text: &str) -> PathBuf {
    let path = scratch().join(name);
    std::fs::write(&path, text).unwrap();
    path
}

/// A copy of the store profile with `edit` applied, under target/.
fn broken(name: &str, edit: impl Fn(String) -> String) -> PathBuf {
    let store = std::fs::read_to_string(root().join("profiles/store/profile.toml")).unwrap();
    file(name, &edit(store))
}

fn store() -> PathBuf {
    root().join("profiles/store/profile.toml")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn a_valid_profile_passes() {
    let path = root().join("profiles/store/profile.toml");
    let out = urd(&["profile", "check", path.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).ends_with(": ok\n"));
}

#[test]
fn every_problem_is_reported_with_exit_code_1() {
    let path = broken("broken.toml", |text| {
        text.replacen("example = \"1042\"", "example = \"10a2\"", 1)
            .replacen("detail = \"text\"\n", "", 1)
    });
    let out = urd(&["profile", "check", path.to_str().unwrap()]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    let lines: Vec<&str> = stderr.lines().collect();
    assert_eq!(lines.len(), 2, "{stderr}");
    assert!(lines[0].ends_with("example '10a2' does not match key '^\\d{1,20}$'"));
    assert!(lines[1].contains("group 'detail' reaches output without a type"));
}

#[test]
fn a_toml_error_names_the_place() {
    let path = broken("typo.toml", |text| {
        text.replacen("[row]", "[row]\nidentiy = []", 1)
    });
    let out = urd(&["profile", "check", path.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = text(&out.stderr);
    let line = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .position(|l| l.starts_with("identiy"))
        .unwrap()
        + 1;
    assert!(
        stderr.starts_with(&format!(
            "{}:{line}:1: unknown field `identiy`",
            path.display()
        )),
        "{stderr}"
    );
}

#[test]
fn without_a_config_a_note_says_defaults_were_used() {
    let out = urd(&["profile", "check", store().to_str().unwrap()]);
    let stdout = text(&out.stdout);
    assert!(
        stdout.starts_with("note: no config at ") && stdout.contains("urdr/config.toml"),
        "{stdout}"
    );
    let config = file("empty.toml", "");
    let out = urd(&[
        "profile",
        "check",
        "--config",
        config.to_str().unwrap(),
        store().to_str().unwrap(),
    ]);
    assert!(!text(&out.stdout).contains("note:"));
}

#[test]
fn the_default_config_is_found_in_the_config_directory() {
    let home = scratch().join("config-home");
    std::fs::create_dir_all(home.join("urdr")).unwrap();
    std::fs::write(home.join("urdr/config.toml"), "phone_region = \"deu\"\n").unwrap();
    let out = urd_in(&home, &["profile", "check", store().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr)
            .contains("config.toml: phone_region: 'deu' is not a two-letter region code"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn config_problems_and_combined_checks_fail() {
    let config = file("bad-config.toml", "[categories]\n\"buyer\" = \"street\"\n");
    let out = urd(&[
        "profile",
        "check",
        "--config",
        config.to_str().unwrap(),
        store().to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        text(&out.stderr),
        format!(
            "{}: categories: 'buyer': category 'street' is not declared\n",
            config.display()
        )
    );
    let profile = broken("opaque-key.toml", |text| {
        text.replacen(
            "example = \"1042\"",
            "example = \"1042\"\nkey_category = \"opaque\"",
            1,
        )
    });
    let out = urd(&["profile", "check", profile.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("opaque is a fallback, not a key category"));
}

#[test]
fn warnings_pass_unless_denied() {
    let config = file("off.toml", "disable = [\"iban\"]\n");
    let args = |deny: bool| {
        let mut args = vec![
            "profile".to_string(),
            "check".into(),
            "--config".into(),
            config.to_str().unwrap().into(),
        ];
        if deny {
            args.push("--deny-warnings".into());
        }
        args.push(store().to_str().unwrap().into());
        args
    };
    let allowed = args(false);
    let out = urd(&allowed.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(out.status.code(), Some(0));
    assert!(text(&out.stderr).contains(": warning: categories turned off in config.toml: iban"));
    assert!(text(&out.stdout).ends_with(": ok\n"));
    let denied = args(true);
    let out = urd(&denied.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(out.status.code(), Some(1));
    assert!(!text(&out.stdout).contains(": ok"));
}

#[test]
fn an_unreadable_config_exits_with_2() {
    let out = urd(&[
        "profile",
        "check",
        "--config",
        "no/such/config.toml",
        store().to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("no/such/config.toml: cannot read"));
}

#[test]
fn an_unreadable_file_exits_with_2() {
    let out = urd(&["profile", "check", "no/such/profile.toml"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot read"));
}
