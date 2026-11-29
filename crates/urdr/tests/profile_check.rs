//! `urd profile check` as a person runs it.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn urd(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_urd"))
        .args(args)
        .output()
        .unwrap()
}

/// A copy of the store profile with `edit` applied, under target/.
fn broken(name: &str, edit: impl Fn(String) -> String) -> PathBuf {
    let dir = root()
        .join("target/urd-cli-test")
        .join(std::process::id().to_string());
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    let store = std::fs::read_to_string(root().join("profiles/store/profile.toml")).unwrap();
    std::fs::write(&path, edit(store)).unwrap();
    path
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
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown field `identiy`"));
}

#[test]
fn an_unreadable_file_exits_with_2() {
    let out = urd(&["profile", "check", "no/such/profile.toml"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot read"));
}
