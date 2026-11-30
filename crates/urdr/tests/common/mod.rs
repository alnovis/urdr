//! Running `urd` as a person does, never against the machine's own config.

#![allow(dead_code, reason = "each test binary uses a part of these")]

pub mod forms;
pub mod mcp;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A directory of this test process under target/.
pub fn scratch() -> PathBuf {
    let dir = root()
        .join("target/urd-cli-test")
        .join(std::process::id().to_string());
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `urd` with `config_home` as home and config directory, so the checks
/// never read the config of the machine they run on.
pub fn urd_in(config_home: &Path, args: &[&str]) -> Output {
    urd_env(config_home, args, &[])
}

/// Stderr without the note every command prints when the master secret is
/// in a file, as it is with the key store off.
pub fn stderr(out: &Output) -> String {
    text(&out.stderr)
        .lines()
        .filter(|line| !line.starts_with("note: the master secret is in "))
        .map(|line| format!("{line}\n"))
        .collect()
}

/// The state directory of a test's home: the audit log goes there, never
/// to the state directory of the machine the test runs on.
pub fn state_home(home: &Path) -> PathBuf {
    home.join(".local/state")
}

/// The audit log of a test's home.
pub fn audit_log(home: &Path) -> PathBuf {
    state_home(home).join("urdr/audit.jsonl")
}

/// Every `urd` a test starts gets this: no system key store.
pub const KEY_STORE: (&str, &str) = ("URDR_KEY_STORE", "off");

/// `urd_in` with extra environment variables, such as `URDR_LOG`. The
/// system key store is always off: a test must never read or write the
/// keychain of the machine it runs on.
pub fn urd_env(config_home: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    assert!(
        env.iter().all(|(name, _)| *name != KEY_STORE.0),
        "tests run with the key store off"
    );
    Command::new(env!("CARGO_BIN_EXE_urd"))
        .args(args)
        .env("HOME", config_home)
        .env("XDG_CONFIG_HOME", config_home)
        .env("XDG_STATE_HOME", state_home(config_home))
        .env(KEY_STORE.0, KEY_STORE.1)
        .envs(env.iter().copied())
        .output()
        .unwrap()
}

/// `urd` with an empty home and config directory.
pub fn urd(args: &[&str]) -> Output {
    let empty = scratch().join("empty-home");
    std::fs::create_dir_all(&empty).unwrap();
    urd_in(&empty, args)
}

pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
