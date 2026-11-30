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

/// `urd_in` with extra environment variables, such as `URDR_LOG`.
pub fn urd_env(config_home: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_urd"))
        .args(args)
        .env("HOME", config_home)
        .env("XDG_CONFIG_HOME", config_home)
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
