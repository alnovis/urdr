//! `urd secret` with the key store off, as on a host without one: where
//! each secret comes from, refusals naming the other places, never a value.

mod common;

use std::path::PathBuf;

use common::{scratch, text, urd_env};

/// A source taking user and password, and a file source taking nothing.
fn config(name: &str) -> PathBuf {
    let dir = scratch().join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sources")).unwrap();
    std::fs::write(
        dir.join("sources/qa.toml"),
        concat!(
            "[source.qa]\ntype = \"http\"\nurl = \"https://logs.example\"\n",
            "query = \"lucene\"\nmap = \".hits[]\"\nauth = { kind = \"basic\" }\n",
            "request = { path = \"/search\", params = { q = \"{query}\" } }\n",
        ),
    )
    .unwrap();
    dir
}

fn secret(dir: &std::path::Path, args: &[&str], env: &[(&str, &str)]) -> std::process::Output {
    let mut all = vec!["--config-dir", dir.to_str().unwrap(), "secret"];
    all.extend(args);
    urd_env(dir, &all, env)
}

#[test]
fn the_list_names_each_place_and_never_a_value() {
    let dir = config("secret-list");
    let systemd = dir.join("credentials");
    std::fs::create_dir_all(&systemd).unwrap();
    std::fs::write(systemd.join("URDR_SOURCE_QA_PASSWORD"), "pass-value\n").unwrap();
    let out = secret(
        &dir,
        &["list"],
        &[
            ("URDR_SOURCE_QA_USER", "user-value"),
            ("URDR_SOURCE_QA_PASSWORD", "env-pass-value"),
            ("CREDENTIALS_DIRECTORY", systemd.to_str().unwrap()),
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        text(&out.stdout),
        concat!(
            "key store: unavailable (turned off by URDR_KEY_STORE=off)\n",
            "qa      user      URDR_SOURCE_QA_USER      environment\n",
            "qa      password  URDR_SOURCE_QA_PASSWORD  systemd credential, shadows environment\n",
            "master  -         URDR_MASTER              not made yet\n",
        )
    );
}

#[cfg(unix)]
#[test]
fn a_master_file_open_to_others_is_named_with_the_fix() {
    use std::os::unix::fs::PermissionsExt;

    let dir = config("secret-master");
    std::fs::create_dir_all(dir.join("secret")).unwrap();
    let master = dir.join("secret/master");
    std::fs::write(&master, "ab".repeat(32)).unwrap();
    std::fs::set_permissions(&master, std::fs::Permissions::from_mode(0o644)).unwrap();
    let out = secret(&dir, &["list"], &[]);
    let shown = text(&out.stdout);
    let path = master.display();
    assert!(
        shown.contains(&format!(
            "master  -         URDR_MASTER              {path} is open to others than its owner; run chmod 600 {path}\n"
        )),
        "{shown}"
    );
    std::fs::set_permissions(&master, std::fs::Permissions::from_mode(0o600)).unwrap();
    let out = secret(&dir, &["list"], &[]);
    assert!(
        text(&out.stdout).contains(&format!("URDR_MASTER              file {path}\n")),
        "{}",
        text(&out.stdout)
    );
}

#[test]
fn set_and_remove_refuse_without_a_store_and_name_the_other_places() {
    let dir = config("secret-refuse");
    let wrong = secret(&dir, &["set", "qa", "token"], &[]);
    assert_eq!(wrong.status.code(), Some(1));
    assert_eq!(
        text(&wrong.stderr),
        "error: source qa takes no token; it takes: user, password\n"
    );
    let unknown = secret(&dir, &["set", "nope", "token"], &[]);
    assert_eq!(
        text(&unknown.stderr),
        "error: unknown source nope; sources: qa\n"
    );
    let off = secret(&dir, &["set", "qa", "user"], &[]);
    assert_eq!(off.status.code(), Some(1));
    assert_eq!(
        text(&off.stderr),
        "error: the key store is unavailable (turned off by URDR_KEY_STORE=off); give URDR_SOURCE_QA_USER as a systemd credential or in the environment\n"
    );
    // A source no longer configured may still be removed by name.
    let gone = secret(&dir, &["remove", "gone", "token"], &[]);
    assert_eq!(gone.status.code(), Some(1));
    assert_eq!(
        text(&gone.stderr),
        "error: the key store did not remove URDR_SOURCE_GONE_TOKEN (turned off by URDR_KEY_STORE=off)\n"
    );
}

#[test]
fn a_set_of_credentials_is_addressed_by_its_sources_by_name_and_old_names_by_own() {
    let dir = scratch().join("secret-shared");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sources")).unwrap();
    let source = |name: &str| {
        format!(
            "[source.{name}]\ntype = \"http\"\nurl = \"https://logs.example\"\nquery = \"lucene\"\n\
             map = \".hits[]\"\nauth = {{ kind = \"basic\" }}\ncredentials = \"team\"\n\
             request = {{ path = \"/search\", params = {{ q = \"{{query}}\" }} }}\n"
        )
    };
    std::fs::write(
        dir.join("sources/envs.toml"),
        format!("{}{}", source("qa"), source("dev")),
    )
    .unwrap();
    let refused = |args: &[&str]| {
        let out = secret(&dir, args, &[]);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        text(&out.stderr)
    };
    let off = "(turned off by URDR_KEY_STORE=off)";
    assert_eq!(
        refused(&["remove", "qa", "user"]),
        format!("error: the key store did not remove URDR_CREDENTIALS_TEAM_USER {off}\n")
    );
    assert_eq!(
        refused(&["remove", "--credentials", "team", "password"]),
        format!("error: the key store did not remove URDR_CREDENTIALS_TEAM_PASSWORD {off}\n")
    );
    assert_eq!(
        refused(&["remove", "--own", "qa", "user"]),
        format!("error: the key store did not remove URDR_SOURCE_QA_USER {off}\n")
    );
    assert_eq!(
        refused(&["set", "--credentials", "nope", "user"]),
        "error: no source names credentials nope; sets: team\n"
    );
    assert!(refused(&["set", "dev", "user"]).contains("URDR_CREDENTIALS_TEAM_USER"));
    let both = secret(
        &dir,
        &["remove", "--credentials", "--own", "qa", "user"],
        &[],
    );
    assert_eq!(both.status.code(), Some(2));
    // The list shows each secret of the set once.
    let list = text(&secret(&dir, &["list"], &[]).stdout);
    assert_eq!(
        list.matches("URDR_CREDENTIALS_TEAM_USER").count(),
        1,
        "{list}"
    );
    assert!(list.contains("team (credentials: dev, qa)"), "{list}");
}
