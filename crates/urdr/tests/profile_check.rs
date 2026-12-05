//! `urd profile check` as a person runs it.

mod common;

use std::path::PathBuf;

use common::{root, scratch, text, urd, urd_in};

/// A file with `text`, under target/.
fn file(name: &str, text: &str) -> PathBuf {
    let path = scratch().join(name);
    std::fs::write(&path, text).unwrap();
    path
}

/// A config directory with config.toml holding `text`, under target/.
fn config_dir(name: &str, text: &str) -> PathBuf {
    let dir = scratch().join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.toml"), text).unwrap();
    dir
}

/// A copy of the store profile with `edit` applied, under target/.
fn broken(name: &str, edit: impl Fn(String) -> String) -> PathBuf {
    let store = std::fs::read_to_string(root().join("profiles/store/profile.toml")).unwrap();
    file(name, &edit(store))
}

fn store() -> PathBuf {
    root().join("profiles/store/profile.toml")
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
    assert!(lines[0].ends_with("example: '10a2' does not match key '^\\d{1,20}$'"));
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
    let config = config_dir("empty-config", "");
    let out = urd(&[
        "profile",
        "check",
        "--config-dir",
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
fn a_logical_profile_is_checked_against_the_source_named() {
    let dir = config_dir("logical", "");
    std::fs::create_dir_all(dir.join("sources")).unwrap();
    std::fs::write(
        dir.join("sources/apps.toml"),
        "[source.apps]\ntype = \"http\"\nurl = \"https://logs.example\"\nquery = \"lucene\"\n\
         map = \".hits[]\"\nrequest = { path = \"/search\", params = { q = \"{query}\" } }\n\
         [source.apps.fields]\n\"app.name\" = { read = \"application\", search = { field = \"application\" } }\n",
    )
    .unwrap();
    let profile = |field: &str| {
        file(
            &format!("logical-{field}.toml"),
            &format!(
                "description = \"activity of a service\"\nkey = '^[a-z-]+$'\n\
                 example = \"order-api\"\nfield_names = \"logical\"\n\
                 search = [{{ field = \"{field}\", equals = \"{{key}}\" }}]\n"
            ),
        )
    };
    let check = |path: &PathBuf, source: &str| {
        urd(&[
            "profile",
            "check",
            "--config-dir",
            dir.to_str().unwrap(),
            "--source",
            source,
            path.to_str().unwrap(),
        ])
    };
    let good = profile("app.name");
    let out = check(&good, "apps");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let wrong = profile("application");
    let out = check(&wrong, "apps");
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).ends_with(
            ": search 1: application is not a logical field of source apps; declare [fields.\"application\"] there\n"
        ),
        "{}",
        text(&out.stderr)
    );
    let out = check(&good, "nope");
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        text(&out.stderr),
        "--source: unknown source nope; sources: apps\n"
    );
    // A category of the collector's name and another of the logical one.
    std::fs::write(
        dir.join("config.toml"),
        "[categories]\n\"application\" = \"opaque\"\n",
    )
    .unwrap();
    let categorized = file(
        "logical-categories.toml",
        &format!(
            "{}[categories]\n\"app.name\" = \"email\"\n",
            std::fs::read_to_string(&good).unwrap()
        ),
    );
    let out = check(&categorized, "apps");
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).ends_with(
            ": source apps: logical field app.name is category email, but application is category opaque; one value takes one category\n"
        ),
        "{}",
        text(&out.stderr)
    );
    // The pair and the profile's own check both find it; shown once.
    let undeclared = file(
        "logical-undeclared.toml",
        &format!(
            "{}[categories]\n\"app.name\" = \"nosuch\"\n",
            std::fs::read_to_string(&good).unwrap()
        ),
    );
    let out = check(&undeclared, "apps");
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        text(&out.stderr)
            .matches("categories: 'app.name': category 'nosuch' is not declared")
            .count(),
        1,
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn a_missing_link_target_fails_inside_the_catalog_and_warns_outside() {
    let dir = config_dir("links", "");
    std::fs::create_dir_all(dir.join("profiles")).unwrap();
    let inside = dir.join("profiles/store.toml");
    std::fs::copy(store(), &inside).unwrap();
    let dir_arg = dir.to_str().unwrap();
    let out = urd(&[
        "profile",
        "check",
        "--config-dir",
        dir_arg,
        inside.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    let line = format!(
        "links: target profile 'payments' not found in {}",
        dir.join("profiles").display()
    );
    assert!(
        text(&out.stderr).contains(&format!(": {line}")),
        "{}",
        text(&out.stderr)
    );

    let outside = urd(&[
        "profile",
        "check",
        "--config-dir",
        dir_arg,
        store().to_str().unwrap(),
    ]);
    assert_eq!(outside.status.code(), Some(0));
    assert!(text(&outside.stderr).contains(&format!(": warning: {line}")));
    let strict = urd(&[
        "profile",
        "check",
        "--config-dir",
        dir_arg,
        "--deny-warnings",
        store().to_str().unwrap(),
    ]);
    assert_eq!(strict.status.code(), Some(1));

    // With the target in place the check passes inside the catalog too.
    std::fs::write(
        dir.join("profiles/payments.toml"),
        "key = '^pay-[0-9]+$'\nexample = \"pay-71\"\n[[rule]]\nservice = \"payment-api\"\n\
         match = '^stored'\nbind = \"follows\"\noutcome = \"note\"\nlabel = \"stored\"\n",
    )
    .unwrap();
    let out = urd(&[
        "profile",
        "check",
        "--config-dir",
        dir_arg,
        inside.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
}

#[test]
fn config_problems_and_combined_checks_fail() {
    let config = config_dir("bad-config", "[categories]\n\"buyer\" = \"street\"\n");
    let out = urd(&[
        "profile",
        "check",
        "--config-dir",
        config.to_str().unwrap(),
        store().to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        text(&out.stderr).lines().next().unwrap(),
        format!(
            "{}: categories: 'buyer': category 'street' is not declared",
            config.join("config.toml").display()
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
    let config = config_dir("off", "disable = [\"iban\"]\n");
    let args = |deny: bool| {
        let mut args = vec![
            "profile".to_string(),
            "check".into(),
            "--config-dir".into(),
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
fn a_missing_config_directory_exits_with_2() {
    let out = urd(&[
        "profile",
        "check",
        "--config-dir",
        "no/such",
        store().to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("no/such: not a directory"));
}

#[test]
fn an_unreadable_file_exits_with_2() {
    let out = urd(&["profile", "check", "no/such/profile.toml"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot read"));
}
