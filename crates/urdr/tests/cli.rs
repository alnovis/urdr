//! `urd timeline`, `urd messages`, `urd message` and `urd profile test` as a
//! person runs them, over a config directory under target/.

mod common;

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use common::{root, scratch, stderr, text, urd};

const WINDOW: [&str; 4] = [
    "--from",
    "2026-11-25T10:00:00Z",
    "--to",
    "2026-11-25T10:30:00Z",
];

/// A config directory with the store profile and the file source `app` over
/// its fixture, written once for all tests of the process.
fn catalog() -> PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(write_catalog).clone()
}

fn write_catalog() -> PathBuf {
    let dir = scratch().join("catalog");
    std::fs::create_dir_all(dir.join("sources")).unwrap();
    std::fs::create_dir_all(dir.join("profiles")).unwrap();
    let fixture = root().join("profiles/store/fixture.jsonl");
    std::fs::write(
        dir.join("sources/app.toml"),
        format!(
            "[source.app]\ntype = \"file\"\npath = '{}'\nformat = \"jsonl\"\n",
            fixture.display()
        ),
    )
    .unwrap();
    std::fs::copy(
        root().join("profiles/store/profile.toml"),
        dir.join("profiles/store.toml"),
    )
    .unwrap();
    // The target of the store's links, so they print with their key.
    std::fs::write(dir.join("profiles/payments.toml"), PAYMENTS).unwrap();
    dir
}

const PAYMENTS: &str = r#"
key = '^pay-[0-9]+$'
example = "pay-71"

[[rule]]
service = "payment-api"
match = '^stored'
bind = "follows"
outcome = "note"
label = "stored"
"#;

/// `urd --config-dir <catalog> <command> --profile store --key 1042
/// --source app <rest>`.
fn store(command: &[&str], rest: &[&str]) -> std::process::Output {
    let dir = catalog();
    let mut args = vec!["--config-dir", dir.to_str().unwrap()];
    args.extend_from_slice(command);
    args.extend_from_slice(&["--profile", "store", "--key", "1042", "--source", "app"]);
    args.extend_from_slice(rest);
    urd(&args)
}

#[test]
fn timeline_prints_the_page_and_how_to_go_on() {
    let out = store(&["timeline"], &WINDOW);
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(stdout.starts_with("handle: h-"), "{stdout}");
    assert!(
        stdout.contains(" | 19 messages on 2026-11-25 (fetch complete)\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("follow: timeline(profile=payments, key=pay-71) for r1\n"),
        "{stdout}"
    );
    assert!(
        stdout.ends_with(
            "\n\nrerun: urd messages --profile store --key 1042 --source app \
             --from 2026-11-25T10:00:00Z --to 2026-11-25T10:30:00Z --expect-messages 19\n"
        ),
        "{stdout}"
    );
}

#[test]
fn timeline_goes_on_from_a_row_as_a_cut_page_asks() {
    let mut rest = WINDOW.to_vec();
    rest.extend_from_slice(&["--offset", "3", "--expect-messages", "19"]);
    let out = store(&["timeline"], &rest);
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let trace = stdout.split_once("## Trace\n").unwrap().1;
    let rows: Vec<&str> = trace
        .lines()
        .skip(1)
        .take_while(|l| l.starts_with('r'))
        .map(|l| l.split(' ').next().unwrap())
        .collect();
    assert_eq!(rows, ["r4", "r5", "r6"], "{stdout}");

    // Row numbers depend on the window as message numbers do.
    let out = store(
        &["timeline"],
        &["--from", "2026-11-25T10:00:00Z", "--offset", "3"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stderr(&out),
        "error: --to is required: row numbers depend on the window\n"
    );
}

#[test]
fn the_interactive_mode_refuses_without_a_terminal() {
    // `output()` gives the child no stdin, as an agent's pipe would.
    let out = store(&["timeline", "--interactive"], &WINDOW);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stderr(&out),
        "error: interactive mode needs a terminal; use separate urd commands or the MCP server\n"
    );
}

#[test]
fn messages_and_message_need_a_closed_window() {
    let out = store(&["messages"], &["--from", "2026-11-25T10:00:00Z"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stderr(&out),
        "error: --to is required: message numbers depend on the window\n"
    );
    let mut rest = WINDOW.to_vec();
    rest.extend_from_slice(&["--row", "r2", "--expect-messages", "19"]);
    let out = store(&["messages"], &rest);
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(stdout.lines().any(|l| l.starts_with("m7 ")), "{stdout}");
    let out = store(&["message", "m1"], &WINDOW);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    // The epoch of this process comes first, then the page as MCP has it.
    let stdout = text(&out.stdout);
    let (epoch, page) = stdout.split_once('\n').unwrap();
    assert!(
        epoch.starts_with("epoch ") && epoch.ends_with(" | tokens 2"),
        "{stdout}"
    );
    assert!(page.starts_with("m1 "), "{stdout}");
}

#[test]
fn message_folds_what_the_profile_folds_and_full_unfolds_it() {
    let dir = scratch().join("fold-cli");
    std::fs::create_dir_all(dir.join("sources")).unwrap();
    std::fs::create_dir_all(dir.join("profiles")).unwrap();
    std::fs::write(
        dir.join("stack.jsonl"),
        r#"{"time":"2026-11-25T10:00:00Z","service":"api","level":"error","text":"failed 1042","fields":{"stack_trace":"x.Err: boom\n\tat a.A.one(A.java:1)\n\tat s.L.a(L.java:1)\n\tat s.L.b(L.java:2)\n\tat s.L.c(L.java:3)"}}
"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("sources/app.toml"),
        format!(
            "[source.app]\ntype = \"file\"\npath = '{}'\nformat = \"jsonl\"\n",
            dir.join("stack.jsonl").display()
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("profiles/fold.toml"),
        "key = '^[0-9]+$'\nexample = \"1042\"\nsearch = [{ contains = \"{key}\" }]\n\
         allow = [\"stack_trace\"]\n[[fold]]\nfield = \"stack_trace\"\nframe = '^\\s+at '\n",
    )
    .unwrap();
    let message = |full: &[&str]| {
        let mut args = vec![
            "--config-dir",
            dir.to_str().unwrap(),
            "message",
            "m1",
            "--profile",
            "fold",
            "--key",
            "1042",
            "--source",
            "app",
        ];
        args.extend_from_slice(&WINDOW);
        args.extend_from_slice(full);
        let out = urd(&args);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        text(&out.stdout)
    };
    let folded = message(&[]);
    assert!(
        folded.contains("x.Err: boom\n\tat a.A.one(A.java:1)\n\t... 3 frames")
            && folded.ends_with("\nfolded frames: stack_trace 3 of 4; full: rerun with --full\n"),
        "{folded}"
    );
    let full = message(&["--full"]);
    assert!(
        full.contains("\tat s.L.b(L.java:2)\n\tat s.L.c(L.java:3)")
            && !full.contains("folded frames"),
        "{full}"
    );
}

#[test]
fn a_hidden_quoted_value_keeps_the_text_folded() {
    // `\u0041` makes the text an escape layer around one text node.
    let dir = scratch().join("fold-quoted");
    std::fs::create_dir_all(dir.join("sources")).unwrap();
    std::fs::create_dir_all(dir.join("profiles")).unwrap();
    std::fs::write(
        dir.join("stack.jsonl"),
        r#"{"time":"2026-11-25T10:00:00Z","service":"api","level":"error","text":"failed 1042 note=\"Ivan Petrov\" \\u0041\n\tat a.A.one(A.java:1)\n\tat s.L.a(L.java:1)\n\tat s.L.b(L.java:2)\n\tat s.L.c(L.java:3)","fields":{}}
"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("sources/app.toml"),
        format!(
            "[source.app]\ntype = \"file\"\npath = '{}'\nformat = \"jsonl\"\n",
            dir.join("stack.jsonl").display()
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("profiles/fold.toml"),
        "key = '^[0-9]+$'\nexample = \"1042\"\nsearch = [{ contains = \"{key}\" }]\n\
         quoted_values = \"hidden\"\n[[fold]]\ntext = true\nframe = '^\\s+at '\n",
    )
    .unwrap();
    let message = |full: &[&str]| {
        let mut args = vec![
            "--config-dir",
            dir.to_str().unwrap(),
            "message",
            "m1",
            "--profile",
            "fold",
            "--key",
            "1042",
            "--source",
            "app",
        ];
        args.extend_from_slice(&WINDOW);
        args.extend_from_slice(full);
        let out = urd(&args);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        text(&out.stdout)
    };
    let folded = message(&[]);
    assert!(
        folded.contains("note=\"<opaque:")
            && folded.contains("\tat a.A.one(A.java:1)\n\t... 3 frames")
            && folded.ends_with("\nfolded frames: text 3 of 4; full: rerun with --full\n")
            && !folded.contains("Ivan"),
        "{folded}"
    );
    let full = message(&["--full"]);
    assert!(
        full.contains("note=\"<opaque:")
            && full.contains("\tat s.L.b(L.java:2)\n\tat s.L.c(L.java:3)")
            && !full.contains("folded frames")
            && !full.contains("Ivan"),
        "{full}"
    );
}

/// A config directory whose messages hold quoted values, one of them past
/// the first line, under two profiles that hide them: `cards` shows the
/// cards of all three messages, `edges` only the first and the last.
fn quoted_catalog() -> PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = scratch().join("quoted");
        std::fs::create_dir_all(dir.join("sources")).unwrap();
        std::fs::create_dir_all(dir.join("profiles")).unwrap();
        std::fs::write(
            dir.join("quoted.jsonl"),
            r#"{"time":"2026-11-25T10:01:00Z","service":"api","level":"info","text":"order 1042 note=\"Ivan Petrov\" status=\"shipped\" Status=\"shipped\""}
{"time":"2026-11-25T10:02:00Z","service":"api","level":"info","text":"order 1042 started\nnote=\"Ivan Petrov\""}
{"time":"2026-11-25T10:03:00Z","service":"api","level":"info","text":"order 1042 done by='Ivan Petrov'"}
"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("sources/app.toml"),
            format!(
                "[source.app]\ntype = \"file\"\npath = '{}'\nformat = \"jsonl\"\n",
                dir.join("quoted.jsonl").display()
            ),
        )
        .unwrap();
        let profile = |cards: usize| {
            format!(
                "description = \"an order\"\nkey = '^[0-9]+$'\nexample = \"1042\"\n\
                 search = [{{ contains = \"{{key}}\" }}]\nquoted_values = \"hidden\"\n\
                 text_keys = [\"status\"]\ninline_messages = {cards}\nedge_messages = true\n"
            )
        };
        std::fs::write(dir.join("profiles/cards.toml"), profile(3)).unwrap();
        std::fs::write(dir.join("profiles/edges.toml"), profile(2)).unwrap();
        dir
    })
    .clone()
}

/// `urd <command> --profile <profile> --key 1042 --source app <window>
/// <rest>` over `quoted_catalog`.
fn quoted(command: &[&str], profile: &str, rest: &[&str]) -> String {
    let dir = quoted_catalog();
    let mut args = vec!["--config-dir", dir.to_str().unwrap()];
    args.extend_from_slice(command);
    args.extend_from_slice(&["--profile", profile, "--key", "1042", "--source", "app"]);
    args.extend_from_slice(&WINDOW);
    args.extend_from_slice(rest);
    let out = urd(&args);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    text(&out.stdout)
}

/// What every page over `quoted_catalog` shows of the first message.
fn hides_the_quoted_values(page: &str) {
    assert!(
        page.contains("note=\"<opaque:")
            && page.contains("status=\"shipped\" Status=\"<opaque:")
            && !page.contains("Ivan"),
        "{page}"
    );
}

#[test]
fn timeline_cards_hide_quoted_values_in_both_layouts() {
    let cards = quoted(&["timeline"], "cards", &[]);
    hides_the_quoted_values(&cards);
    assert!(
        cards.contains("\n## Messages\n") && cards.contains("by='<opaque:"),
        "{cards}"
    );
    let edges = quoted(&["timeline"], "edges", &[]);
    hides_the_quoted_values(&edges);
    assert!(
        edges.contains("first and last of 3 messages") && edges.contains("by='<opaque:"),
        "{edges}"
    );
}

#[test]
fn edges_after_cards_the_budget_cut_hide_quoted_values() {
    // 30 cards of about 900 characters are over the page's 24 000.
    let dir = scratch().join("quoted-budget");
    std::fs::create_dir_all(dir.join("sources")).unwrap();
    std::fs::create_dir_all(dir.join("profiles")).unwrap();
    let steps = "step ".repeat(180);
    let lines: String = (1..=30)
        .map(|i| {
            format!(
                "{{\"time\":\"2026-11-25T10:{i:02}:00Z\",\"service\":\"api\",\"level\":\"info\",\
                 \"text\":\"order 1042 note=\\\"Ivan Petrov\\\" {steps}\"}}\n"
            )
        })
        .collect();
    std::fs::write(dir.join("many.jsonl"), lines).unwrap();
    std::fs::write(
        dir.join("sources/app.toml"),
        format!(
            "[source.app]\ntype = \"file\"\npath = '{}'\nformat = \"jsonl\"\n",
            dir.join("many.jsonl").display()
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("profiles/many.toml"),
        "description = \"an order\"\nkey = '^[0-9]+$'\nexample = \"1042\"\n\
         search = [{ contains = \"{key}\" }]\nquoted_values = \"hidden\"\n\
         inline_messages = 30\ncard_width = 1000\nedge_messages = true\n",
    )
    .unwrap();
    let mut args = vec!["--config-dir", dir.to_str().unwrap(), "timeline"];
    args.extend_from_slice(&["--profile", "many", "--key", "1042", "--source", "app"]);
    args.extend_from_slice(&[
        "--from",
        "2026-11-25T10:00:00Z",
        "--to",
        "2026-11-25T11:00:00Z",
    ]);
    let out = urd(&args);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let page = text(&out.stdout);
    assert!(
        page.contains("first and last of 30 messages")
            && page.contains("\nMessages: shown ")
            && page.contains("note=\"<opaque:")
            && !page.contains("Ivan"),
        "{page}"
    );
}

#[test]
fn messages_message_and_full_hide_quoted_values() {
    let page = quoted(&["messages"], "cards", &[]);
    hides_the_quoted_values(&page);
    for full in [&[][..], &["--full"][..]] {
        let one = quoted(&["message", "m2"], "cards", full);
        assert!(
            one.contains("started\nnote=\"<opaque:") && !one.contains("Ivan"),
            "{one}"
        );
    }
}

#[test]
fn another_count_of_messages_is_refused() {
    let mut rest = WINDOW.to_vec();
    rest.extend_from_slice(&["--expect-messages", "18"]);
    let out = store(&["message", "m1"], &rest);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stderr(&out),
        "error: the window now holds 19 messages, not 18: numbers changed; rerun timeline\n"
    );
}

#[test]
fn refused_requests_exit_with_1_and_a_broken_catalog_with_2() {
    let dir = catalog();
    let dir = dir.to_str().unwrap();
    let out = urd(&[
        "--config-dir",
        dir,
        "timeline",
        "--profile",
        "orders",
        "--key",
        "1042",
        "--source",
        "app",
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stderr(&out),
        "error: unknown profile; profiles: payments, store\n"
    );
    let out = store(&["timeline"], &["--from", "yesterday"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stderr(&out),
        "error: from: not an ISO-8601 time (example: 2026-11-25T10:00:00Z)\n"
    );
    let broken = scratch().join("broken-catalog");
    std::fs::create_dir_all(broken.join("profiles")).unwrap();
    std::fs::create_dir_all(broken.join("sources")).unwrap();
    std::fs::write(broken.join("profiles/bad.toml"), "key = 1\n").unwrap();
    let out = urd(&[
        "--config-dir",
        broken.to_str().unwrap(),
        "timeline",
        "--profile",
        "bad",
        "--key",
        "1",
        "--source",
        "app",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        text(&out.stderr).starts_with("profile bad: "),
        "{}",
        text(&out.stderr)
    );
}

/// A copy of the store's golden directory under target/.
#[test]
fn sources_exit_with_0_when_all_pass_1_when_one_fails_2_on_a_name() {
    let dir = catalog();
    let dir = dir.to_str().unwrap();
    let listed = urd(&["--config-dir", dir, "sources"]);
    assert_eq!(listed.status.code(), Some(0), "{}", text(&listed.stderr));
    assert!(
        text(&listed.stdout)
            .starts_with("key store: unavailable (turned off by URDR_KEY_STORE=off)\napp: file\n")
    );
    let checked = urd(&["--config-dir", dir, "sources", "app", "--check"]);
    assert_eq!(checked.status.code(), Some(0));
    assert!(text(&checked.stdout).contains("  check: ok in "));
    let unknown = urd(&["--config-dir", dir, "sources", "nope"]);
    assert_eq!(unknown.status.code(), Some(2));
    assert_eq!(
        text(&unknown.stderr),
        "error: unknown source; sources: app\n"
    );

    // A source whose secrets are not set fails the listing, by name only.
    let broken = scratch().join("sources-missing");
    std::fs::create_dir_all(broken.join("sources")).unwrap();
    std::fs::write(
        broken.join("sources/qa.toml"),
        concat!(
            "[source.qa]\ntype = \"http\"\nurl = \"https://logs.example\"\n",
            "query = \"lucene\"\nmap = \".hits[]\"\nauth = { kind = \"basic\" }\n",
            "request = { path = \"/search\", params = { q = \"{query}\" } }\n",
        ),
    )
    .unwrap();
    let missing = urd(&["--config-dir", broken.to_str().unwrap(), "sources"]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(
        text(&missing.stdout)
            .contains("auth basic: URDR_SOURCE_QA_USER missing, URDR_SOURCE_QA_PASSWORD missing")
    );
}

fn golden_copy() -> PathBuf {
    let dir = scratch().join("golden").join("store");
    std::fs::create_dir_all(&dir).unwrap();
    for name in ["profile.toml", "fixture.jsonl", "expected.txt"] {
        std::fs::copy(root().join("profiles/store").join(name), dir.join(name)).unwrap();
    }
    dir
}

/// A config directory whose store profile has an example the fixture
/// lacks, and a scenario directory over the store fixture with key 1042
/// and the store's expected output.
fn scenario_copy(name: &str) -> (PathBuf, PathBuf) {
    let base = scratch().join("scenario").join(name);
    let config = base.join("config");
    let dir = base.join("fixtures/one");
    std::fs::create_dir_all(config.join("profiles")).unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    let store = root().join("profiles/store");
    let profile = std::fs::read_to_string(store.join("profile.toml"))
        .unwrap()
        .replacen("example = \"1042\"", "example = \"9999\"", 1);
    assert!(profile.contains("example = \"9999\""));
    std::fs::write(config.join("profiles/store.toml"), profile).unwrap();
    for name in ["fixture.jsonl", "expected.txt"] {
        std::fs::copy(store.join(name), dir.join(name)).unwrap();
    }
    std::fs::write(
        dir.join("scenario.toml"),
        "profile = \"store\"\nkey = \"1042\"\n",
    )
    .unwrap();
    (config, dir)
}

fn profile_test(dir: &Path, update: bool) -> std::process::Output {
    let mut args = vec!["profile", "test", dir.to_str().unwrap()];
    if update {
        args.push("--update");
    }
    urd(&args)
}

#[test]
fn the_store_profile_matches_its_golden_output() {
    let dir = root().join("profiles/store");
    let out = profile_test(&dir, false);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stdout).ends_with("profiles/store: ok\n"));
}

#[test]
fn a_difference_names_the_first_line_and_update_accepts_it() {
    let dir = golden_copy();
    let expected = dir.join("expected.txt");
    let edited =
        std::fs::read_to_string(&expected)
            .unwrap()
            .replacen("missing 419..420", "missing 419", 1);
    std::fs::write(&expected, edited).unwrap();
    let out = profile_test(&dir, false);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stderr(&out),
        format!(
            "{}:7: differs\n  expected: Gaps in receipt numbering: missing 419 (7)\n  \
             actual:   Gaps in receipt numbering: missing 419..420 (7)\n\
             --update accepts the actual output\n",
            expected.display()
        )
    );
    let out = profile_test(&dir, true);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(profile_test(&dir, false).status.code(), Some(0));
}

#[test]
fn the_demo_scenarios_match_their_golden_output() {
    let config = root().join("demo");
    let mut found: Vec<String> = std::fs::read_dir(config.join("fixtures"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    found.sort();
    assert_eq!(found, ["kafka-queue-problems", "missing", "normal"]);
    for name in &found {
        let dir = config.join("fixtures").join(name);
        let out = urd(&[
            "profile",
            "test",
            "--config-dir",
            config.to_str().unwrap(),
            dir.to_str().unwrap(),
        ]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}: {}",
            dir.display(),
            text(&out.stderr)
        );
    }
}

#[test]
fn a_scenario_runs_the_shared_profile_with_its_own_key() {
    let (config, dir) = scenario_copy("own-key");
    let out = urd(&[
        "profile",
        "test",
        "--config-dir",
        config.to_str().unwrap(),
        dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stdout).ends_with("fixtures/one: ok\n"));
}

#[test]
fn a_directory_of_both_modes_or_neither_or_a_scenario_without_config_dir_is_refused() {
    let (config, dir) = scenario_copy("refused");
    let expected = dir.join("expected.txt");
    std::fs::write(&expected, "unchanged\n").unwrap();
    let with_config = [
        "profile",
        "test",
        "--config-dir",
        config.to_str().unwrap(),
        dir.to_str().unwrap(),
        "--update",
    ];
    let shown = dir.display();
    std::fs::copy(
        root().join("profiles/store/profile.toml"),
        dir.join("profile.toml"),
    )
    .unwrap();
    let out = urd(&with_config);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        stderr(&out),
        format!("{shown}: holds both of profile.toml and scenario.toml; a golden test takes one\n")
    );
    std::fs::remove_file(dir.join("profile.toml")).unwrap();
    let out = urd(&["profile", "test", dir.to_str().unwrap(), "--update"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        stderr(&out),
        format!(
            "{}: a scenario takes its profile from --config-dir, which is not set\n",
            dir.join("scenario.toml").display()
        )
    );
    std::fs::remove_file(dir.join("scenario.toml")).unwrap();
    let out = urd(&with_config);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        stderr(&out),
        format!(
            "{shown}: holds neither of profile.toml and scenario.toml; a golden test takes one\n"
        )
    );
    assert_eq!(std::fs::read_to_string(&expected).unwrap(), "unchanged\n");
}

#[test]
fn show_names_the_file_and_leaves_the_key_store_alone() {
    let dir = scratch().join("show");
    std::fs::create_dir_all(dir.join("sources")).unwrap();
    std::fs::write(
        dir.join("sources/logs.toml"),
        "[source.logs]\ntype = \"http\"\nurl = \"https://logs.example\"\nquery = \"lucene\"\n\
         map = '.hits[]'\nauth = { kind = \"basic\" }\n\
         request = { path = \"/search\", params = { q = \"{query}\" } }\n",
    )
    .unwrap();
    let dir_arg = dir.to_str().unwrap();
    // Without its secrets the source fails the plain listing...
    let listed = urd(&["--config-dir", dir_arg, "sources", "logs"]);
    assert_eq!(listed.status.code(), Some(1));
    assert!(text(&listed.stdout).starts_with("key store: "));
    // ...while --show names them and never looks them up.
    let shown = urd(&["--config-dir", dir_arg, "sources", "logs", "--show"]);
    assert_eq!(shown.status.code(), Some(0), "{}", text(&shown.stderr));
    let out = text(&shown.stdout);
    assert!(
        out.starts_with("logs: http, defined in sources/logs.toml\n"),
        "{out}"
    );
    assert!(!out.contains("key store"), "{out}");
    assert!(
        out.contains("secrets URDR_SOURCE_LOGS_USER, URDR_SOURCE_LOGS_PASSWORD"),
        "{out}"
    );
    let unknown = urd(&["--config-dir", dir_arg, "sources", "nope", "--show"]);
    assert_eq!(unknown.status.code(), Some(2));
}

#[test]
fn presets_of_the_config_directory_are_loaded() {
    let dir = scratch().join("user-presets");
    std::fs::create_dir_all(dir.join("sources")).unwrap();
    std::fs::create_dir_all(dir.join("presets")).unwrap();
    std::fs::write(
        dir.join("presets/team.toml"),
        "type = \"http\"\nurl = \"https://logs.example\"\nquery = \"lucene\"\nmap = '.hits[]'\n\
         filter = { field = \"env\", equals = \"qa\" }\n\
         request = { path = \"/search\", params = { q = \"{query}\" } }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("sources/envs.toml"),
        "[source.qa]\npreset = \"team\"\n",
    )
    .unwrap();
    let dir_arg = dir.to_str().unwrap();
    let shown = urd(&["--config-dir", dir_arg, "sources", "qa", "--show"]);
    assert_eq!(shown.status.code(), Some(0), "{}", text(&shown.stderr));
    let out = text(&shown.stdout);
    assert!(
        out.starts_with("qa: http, preset team, defined in sources/envs.toml\n"),
        "{out}"
    );
    assert!(out.contains("  filter field env (preset team)\n"), "{out}");
    // A preset may not take a built-in name.
    std::fs::write(dir.join("presets/files.toml"), "type = \"file\"\n").unwrap();
    let refused = urd(&["--config-dir", dir_arg, "sources", "qa", "--show"]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(
        text(&refused.stderr)
            .contains("presets/files.toml: 'files' is a built-in preset; rename it"),
        "{}",
        text(&refused.stderr)
    );
}
