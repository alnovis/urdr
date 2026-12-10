//! `urd reveal` (obfuscation.md, "Revealing"): a token from a page of `urd
//! messages` is revealed with the epoch line of that page and the same
//! request; the value shows at the terminal, never on stdout.

mod common;

use std::path::{Path, PathBuf};

use common::{KEY_STORE, audit_log, scratch, state_home, stderr, text, urd_env};

const EMAIL: &str = "alice@example.com";
const SECRET: &str = "Hunter2Hunter2x";
const WINDOW: [&str; 4] = [
    "--from",
    "2026-11-25T10:00:00Z",
    "--to",
    "2026-11-25T10:30:00Z",
];

/// An order profile over two messages: an email, and a password.
fn config(name: &str) -> PathBuf {
    let dir = scratch().join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sources")).unwrap();
    std::fs::create_dir_all(dir.join("profiles")).unwrap();
    let fixture = dir.join("fixture.jsonl");
    std::fs::write(
        &fixture,
        format!(
            "{{\"time\":\"2026-11-25T10:01:00Z\",\"service\":\"shop\",\"level\":\"info\",\"text\":\"order 1042 paid by {EMAIL}\"}}\n\
             {{\"time\":\"2026-11-25T10:02:00Z\",\"service\":\"auth\",\"level\":\"warn\",\"text\":\"order 1042 login password={SECRET}\"}}\n"
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("sources/app.toml"),
        format!(
            "[source.app]\ntype = \"file\"\npath = '{}'\nformat = \"jsonl\"\n",
            fixture.display()
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("profiles/orders.toml"),
        "description = \"an order by number\"\nkey = '^[0-9]+$'\nexample = \"1042\"\n\
         search = [{ contains = \"{key}\" }]\n",
    )
    .unwrap();
    dir
}

/// The request of every command here.
fn request() -> Vec<&'static str> {
    let mut args = vec!["--profile", "orders", "--key", "1042", "--source", "app"];
    args.extend(WINDOW);
    args
}

/// A page of `urd messages`: its epoch line and its cards.
fn messages(dir: &Path) -> (String, String) {
    let mut args = vec!["--config-dir", dir.to_str().unwrap(), "messages"];
    args.extend(request());
    let out = urd_env(dir, &args, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    let (epoch, page) = stdout.split_once('\n').unwrap();
    (epoch.to_string(), page.to_string())
}

/// The epoch of `epoch 7c41a2d9e0b35f18 | tokens 2`.
fn epoch(line: &str) -> String {
    line.strip_prefix("epoch ").unwrap()[..16].to_string()
}

/// The first token of `category` on the page.
fn token(page: &str, category: &str) -> String {
    let start = page.find(&format!("<{category}:")).unwrap();
    let end = start + page[start..].find('>').unwrap() + 1;
    page[start..end].to_string()
}

/// `urd reveal` arguments for `token` of `epoch`.
fn reveal_args(dir: &Path, token: &str, epoch: &str, extra: &[&str]) -> Vec<String> {
    let mut args = vec![
        "--config-dir",
        dir.to_str().unwrap(),
        "reveal",
        token,
        "--epoch",
        epoch,
    ];
    args.extend(extra);
    args.extend(request());
    args.into_iter().map(str::to_string).collect()
}

/// `urd reveal` in a pseudo-terminal with stdout sent to `stdout_file`:
/// what the terminal shows is the session's output.
#[cfg(unix)]
fn at_terminal(dir: &Path, args: &[String], stdout_file: &Path) -> rexpect::session::PtySession {
    let mut command = std::process::Command::new("sh");
    command
        .arg("-c")
        .arg("exec \"$0\" \"$@\" > \"$URDR_TEST_STDOUT\"")
        .arg(env!("CARGO_BIN_EXE_urd"))
        .args(args)
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir)
        .env("XDG_STATE_HOME", state_home(dir))
        .env(KEY_STORE.0, KEY_STORE.1)
        .env("URDR_TEST_STDOUT", stdout_file);
    rexpect::session::spawn_command(command, Some(20_000)).unwrap()
}

#[cfg(unix)]
#[test]
fn a_token_from_messages_is_revealed_at_the_terminal_and_not_on_stdout() {
    let dir = config("reveal-email");
    let (line, page) = messages(&dir);
    let (epoch, token) = (epoch(&line), token(&page, "email"));
    assert!(!page.contains(EMAIL), "{page}");
    let stdout_file = dir.join("stdout.txt");
    let mut session = at_terminal(&dir, &reveal_args(&dir, &token, &epoch, &[]), &stdout_file);
    session
        .exp_string(&format!("reveal {token} of epoch {epoch}? [y/N] "))
        .unwrap();
    session.send_line("y").unwrap();
    let shown = session.exp_eof().unwrap();
    assert!(shown.contains(&format!("{token} = {EMAIL}")), "{shown}");
    assert_eq!(std::fs::read_to_string(&stdout_file).unwrap(), "");
    // The reveal is in the audit log, its value is not.
    let log = std::fs::read_to_string(audit_log(&dir)).unwrap();
    assert!(!log.contains(EMAIL), "{log}");
    let event = log
        .lines()
        .find(|line| line.contains("\"event\":\"reveal\""))
        .unwrap_or_else(|| panic!("{log}"));
    for part in [
        format!("\"token\":\"{token}\""),
        format!("\"epoch\":\"{epoch}\""),
        "\"outcome\":\"revealed\"".to_string(),
        "\"values\":1".to_string(),
    ] {
        assert!(event.contains(&part), "{part} in {event}");
    }
}

#[cfg(unix)]
#[test]
fn no_answer_reveals_nothing_and_another_epoch_finds_nothing() {
    let dir = config("reveal-no");
    let (line, page) = messages(&dir);
    let (epoch, token) = (epoch(&line), token(&page, "email"));
    let stdout_file = dir.join("stdout.txt");
    let mut session = at_terminal(&dir, &reveal_args(&dir, &token, &epoch, &[]), &stdout_file);
    session.exp_string("? [y/N] ").unwrap();
    session.send_line("n").unwrap();
    let shown = session.exp_eof().unwrap();
    assert!(shown.contains("error: nothing revealed"), "{shown}");
    assert!(!shown.contains(EMAIL), "{shown}");

    let other = "0123456789abcdef";
    let mut session = at_terminal(&dir, &reveal_args(&dir, &token, other, &[]), &stdout_file);
    session.exp_string("? [y/N] ").unwrap();
    session.send_line("y").unwrap();
    let shown = session.exp_eof().unwrap();
    assert!(
        shown.contains(&format!(
            "error: no value in these messages gives {token} in epoch {other}; check the epoch, the window and the key"
        )),
        "{shown}"
    );
}

#[cfg(unix)]
#[test]
fn a_layer_folded_into_one_token_is_a_credential() {
    let dir = config("reveal-layer");
    // A person's value first, then a secret whose value cannot be placed
    // in the decoded text: the layer becomes one opaque token, which a
    // contact category must not stand for.
    std::fs::write(
        dir.join("fixture.jsonl"),
        "{\"time\":\"2026-11-25T10:01:00Z\",\"service\":\"auth\",\"level\":\"info\",\
         \"text\":\"order 1042 ?operatorName=Ivan&password=ab%E2%80%8Bcd&mode=read\"}\n",
    )
    .unwrap();
    let (line, page) = messages(&dir);
    assert!(!page.contains("<person:"), "{page}");
    assert!(!page.contains("Ivan") && !page.contains("abcd"), "{page}");
    let (epoch, token) = (epoch(&line), token(&page, "opaque"));
    let args = reveal_args(&dir, &token, &epoch, &[]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = urd_env(&dir, &args, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stderr(&out),
        format!("error: {token} is a credential (opaque); add --credential to reveal it\n")
    );
}

#[test]
fn a_credential_needs_the_flag_and_asks_its_own_question() {
    let dir = config("reveal-secret");
    let (line, page) = messages(&dir);
    let (epoch, token) = (epoch(&line), token(&page, "secret"));
    // Refused before the terminal is asked anything.
    let args = reveal_args(&dir, &token, &epoch, &[]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = urd_env(&dir, &args, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stderr(&out),
        format!("error: {token} is a credential (secret); add --credential to reveal it\n")
    );

    let stdout_file = dir.join("stdout.txt");
    let args = reveal_args(&dir, &token, &epoch, &["--credential"]);
    let mut session = at_terminal(&dir, &args, &stdout_file);
    session
        .exp_string(
            "this token is a credential (secret); its value will be shown in this terminal. reveal? [y/N] ",
        )
        .unwrap();
    session.send_line("y").unwrap();
    let shown = session.exp_eof().unwrap();
    assert!(shown.contains(&format!("{token} = {SECRET}")), "{shown}");
    assert_eq!(std::fs::read_to_string(&stdout_file).unwrap(), "");
}

#[cfg(unix)]
#[test]
fn a_hidden_quoted_value_is_a_credential_revealed_with_the_flag() {
    let dir = config("reveal-quoted");
    std::fs::write(
        dir.join("fixture.jsonl"),
        "{\"time\":\"2026-11-25T10:01:00Z\",\"service\":\"shop\",\"level\":\"info\",\
         \"text\":\"order 1042 note=\\\"Ivan Petrov\\\"\"}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("profiles/orders.toml"),
        "description = \"an order by number\"\nkey = '^[0-9]+$'\nexample = \"1042\"\n\
         search = [{ contains = \"{key}\" }]\nquoted_values = \"hidden\"\n",
    )
    .unwrap();
    let (line, page) = messages(&dir);
    assert!(!page.contains("Ivan"), "{page}");
    let (epoch, token) = (epoch(&line), token(&page, "opaque"));
    let args = reveal_args(&dir, &token, &epoch, &[]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = urd_env(&dir, &args, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stderr(&out),
        format!("error: {token} is a credential (opaque); add --credential to reveal it\n")
    );

    let stdout_file = dir.join("stdout.txt");
    let args = reveal_args(&dir, &token, &epoch, &["--credential"]);
    let mut session = at_terminal(&dir, &args, &stdout_file);
    session
        .exp_string(
            "this token is a credential (opaque); its value will be shown in this terminal. reveal? [y/N] ",
        )
        .unwrap();
    session.send_line("y").unwrap();
    let shown = session.exp_eof().unwrap();
    assert!(shown.contains(&format!("{token} = Ivan Petrov")), "{shown}");
    assert_eq!(std::fs::read_to_string(&stdout_file).unwrap(), "");
}

#[cfg(unix)]
#[test]
fn a_window_older_than_the_retention_is_named_before_the_question() {
    let dir = config("reveal-retention");
    let source = dir.join("sources/app.toml");
    let mut toml = std::fs::read_to_string(&source).unwrap();
    toml.push_str("retention = \"1d\"\n");
    std::fs::write(&source, toml).unwrap();
    let (line, page) = messages(&dir);
    let args = reveal_args(&dir, &token(&page, "email"), &epoch(&line), &[]);
    let mut session = at_terminal(&dir, &args, &dir.join("stdout.txt"));
    let before = session.exp_string("? [y/N] ").unwrap();
    assert!(
        before.contains(
            "warning: the window starts before the retention of source app (1d); the messages behind the token may be gone"
        ),
        "{before}"
    );
    session.send_line("y").unwrap();
    assert!(session.exp_eof().unwrap().contains(EMAIL));
}

#[test]
fn another_token_scheme_is_refused_by_both_versions() {
    let dir = config("reveal-scheme");
    let args = reveal_args(
        &dir,
        "<email:0123456789ab>",
        "0123456789abcdef",
        &["--tokens", "1"],
    );
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = urd_env(&dir, &args, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stderr(&out),
        "error: the token is of token scheme 1; this urd makes scheme 2 and cannot reveal it\n"
    );
}

#[cfg(unix)]
#[test]
fn a_master_open_to_others_marks_the_epoch_not_revealable() {
    use std::os::unix::fs::PermissionsExt;

    let dir = config("reveal-mark");
    messages(&dir);
    let master = dir.join("secret/master");
    std::fs::set_permissions(&master, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut args = vec!["--config-dir", dir.to_str().unwrap(), "messages"];
    args.extend(request());
    let out = urd_env(&dir, &args, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let line = text(&out.stdout).lines().next().unwrap().to_string();
    assert!(
        line.ends_with(" (not revealable: master file open to others) | tokens 2"),
        "{line}"
    );
    assert!(
        text(&out.stderr).starts_with(&format!(
            "warning: tokens of this run cannot be revealed: {} is open to others than its owner",
            master.display()
        )),
        "{}",
        text(&out.stderr)
    );
}

/// Without a controlling terminal nothing is asked or shown. `setsid` cuts
/// the terminal off; macOS has no such tool, so this runs on Linux (CI).
#[test]
fn without_a_terminal_nothing_is_revealed() {
    use std::process::{Command, Stdio};

    if !cfg!(target_os = "linux") {
        eprintln!("skipped: needs setsid, which this system lacks");
        return;
    }
    let dir = config("reveal-pipe");
    let (line, page) = messages(&dir);
    let out = Command::new("setsid")
        .arg("--wait")
        .arg(env!("CARGO_BIN_EXE_urd"))
        .args(reveal_args(
            &dir,
            &token(&page, "email"),
            &epoch(&line),
            &[],
        ))
        .env("HOME", &dir)
        .env("XDG_CONFIG_HOME", &dir)
        .env("XDG_STATE_HOME", state_home(&dir))
        .env(KEY_STORE.0, KEY_STORE.1)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stderr(&out),
        "error: urd reveal shows values only at a terminal; run it in one\n"
    );
    assert!(out.stdout.is_empty());
}
