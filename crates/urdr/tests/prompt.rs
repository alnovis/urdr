//! A sensitive key at the command line (mcp.md, "CLI parity"): asked at the
//! controlling terminal with echo off, never taken from --key or stdin.

mod common;

use std::path::PathBuf;

use common::{KEY_STORE, root, scratch, state_home, text, urd_in};

/// What the user types; its digits must show nowhere.
const TYPED: &str = "+49 30 1234567";
const DIGITS: &str = "1234567";

/// customers keyed by phone and the store profile, over messages that
/// mention the number.
fn config(name: &str) -> PathBuf {
    let dir = scratch().join(name);
    std::fs::create_dir_all(dir.join("sources")).unwrap();
    std::fs::create_dir_all(dir.join("profiles")).unwrap();
    let fixture = dir.join("fixture.jsonl");
    std::fs::write(
        &fixture,
        "{\"time\":\"2026-11-25T10:01:00Z\",\"service\":\"crm\",\"level\":\"info\",\"text\":\"customer +49301234567 signed in\"}\n",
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
        dir.join("profiles/customers.toml"),
        "description = \"a customer by phone\"\nkey = '^\\+[0-9]{10,15}$'\nexample = \"+49301234567\"\n\
         key_category = \"phone\"\nsearch = [{ contains = \"{key}\" }]\n",
    )
    .unwrap();
    std::fs::copy(
        root().join("profiles/store/profile.toml"),
        dir.join("profiles/store.toml"),
    )
    .unwrap();
    dir
}

/// The refusal: the last line of stderr, after urdr's own warnings.
fn last_line(stderr: &[u8]) -> String {
    text(stderr).lines().last().unwrap_or_default().to_string()
}

/// `timeline` arguments for `profile` over the config `dir`.
fn timeline(dir: &std::path::Path, profile: &str) -> Vec<String> {
    [
        "--config-dir",
        dir.to_str().unwrap(),
        "timeline",
        "--profile",
        profile,
        "--source",
        "app",
        "--from",
        "2026-11-25T10:00:00Z",
        "--to",
        "2026-11-25T10:30:00Z",
    ]
    .map(str::to_string)
    .to_vec()
}

#[cfg(unix)]
#[test]
fn a_sensitive_key_is_read_at_the_terminal_without_echo() {
    let dir = config("prompt-tty");
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_urd"));
    command
        .args(timeline(&dir, "customers"))
        .env("HOME", &dir)
        .env("XDG_CONFIG_HOME", &dir)
        .env("XDG_STATE_HOME", state_home(&dir))
        .env(KEY_STORE.0, KEY_STORE.1);
    let mut session = rexpect::session::spawn_command(command, Some(10_000)).unwrap();
    session.exp_string("phone for profile customers: ").unwrap();
    session.send_line(TYPED).unwrap();
    let after = session.exp_eof().unwrap();
    assert!(!after.contains(DIGITS), "echoed or printed: {after}");
    assert!(after.contains("key <phone:"), "{after}");
    assert!(
        after.contains("rerun: urd messages --profile customers --source app --from"),
        "{after}"
    );
}

#[cfg(unix)]
#[test]
fn a_session_at_the_terminal_takes_commands_until_exit() {
    let dir = config("prompt-session");
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_urd"));
    command
        .args(timeline(&dir, "customers"))
        .arg("--interactive")
        .env("HOME", &dir)
        .env("XDG_CONFIG_HOME", &dir)
        .env("XDG_STATE_HOME", state_home(&dir))
        .env(KEY_STORE.0, KEY_STORE.1);
    let mut session = rexpect::session::spawn_command(command, Some(10_000)).unwrap();
    session.exp_string("phone for profile customers: ").unwrap();
    session.send_line(TYPED).unwrap();
    let page = session.exp_string("urd> ").unwrap();
    assert!(page.contains("key <phone:"), "{page}");
    session.send_line("message m1").unwrap();
    let card = session.exp_string("urd> ").unwrap();
    assert!(card.contains("customer <key> signed in"), "{card}");
    // Ctrl-C at the prompt ends nothing.
    session.send_control('c').unwrap();
    session
        .exp_string("to end the session: exit or Ctrl-D")
        .unwrap();
    session.exp_string("urd> ").unwrap();
    // A new window keeps the key: the person typed it once.
    session
        .send_line("timeline --to 2026-11-25T10:20:00Z")
        .unwrap();
    let again = session.exp_string("urd> ").unwrap();
    assert!(!again.contains("phone for profile"), "{again}");
    assert!(
        again.contains("10:00:00..10:20:00 UTC | 1 messages"),
        "{again}"
    );
    // A token of this session passes as the key, as a follow hint gives it.
    let token = page
        .split_once("key ")
        .and_then(|(_, rest)| rest.split_once(' '))
        .unwrap()
        .0;
    session
        .send_line(&format!("timeline --profile customers --key '{token}'"))
        .unwrap();
    let followed = session.exp_string("urd> ").unwrap();
    assert!(followed.contains(&format!("key {token} | ")), "{followed}");
    session.send_line("exit").unwrap();
    let after = session.exp_eof().unwrap();
    for shown in [page, card, again, after] {
        assert!(!shown.contains(DIGITS), "echoed or printed: {shown}");
    }
}

#[cfg(unix)]
#[test]
fn a_reveal_in_a_session_asks_the_key_again_and_checks_it() {
    let dir = config("prompt-session-reveal");
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_urd"));
    command
        .args(timeline(&dir, "customers"))
        .arg("--interactive")
        .env("HOME", &dir)
        .env("XDG_CONFIG_HOME", &dir)
        .env("XDG_STATE_HOME", state_home(&dir))
        .env(KEY_STORE.0, KEY_STORE.1);
    let mut session = rexpect::session::spawn_command(command, Some(10_000)).unwrap();
    session.exp_string("phone for profile customers: ").unwrap();
    session.send_line(TYPED).unwrap();
    let page = session.exp_string("urd> ").unwrap();
    let token = page
        .split_once("key ")
        .and_then(|(_, rest)| rest.split_once(' '))
        .unwrap()
        .0
        .to_string();

    // The epoch and the window are the session's; the key is typed again.
    session.send_line(&format!("reveal '{token}'")).unwrap();
    session
        .exp_string(&format!("reveal {token} of epoch "))
        .unwrap();
    session.exp_string("? [y/N] ").unwrap();
    session.send_line("y").unwrap();
    session.exp_string("phone for profile customers: ").unwrap();
    session.send_line(TYPED).unwrap();
    session
        .exp_string(&format!("{token} = +49301234567"))
        .unwrap();
    session.exp_string("urd> ").unwrap();

    // Another number is refused before any fetch.
    session.send_line(&format!("reveal '{token}'")).unwrap();
    session.exp_string("? [y/N] ").unwrap();
    session.send_line("y").unwrap();
    session.exp_string("phone for profile customers: ").unwrap();
    session.send_line("+49 30 7654321").unwrap();
    session
        .exp_string("error: the key you typed is not the key of this timeline")
        .unwrap();
    session.exp_string("urd> ").unwrap();
    session.send_line("exit").unwrap();
    session.exp_eof().unwrap();
}

#[test]
fn a_sensitive_key_on_the_command_line_is_refused() {
    let dir = config("prompt-flag");
    let mut args = timeline(&dir, "customers");
    args.extend(["--key".to_string(), "+49301234567".to_string()]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = urd_in(&dir, &args);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        last_line(&out.stderr),
        "error: profile customers takes its key at a prompt, never on the command line: a value there stays in the shell history and shows in ps"
    );
    assert!(out.stdout.is_empty());
}

#[test]
fn a_plain_profile_needs_its_key() {
    let dir = config("prompt-plain");
    let args = timeline(&dir, "store");
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = urd_in(&dir, &args);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(last_line(&out.stderr), "error: profile store needs --key");
}

/// Without a controlling terminal, a key piped to stdin is not taken.
/// `setsid` cuts the terminal off; macOS has no such tool, so the test runs
/// on Linux (CI) and says so elsewhere.
#[test]
fn without_a_terminal_a_piped_key_is_not_taken() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    if !cfg!(target_os = "linux") {
        eprintln!("skipped: needs setsid, which this system lacks");
        return;
    }
    let dir = config("prompt-pipe");
    let mut child = Command::new("setsid")
        .arg("--wait")
        .arg(env!("CARGO_BIN_EXE_urd"))
        .args(timeline(&dir, "customers"))
        .env("HOME", &dir)
        .env("XDG_CONFIG_HOME", &dir)
        .env("XDG_STATE_HOME", state_home(&dir))
        .env(KEY_STORE.0, KEY_STORE.1)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{TYPED}").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert_eq!(
        last_line(&out.stderr),
        "error: profile customers asks for its key at a terminal; run urd timeline in one"
    );
    assert!(out.stdout.is_empty());
}
