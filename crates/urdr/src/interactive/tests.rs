use std::io::{BufRead, Cursor, Read};
use std::path::{Path, PathBuf};

use urdr_config::catalog::Catalog;

use super::*;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A copy of the store fixture as source `app`, in a directory of this test.
fn app(name: &str) -> (App, PathBuf) {
    let dir = root()
        .join("target/urd-session-test")
        .join(format!("{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let fixture = dir.join("fixture.jsonl");
    std::fs::copy(root().join("profiles/store/fixture.jsonl"), &fixture).unwrap();
    let sources = format!(
        "[source.app]\ntype = \"file\"\npath = \"{}\"\nformat = \"jsonl\"\n",
        fixture.display()
    );
    let store = std::fs::read_to_string(root().join("profiles/store/profile.toml")).unwrap();
    let catalog = Catalog::from_texts("", &sources, &[("store", &store)]).unwrap();
    (App::for_process(catalog, Ok([7; 32])).unwrap(), fixture)
}

fn request() -> RequestArgs {
    RequestArgs {
        profile: "store".into(),
        key: Some("1042".into()),
        source: "app".into(),
        from: Some("2026-11-25T10:00:00Z".into()),
        to: Some("2026-11-25T10:30:00Z".into()),
        filter: None,
        expect_messages: None,
    }
}

/// Lines that remove `path` before the session reads the first of them:
/// whatever the session shows after that comes from memory.
struct RemovesFirst {
    path: PathBuf,
    lines: Cursor<Vec<u8>>,
}

impl Read for RemovesFirst {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.lines.read(buf)
    }
}

impl BufRead for RemovesFirst {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.path.exists() {
            std::fs::remove_file(&self.path)?;
        }
        self.lines.fill_buf()
    }

    fn consume(&mut self, amount: usize) {
        self.lines.consume(amount);
    }
}

fn trace_rows(page: &str) -> Vec<&str> {
    page.split_once("## Trace\n")
        .unwrap()
        .1
        .lines()
        .skip(1)
        .take_while(|l| l.starts_with('r'))
        .map(|l| l.split(' ').next().unwrap())
        .collect()
}

#[test]
fn a_session_answers_from_memory_and_ends_on_exit() {
    let (mut app, fixture) = app("memory");
    let lines = [
        "messages --row r2",
        "message m7",
        "timeline --offset 3",
        "",
        "bogus",
        "message 'm1",
        "timeline --from 2026-11-25T10:01:00Z",
        "exit",
        "messages",
    ];
    let input = RemovesFirst {
        path: fixture,
        lines: Cursor::new(format!("{}\n", lines.join("\n")).into_bytes()),
    };
    let mut output = Vec::new();
    run(&mut app, None, request(), 0, input, &mut output)
        .unwrap()
        .unwrap();
    let output = String::from_utf8(output).unwrap();
    let mut answers = output.split("urd> ");
    let first = answers.next().unwrap();
    assert!(
        first.contains("| 19 messages (fetch complete)\n"),
        "{first}"
    );
    let answers: Vec<&str> = answers.collect();
    // Every line up to exit got a prompt, and nothing after it ran.
    assert_eq!(answers.len(), 8, "{output}");
    assert!(answers[0].lines().any(|l| l.starts_with("m7 ")), "{output}");
    assert!(answers[1].starts_with("m7 2026-11-25"), "{output}");
    assert_eq!(trace_rows(answers[2]), ["r4", "r5", "r6"], "{output}");
    assert_eq!(answers[3], "", "{output}");
    assert!(
        answers[4].contains("unrecognized subcommand 'bogus'"),
        "{output}"
    );
    assert_eq!(answers[5], "error: missing closing quote\n", "{output}");
    // A new window is a new fetch: the source file is gone by now, so it
    // fails, and the session goes on.
    assert!(answers[6].starts_with("error: source app "), "{output}");
    assert_eq!(answers[7], "", "{output}");
}

#[test]
fn the_ways_on_of_a_page_become_commands_of_the_prompt() {
    let page = "Errors and warnings: errors 0, warnings 3, next: messages(h-1, level=warn)\n\
        trace: shown 40 of 90 rows, next: timeline(handle=h-1, offset=40)\n\
        follow: timeline(profile=payments, key=pay-71) for r1\n\
        follow: timeline(profile=customers, key=<phone:3fa91c0e7b2d>) for r2, r3\n\
        shown 50 of 120, next: messages(h-2, contains=\"paid, \\\"in\\\" full\", offset=50)\n\
        again: next: messages(h-1, level=warn)";
    assert_eq!(
        hints(page, "h-1"),
        [
            "messages --level warn",
            "timeline --offset 40",
            "timeline --profile payments --key pay-71",
            "timeline --profile customers --key '<phone:3fa91c0e7b2d>'",
            "messages --handle h-2 --contains 'paid, \"in\" full' --offset 50",
        ]
    );
    // Each one splits back into the words it was made of.
    assert_eq!(
        shell_words::split("messages --handle h-2 --contains 'paid, \"in\" full' --offset 50")
            .unwrap()[4],
        "paid, \"in\" full"
    );
    assert!(hints("no way on here, next: nothing", "h-1").is_empty());
}

#[test]
fn a_new_fetch_keeps_what_it_does_not_change() {
    let (mut app, _) = app("again");
    let input = Cursor::new(b"timeline --to 2026-11-25T10:05:00Z\n".to_vec());
    let mut output = Vec::new();
    run(&mut app, None, request(), 0, input, &mut output)
        .unwrap()
        .unwrap();
    let output = String::from_utf8(output).unwrap();
    let first = output.split("urd> ").next().unwrap();
    assert!(
        first.contains("\n\nsession: messages --level warn\n"),
        "{first}"
    );
    let again = output.split("urd> ").nth(1).unwrap();
    assert!(
        again.contains(
            "key 1042 | profile store | source app | 2026-11-25 10:00:00..10:05:00 UTC | "
        ),
        "{again}"
    );
}

#[test]
fn the_end_of_input_ends_the_session() {
    let (mut app, _) = app("end");
    let mut output = Vec::new();
    run(
        &mut app,
        None,
        request(),
        0,
        Cursor::new(Vec::new()),
        &mut output,
    )
    .unwrap()
    .unwrap();
    let output = String::from_utf8(output).unwrap();
    assert!(output.ends_with("\nurd> \n"), "{output}");
}

#[test]
fn a_failed_first_fetch_ends_the_session_with_its_error() {
    let (mut app, _) = app("first");
    let mut wrong = request();
    wrong.source = "nowhere".into();
    let mut output = Vec::new();
    let error = run(
        &mut app,
        None,
        wrong,
        0,
        Cursor::new(Vec::new()),
        &mut output,
    )
    .unwrap()
    .unwrap_err();
    assert!(
        error.text().as_str().starts_with("unknown source"),
        "{}",
        error.text()
    );
    assert!(output.is_empty());
}
