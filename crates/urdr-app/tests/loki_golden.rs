//! The store profile over Loki against its golden over the file source
//! (docs/e2e.md): the same fixture, pushed to Loki under a label of this
//! run and moved to now, must give the same timeline page, times aside.
//! Runs with the engines (deploy/engines/README.md), as the preset tests do.

use std::path::Path;

use jiff::{SignedDuration, Timestamp};
use urdr_app::TimelineRequest;
use urdr_app::golden;
use urdr_config::catalog::Catalog;

fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

/// Times and dates replaced by marks: the page compared without them.
fn without_times(page: &str) -> String {
    let mut out = String::with_capacity(page.len());
    let bytes = page.as_bytes();
    let mut i = 0;
    let digits = |from: usize, n: usize| {
        bytes.len() >= from + n && bytes[from..from + n].iter().all(u8::is_ascii_digit)
    };
    while i < bytes.len() {
        // 2026-11-25
        if digits(i, 4)
            && bytes.get(i + 4) == Some(&b'-')
            && digits(i + 5, 2)
            && bytes.get(i + 7) == Some(&b'-')
            && digits(i + 8, 2)
        {
            out.push_str("<date>");
            i += 10;
            continue;
        }
        // 10:03:58 and 10:03:58.080
        if digits(i, 2)
            && bytes.get(i + 2) == Some(&b':')
            && digits(i + 3, 2)
            && bytes.get(i + 5) == Some(&b':')
            && digits(i + 6, 2)
        {
            out.push_str("<time>");
            i += 8;
            if bytes.get(i) == Some(&b'.') && digits(i + 1, 3) {
                i += 4;
            }
            continue;
        }
        let c = page[i..].chars().next().unwrap();
        out.push(c);
        i += c.len_utf8();
    }
    out
}

#[test]
fn times_are_marked_and_the_rest_is_kept() {
    assert_eq!(
        without_times("2026-11-25 10:00:00..10:07:11 UTC, +80 ms, r1 10:03:58.080 x"),
        "<date> <time>..<time> UTC, +80 ms, r1 <time> x"
    );
}

/// The timeline page of the store profile over `sources`, a source named
/// `fixture` holding `lines`, with the golden's master and epoch.
fn page(runtime: &tokio::runtime::Runtime, sources: &str, lines: &[urdr_seed::Line]) -> String {
    let profile = std::fs::read_to_string(root().join("profiles/store/profile.toml")).unwrap();
    let catalog =
        Catalog::with_presets("", sources, &[("store", &profile)], &urdr_app::presets()).unwrap();
    let app = golden::app(catalog).unwrap();
    let first = lines.iter().map(|l| l.time).min().unwrap();
    let last = lines.iter().map(|l| l.time).max().unwrap();
    let to = last + SignedDuration::from_secs(1);
    let request = TimelineRequest {
        profile: "store",
        key: "1042",
        source: "fixture",
        from: Some(first),
        to: Some(to),
        now: to,
        filter: None,
    };
    // Loki may answer before the push is searchable: a few tries.
    let mut page = String::new();
    for _ in 0..20 {
        page = runtime
            .block_on(app.timeline(&request))
            .unwrap()
            .to_string();
        if !page.contains("| 0 messages") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    page
}

fn expected() -> String {
    std::fs::read_to_string(root().join("profiles/store/expected.txt")).unwrap()
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// The fixture moved to now, read from a file: what the Loki run compares,
/// with the engine taken away. Moving must change times and nothing else.
#[test]
fn the_store_profile_moved_to_now_matches_its_golden() {
    let fixture = std::fs::read_to_string(root().join("profiles/store/fixture.jsonl")).unwrap();
    let lines = urdr_seed::shifted(
        &urdr_seed::read_jsonl(&fixture).unwrap(),
        Timestamp::now() - SignedDuration::from_secs(60),
    );
    let dir = root()
        .join("target/urdr-app-loki-golden")
        .join(std::process::id().to_string());
    std::fs::create_dir_all(&dir).unwrap();
    let moved = dir.join("fixture.jsonl");
    let text: String = lines
        .iter()
        .map(|l| {
            format!(
                "{}\n",
                serde_json::json!({ "time": l.time.to_string(), "service": l.service, "level": l.level, "text": l.text })
            )
        })
        .collect();
    std::fs::write(&moved, text).unwrap();
    let sources = format!(
        "[source.fixture]\ntype = \"file\"\npath = '{}'\nformat = \"jsonl\"\n",
        moved.display()
    );
    let page = page(&runtime(), &sources, &lines);
    assert_ne!(
        page.trim_end(),
        expected().trim_end(),
        "the times did not move"
    );
    assert_eq!(
        without_times(page.trim_end()),
        without_times(expected().trim_end())
    );
}

#[test]
#[ignore = "needs the engines: deploy/engines/README.md"]
fn the_store_profile_over_loki_matches_its_file_golden() {
    let url = std::env::var("URDR_ENGINE_LOKI_URL")
        .ok()
        .filter(|u| !u.is_empty())
        .expect(
            "URDR_ENGINE_LOKI_URL is not set; start the engines as deploy/engines/README.md says",
        );
    let dir = root().join("profiles/store");
    let fixture = std::fs::read_to_string(dir.join("fixture.jsonl")).unwrap();
    let now = Timestamp::now();
    let lines = urdr_seed::shifted(
        &urdr_seed::read_jsonl(&fixture).unwrap(),
        now - SignedDuration::from_secs(60),
    );
    let run = format!("{:x}", now.as_nanosecond());
    let runtime = runtime();
    runtime
        .block_on(urdr_seed::loki_push(
            &urdr_seed::client(),
            &url,
            &[("job", "urdr-golden"), ("urdr_seed", &run)],
            &lines,
        ))
        .unwrap();

    // The source has the golden's name, so the header names it alike.
    let sources = format!(
        "[source.fixture]\npreset = \"loki\"\nurl = \"{url}\"\ntransport = \"private-network\"\n\
         selector = '{{job=\"urdr-golden\", urdr_seed=\"{run}\"}}'\n"
    );
    let page = page(&runtime, &sources, &lines);
    let expected = expected();
    let (page, sanitized) = without_sanitized(page.trim_end());
    let (expected, golden) = without_sanitized(expected.trim_end());
    assert_eq!(without_times(&page), without_times(&expected));

    // The stream labels arrive as fields and are hidden: the two this test
    // pushes, on every message, and whatever Loki adds. A count that is not
    // a multiple of the messages means some message kept a label.
    let golden = golden.strip_prefix("sanitized: ").unwrap();
    let hidden = sanitized
        .strip_prefix("sanitized: hidden ")
        .and_then(|rest| rest.strip_suffix(&format!(", {golden}")))
        .and_then(|n| n.split(' ').next()?.parse::<usize>().ok())
        .unwrap_or_else(|| panic!("{sanitized}"));
    let messages = MESSAGES;
    assert_eq!(hidden % messages, 0, "{sanitized}");
    assert!(hidden >= messages * SEED_LABELS, "{sanitized}");
}

/// Messages of the store golden, and labels each line gets from the push.
const MESSAGES: usize = 19;
const SEED_LABELS: usize = 2;

/// The page without its `sanitized:` line, and that line.
fn without_sanitized(page: &str) -> (String, String) {
    let mut rest = String::new();
    let mut line = String::new();
    for l in page.lines() {
        if l.starts_with("sanitized: ") {
            line = l.to_string();
        } else {
            rest.push_str(l);
            rest.push('\n');
        }
    }
    (rest, line)
}
