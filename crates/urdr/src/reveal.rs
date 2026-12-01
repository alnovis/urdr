//! `urd reveal` (obfuscation.md, "Revealing"): the messages of an output
//! fetched again with the master and the epoch of that output, and the
//! value whose token matches shown at the controlling terminal. Never on
//! stdout: a redirect or an agent's captured output gets nothing.

use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use jiff::Timestamp;
use urdr_app::audit::Field;
use urdr_app::{App, TOKEN_SCHEME, parse_time};
use urdr_config::catalog::Catalog;
use urdr_config::config::Class;

use super::{
    RevealArgs, audit, catalog, command_line_key, config_dir, note_master_file, open_on, runtime,
    store,
};

pub fn reveal(dir: Option<&Path>, args: &RevealArgs) -> ExitCode {
    match run(dir, args, None) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Refusal::Text(text)) => {
            eprintln!("error: {text}");
            ExitCode::FAILURE
        }
        Err(Refusal::Code(code)) => code,
    }
}

/// `reveal` from an interactive session, which knows the request and, for
/// a sensitive key, its token: the key typed again must give that token, or
/// the fetch would be another key's. The error text, empty when it was
/// already printed.
pub fn in_session(
    dir: Option<&Path>,
    args: &RevealArgs,
    key_token: Option<&str>,
) -> Result<(), String> {
    run(dir, args, key_token).map_err(|refusal| match refusal {
        Refusal::Text(text) => text,
        Refusal::Code(_) => String::new(),
    })
}

enum Refusal {
    Text(String),
    /// Already printed.
    Code(ExitCode),
}

impl From<String> for Refusal {
    fn from(text: String) -> Self {
        Refusal::Text(text)
    }
}

impl From<ExitCode> for Refusal {
    fn from(code: ExitCode) -> Self {
        Refusal::Code(code)
    }
}

fn run(dir: Option<&Path>, args: &RevealArgs, key_token: Option<&str>) -> Result<(), Refusal> {
    let token = args.token.as_str();
    let category = category(token)
        .ok_or_else(|| format!("{token} is not a token: <category:hex> with 12 or 16 digits"))?;
    let epoch = epoch(&args.epoch)
        .ok_or_else(|| "the epoch is 16 hex digits, as the header shows it".to_string())?;
    if let Some(version) = args.tokens
        && version != TOKEN_SCHEME
    {
        return Err(format!(
            "the token is of token scheme {version}; this urd makes scheme {TOKEN_SCHEME} and cannot reveal it"
        )
        .into());
    }
    let (Some(from), Some(to)) = (&args.request.from, &args.request.to) else {
        return Err("urd reveal needs --from and --to of the output that showed the token; copy them from its rerun line".to_string().into());
    };
    let from = parse_time("from", from).map_err(|e| e.text().to_string())?;
    let to = parse_time("to", to).map_err(|e| e.text().to_string())?;

    let dir = config_dir(dir)?;
    let catalog = catalog(&dir)?;
    // Every reveal from here on goes to the audit log, never its value.
    let audit = audit(&dir, &catalog, "cli");
    let known = |name: &str, found: bool| if found { name } else { "unknown" }.to_string();
    let mut fields = vec![
        ("token", Field::text(token)),
        ("epoch", Field::text(args.epoch.as_str())),
        (
            "profile",
            Field::long(known(
                &args.request.profile,
                catalog.profiles.contains_key(args.request.profile.as_str()),
            )),
        ),
        (
            "source",
            Field::long(known(
                &args.request.source,
                catalog.sources.contains_key(args.request.source.as_str()),
            )),
        ),
        ("from", Field::text(from.to_string())),
        ("to", Field::text(to.to_string())),
        ("credential", Field::flag(args.credential)),
    ];
    let result = reveal_with(&dir, catalog, args, category, epoch, from, key_token);
    match &result {
        Ok(values) => {
            fields.push(("outcome", Field::text("revealed")));
            fields.push(("values", Field::number(*values)));
        }
        Err(Refusal::Text(text)) if text == DECLINED => {
            fields.push(("outcome", Field::text("declined")));
        }
        Err(Refusal::Text(text)) => {
            fields.push(("outcome", Field::text("refused")));
            fields.push(("refused", Field::long(text.as_str())));
        }
        Err(Refusal::Code(_)) => fields.push(("outcome", Field::text("refused"))),
    }
    audit.record("reveal", fields);
    result.map(|_| ())
}

const DECLINED: &str = "nothing revealed";

/// The reveal itself, after the config is loaded: the number of values
/// shown.
fn reveal_with(
    dir: &Path,
    catalog: Catalog,
    args: &RevealArgs,
    category: &str,
    epoch: [u8; 8],
    from: Timestamp,
    key_token: Option<&str>,
) -> Result<usize, Refusal> {
    let token = args.token.as_str();
    let credential = match catalog.config.class_of(category) {
        Some(Class::Contact) => false,
        Some(Class::Credential) => true,
        None => return Err(format!("no category {category} in this config").into()),
    };
    if credential && !args.credential {
        return Err(
            format!("{token} is a credential ({category}); add --credential to reveal it").into(),
        );
    }
    let mut tty = Tty::open()
        .ok_or_else(|| "urd reveal shows values only at a terminal; run it in one".to_string())?;

    let secrets = store::secrets();
    let master = match secrets.master_place(dir).map_err(|e| e.text())? {
        None => {
            return Err(
                "there is no master secret yet, so no token was made with it"
                    .to_string()
                    .into(),
            );
        }
        Some(_) => {
            let (master, place) = secrets.master(dir).map_err(|e| e.text())?;
            note_master_file(dir, place);
            master
        }
    };
    let mut app = App::for_reveal(catalog, &master, epoch, token)?.with_secrets(Arc::new(secrets));

    if let Some(warning) = app.before_retention(&args.request.source, from, Timestamp::now()) {
        tty.say(&format!("warning: {warning}"));
    }
    let question = if credential {
        format!(
            "this token is a credential ({category}); its value will be shown in this terminal. reveal? [y/N] "
        )
    } else {
        format!("reveal {token} of epoch {}? [y/N] ", args.epoch)
    };
    if !tty.ask(&question) {
        return Err(DECLINED.to_string().into());
    }
    let key = command_line_key(&app, &args.request).map_err(|e| e.text().to_string())?;
    if let Some(expected) = key_token
        && !same_token(&key, expected)
    {
        return Err("the key you typed is not the key of this timeline"
            .to_string()
            .into());
    }
    open_on(&runtime(), &mut app, &args.request, &key).map_err(|e| e.text().to_string())?;
    let values = app.revealed();
    match values.as_slice() {
        [] => Err(format!(
            "no value in these messages gives {token} in epoch {}; check the epoch, the window and the key",
            args.epoch
        )
        .into()),
        [value] => {
            tty.say(&format!("{token} = {value}"));
            Ok(1)
        }
        several => {
            tty.say(&format!(
                "{token} is given by {} values (their tokens share the first digits):",
                several.len()
            ));
            for value in several {
                tty.say(&format!("  {value}"));
            }
            Ok(several.len())
        }
    }
}

/// Whether two tokens are one: the same category, and the digits of one
/// start the other, since a session prints some tokens with sixteen digits.
fn same_token(a: &str, b: &str) -> bool {
    fn split(t: &str) -> Option<(&str, &str)> {
        t.strip_prefix('<')?.strip_suffix('>')?.split_once(':')
    }
    match (split(a), split(b)) {
        (Some((ca, ha)), Some((cb, hb))) => ca == cb && (ha.starts_with(hb) || hb.starts_with(ha)),
        _ => false,
    }
}

/// The category of `<category:hex>`, when the text has that form.
fn category(token: &str) -> Option<&str> {
    let (category, hex) = token
        .strip_prefix('<')?
        .strip_suffix('>')?
        .split_once(':')?;
    let hex_ok = matches!(hex.len(), 12 | 16)
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (hex_ok && !category.is_empty()).then_some(category)
}

fn epoch(text: &str) -> Option<[u8; 8]> {
    if text.len() != 16 {
        return None;
    }
    let mut out = [0u8; 8];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// The controlling terminal, read and written directly.
struct Tty {
    file: File,
}

impl Tty {
    #[cfg(unix)]
    fn open() -> Option<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .ok()?;
        Some(Self { file })
    }

    /// No controlling terminal to write to apart from the console yet.
    #[cfg(not(unix))]
    fn open() -> Option<Self> {
        None
    }

    fn say(&mut self, line: &str) {
        let _ = writeln!(self.file, "{line}");
    }

    fn ask(&mut self, question: &str) -> bool {
        let _ = write!(self.file, "{question}");
        let _ = self.file.flush();
        let mut answer = String::new();
        if BufReader::new(&self.file).read_line(&mut answer).is_err() {
            return false;
        }
        matches!(answer.trim(), "y" | "Y" | "yes")
    }
}
