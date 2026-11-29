use crate::source::{Source, SourceError, sources_with_presets};

use super::*;

const PRESET: &str = r#"
type = "http"
url = "{param.base}"
query = "lucene"
max_window = "7d"
map = ".hits[]"

[parameters]
base = { required = true, help = "the backend's base URL" }
index = { default = "logs" }
selector = { default = '{app=~".+"}' }

[request]
path = "/{param.index}/search"
params = { q = "{param.selector} {query}", sort = "time" }
"#;

fn presets() -> Presets {
    Presets::new(&[("backend", PRESET)]).unwrap()
}

fn load(source: &str) -> Result<crate::http::HttpSource, Vec<String>> {
    let text = format!("[source.logs]\npreset = \"backend\"\n{source}");
    match sources_with_presets(&text, &presets()) {
        Ok(mut sources) => match sources.remove("logs") {
            Some(Source::Http(http)) => Ok(*http),
            _ => panic!("an http source"),
        },
        Err(SourceError::Invalid(problems)) => Err(problems),
        Err(e) => Err(vec![e.to_string()]),
    }
}

#[test]
fn parameters_fill_the_preset_and_the_source_wins() {
    let http = load("base = \"https://logs.example\"\nmax_window = \"1d\"\n").unwrap();
    assert_eq!(http.url, "https://logs.example");
    assert_eq!(http.request.path, "/logs/search");
    // In a template the value's braces are doubled, so it stays text.
    assert_eq!(http.request.params["q"], "{{app=~\".+\"}} {query}");
    assert_eq!(http.max_window.unwrap().0.as_secs(), 86_400);
}

#[test]
fn tables_merge_by_key() {
    let http = load(
        "base = \"https://logs.example\"\nindex = \"audit\"\n[source.logs.request]\nparams = { sort = \"time desc\" }\n",
    )
    .unwrap();
    assert_eq!(http.request.path, "/audit/search");
    assert_eq!(http.request.params["sort"], "time desc");
    assert_eq!(http.request.params["q"], "{{app=~\".+\"}} {query}");
}

#[test]
fn a_missing_parameter_is_named_with_its_help() {
    assert_eq!(
        load("").unwrap_err(),
        ["source logs: preset backend needs parameter 'base' (the backend's base URL)"]
    );
    assert_eq!(
        load("base = 1\n").unwrap_err(),
        ["source logs: parameter 'base' must be a string"]
    );
}

#[test]
fn unknown_presets_and_parameters_are_refused() {
    let text = "[source.logs]\npreset = \"other\"\n";
    let Err(SourceError::Invalid(problems)) = sources_with_presets(text, &presets()) else {
        panic!("refused");
    };
    assert_eq!(
        problems,
        ["source logs: unknown preset 'other'; presets: backend"]
    );
    let typo = load("base = \"https://logs.example\"\nindx = \"audit\"\n").unwrap_err();
    assert!(typo[0].contains("unknown field `indx`"), "{typo:?}");
    let broken =
        Presets::new(&[("backend", &PRESET.replace("{param.index}", "{param.idx}"))]).unwrap();
    let text = "[source.logs]\npreset = \"backend\"\nbase = \"https://logs.example\"\n";
    let Err(SourceError::Invalid(problems)) = sources_with_presets(text, &broken) else {
        panic!("refused");
    };
    assert_eq!(
        problems,
        ["source logs: preset backend declares no parameter for {param.idx}"]
    );
}

#[test]
fn a_source_without_a_preset_is_read_as_written() {
    let text = "[source.logs]\ntype = \"file\"\npath = \"a.jsonl\"\nformat = \"jsonl\"\n";
    let sources = sources_with_presets(text, &presets()).unwrap();
    assert!(matches!(sources["logs"], Source::File(_)));
}
