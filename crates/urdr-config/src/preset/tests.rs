use crate::source::{Origin, Origins, Source, SourceError, sources_with_presets};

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

/// A preset of the config directory over `backend`.
const TEAM: &str = r#"
preset = "backend"
max_messages = 5000
filter = { field = "env", equals = "qa" }

[parameters]
index = { default = "team" }
"#;

fn with_team(team: &str) -> Result<Presets, Vec<String>> {
    presets().with_user(&[("team", team)])
}

/// Source `logs` of `text` over the presets with `team`, with its origins.
fn load_team(source: &str) -> Result<(crate::http::HttpSource, Origins), Vec<String>> {
    let text = format!("[source.logs]\npreset = \"team\"\n{source}");
    match crate::source::sources_with_origins(&text, &with_team(TEAM).unwrap()) {
        Ok(mut sources) => match sources.remove("logs") {
            Some((Source::Http(http), origins)) => Ok((*http, origins)),
            _ => panic!("an http source"),
        },
        Err(SourceError::Invalid(problems)) => Err(problems),
        Err(e) => Err(vec![e.to_string()]),
    }
}

#[test]
fn a_user_preset_sits_between_its_base_and_the_source() {
    let base = "base = \"https://logs.example\"\n";
    let (http, origins) = load_team(base).unwrap();
    // The user's default of a parameter of the base, filled in once.
    assert_eq!(http.request.path, "/team/search");
    assert_eq!(http.max_messages, 5000);
    assert_eq!(origins.preset.as_deref(), Some("team"));
    assert_eq!(origins.base.as_deref(), Some("backend"));
    assert_eq!(origins.of(&["map"]), Origin::Preset("backend".into()));
    assert_eq!(origins.of(&["max_messages"]), Origin::Preset("team".into()));
    assert_eq!(origins.of(&["url"]), Origin::Preset("backend".into()));
    let parameters = origins.parameters();
    assert!(parameters.contains(&("index".into(), Origin::Preset("team".into()))));
    assert!(parameters.contains(&("selector".into(), Origin::Preset("backend".into()))));
    assert!(parameters.contains(&("base".into(), Origin::Source(None))));
    // The source sets the parameter and a field anew.
    let (http, origins) =
        load_team(&format!("{base}index = \"audit\"\nmax_messages = 10\n")).unwrap();
    assert_eq!(http.request.path, "/audit/search");
    assert_eq!(http.max_messages, 10);
    assert!(
        origins
            .parameters()
            .contains(&("index".into(), Origin::Source(None)))
    );
    assert_eq!(origins.of(&["max_messages"]), Origin::Source(None));
}

#[test]
fn a_new_help_alone_leaves_the_default_with_the_base() {
    let presets = with_team(
        "preset = \"backend\"\n[parameters]\nselector = { help = \"the team's selector\" }\n",
    )
    .unwrap();
    let text = "[source.logs]\npreset = \"team\"\nbase = \"https://logs.example\"\n";
    let mut found = crate::source::sources_with_origins(text, &presets).unwrap();
    let (_, origins) = found.remove("logs").unwrap();
    assert!(
        origins
            .parameters()
            .contains(&("selector".into(), Origin::Preset("backend".into())))
    );
}

#[test]
fn user_presets_are_checked_at_load() {
    let problems = |team: &str| with_team(team).unwrap_err();
    assert_eq!(
        presets().with_user(&[("backend", TEAM)]).unwrap_err(),
        ["presets/backend.toml: 'backend' is a built-in preset; rename it"]
    );
    assert_eq!(
        problems("preset = \"team\"\n")[0],
        "presets/team.toml: preset 'team' is not built in; a preset can build on a built-in one only: backend"
    );
    assert_eq!(
        problems("preset = \"backend\"\nindex = \"x\"\n"),
        [
            "presets/team.toml: 'index' is a parameter of its base; give it a default in [parameters]"
        ]
    );
    assert_eq!(
        problems("[parameters]\nindex = { dflt = \"x\" }\n"),
        ["presets/team.toml: parameter 'index': unknown key 'dflt' (default, help, required)"]
    );
}

#[test]
fn a_filter_needs_lucene_and_the_query_after_the_merge() {
    let base = "base = \"https://logs.example\"\n";
    assert!(load_team(base).is_ok());
    // The filter comes from the preset, the language from the source.
    assert_eq!(
        load_team(&format!("{base}query = \"logql\"\n")).unwrap_err(),
        ["source logs: filter needs query = \"lucene\" and {query} in the request"]
    );
    assert_eq!(
        load_team(&format!(
            "{base}[source.logs.request]\nparams = {{ q = \"{{key}}\" }}\n"
        ))
        .unwrap_err(),
        ["source logs: filter needs query = \"lucene\" and {query} in the request"]
    );
    let bad = load_team(&format!(
        "{base}filter = {{ field = \"env OR x\", equals = \"qa\" }}\n"
    ))
    .unwrap_err();
    assert!(
        bad[0].starts_with("source logs: filter: field 'env OR x' must be"),
        "{bad:?}"
    );
}

#[test]
fn a_source_without_a_preset_is_read_as_written() {
    let text = "[source.logs]\ntype = \"file\"\npath = \"a.jsonl\"\nformat = \"jsonl\"\n";
    let sources = sources_with_presets(text, &presets()).unwrap();
    assert!(matches!(sources["logs"], Source::File(_)));
}
