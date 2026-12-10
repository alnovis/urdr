# Architecture

How the design in the other documents turns into code: the decisions it
rests on, the two lanes every request goes through, the data model, the
crates and what each may not depend on, state, errors and testing. Details
of each part are in the documents it links.

## Decisions

| # | Decision | Detail |
|---|---|---|
| 1 | The server only prepares data; it never calls a model | The client decides when to call tools; which model runs, local ones included, is the client's business |
| 2 | Rust, MCP over stdio, plus a CLI for humans | `rmcp`; `reqwest`, `jaq`, `regex`, `toml`, `serde`. Streamable HTTP in v1.x for a team server; the core does not depend on the transport |
| 3 | Sources are declared in config, not compiled in | Built-in presets as data; new backend = new file. [sources.md](sources.md) |
| 4 | A backend query is only a coarse prefilter | Exact matching runs in the core, so one profile gives one result on any backend; `max_messages` per fetch, row filters pushed down |
| 5 | Profiles are pure config | No code escape hatch in v1. Proven on two domains (store receipts and the OpenTelemetry demo); the format is frozen since 0.4.0 and changes only by additions. [profiles.md](profiles.md) |
| 6 | Pseudonymization is mandatory and lives in the server | Keyed HMAC tokens, 48 bits, canonical values, per-process epochs; no value map stored. [obfuscation.md](obfuscation.md) |
| 7 | No raw search tool for the model | urdr never hands out raw data; that the model has no other path to the logs is the operator's job. [threat-model.md](threat-model.md) |
| 8 | `regex` crate only (linear time), no lookaround | Patterns run over untrusted log text; lookaround is replaced by a declarative `boundary`; input length and automaton size are capped |
| 9 | Two-stage MCP contract | `timeline` -> summary + `handle`; `messages` / `message` drill into the cache; tokens accepted as input; capped output, never silent truncation. [mcp.md](mcp.md) |
| 10 | Threat model separates boundary from friction | The only boundary against an agent with a shell is a team server; key store, TTY-only reveal and client deny rules are friction. [threat-model.md](threat-model.md) |

## Two lanes

Analysis needs the original values; output must never contain them. The
profile engine cannot work on sanitized text -- the entity pattern
`{key}_(?P<till>\d+)_(?P<seq>\d+)` breaks on `<key>`, a `payload` group must
see raw protobuf -- so every request runs on two lanes:

- **Analysis lane.** Raw, decoded messages go through the profile engine:
  rules, rows, binding, expansion, trace, checks. It produces a report whose
  strings are still raw. Nothing on this lane can produce output.
- **Output lane.** Everything that reaches a model or a terminal passes the
  sanitizer and becomes `SafeText`. Messages are sanitized before they are
  cached; the report is sanitized before it is rendered.

```mermaid
flowchart LR
  S[Source] --> P[Parse: Unicode, decode]
  P --> E[Engine]
  P --> SM[Sanitize messages]
  E -->|raw report| SR[Sanitize report]
  SM --> C[(Cache per session)]
  SR --> R[Render]
  C --> R
  R -->|SafeText| O[MCP / CLI]
```

The lanes meet only in the sanitizer, and the sanitizer is the only code that
can create `SafeText` (see "Enforced invariants").

## A `timeline` call

1. **Validate.** `urdr-app` checks the profile, the key against its regex and
   the window against the source's `max_window`. A token key is resolved
   through the session's token map; an unknown token is refused. A profile
   with `key_category` and no key asks the person through the `AskKey` trait
   that `urdr-app` declares and `urdr-mcp` implements with elicitation
   (`Peer::elicit` or `InputRequiredResult`, by protocol version), so the app
   stays free of `rmcp`.
2. **Fetch.** `urdr-source` translates the profile's `search` into the
   backend's language, pages through the window and returns normalized
   messages. It stops at `max_messages` and the call is refused with the count.
3. **Parse.** `urdr-decode` turns each message into a raw tree: Unicode
   normalization (NFKC, digits of every script to ASCII, control, bidi and
   zero-width characters removed),
   then decoding of URL encoding, JSON escapes, base64 and JSON inside text,
   with normalization repeated after every layer, up to depth 3.
4. **Analyze.** `urdr-engine` matches rules and builds rows. Payloads bound by
   a rule are decoded with their schema through `urdr-decode`. The engine
   returns the expansion values it collected.
5. **Expand.** If the profile has `expand`, `urdr-app` validates the values
   against its `match`, fetches once more, parses, and hands the messages back
   to the engine, which runs again on the merged batch, sorted anew, so that
   positions are final. One level only.
6. **Finish.** The engine computes trace, checks and follow-up links, and
   which messages belong to which row, and returns `Report<Raw, ConfigText>`.
7. **Sanitize.** `urdr-sanitize` turns messages into `SafeMessage`s and the
   report into `Report<SafeValue, SafeText>`, with one tokenizer per session, so a value
   gets the same token in both. Then `row_links` in `urdr-app`, a pure
   function of the sanitized report and messages, collects the tokens of the
   `correlate` categories per row and keeps those found in two rows or more.
   It runs on tokens, not on raw values, because path categories (an address
   in a structured field) exist only in the sanitized tree; and the engine
   could not detect categories anyway without depending on the sanitizer.
8. **Cache.** Sanitized messages are stored under a new handle in the
   session's cache.
9. **Render.** `urdr-render` lays out sections in the core's fixed order
   within the output budget and announces any truncation.
10. **Audit.** The call, the key (as a token for profiles with `key_category`) and
    replacement counts per category go to the audit log.

`messages` and `message` start at step 8: they read the cache, filter on
sanitized text and render.

## Data model

All in `urdr-model`, with no logic beyond construction and traversal, apart
from the escapes of log text (`escape`): the decoder resolves them into
layers, and the sanitizer resolves a value alone to bound it by the text
as written.

- `NormText`: text after the Unicode step (obfuscation.md, "Pipeline",
  step 1). Its only constructor normalizes, so a function that takes it
  cannot receive text that skipped the step: the sanitizer takes
  `NormText`, and only `urdr-decode` produces decoded layers. A part of
  normalized text stays normalized; a join of parts (a label template and a
  value) may compose characters, so detectors run on each value by its
  origin, never on a finished label.
- `Message`: `time` (UTC), `service` and `text` as `NormText`, normalized
  when a source reads them, `level`, `fields`, as in sources.md.
- `Tree<T>`: the result of parsing. Nodes are objects, arrays, text `T`,
  numbers, booleans, null and `Unparsed { kind, len }` for a payload that did
  not decode. Each node keeps the layers it came through (`url`, `b64`, `json`,
  `proto`), shown in the header counts.
- `SafeNode` (in `urdr-sanitize`): objects with their hidden count, arrays,
  text as detector pieces (sanitized text, tokens, the requested key), text
  joined with sanitized payloads, numbers, booleans, null, a token, the
  requested key. No variant can hold an original or an unscanned string;
  opaque values are tokens of category `opaque`. Tokens are nodes until
  rendering; they never exist as text inside the pipeline, so forged-token
  escaping cannot touch them. A service the profile names (`stages`, a
  rule's `service` or `stage`) keeps its name; any other goes through the
  detectors.
- `Raw`: a raw string with its origin -- a regex group of a rule, a path into
  a tree, a service name. The sanitizer needs the origin to apply the group's
  type or category.
- Message ids, two of them:
  - internal: a hash of the canonical content -- time in UTC nanoseconds,
    service and text as normalized, level, and fields serialized with sorted keys and one
    representation per value -- with a suffix by occurrence for identical
    messages. It is taken from the message as the source returned it,
    before a profile with logical names keeps only its declared fields,
    and the record carries it on; occurrences are counted per fetch, one
    count for all expansion batches. It only orders messages of equal
    time; after sorting, the engine, the report and row links refer to a
    message by its position, which is its external id. It never leaves
    the process, its `Debug` does
    not print it, and it is absent from urdr's own logs: an unkeyed hash of
    content the model mostly sees (time, service, the text around tokens)
    would let anyone check guesses for the values under the tokens offline;
  - external: `m<N>`, the position of the message in its handle, which is
    sorted by time and then by internal id. Stable within the handle and
    independent of fetch order; `messages` and `message` take it.
- `Report<T, C>`: header, trace columns, rows with their messages, row events, trace cells,
  checks, row links, follow-up links and service counts, generic over two
  text types: `T` for values from logs, `C` for strings written in the
  profile (label template text, rule categories, `compare` names, linked
  profile names). The engine produces `Report<Raw, ConfigText>` with row
  links empty; the sanitizer maps it to `Report<SafeValue, SafeText>`, each
  value by its origin (profiles.md, "Group values in output"), and
  `row_links` fills them; the renderer accepts only the latter.
  `ConfigText` lives in `urdr-config` and only loading builds it, so the
  engine can copy a profile string into the report but cannot pass a log
  string off as one; the model stays free of the config crate by taking
  `C` as a parameter. `Report::map` destructures the report
  without `..`, so a new field does not compile until the mapping handles it,
  and no raw string slips past the sanitizer unnoticed.
- Determinism: maps in the engine are ordered (`BTreeMap` or `IndexMap`), and
  rows, events and checks are sorted explicitly. The same messages in any
  fetch order give the same report.

`SafeText` itself lives in `urdr-sanitize`, because its constructor must be
private to that crate.

## Crates

A crate exists for one of three reasons: it enforces a dependency ban the
design relies on, it isolates heavy dependencies, or it has a test strategy of
its own. Everything else is a module.

| Crate | Owns | Depends on | Must not depend on |
|---|---|---|---|
| `urdr-model` | Messages, trees, paths, `Report<T>`, ids; Unicode normalization (`NormText`); the escapes of log text (`escape`: URL percent-encoding, JSON string escapes, escaped bytes), which the decoder and the sanitizer share | -- | any other crate of the workspace, network crates |
| `urdr-config` | TOML schema of config, sources, profiles, categories, schemas; loading, merging, validation; JSON Schema; the path matcher the engine and the sanitizer share (`path.rs`) | model | source, network crates |
| `urdr-decode` | URL, JSON escapes, base64, JSON in text, normalizing every layer; protobuf (text, binary) and TLV behind features `proto` and `tlv` | model, config | sanitize, source, network crates |
| `urdr-sanitize` | `SafeText`; forged-token escaping, allowlist, detectors, checksum primitives, canonical forms, HMAC tokens, epochs, token map | model, config | engine, source, render, network crates |
| `urdr-source` | `Source` trait; declarative HTTP (`reqwest`, `jaq`), paging, escaping, auth; file source; presets; search by field; expansion fetch | model, config | sanitize, engine, render |
| `urdr-engine` | Rules, rows and their messages, binding, expansion values, trace, checks, follow-up links | model, config, decode | sanitize, source, render, network crates |
| `urdr-render` | Section order, column templates and check titles from the profile, budget, truncation lines, data blocks, message cards; builds no `SafeText` from text of its own | model, sanitize, config (reads the profile) | engine, source, network crates |
| `urdr-app` | Sessions, handles, cache, limits; the use cases `timeline`, `messages`, `message`, `reveal`, `token`; row links over tokens (`row_links`, its own module); audit log; secret lookup and the master secret over a `Store` trait | all of the above | `rmcp`, `clap` |
| `urdr-mcp` | Tool definitions and hints, server instructions, mapping of errors to tool results | app | engine, source, sanitize directly |
| `urdr` | The `urd` binary: CLI, `urd mcp` over stdio, profile author tools, TTY check for `reveal`, key prompt with echo off, the system key store (`keyring`) and `urd secret` | app, mcp, config | -- |
| `urdr-seed` | Not published. Fixtures into log engines: the one copy of the Loki push and of the GELF input and send, times given by the caller, for the engine tests and `cargo xtask seed-loki`; a crate because both test crates and xtask need it and a test file cannot be shared | -- | any other crate of the workspace |

v1.x adds `urdr-server`: Streamable HTTP, passkey pages, invites and rate
limits for the team server, on top of `urdr-app` and `urdr-mcp`.

```mermaid
flowchart TD
  model[urdr-model]
  config[urdr-config] --> model
  decode[urdr-decode] --> config
  sanitize[urdr-sanitize] --> config
  source[urdr-source] --> config
  engine[urdr-engine] --> decode
  render[urdr-render] --> sanitize
  app[urdr-app] --> engine
  app --> render
  app --> sanitize
  app --> source
  mcp[urdr-mcp] --> app
  bin[urdr / urd] --> mcp
```

What the bans buy:

- The engine cannot render or reach the network: analysis cannot leak, and it
  stays pure, so golden and parity tests need no mocks.
- The renderer never sees `Report<Raw, ConfigText>`; it does not depend on the engine.
- Every library below `urdr-app` except `urdr-source` is free of network
  crates, even transitively (the list is in `xtask`): a dependency that
  quietly opens sockets fails CI wherever it enters.
- Only `urdr-source` talks to backends, so acceptance check 3 ("no line of the
  core mentions Graylog or Grafana") is a property of one crate.
- `urdr-mcp` holds every word the model reads about the tools, so a snapshot
  test of tool descriptions and instructions catches unintended changes.

Publishing: `cargo install urdr` needs every crate of the workspace on
crates.io except `urdr-seed`, which only tests and xtask use, so all of
them are published at the same version on each release (releasing.md,
"Cutting a release"). The first release claims the `urdr-*` names.

## Repository layout

```
urdr/
  Cargo.toml              workspace: members, shared dependencies, lints
  crates/
    urdr-model/
    urdr-config/
    urdr-decode/
    urdr-sanitize/
    urdr-source/
      presets/            graylog.toml, loki.toml, opensearch.toml, ...
    urdr-engine/
    urdr-render/
    urdr-app/
    urdr-mcp/
    urdr/                 package `urdr`, binary `urd`
    urdr-seed/            not published: fixtures into log engines, for tests and xtask
  profiles/
    store/                profile.toml, fixture.jsonl, expected.txt
    astronomy-shop/       the same for the OpenTelemetry demo (phase 6, not yet)
  fixtures/
    canary/               planted values and planted.toml, the list the test checks
  clients/                deny rules for Claude Code (Cursor not checked yet)
  deploy/
    engines/              kustomize manifests of the engines for the preset tests
  fuzz/                   cargo-fuzz targets for urdr-decode and urdr-sanitize
  xtask/                  invariant checks, JSON Schema generation, parity runner
  demo/                   docker compose for the OpenTelemetry demo (phase 6, not yet)
  docs/
  CHANGELOG.md
  LICENSE-MIT
  LICENSE-APACHE
```

The parity runner in `xtask` takes a local settings file naming the
prototype's fixtures, its `--dump-json` output and the ported profile;
nothing from the work repository is committed here.
`xtask sample` runs the decoder (and with `--sanitize` the sanitizer) over a
directory of JSONL samples and prints counts only. `xtask` itself depends on
`urdr-config`, `urdr-decode`, `urdr-sanitize`, `urdr-source` and
`urdr-engine` and calls them directly: it is never
published, so raw output exists neither in the `urd` binary nor behind a
cargo feature someone could turn on. The parity JSON schema (rows with identity and column values,
trace cells as delay, `rejected` or `-`, checks with kind, subject and
values) is defined in `xtask`; the prototype writes exactly that schema.

## Sessions and state

A session owns everything a client accumulates:

- the epoch (`epoch_id` and the derived key; fixed in team mode);
- the token map: tokens this session issued, for resolving input;
- the handles and their cached `SafeMessage`s;
- counters for limits.

In stdio mode there is one session per process. On the team server there is
one per MCP session; handle ids are random (`h-` and 64 bits), and a handle
of another session gives the same error as a missing one. The cache is an LRU
bounded in bytes; the token map is an LRU too, and an evicted token is refused
with a hint to rerun `timeline`.

## Errors

Libraries return typed errors (`thiserror`). Text a model or a person reads is
built from fixed templates plus `SafeText` and says what to do next, as listed
in mcp.md. A backend's error body is never passed on: it can contain log
content. The text names the source, the HTTP status and the step that failed.

## urdr's own logs

urdr's diagnostics are an output too. `tracing` writes to stderr (stdout is
the MCP channel in stdio mode) at the level of `URDR_LOG` (`warn` by
default, `info` adds one line per `timeline`), with counts, external message
ids, handles, tokens and configured names only, never values and never
internal message ids. The canary test captures the logs and checks them like any other
output.

## Concurrency

`tokio` for I/O: fetching pages, expansion batches, MCP transport. Parsing,
the engine and sanitizing are synchronous and CPU-bound; a `timeline` call
runs them in `spawn_blocking`. Each source has a request timeout; a cancelled
MCP request drops its fetch.

A session serves calls at once, as an MCP client sends them. Each source
serves one fetch at a time: a call holds the source for its network part
only (the pages and the expansion batches) and analyzes without it, so the
next call to the source does not wait for someone else's processing.
`max_fetch_time` counts from the start of the call, the wait included, and
a call left less than one request after the wait fetches nothing and says
the source was busy (sources.md). The handle cache and the session's other
state sit under short locks never held across an await, so `messages` and
`message` on a ready handle answer
while a source fetches for another call. A dropped call (a cancelled
request) frees its source at once and keeps no handle: the handle is
stored only after the analysis is awaited. An analysis already running on
its blocking thread finishes, and its result is thrown away.

## Configuration

`~/.config/urdr/`: `config.toml` (categories, limits, epoch mode),
`sources/*.toml`, `profiles/*.toml`, schema files. Presets are compiled into
the binary from `crates/urdr-source/presets/`; a file in `sources/` overrides a
preset field by field. Everything is validated at load, with
`deny_unknown_fields`, and the server refuses to start on an error. The JSON
Schema for editors is generated by `xtask` with `schemars` and committed.

## Testing

| Level | What it shows | Tooling |
|---|---|---|
| Unit | Detectors, checksums, canonical forms, paging edge cases, binding | `cargo test` |
| Property | Spelling variants of one value give one token (case, separators, digits of other scripts, hidden characters); no encoding of a planted value survives up to three layers, in text or a field; decoding is idempotent (normalizing twice, decoding normalized text, decoding a payload again) | `proptest`, `crates/urdr/tests/properties.rs` |
| Fuzz | Decoder never panics and is deterministic; decode, sanitize and render never panic, and a planted value under up to three layers never reaches output | `cargo-fuzz`, `fuzz/` (nightly, outside the workspace) |
| Golden | A profile over a file-source fixture gives the expected output | `insta` snapshots, `urd profile test` |
| Canary | Every tool and the CLI over the canary fixture, logs and error texts included | integration test in `urdr` |
| Presets | Known messages through each preset against the real engine | kustomize manifests in `deploy/engines`: k3d in CI, k3s locally |
| Parity | The store profile matches the prototype on its fixtures | `xtask parity`, local only |
| Contract | Tool descriptions, hints and instructions | `insta` snapshot in `urdr-mcp` |

## Enforced invariants

Checked in CI, so a review does not have to catch them:

- **Only the sanitizer creates `SafeText`.** Its constructor is
  `pub(crate)`; outside the crate there is `SafeText::literal(&'static str)`
  for template text, which cannot come from logs, and a `safe_format!` macro
  that accepts only `SafeText` and string literals.
- **Dependency bans.** `xtask check-deps` reads `cargo metadata` and fails on
  any edge the crate table forbids, transitive network crates in the engine
  included.
- **No backend names in the core.** `xtask check-names` fails on `graylog` or
  `grafana` outside `urdr-source` and `docs/`; code that puts fixtures into
  engines is listed by path (`urdr-seed`, the app's stand test), so the
  rest of the app is still checked.
- `#![forbid(unsafe_code)]` in every crate; `cargo deny` for licences and
  advisories; `clippy -D warnings`.

## External dependencies

| Purpose | Crate |
|---|---|
| MCP | `rmcp` |
| Async runtime, HTTP | `tokio`, `reqwest` with rustls |
| Response mapping | `jaq-core`, `jaq-std`, `jaq-json` |
| Patterns | `regex` |
| Unicode | `unicode-normalization` |
| Tokens | `hmac`, `sha2`, `getrandom` |
| Phone numbers in E.164 | `phonenumber` |
| Time and zones | `jiff` |
| Config | `serde`, `toml`, `schemars` |
| Protobuf | `protox`, `prost-reflect` with `text-format` |
| Key store | `keyring` |
| CLI | `clap` |
| Diagnostics | `tracing`, `tracing-subscriber` |
| Tests | `proptest`, `insta`, `cargo-fuzz`; engines from kustomize manifests (k3d) |
| Team server, v1.x | `axum`, `webauthn-rs` |
