# Implementation plan

The order in which urdr gets built, what each phase delivers and how it is
known to be done. Phases follow risk: first the engine, where the profile
format can still turn out insufficient and the prototype gives an oracle;
then sanitizing, which is the product's promise; then the network; MCP, a thin
adapter by then, after that. Sizes are relative: S, M, L.

```mermaid
flowchart LR
  P0[0. Decisions and measurements] --> P1[1. Skeleton]
  P1 --> P2[2. Engine on files]
  P2 --> P3[3. Sanitizing]
  P3 --> P4[4. HTTP sources]
  P3 --> P5[5. MCP]
  P4 --> P6[6. Second domain, format freeze]
  P5 --> P6
  P6 --> P7[7. Schema payloads]
  P7 --> V1[1.0]
  V1 --> X[1.x Team server]
```

Phases 4 and 5 are independent and can swap.

## 0. Decisions and measurements (S)

Before code, because each changes a contract or a threshold.

- Sensitive keys: `key_category`, elicitation by category class, the
  fallback without it (mcp.md "Sensitive keys", threat-model.md "Friction").
  Done 2026-11-28.
- Scope handles, cache and token map to the session; random handle ids.
- Bring the Pipeline section of obfuscation.md in line with the code: order,
  two lanes, `SafeText`, tokens as nodes, `tokens N` in the header.
- Add the group type rule and the `text` and `decimal` types to profiles.md;
  fix the Astronomy Shop profile; fix how JSON inside text gets its root name.
- Run the count-only scanner on the prototype's fixtures: categories per
  field, and how many base64 candidates decode to printable UTF-8. Choose the
  decoding threshold from the numbers. Done 2026-11-28 on the fixtures and on
  a seven-day Graylog sample (obfuscation.md, "Decoding candidates").

Done when: the remarks list of 2026-11-28 is closed and docs have no open
questions.

## 1. Skeleton (S)

- GitHub repository `urdr`, licences, README from the design notes, docs.
- Cargo workspace with the ten crates, each with a crate-level doc comment
  that states what it owns and what it must not depend on.
- CI: `fmt`, `clippy -D warnings`, `test`, `cargo deny`, `xtask check-deps`,
  `xtask check-names`, MSRV.

Done when: CI is green on empty crates and fails on a deliberately banned
dependency edge.

## 2. Engine on files (L)

The engine comes before decoding: it is where the profile format can still
fall short, and the store profile works with regexes over text, while paths
into JSON are needed only by the second domain (phase 6).

| # | Step | Crate | Check |
|---|---|---|---|
| 1 | `Raw` with its origin, message ids (internal and external), `Report<T>` growing with the engine; `Report::map` by destructuring without `..` | `urdr-model` | unit tests of construction and `map` |
| 2 | Profile schema as far as the store profile needs, file source config; `deny_unknown_fields`, regexes with size limits, example key, group types | `urdr-config` | the store profile of profiles.md parses; errors for an unknown field, a bad regex, a wrong example, an untyped group in a label |
| 3 | `Source` trait; file source: line logs by a regex with named groups, `tz`, window, `max_messages`; internal ids from canonical content | `urdr-source` | unit tests; error texts quote no data |
| 4 | Engine core: rules, entity with escaped `{key}` and `boundary`, rows (`origin`, `mention`), identity, `required`; ordered maps, sorting by time and internal id | `urdr-engine` | small synthetic messages per mechanism |
| 5 | Binding (`follows`, `group`, `entity`), the fixed rule with `(ambiguous)` for several candidates and for ties in time, notes, `each`, `backfill`, label templates | `urdr-engine` | same |
| 6 | Trace with `skew?`, service counts, every check kind, follow-up links, messages of each row (row links come in phase 3) | `urdr-engine` | same |
| 7 | Synthetic store fixture (order-api, dedup-worker, ledger-etl; protobuf text bodies; every mechanism and check), golden snapshots of `Report<Raw>` with `insta` in test code; the same messages shuffled give the same report | `profiles/store/`, tests | snapshots stable; each check fires at least once |
| 8 | The Unicode step, used by the engine; the engine reads a message only through a narrow input: the normalized text for every pattern and values by path (normalized fields now, the decoded tree from phase 3) | `urdr-decode`, `urdr-engine` | unit tests: hidden characters, digits of every script against the Unicode `Nd` table; rules matching normalized text |
| 9 | `urd profile check`: schema, regexes, example key, group types; exit codes 0, 1 with every problem, 2 when unreadable. The `key_category` checks need categories and detectors and come in phase 3 | `urdr` | CLI tests on a good and a broken profile |
| 10 | `xtask parity` (parity.md): the parity JSON schema, conversion of `--save-raw` files, comparison with the prototype's `--dump-json` and the divergence file, counts and paths only | `xtask` | tests on the synthetic fixture with a deliberately different "prototype" JSON; then acceptance check 1, run by a person on the real fixtures |

Raw output exists only in test code and in `xtask`, which depends on the
engine directly and is never published; the `urd` binary has none, not even
behind a cargo feature. The prototype's fixtures are work data, and whatever
an agent reads goes to its model provider: `xtask parity` prints only counts
and the paths of differences, and a person reads the values in the divergence
file. The prototype gets a `--dump-json` flag that writes the schema `xtask`
defines; that is a change in the work repository, made separately.

Done when: acceptance check 1 passes locally -- the ported store profile
matches the prototype's normalized JSON on its fixtures, with every
difference in the divergence file.

## 3. Sanitizing (L)

- `urdr-model`: `Tree<T>` and the node kinds the sanitizer needs (an
  original next to its decoded form, printable runs of a binary result, text
  mixed with decoded payloads), designed together with their consumer.
- `urdr-decode`: URL encoding, JSON escapes, base64 by the decided rules,
  JSON inside text, depth 3, the Unicode step after every layer. Patterns of
  profiles still run over the normalized source text; the tree feeds only
  paths and the output lane, so phase 2 snapshots stay as they are.
- `urdr-sanitize`: `SafeText` and `safe_format!`; forged-token escaping;
  allowlist with `*`; built-in detectors with Unicode classes and digits of
  any script; checksum primitives; canonical forms; HMAC tokens with 48 bits
  and extension on collision; epochs; `<key>`; `<opaque>`; `text =
  "rules-only"`.
- Sanitizing of `Report<Raw>` by origin: group types, categories, `text`.
- `[[category]]` in config, and the `key_category` checks of `urd profile
  check` (the category exists, the example passes its detector, a
  `credential` category cannot start locally, a warning when detectors hit an
  example without `key_category`).
- Row links: `row_links` in its own module of `urdr-app`, a pure function of
  the sanitized report and messages over tokens of the `correlate`
  categories.
- `urd profile test`: golden output of a profile over its file fixture,
  sanitized and rendered.
- `urdr-render`: section order, budget, truncation lines, data blocks with the
  closing delimiter escaped, message cards.
- `urdr-app` (first part): session, handles, byte-bounded cache;
  `timeline`, `messages`, `message` over the file source.
- CLI: `urd timeline`, `urd messages`, `urd message`.
- Canary fixture covering every category, encodings, spelling variants,
  homoglyphs, digits of other scripts, full-width angle brackets, forged
  tokens, injected instructions in fields that reach labels; the test checks
  output, error texts and logs.
- Property tests and fuzz targets for decode and sanitize.

Done when: acceptance check 2 passes; fuzzing runs an hour without findings.
**First release, 0.1.0**: a sanitizing CLI over log files. It claims `urdr`
and the `urdr-*` names with genuine functionality.

## 4. HTTP sources (M)

- Declarative HTTP source: request templates, escaping (`lucene`, `logql`,
  `json`, `sql-param`), auth from the key store, TLS pinning, paging (offset,
  cursor, time with the stall guard), `jaq` mapping, `tz`, request timeout.
- Search by field, `filter_search`, `max_messages`, `max_window`.
- Expansion: values validated by `match`, batches, one level, notices in the
  header.
- Presets: `graylog`, `loki`, `opensearch`, `clickhouse`, `grafana-loki`,
  `grafana-prometheus`, `files`.
- `urd sources --check`.

Done when: acceptance checks 3 and 5 pass -- Graylog rows and Grafana frames
through presets with no backend names in the core, and every preset against
its engine in a container.

## 5. MCP (M)

- `urdr-mcp` over `rmcp`, stdio: the five v1 tools with hints (`context` is v2), server
  instructions, error mapping.
- Tokens as input, follow-up calls, `key_category` with form-mode
  elicitation for `contact` keys, the capability and decline/cancel checks,
  both delivery forms (request inside `tools/call`, `InputRequiredResult`),
  and the error that points to the chat or the terminal.
- `urd timeline` key prompt with echo off for `key_category` profiles.
- `urd reveal` with the TTY check and confirmation; the key
  store for the master secret and backend credentials, with the file and
  systemd fallbacks.
- Audit log.
- Deny rules for Claude Code and Cursor in `clients/`.
- Snapshot test of tool descriptions and instructions.

Done when: Claude Code answers "what happened to order X" end to end over the
file source and over Loki, and the canary passes through the MCP channel.
Release 0.2.0.

## 6. Second domain and format freeze (M)

- `demo/`: docker compose with the OpenTelemetry demo, OpenSearch and Grafana.
- Check the three points the paper profile left open: consumer logs and the
  producer's trace, the form of `OrderResult` in OpenSearch, the field names
  the exporter writes.
- The Astronomy Shop profile with golden fixtures recorded from the demo:
  normal flow, `kafkaQueueProblems`, `paymentFailure`, the overload
  duplicates.
- Fix whatever the profile cannot express, then freeze the format: from here
  on only additions.
- README with the demo.

Done when: acceptance check 4 passes.

## 7. Schema payloads (M)

- Protobuf text and binary (`protox`, `prost-reflect`), TLV with framing and a
  tag dictionary, behind features of `urdr-decode`.
- Binding from rules, categories and allow-list paths by type name,
  `proto-unparsed` counts, unknown fields and tags.
- `urd profile explain`; the JSON Schema of the config.
- The work profile moves its protobuf fields from regexes to the schema;
  parity still passes.

Done when: the work profile allows protobuf fields by path and its output
keeps parity.

## 1.0

All five acceptance checks green, the format frozen, docs matching the code.

## 1.x: team server

- `urdr-server`: Streamable HTTP, one session per MCP session.
- `reveal` and `token` confirmed with a passkey in the browser, values shown
  only there; invites; hourly limits; audit log on the server.
- URL-mode elicitation: the team server's pages, and a local listener on
  127.0.0.1 (one-time path, `Host` check against DNS rebinding) for
  `credential` keys.
- MCP channel: a token per person or OAuth.
- Avro payloads.

## Not before there is a need

Metrics context (v2), external-process sources, trace sources, a Kafka source,
WASM plugins.
