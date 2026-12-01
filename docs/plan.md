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

| # | Step | Crate | Check |
|---|---|---|---|
| 1 | `Tree<T>` and the node kinds the sanitizer needs: objects, arrays, text, numbers; text joined with decoded payloads; a decoded payload with its original (raw tree only: the sanitized tree has no variant that can hold an original); a payload to be output as `<opaque>` (past depth 3, or a payload that did not decode), with its original for the token. A string that decodes to binary bytes stays text; its printable runs only feed header counts, kept by the decoder | `urdr-model` | unit tests of construction, traversal, `map` |
| 2 | Decoding: JSON inside text (the common case in the QA sample), JSON escapes, URL, base64 by the decided rules, depth 3, the Unicode step after every layer; `Input::value` moves onto the tree, rules stay as they are | `urdr-decode`, `urdr-engine` | unit tests; a test that patterns run over the normalized source text (a `\"` in the body, a rule matching only the unparsed form); phase 2 snapshots unchanged; a local run over the QA sample: no panic, decoding twice changes nothing |
| 3 | Config: `[[category]]` (regex, checksum, canonical form, class), the path type with `*` and `[]`, `allow`, `[categories]`, `text = "rules-only"` | `urdr-config` | schema and error tests |
| 4 | Sanitizer core: `SafeText` and `safe_format!`; tokens (48 bits, extended on a collision within one response, `master -> epoch_key = HMAC(master, epoch_id)` with a random master per process until the key store of phase 5); canonical forms; checksums (Luhn, mod-97, weighted steps) over the group `value` or the whole match | `urdr-sanitize` | unit tests; spelling variants give one token; a match shorter than the steps need fails the checksum (a regex of 9 to 12 digits, steps for 12, 10 digits in) |
| 5 | Built-in detectors (obfuscation.md, "Built-in detectors"): jwt, bearer with basic, connection, secret, email with `\p{L}`, iban, card, phone (`phonenumber` pinned; explicit group shapes, never bare digits), ip, config categories, opaque; overlaps merged into the higher category, `<key>`, forged-token escaping by syntax; Basic credentials as an atomic layer of the decoder; one token for a JWT or Basic node | `urdr-decode`, `urdr-sanitize` | a test per detector, homoglyphs and digits of other scripts included; a node's token equals the text detector's token |
| 6 | Sanitizing the tree: allow-lists by path with `*`, categories by path, a value under a secret key name as `secret` even on an allowed path, JWT and Basic nodes replaced whole, the output rules of decoding candidates (obfuscation.md: decoded printable text is output as its filtered tree and never as the original; a binary result is not a candidate; past depth 3 `<opaque>`), `SafeMessage`; `text = "rules-only"` gives no message text at all | `urdr-sanitize` | tests; the sanitizer side of the flat-versus-nested path test; a local run over the QA sample with counts by field name |
| 7 | Sanitizing `Report<Raw>` by origin: group types (`<invalid>`), `<key>`, services, fields | `urdr-sanitize` | a test per origin |
| 8 | `[[category]]` checks and `key_category` in `urd profile check` (the category exists, the example passes its detector, a `credential` category cannot start locally, a warning when detectors hit an example without `key_category`) | `urdr-config`, `urdr` | CLI tests |
| 9 | Rendering: section order; columns (templates, `enum`, `money`, `default`); the trace with `start`, `-`, `skew?`, `rejected`, `(ambiguous)`; checks; budget and truncation lines; data blocks with the closing delimiter escaped; message cards; `text = "rules-only"` without data blocks | `urdr-render` | `insta` snapshots |
| 10 | The app: session (epoch, tokens, token map), handles, byte-bounded cache, `timeline`, `messages`, `message` over the file source, `row_links` in its own module; error texts from fixed templates (mcp.md, "Errors"), a backend's error body never passed on | `urdr-app` | scenario tests, error texts included |
| 11 | CLI: `urd timeline`, `urd messages`, `urd message`, `urd profile test` (golden); golden output of the store profile | `urdr` | CLI and golden tests |
| 12 | Canary fixture (obfuscation.md, "Check: the canary fixture"), a value encoded four times, a `rules-only` run with no data block; the test covers output, error texts and urdr's logs (`tracing`) | `fixtures/canary`, `urdr` | acceptance check 2 |
| 13 | Property tests (`proptest`) and `cargo-fuzz` targets for decoding and sanitizing | `fuzz/` | an hour of fuzzing without findings, run by a person |

The QA sample of other services (counts only, data in the work repository)
is read by a local `xtask` subcommand, like parity.

Fuzzing, an hour per target (`cargo install cargo-fuzz` once):

```
cargo +nightly fuzz run decode -- -max_total_time=3600
cargo +nightly fuzz run sanitize -- -max_total_time=3600
```

A finding lands in `fuzz/artifacts/<target>/`; it becomes a regression test
before the fix.

Done when: acceptance check 2 passes; fuzzing runs an hour per target
without findings.
**First release, 0.1.0**: a sanitizing CLI over log files. It claims `urdr`
and the `urdr-*` names with genuine functionality. Its README says that
tokens cannot be revealed yet: the master secret is random per process until
the key store of phase 5.

## 4. HTTP sources (M)

- Declarative HTTP source: request templates, query languages (`lucene`,
  `logql`, `sql`) with the place adding URL or JSON escaping, auth from
  environment variables until the key store, TLS with a CA and key pins, no
  redirects, a page size limit, paging (offset, cursor, time with the stall
  guard; one client per source in a session, not per page), a request
  budget per timeline (`max_requests`, shared with expansion), retries on
  429 and 503, `max_fetch_time`, `jaq` mapping with an explicit
  `time_unit`, `tz`, request timeout.
- Expansion batches take requests from the timeline's budget (the `Budget`
  of the main fetch's `Request`).
- Search by field, `filter_search`, `max_messages`, `max_window`. Header
  notices from fixed templates: a field search sent as `contains`, a full
  page, messages outside the window.
- Row filters: one `filter` per timeline on a numeric group of
  `row.filters`, applied by the core before trace and checks (rows without
  the group kept and counted); `filter_search` replaces the search and the
  header names what it drops; it is correct only when every message of the
  filtered rows carries its pattern, so the store profile has none;
  `urd profile check` warns for rules that narrowing may lose or attach
  without `(ambiguous)`. Later, when needed: several filters with AND in the
  core, text filters with a regex in the profile.
- Expansion: values validated by `match`, batches, one level, notices in the
  header; `bind = "expand"` comes with it, not before. The core's second
  match of the search terms covers the main fetch only; an expansion fetch
  is checked against its own condition (the field equals one of the
  values). Its messages only join rows as `bind = "expand"` events, and a
  value held only through doubtful bindings makes those events
  `(ambiguous)`. Later, when needed: a `{values}` array placeholder so `sql`
  sources can expand, and `expand.margin` to widen the window for the
  second fetch only.
- The preset tests against real engines check an expansion batch of 50
  values with `loki`, whose query goes in the URL (GET). Done 2026-11-30 for
  every preset (and the batch with `graylog` too), the engines from
  `deploy/engines` in k3d in CI and on a k3s node locally.
- Presets: `graylog`, `loki`, `opensearch`, `clickhouse`, `grafana-loki`,
  `files`, with parameters for what a preset cannot know; the HTTP presets
  set a `max_window` (7d). `grafana-prometheus` moves to metrics in v2:
  Prometheus has no per-key data.
  `loki` asks with `direction=forward` (time paging needs ascending time);
  `opensearch` sorts with a tie-breaker (time and `_doc`, or a point in
  time with `_shard_doc`), since cursor paging otherwise may skip
  documents unnoticed.
- `urd sources [NAME]` (no network: secrets by name, jq per source),
  `--check` (one request matching nothing; the map not exercised, and it
  says so), `--check NAME --profile P` (the example key over the last hour,
  counts only); a url takes no user, query or fragment. The missing
  credentials error lists where it looked, so the key store of phase 5
  adds an item to the list.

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
- An interactive CLI mode: `urd timeline` stays open and takes `messages`
  and `message` at a prompt, so handles, message numbers and tokens live
  through the commands (phase 3 CLI commands each fetch again, with
  `--expect-messages` as the only check).
- `urd reveal` with the TTY check and confirmation.
- The key store (`keyring`) for the master secret and backend credentials,
  with systemd credentials and a 0600 file as fallbacks; `urd secret list`,
  `set` and `remove`; `urd sources` names where each secret comes from.
- Audit log.
- Deny rules for Claude Code and Cursor in `clients/`.
- Snapshot test of tool descriptions and instructions.
- Personal values with no form of their own, found in the live e2e: a full
  name and a 12-digit personal id in `name: "value"` lines of a logged
  document, and the same again as hex bytes in a dump after it. Detectors
  find values by form (email, phone, card), and a name has none; hex bytes
  hide anything. Before 0.2.0:
  - a detector by key name in text, as the secret detector does for
    `password: ...`: a built-in list of personal key names (`name`,
    `firstName`, `lastName`, `surname`, `fullName`, `operator`, `cashier`,
    `inn`, `snils`, `passport`, `address`, `birthDate`, ...) that
    `config.toml` extends; the value after `key: "..."`, `key=...` or
    `"key": "..."` becomes a token. A heuristic that errs toward hiding;
  - hex byte dumps and escaped strings (`\320\234...`) decoded as layers of
    the decoder, as base64, URL and JSON in text are, so detectors see what
    they hold; a long dump that decodes to nothing becomes `opaque`.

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
- `urd profile check` semantic problems carry `line:column`: the fields the
  checks refer to (regexes, categories, stages, `key_category`) are parsed
  as `toml::Spanned`. Until then every message starts with its logical place
  (`rule 3 label: ...`), and the position is added in front without changing
  the rest of the line.
- `fields.<group> = { field, match }` and a rule's `root` work on the engine
  lane since phase 3. Still open: the engine reports which rule matched a
  message, so that a rule's `root` also names JSON for the allow list on the
  output lane (until then `[[json_root]]` by service does); and whether paths
  of rules without `root` fall back to `[[json_root]]` of the service.
- README with the demo.
- From field use of the MCP tools on service starts after a deploy:
  - Kubernetes pod names stay readable: the random suffix of a pod name
    (five characters of the Kubernetes alphabet without vowels, after a
    template hash or a job number) counts as a name part in the opaque
    test, so a pod can be matched with the name CI or kubectl prints. The
    test on random strings and secret shapes (obfuscation.md, "Opaque
    parts") must still pass with the same bound;
  - the services section can show, per service, the distinct values of
    allowed fields a profile names (a version, an image), so a deploy is
    seen without opening single messages.

Done when: acceptance check 4 passes.

## 7. Schema payloads (M)

- Protobuf text and binary (`protox`, `prost-reflect`), TLV with framing and a
  tag dictionary, behind features of `urdr-decode`.
- Binding from rules, categories and allow-list paths by type name,
  `proto-unparsed` counts, unknown fields and tags.
- `urd profile explain`; the JSON Schema of the config.
- The work profile moves its protobuf fields from regexes to the schema;
  parity still passes.
- For text without a schema (the gap found in phase 5, beyond the key-name
  detector):
  - deny by default for quoted string values of `key: value` pairs in text:
    hidden unless the profile allows the key. Guessing structure is unsafe
    for allowing, safe for hiding;
  - the text mode per service, not only per profile or config:
    `rules-only` for one service, full text for the rest;
  - the data probe (`urd sources --check NAME --profile P`) reports string
    values under personal-looking keys that the profile does not hide, by
    key name and count only.

Done when: the work profile allows protobuf fields by path and its output
keeps parity.

## 1.0

All five acceptance checks green, the format frozen, docs matching the code.

- Prebuilt macOS binaries signed with a Developer ID Application
  certificate and notarized, with a way to get them (GitHub releases, a
  Homebrew tap or cask that ships the binary). A build signed ad-hoc, as
  `cargo install` makes it, is a new app to the Keychain after every
  update: each secret asks for the login keychain password once more. A
  Developer ID signature ties the Keychain's access list to the
  certificate, so updates ask nothing, and Gatekeeper lets the binary run
  without a warning. Users who build from source keep the prompts.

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
