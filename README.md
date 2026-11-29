# urdr

An MCP server that prepares log data for an LLM. Given one key (an order
number, a transaction ID, a user ID), it collects the messages that mention it
across services, rebuilds the path the key took through the pipeline, runs
checks, pseudonymizes sensitive values and returns a compact text the model can
read in one pass.

Named after Urdr (Urd), the norn of the past: the name means "what has
happened", which is the question the tool answers. The crate and repository
are `urdr` (`urd` is taken on crates.io); the binary is `urd`, as ripgrep's is
`rg`. Config lives in `~/.config/urdr/`.

Licence: MIT OR Apache-2.0 (the audience is companies whose legal teams often
ask for Apache-2.0's patent grant; the sibling projects are MIT-only), see
[LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).

Status: 0.1.0, a sanitizing CLI over log files (see below); the MCP server
comes in 0.2.0. The order of work is in [plan.md](docs/plan.md), the code
structure in [architecture.md](docs/architecture.md).

## 0.1.0: what works

```
cargo install urdr
urd timeline --profile orders --key 1042 --source app --from 2026-11-25T10:00:00Z --to 2026-11-25T10:30:00Z
urd messages --profile orders --key 1042 --source app --from ... --to ... --row r2
urd message m12 --profile orders --key 1042 --source app --from ... --to ...
urd profile check ~/.config/urdr/profiles/orders.toml
urd profile test profiles/store
```

- `timeline` gives the summary of one key: checks, the trace of each row
  through the pipeline stages, rows, links between rows, services. `messages`
  and `message` show the sanitized messages behind it; each command is its
  own process, so they take the same arguments and `--to` (mcp.md, "CLI
  parity").
- Sources are files: JSONL of normalized messages, or lines parsed with a
  pattern. Config lives in `~/.config/urdr/` (`config.toml`, `sources/`,
  `profiles/`; `--config-dir` for another place).
- Profiles describe a pipeline in TOML ([profiles.md](docs/profiles.md));
  `urd profile check` validates one, `urd profile test` compares a profile's
  output over its synthetic fixture with the expected text. The example
  profile is in [profiles/store](profiles/store).
- Every value that reaches output passes the sanitizer: decoding of JSON,
  escapes, URL encoding, base64 and JWT, detectors for emails, phones, cards,
  IBANs, credentials, connection strings, secrets, IPs and opaque strings,
  allowlists for fields, and keyed tokens that keep links
  ([obfuscation.md](docs/obfuscation.md)).

Not yet:

- the MCP server (0.2.0) and HTTP sources such as Graylog and Loki;
- revealing a token: the master secret is random per process until the key
  store arrives, so tokens of two runs never match and cannot be turned back
  into values;
- profiles whose key is sensitive (`key_category`): urdr will ask for such a
  key itself, which needs the prompt of 0.2.0.

## Why

Log MCP servers are a commodity now: Graylog 7 and Grafana ship their own,
Datadog hosts one, and the community has dozens of wrappers. They all hand
the model raw lines from one backend. Generic PII proxies can sit in front of
them, but they see only text: no field structure, no allowlist, and their
placeholders break the links an investigation depends on.

urdr answers one question -- "what happened to this order / payment / user" --
across services and backends, and does it without sending personal data or
secrets to the model provider:

1. Correlation by business key: the path of one entity through the pipeline,
   delays, rejections, repeats, gaps and missing stages, sized for a model.
   Built for pipelines where trace context is lost (queues, batch jobs,
   legacy) and keys outlive a single trace.
2. Pseudonymization that keeps links: the same value gets the same token
   everywhere in a session, so the model can still see that two services
   handled the same buyer. Tokens are valid tool input: the model follows
   a related key without ever seeing its value.
3. Deny by default, aware of log structure: fields and JSON keys pass only
   if allowed; encoded bodies are decoded before detection.

Connectors to backends are a means. These three are the product. Details of
the market: [prior-art.md](docs/prior-art.md).

## Origin

A Python prototype built for one team's Graylog proved the idea: a timeline by
key, profiles with pipeline rules, masking, an agent skill with a command
guard. It also mixed two jobs -- preparing data and driving the model -- and
was tied to one backend and one domain. What carries over and what does not:
[prototype.md](docs/prototype.md).

## Decisions

| # | Decision | Detail |
|---|---|---|
| 1 | The server only prepares data; it never calls a model | Same concept as Munin. The client decides when to call tools; which model runs, local ones included, is the client's business |
| 2 | Rust, MCP over stdio, plus a CLI for humans | `rmcp` as in Munin; `reqwest`, `jaq`, `regex`, `toml`, `serde`. Streamable HTTP in v1.x for a team server; the core does not depend on the transport |
| 3 | Sources are declared in config, not compiled in | Built-in presets as data; new backend = new file. [sources.md](docs/sources.md) |
| 4 | A backend query is only a coarse prefilter | Exact matching runs in the core, so one profile gives one result on any backend; `max_messages` per fetch, row filters pushed down |
| 5 | Profiles are pure config | No code escape hatch in v1. Proven on one domain so far; a second domain must fit before the format is frozen. [profiles.md](docs/profiles.md) |
| 6 | Pseudonymization is mandatory and lives in the server | Keyed HMAC tokens, 48 bits, canonical values, per-process epochs; no value map stored. [obfuscation.md](docs/obfuscation.md) |
| 7 | No raw search tool for the model | urdr never hands out raw data; that the model has no other path to the logs is the operator's job. [threat-model.md](docs/threat-model.md) |
| 8 | `regex` crate only (linear time), no lookaround | Patterns run over untrusted log text; lookaround is replaced by a declarative `boundary`; input length and automaton size are capped |
| 9 | Two-stage MCP contract | `timeline` -> summary + `handle`; `messages` / `message` drill into the cache; tokens accepted as input; capped output, never silent truncation. [mcp.md](docs/mcp.md) |
| 10 | Threat model separates boundary from friction | The only boundary against an agent with a shell is a team server; key store, TTY-only reveal and client deny rules are friction. [threat-model.md](docs/threat-model.md) |

## Scope

v1:

- sources: HTTP presets (Graylog, Loki, Grafana data-source proxy), files;
- timeline by key, profiles, checks including `missing` and `latency`;
- pseudonymization with tokens as input and links between profiles;
- schema-described payloads: protobuf (text and binary) and TLV, schemas
  from config;
- MCP tools and a CLI over the same core; profile author tools;
- audit log.

v1.x: Streamable HTTP for a team server, with `reveal` / `token` confirmed by
a passkey in the browser (threat-model.md, "Authentication on the team
server"); Avro payloads.

v2, only when v1 shows the need: metrics context (Prometheus summaries around
a timeline), external-process sources.

Later, on demand: trace sources (Tempo, Jaeger), a Kafka source, WASM source
plugins.

## Acceptance checks for v1

1. Parity: on the prototype's saved fixtures, the Rust engine with the
   ported profile produces the same rows, trace cells and checks as the
   prototype, compared as JSON in a schema urdr defines and the prototype
   writes with `--dump-json`; every difference is explained in a divergence
   file. Runs locally next to the prototype; nothing from it is committed
   here.
2. Leak canary: planted values of every category, encoded variants, spelling
   variants (one value -> one token), injected instructions in fields that
   reach labels, forged tokens; no planted value in any output, error texts
   included.
3. Two response shapes, no backend code: Graylog (rows) and Grafana data
   frames (columns) both go through presets, and no line of the core
   mentions Graylog or Grafana.
4. Second domain: the OpenTelemetry demo (Astronomy Shop) profile is
   expressed without code; it is the public demo. Paper version:
   [profile-astronomy-shop.md](docs/profile-astronomy-shop.md).
5. Every preset passes its integration test against the real engine in a
   container.

## Open questions

None at the moment.
