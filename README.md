<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/banner-dark.png">
  <img alt="urdr" src="docs/images/banner.png">
</picture>

[![CI](https://github.com/alnovis/urdr/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/alnovis/urdr/actions/workflows/ci.yml)
[![Engines](https://github.com/alnovis/urdr/actions/workflows/engines.yml/badge.svg?branch=main)](https://github.com/alnovis/urdr/actions/workflows/engines.yml)
[![Crates.io](https://img.shields.io/crates/v/urdr)](https://crates.io/crates/urdr)
[![MSRV](https://img.shields.io/crates/msrv/urdr)](Cargo.toml)
[![License](https://img.shields.io/crates/l/urdr)](#license)
[![CodeQL](https://github.com/alnovis/urdr/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/alnovis/urdr/actions/workflows/codeql.yml)
[![Quality Gate](https://sonarcloud.io/api/project_badges/measure?project=alnovis_urdr&metric=alert_status)](https://sonarcloud.io/project/overview?id=alnovis_urdr)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=alnovis_urdr&metric=coverage)](https://sonarcloud.io/project/overview?id=alnovis_urdr)

urdr prepares log data for an LLM. Given one key -- an order number, a
transaction ID, a user ID -- it collects the messages that mention it across
services, rebuilds the path the key took through the pipeline, runs checks,
pseudonymizes sensitive values and returns a compact text the model reads in
one pass. One binary, `urd`, is both an MCP server and a command line.

Log MCP servers hand the model raw lines from one backend. urdr answers one
question -- "what happened to this order" -- across services and backends,
without sending personal data or secrets to the model provider.

## What it gives

- **The path of one key, sized for a model.** Delays, rejections, repeats,
  gaps and missing stages across services, built for pipelines where trace
  context is lost (queues, batch jobs, legacy) and keys outlive a single
  trace.
- **Pseudonymization that keeps links.** The same value gets the same token
  everywhere in a session, so the model still sees that two services handled
  the same buyer, and follows a related key by its token without ever seeing
  the value.
- **Deny by default.** Fields and JSON keys pass only if a profile allows
  them. Encoded bodies -- JSON in text, base64, URL encoding, JWT, escaped
  bytes -- are decoded before detection, and detectors find emails, phones,
  cards, IBANs, credentials, values after personal key names and opaque
  strings.
- **Values stay with a person.** A token turns back into its value only at a
  terminal, after a confirmation, never through a tool. A sensitive key is
  asked from the person, not taken from the model. Every fetch, page and
  reveal goes to an audit log.
- **Any backend, no code.** Graylog, Loki, Grafana, OpenSearch, ClickHouse
  and log files go through presets written as data; a new backend is a new
  file.
- **It never calls a model.** urdr only prepares data; which model reads it,
  local ones included, is the client's choice.

## How it works

```mermaid
flowchart LR
    cc["Claude Code"] -->|"MCP, stdio"| mcp["urd mcp"]
    other["any MCP client"] -->|"MCP, stdio"| mcp
    you["You"] -->|"timeline, messages, reveal"| cli["urd CLI"]
    mcp --> core["profile engine, checks, sanitizer"]
    cli --> core
    core -->|"HTTP"| backends["Graylog, Loki, Grafana,<br/>OpenSearch, ClickHouse"]
    core --> files["log files"]
```

A source describes one backend ([sources.md](docs/sources.md)). A profile
describes one pipeline: how to find the key, which service is which stage,
what to check, which fields may reach the model
([profiles.md](docs/profiles.md)). The model calls `timeline` with a profile,
a key and a source, gets a summary and a handle, and drills into the
messages behind it with `messages` and `message` ([mcp.md](docs/mcp.md)).

## Quick start

```bash
cargo install --locked urdr
```

or take the archive for your platform (Apple Silicon or x86_64 Linux) from
[Releases](https://github.com/alnovis/urdr/releases)
([details](docs/install.md#from-a-release)).

Describe a source in `~/.config/urdr/sources/` and a profile in
`~/.config/urdr/profiles/`; [profiles/store](profiles/store) is an example
profile with its fixture. Then look at a key yourself and connect the agent,
for example Claude Code:

```bash
urd timeline --profile orders --key 1042 --source app
claude mcp add --scope user urdr -- urd mcp
```

Before the first session, read [docs/connecting.md](docs/connecting.md):
where the secrets of sources go, and the deny rules that keep the agent's
shell away from what urdr hides.

## Demo

[demo/](demo) is a config directory for the OpenTelemetry demo (Astronomy
Shop): a source over its OpenSearch logs, a profile for one order through
checkout, payment, the email, accounting and fraud detection, and golden
scenarios recorded from the running demo, an overloaded Kafka queue with
its latency and duplicates among them. The scenarios run without the demo:

```bash
urd profile test --config-dir demo demo/fixtures/kafka-queue-problems
```

[demo/README.md](demo/README.md) covers the stand the demo runs on, a
timeline of a real order and recording a scenario.

## Status

Before 1.0. The MCP server, the command line, the presets and the sanitizer
work; the second domain, the OpenTelemetry demo, is expressed in the
profile format, which is frozen since 0.4.0 and changes only by additions
([docs/releasing.md](docs/releasing.md)). What
changed in each release is in [CHANGELOG.md](CHANGELOG.md).

## Documentation

| Document | What it covers |
|----------|----------------|
| [Install](docs/install.md) | Cargo, building from source, where files live, upgrading |
| [Connecting an agent](docs/connecting.md) | Claude Code and other MCP clients, secrets, deny rules |
| [Usage](docs/usage.md) | The command line: timeline, messages, the interactive session, reveal, sources, profiles |
| [Sources](docs/sources.md) | Backends, presets, secrets, transport, checking a source |
| [Profiles](docs/profiles.md) | The profile format: key, rules, rows, checks, layout |
| [MCP](docs/mcp.md) | Tools, pages, budgets, handles, tokens as input, the CLI next to them |
| [Pseudonymization](docs/obfuscation.md) | Detectors, tokens, allow lists, decoding, revealing |
| [Threat model](docs/threat-model.md) | What urdr protects, where the boundary is, the audit log |
| [Architecture](docs/architecture.md) | Decisions, the two lanes, crates, invariants |
| [Development](docs/development.md) | Checks, tests, engines, CI |
| [Releasing](docs/releasing.md) | What a version number promises, how a release is cut |

## Name

Urdr (Urd) is the norn of the past: the name means "what has happened",
which is the question the tool answers. The crate and repository are `urdr`
(`urd` is taken on crates.io); the binary is `urd`, as ripgrep's is `rg`.

## Trust & Discovery

Scores and listings from third-party services. They come from automated
checks and are not a security audit.

[![urdr MCP on mcprush](https://mcprush.com/badge/urdr-mcp/score.svg)](https://mcprush.com/to/urdr-mcp?ref=badge)

## License

MIT OR Apache-2.0, at your option: [LICENSE-MIT](LICENSE-MIT),
[LICENSE-APACHE](LICENSE-APACHE).
