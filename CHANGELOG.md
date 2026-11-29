# Changelog

## 0.1.0 - 2026-11-29

The first release: a CLI that prepares log data for an LLM, over log files.

### Added

- `urd timeline`, `urd messages`, `urd message`: the summary of one key
  (checks, trace, rows, row links, services) and the sanitized messages
  behind it, from one config directory (`--config-dir`, by default
  `~/.config/urdr/`). `messages` and `message` refuse an open window and,
  with `--expect-messages`, a changed number of messages.
- `urd profile check` (schema, regexes, the example key, group types,
  categories, link targets; `--deny-warnings`) and `urd profile test`
  (golden output over a synthetic fixture, `--update`).
- File sources: JSONL of normalized messages, or lines parsed with a
  pattern; search terms of the profile applied as a backend would.
- The profile engine: row origin, binding by entity, group and follow,
  identity, repeated sub-matches, values from fields and from JSON inside
  the text, checks (duplicates, gaps, categories, missing stages, latency),
  links to other profiles.
- Decoding before detection: JSON inside text, escapes, URL encoding,
  base64 (as whole tokens and URL path segments), JWT and Basic credentials,
  up to three layers.
- The sanitizer: detectors for emails, phones, cards, IBANs, JWT, bearer and
  basic credentials, connection strings, secrets after key names, IPs and
  opaque strings, config categories with checksums; allowlists for fields
  and JSON keys; keyed tokens per process that keep links; forged tokens
  escaped; quoted values escaped.
- urdr's own logs on stderr, at the level of `URDR_LOG`.
- Tests: a canary fixture of planted values over every command, property
  tests, cargo-fuzz targets for decoding and sanitizing.

### Not yet

- The MCP server and HTTP sources.
- Revealing tokens: the master secret is random per process.
- Profiles with a sensitive key (`key_category`).
