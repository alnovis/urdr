# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html),
with the rules for what counts as breaking in [docs/releasing.md](docs/releasing.md).

## [Unreleased]

## [0.6.2] - 2026-12-12

### Fixed

- A URL or file path of words and numbers (`.../documents/1796907928/1776`)
  went out as one `opaque` token when its length let it decode as base64,
  about one path in four: a run of letters, digits and `/` was judged whole
  as base64 before being split at `/`. A run with two names between its `/`
  is now split as a path, and only its high-entropy parts are hidden.

## [0.6.1] - 2026-12-12

### Fixed

- A message text written with escapes (`\320\263`, `%E2%84%96`) went out
  as one `opaque` token when a character the Unicode step changes, such as
  U+2116 (becomes `No`), a ligature or a zero-width space, came before a
  value after a secret or personal key name, or a quoted value under
  `quoted_values = "hidden"`: the value was looked for in the decoded text
  at an offset counted before normalization. It is now placed and hidden
  alone, and the rest of the text is shown.

## [0.6.0] - 2026-12-11

### Added

- `key_shown = "scanned"` in a profile shows the key in the header through
  the detectors of personal data and secrets, as the audit log writes it,
  while the source is searched by the key as written; the hints to call
  again ask for the key instead of repeating it. Refused with
  `key_category`. `window = "explicit"` refuses a fetch without both
  `from` and `to`; pages of a handle read its window, and `profiles` says
  the window is required. Both are for a profile keyed by a phrase. A
  link to a profile with `key_shown = "scanned"` is dropped and counted in
  `links dropped`, and `urd profile check` warns about it. See
  docs/profiles.md, "Phrase keys".
- `quoted_values = "hidden"` in `config.toml` or a profile hides a value
  in `"..."` or `'...'` after a key in message text: one `opaque` token
  (a credential to `urd reveal`), or a detector's token when one takes the
  whole value. A secret or personal key name keeps its detector, a quoted
  JSON object or array alone goes by paths, and the value is bounded by
  the text as written. `text_keys` in a profile names keys whose quoted
  values stay shown. Off by default; the stricter of the two settings
  applies. `urd profile check` warns about settings that change nothing
  and about a name in `text_keys` a detector of key names takes anyway.
  See docs/obfuscation.md, "Quoted values".

### Fixed

- `message` did not fold the stack frames of a message text written with
  escapes (`\"`, `\uXXXX`) when a secret or personal value was in it: the
  text went out as text with decoded payloads, which `[[fold]]` does not
  read.

## [0.5.1] - 2026-12-11

### Fixed

- A value after a secret or a personal key name (`password`, `token`,
  `operatorName`, ...) kept that protection only when written plainly:
  base64 or URL-encoded, as `password="<base64>"`, `operatorName:
  <base64>` or `?password=Ivan%20Petrov` in a query string, it was shown
  decoded and in clear. A quoted secret was hidden only up to its first
  space, so a passphrase of several words showed after its first word.
  The value is now bounded by the text as written and hidden whole,
  whatever it decodes to, JSON included; the escapes `\"`, `\'` and `\\`
  stay inside a quoted value. See docs/obfuscation.md, "Built-in
  detectors".

## [0.5.0] - 2026-12-11

### Added

- `[[fold]]` in a profile folds stack traces in `message`: a run of frames
  becomes `... N frames`, a single frame `... 1 frame`, keeping the
  exception, each cause (a line `cause` matches, even when `frame` matches
  it too), the first frames of each cause and frames `keep` matches, with
  a line under the message that counts them. `message(..., full=true)` and `urd message
  --full` print the message as before; `messages` and `contains` do not
  change. See docs/profiles.md, "Folded stack traces".
- `inline_messages = N` in a profile ends `timeline` with `## Messages`,
  the cards of a handle of 1 to N messages (the expansion's included):
  the first line of each, in time order, with the ids of `messages`. Cut
  by the budget, the section keeps its block closed and says
  `next: messages(h-..., offset=K)`. `card_width` (80 to 1000, 200 by
  default) sets the width of a card here and in `messages`, cut before a
  token, never inside it; without it `messages` cards are as before. Both
  keys, like `[[fold]]`, are refused under the profile's own
  `rules-only`; under `rules-only` from `config.toml` `urd profile check`
  warns and they have no effect. See docs/profiles.md, "Messages in the
  timeline".
- `edge_messages = true` in a profile shows the first and the last
  message of the handle after the `timeline` header when the cards of
  `inline_messages` do not all show: more than N messages, no
  `inline_messages`, or a section the budget cut. The block keeps the ids
  of `messages`, is never cut and counts against the budget, the sections
  after it laid out in what it leaves. See docs/profiles.md, "Messages in
  the timeline".

### Changed

- `timeline(handle, unattached)` on a handle where every event found a
  row says `no events without a row; messages that make no event are not
  counted` instead of `no events from 0: the handle has 0`, so an empty
  page is not read as every message belonging to a row.

## [0.4.0] - 2026-12-08

### Added

- The profile format is frozen: from this release it changes only by
  additions, a new key or a new value of a key whose default keeps what
  every profile that loaded before does. See docs/releasing.md,
  "Configuration".
- `urd profile test` runs scenarios: a directory with `scenario.toml`
  instead of `profile.toml` names a profile of `--config-dir`, its own key
  and, optionally, its window, so several fixtures share one profile. The
  old directories run as before. See docs/profiles.md, "Tools for profile
  authors".
- `demo/`: the OpenTelemetry demo (Astronomy Shop) as a config directory,
  a stand for it (Helm values within a fixed CPU and memory budget,
  volumes for its data), a source reading its OpenSearch logs, the
  `astronomy-shop` profile and three golden scenarios recorded from the
  running demo: `normal`, `kafka-queue-problems` (latency and duplicates)
  and `missing`. See demo/README.md.

### Changed

- **Breaking for profiles.** A rule's `category` is now `tag`, and the
  check of kind `category` is now `kind = "tag"` with `tag`: the word
  category is kept for categories of data (`[categories]`, `key_category`,
  `{ category }` in `[types]`, `correlate`). A profile with the old keys is
  refused at load (`unknown field`). To migrate, in every `[[rule]]`
  replace `category = "..."` with `tag = "..."`, and in every `[[check]]`
  replace `kind = "category"` and `category = "..."` with `kind = "tag"`
  and `tag = "..."`. A tag check without a `title` is still named by its
  tag. See docs/profiles.md, "Reference".
- **Breaking for profiles.** What a profile wrote that silently did
  nothing is refused at load, each problem at its place: `bind` without
  `outcome` or the reverse; `label`, `tag` or `each` on a rule that makes
  no event; `role = "origin"` under `create = "mention"`; a group in
  `[row] required` the row does not have when it is made, in `identity` or
  `links` that no pattern defines, in `backfill` that the `[entity]`
  pattern lacks; a `tag` check no event-making rule carries; a `correlate`
  name of no declared category. A profile that loaded before and
  is refused now did nothing with those lines: remove them or make them
  whole. `urd profile check` also warns on `expand` with no rule
  `bind = "expand"`. See docs/profiles.md, "Tools for profile authors".
- `urd profile check` prints the line and column of every problem and
  warning of the profile, as it did for TOML errors:
  `path:line:column: rule 3 match: ...`, so two rules with the same mistake
  are told apart. The message after the position is as before; a problem
  that is not in the profile file (`config.toml`, the source of
  `--source`, a missing `description`) has no position. See
  docs/profiles.md, "Tools for profile authors".
- `messages` with `contains` says where a card matched when the card does
  not show it: past its first 200 characters or in its fields. A line
  under the card, `match: ...` or `match in fields: ...`, holds the first
  match and up to 40 characters around it, never cutting a token. What
  matches is unchanged. See docs/mcp.md, "Filters work on pseudonymized
  text only".
- A `timeline` section the layout asks for that has nothing to show says
  why in one line instead of being left out: `no rows: ...` by how the
  profile makes rows, `no rows from offset N: the handle has M` past the
  last row, `no findings`, and `no tokens shared between rows` with
  `correlate`. The store golden gains its empty row links, the demo's
  `normal` its empty checks. See docs/mcp.md, "Sections".

### Fixed

- A rule's `root` now names the JSON in the text for the card and the
  services section too, as it did for the rule's groups: cards took only
  the service's `[[json_root]]`, so with a rule's root alone the JSON was
  hidden in the card and `service_values` under it found nothing. The
  root comes from the rule the engine applied to the message; a message
  of an expansion fetch takes it only from an expansion rule. See
  docs/obfuscation.md, "Allow-list paths".
- A profile whose rule names JSON in the text by a `root` other than the
  `[[json_root]]` of a service the rule can match is refused at load: a
  category written under the service's name did not protect the value the
  rule read under its own, and the row showed it open. A rule without
  `service` is checked against every `[[json_root]]`. See
  docs/obfuscation.md, "Allow-list paths".
- Events that found no row were printed only when a check pointed to one,
  though profiles.md promised them kept and shown: a `passed` event or a
  note whose row started before the window vanished. A `## Unattached`
  section now follows the rows (it comes with `rows` in `layout`), also
  when no row was made, and goes on by its own cursor:
  `timeline(handle=..., unattached=N)`, `urd timeline --unattached N`. The
  store golden gains a note and a rejection that found no row. See
  docs/mcp.md, "Sections" and "Budget".
- serde_json 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650): JSON from a
  log backend is untrusted input, and parsing it could overflow the stack.

## [0.3.2] - 2026-12-05

### Changed

- Times in output carry their date by the days of the handle's messages,
  the expansion's included, no longer by the window asked: a day's data
  asked from midnight to midnight no longer repeats the date in every
  line. All messages on one day: the header says `N messages on
  2026-11-25`, a page of `messages` starts with `messages on 2026-11-25
  UTC`, and times are times of day. Several days: every absolute time has
  its date, in `messages` cards too, which showed none before. A page or
  a filter never changes how times read; a `message` card keeps its date,
  and the window in the header stays the one asked.

## [0.3.1] - 2026-12-05

### Changed

- The password of `basic` auth set empty, in the environment or as a
  systemd credential, is no longer taken for missing: it goes to the
  server, and whether the server accepts it depends on its settings, so a
  user without a password, such as ClickHouse's `default`, can be used.
  A password not set at all, and any other secret set empty, are missing
  as before. `urd sources` and `urd secret list` show such a password as
  `environment (empty)` or `systemd credential (empty)`; `urd secret set`
  still takes no empty value.

## [0.3.0] - 2026-12-05

### Upgrading

Two changes need a look before installing:

- Personal key names: the whole keys `operator`, `cashier` and `buyer`
  and the endings `inn`, `snils`, `fio`, `patronymic` and `documentdata`
  are no longer built in, so without config their values reach the model
  open. Add them to `person_keys` and `person_key_endings` in
  `config.toml` before updating (see Changed).
- ClickHouse: the `clickhouse` preset now searches by the profile's
  `search`, so a profile with an empty `search` reads the whole window
  and a field term names a column. A source with a query of its own that
  keeps the preset's `map` adds `toUnixTimestamp64Nano(Timestamp) AS
  TimestampNs` to its SELECT (see Changed and Fixed).

### Added

- `service_values` in a profile: the services section shows, per service,
  the values of the named fields with their first and last time and
  message count, messages without the field, and the first three and last
  seven of many values, so a deploy or a move is seen without opening
  messages one by one. Values are what `message` shows for the field;
  `urd profile check` refuses paths output would not print by name and
  warns when the section or the fields cannot appear.
- `urd sources NAME --show`: the settings a source runs with, each with
  where it comes from (its file under `sources/`, its preset, the default),
  offline and without the key store; of the request only names, never
  values.
- Presets of the config directory, `presets/<name>.toml`: what several
  sources on one backend share, on top of a built-in preset, with new
  defaults for its parameters.
- `filter = { field, equals }` on a source: sent with every query (Lucene
  only) and checked exactly on every message, so environments on a shared
  backend become one preset and a filter each.
- `records` with `[mapping]` on an HTTP source, instead of `map`: jq takes
  the records out of the answer, and a table names the fields of time,
  service, level and text, each the first that holds a value, and what
  to drop from `fields`. A `map` of a source's own still wins over a
  preset that reads by records.
- `credentials = "<set>"` on an HTTP source or its preset: sources on one
  account share `URDR_CREDENTIALS_<SET>_*` instead of a copy each.
  `urd secret set` and `remove` take `--credentials <set>`, `remove`
  takes `--own` for a source's own secret after it moved to a set, and
  `urd secret list` shows a secret of a set once with its sources. A
  source without `credentials` reads its own secrets as before.
- A `sql` source whose template carries `{query}` gets the profile's
  search terms as one condition in parentheses, joined with OR, every
  value and map key bound as a ClickHouse query parameter
  (`param_urdr_q0` on), never written into the SQL: a field term is a
  column compared as text, text is looked for in `Body`, and the
  expansion runs. `[fields]` searches a column (`{ field = "TraceId" }`)
  or one key of a map column (`{ field = "LogAttributes", entry =
  "order.id" }`), the key required to be there. A template without
  `{query}` works as before.
- Logical field names: `[fields]` on an HTTP source names its fields
  apart from the collector's (`read`, and `search` as a field term, as
  text, or for LogQL as a value of the JSON line, `{ json = "<path>" }`,
  which Loki extracts and compares with no line filter before it),
  `field_names = "logical"` in a profile uses those names, and
  `urd profile check --source <name>` checks the pair before any request.
  `timeline`, its expansion and the data probe of `urd sources --check
  --profile` search by the names the source declares for the backend and
  check every record exactly under logical names; a pair the check
  refuses, they refuse before the key, the credentials and any request.
  A field searched as text, as declared, gets a notice in the `timeline`
  header; the data probe prints counts only, and for each field the
  source declares, in how many of the messages it kept the field is
  found and how many held it as an object or an array, left out. A
  record under logical
  names holds only the declared scalar fields, each keeping the
  protection its collector's keys gave it (categories, secret and person
  key names, a protected key above it).

### Changed

- The `clickhouse` preset searches by `AND {query}` instead of the key in
  `Body`: a profile's `search` and the expansion work on ClickHouse, a
  field term of a profile is a column, compared as text, and a profile
  with an empty `search` reads the whole window. A profile searching
  `contains = "{key}"` fetches what it did. `param_key` stays for a
  source's own query that reads `{key:String}`.
- A group a rule reads from a field keeps that field's protection in the
  report, as the message card has it: a category of the path or a secret
  or person key name prints a token of that category whatever the group's
  type; a protected key above the field, a value read whole that holds a
  JWT, credentials or decoded JSON, two categories for one value or a field
  no longer found print `<hidden>`, counted as `report values hidden N`.
  A type still decides whether and how an open value is shown. A group
  holding the field's whole value shows the card's token for it, made
  past any decoding. A link whose value is protected
  is left out unless its target takes that category as its key, and a
  missing range of a gaps check is not shown when a number around it was
  read from a protected field. `<hidden>` joins the marks a profile's
  printed text may not hold.

- The built-in personal key names keep only those that name personal
  data in any system: names (by role too, such as `payerName`), dates of
  birth, passports, citizenship and addresses. Keys whose meaning depends
  on the system are no longer built in: whole keys `operator`, `cashier`
  and `buyer`, and endings `inn`, `snils`, `fio`, `patronymic` and
  `documentdata`. Without config their values are no longer tokens. To
  keep them hidden, add to `config.toml` before updating (into the lists
  already there, if any):

  ```toml
  person_keys = ["operator", "cashier", "buyer"]
  person_key_endings = ["inn", "snils", "fio", "patronymic", "documentdata"]
  ```
- The `graylog` preset reads by `records` and `[mapping]` instead of a
  `map`; `service_field` and the fields kept are as before. What a message
  shows changes in three cases: an empty service field gives `unknown`
  instead of an empty name; a number in the service or the text field is
  read as text, where the map refused it; a text of spaces only is passed
  over and the text is empty. A source with a `map` of its own keeps it.

### Fixed

- The `clickhouse` preset reads the time of a message as nanoseconds since
  the epoch, so a server or a column in any time zone gives the moment
  itself; before, the time came back as text in the server's zone and was
  read as UTC, which moved every message of a server outside UTC by its
  offset. A source with a query of its own that keeps the preset's `map`
  adds `toUnixTimestamp64Nano(Timestamp) AS TimestampNs` to its SELECT;
  until then its `Timestamp` is read in the source's `tz`, as before.
- A field path of a rule (`fields.<group> = { field }`) no longer reads
  inside a JWT or Basic credentials. The sanitizer never went there, so a
  path could name a value for the engine that output never showed; both
  now follow paths with one matcher.
- The data probe of `urd sources --check --profile` no longer says the
  map was not exercised when the map gave messages and none was kept:
  the line counts them and says how many fell outside the window, were
  left out by the source's filter or did not match the search exactly.

## [0.2.0] - 2026-12-01

The MCP server, HTTP sources, secrets and revealing.

### Added

- The MCP server: `urd mcp` serves `sources`, `profiles`, `timeline`,
  `messages` and `message` over stdio, with instructions for the model.
  Pages are capped and say how to go on; one session serves calls at once,
  and a cancelled call frees its source and leaves no handle.
- HTTP sources declared in config: requests, a jq map of the answer,
  paging within budgets, search by field, expansion of a timeline by a
  field's values, row filters, a retention hint, and a private-network
  transport for hosts without real TLS. Presets for Graylog, Loki, Grafana
  over Loki, OpenSearch and ClickHouse, each tested against its real
  engine.
- `urd sources` describes the configured sources and what each needs;
  `--check` sends each one a request that matches nothing, and `--profile`
  counts what the map makes of the profile's example key.
- Tokens as input: a session takes back the tokens it issued as keys. A
  profile with a sensitive key (`key_category`) asks the person for it,
  through the client's form or at the terminal with echo off, and never
  takes it from the model.
- Secrets: the secrets of sources and the master secret in the system key
  store (`urd secret set`, `list`, `remove`), in systemd credentials or in
  the environment; without a key store the master secret lives in
  `secret/master`, mode 0600.
- `urd reveal` shows the value behind a token at the terminal only, after a
  confirmation; a credential also needs `--credential`.
- An audit log of every fetch, page and reveal, one JSON line each, never a
  value: `~/.local/state/urdr/audit.jsonl`.
- Deny rules for Claude Code in `clients/`.
- `urd timeline --offset` shows the rows of a timeline from the one a cut
  page names.
- An interactive session, `urd timeline -i`: one process for `timeline`,
  `messages`, `message` and `reveal`, with handles, numbers and tokens kept
  in memory, hints in the prompt's own syntax, a sensitive key typed once,
  and Ctrl-C that cancels a fetch and ends nothing else.
- Values after personal key names (`customerLastName`, `billingAddress`) become
  `person` tokens; `person_keys` and `person_key_endings` in `config.toml`
  add names. Dumps of 16 bytes or more as hex pairs become `opaque`, and
  bytes written as `\320\234` or `\xd0\x9c` are decoded before detection.
- Profile descriptions, shown to the model by `profiles`.
- The header says `(fetch complete)`, counts the messages a source returned
  that the search did not match, and says what `hidden` counts.
- Guides: install, connecting an agent, usage, development.

### Changed

- The token scheme is 2 (`tokens 2` in the header): the new `person`
  category changes which token some values get, and `urd reveal` refuses
  tokens of scheme 1.
- A card must fit a payment scheme by its first digits and length; long
  identifiers that pass Luhn by chance are no longer cards.
- Names Kubernetes generates (`api-7d9f8b6c5d-x7k2p`) stay readable instead
  of becoming `opaque`.
- Rust 1.89 or newer is needed (was 1.85).

### Fixed

- The next page of a filtered `messages` call kept the filters out of its
  hint, so following it showed another selection; it repeats them now.
- The `rerun:` line cut the window to whole seconds, dropping a message at
  its edge; it keeps the fraction now.
- A level in normalized JSONL is read as sources write it (`DEBUG`,
  `trace`, syslog numbers); before, one such value failed the whole file.

## [0.1.0] - 2026-11-29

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
