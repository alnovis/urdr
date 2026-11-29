# Sources

Goal: connect Graylog, Loki, OpenSearch/Elasticsearch, ClickHouse,
VictoriaLogs, Grafana, files and others without recompiling.

## Principle: the backend query is a coarse prefilter

Query languages differ (Lucene, LogQL, query DSL, SQL), and so does matching:
Lucene matches tokens, Loki and ClickHouse match substrings. A source answers
only "give me the messages in this window that probably contain the key" and
may return extra ones. Exact matching (the entity pattern, the profile rules)
runs in the core over normalized messages.

The core first applies the search terms again with the file source's rule,
the reference (`contains` and `prefix` look into the text and every field
value, a field term compares the field exactly), so the result is the
intersection of what the backend returned and the reference rule. The
check only drops messages, never adds them: a backend that matches more
strictly (Lucene by tokens) may give fewer messages than the file source,
never more. Messages fetched by expansion are checked against their own
condition, not the key's terms, which they do not contain.

So a profile does not write a backend query. It says what to look for:

```toml
search = [{ contains = "{key}" }, { prefix = "{key}_" }]
```

and each source type translates that into its own language. A row filter can
be pushed down too, so the backend returns fewer messages instead of the core
dropping them:

```toml
filter_search = { till = { prefix = "{key}_{till}_" } }
```

A search can also name a field, for backends that keep IDs in attributes:

```toml
search = [{ field = "demo.order.id", equals = "{key}" }, { contains = "{key}" }]
```

The source maps the normalized field name back to its own (a term query on
`attributes.demo.order.id` in OpenSearch, `field:"value"` in Lucene, a
structured-metadata filter in Loki). A source that cannot search by field
falls back to `contains`: extra messages are fine, the core matches exactly,
and the header says so, since `contains` on an ID may fetch many more
messages.

Equal means the field's value written as text, as the source gives it: the
JSON number `1042` equals `"1042"`, the string `"01042"` does not. The file
source does exactly this and is the reference; every preset's test checks
the same equality. The field name goes into the backend's query, so it may
hold only dotted names of letters, digits, `_` and `-`, checked at load;
`equals` must use `{key}` in `search` and the filter's group in
`filter_search`.

## Expansion

Some related messages never mention the key. In the OpenTelemetry demo the
payment service logs a charge with a transaction ID only; the link to the
order is the trace. A profile can ask for a second fetch:

```toml
expand = { field = "trace_id", match = '^[0-9a-f]{32}$', max_values = 100 }
```

- Values are taken only from messages the profile matched in the first fetch,
  deduplicated, and each must match `match`. They come from log data and go
  into a query, so this regex does for them what the `key` regex does for
  keys; a value that fails is skipped and counted.
- The second fetch asks for messages whose field equals any of the values,
  in batches, in the same window. It counts toward `max_messages`; more than
  `max_values` values stop the expansion with a notice, never a silent cut.
- One level only: messages from the second fetch are not expanded again.
- The header says what happened: `expanded by trace_id: 12 values, 40
  messages`.

## Limits

- `max_messages` per source (default 10 000). Above it the fetch stops and
  the tool answers with the count and a hint to narrow the window (mcp.md,
  "Errors"). Never a silent cut.
- `max_window` per source (`30m`, `24h`, `7d`), optional in the schema; the
  HTTP presets set one, since a month of a production backend is what the
  limits are there to stop. It shortens the default window: no window means
  the last `min(24h, max_window)`. A window the caller set wider is refused.
- Request timeout per HTTP source.
- `expand.max_values` is at most 1000: every value goes into a query.

## Key safety

The profile's `key` regex is the first defence against injection; escaping is
the second. The default profile limits keys to `^[A-Za-z0-9_.:-]{1,128}$`.

## Normalized message

Everything below the core is reduced to:

| Field | Meaning |
|---|---|
| `time` | UTC; parsed from RFC3339, epoch s/ms/ns, numbers or strings. A timestamp without a zone is read in the source's `tz` (config, default UTC, always explicit in `urd sources`) |
| `service` | string |
| `level` | `error`, `warn`, `info`, `debug`, `unknown`; mapped from source values in config (syslog `3`, `ERR`, `error`, ...) |
| `text` | string |
| `fields` | map; only allowed fields survive, see obfuscation.md |

## Three levels

### 1. Declarative HTTP source (main path)

Most log backends speak JSON over HTTP. A source is described by:

- request: `method`, `path`, `params`, fixed `headers`, and a JSON `body`
  written as a TOML table;
- the query language of `{query}`: `lucene`, `logql` or `sql`;
- auth, from a built-in set: `basic`, `bearer`, `header`, `cookie`; secrets
  come from the key store (threat-model.md), environment variables only as a
  fallback; TLS with a private CA and key pins;
- paging, from a built-in set: `offset` (Graylog, ClickHouse), `cursor`
  (OpenSearch `search_after`), `time` (Loki: move the window start to the
  last timestamp, drop duplicates at the boundary);
- mapping of the response to normalized messages, as one jq expression
  (`jaq`). This is what makes the scheme general: nested or columnar
  responses are flattened without code.

Values reach a request in two layers. The language escapes the profile's
search terms into `{query}`, joined with OR:

| Language | `contains` | `prefix` | `field` | `{key}` |
|---|---|---|---|---|
| `lucene` | `"v"`, a phrase | `v*`, every query character escaped | `path:"v"` | a term, escaped |
| `logql` | one `\|~ "..."` regex alternative | the same (coarse; the core matches exactly) | falls back to `contains` | the body of a LogQL string |
| `sql` | no `{query}`: the key goes as a parameter (`{key:String}` in the SQL, `param_key` in the URL) | falls back to `contains` | falls back to `contains` | the plain value, as a parameter only |

LogQL escapes twice: RE2 first, then the string literal. The place adds the
second layer: a parameter value is URL-encoded; a body is parsed as a tree
and only its string leaves take placeholders, as JSON string content, so a
value can never leave its string. A leaf that is exactly `{limit}` becomes
a number, and a leaf that is exactly `{from}` or `{to}`
becomes a number when `time_format` is `epoch_s`, `epoch_ms` or `epoch_ns`
(Grafana and OpenSearch range queries want numbers); otherwise times are
RFC 3339 in UTC. The path and headers take no placeholders at all, so
nothing from a key or a log reaches them. Placeholders are `{query}`,
`{key}`, `{from}`, `{to}` and `{limit}` (the source's `page_size`, required
with it), and with paging `{offset}` or `{cursor}`; `{{` and `}}` are
literal braces. A leaf that is exactly `{offset}` becomes a number too. A request that uses neither `{query}` nor `{key}` is refused:
it would fetch every message.

Auth secrets come from environment variables named after the source:
`URDR_SOURCE_<NAME>_TOKEN` for `bearer`, `header` and `cookie`,
`..._USER` and `..._PASSWORD` for `basic`, the name upper-cased with `-`
as `_`. Two sources whose names give the same variables (`graylog-qa` and
`graylog_qa`) are refused at load: credentials of one environment must never
reach another. A missing variable is named in the error, never its value.
Credentials over plain `http` are allowed only to localhost.

The client never follows a redirect: a 3xx from a log backend is a
configuration error, and following it could hand credentials to another
host. It uses no proxy: `HTTPS_PROXY` and the like are ignored on purpose,
and a proxy will be set only by an explicit field of the source, which does
not exist yet. It has a `timeout` (default `30s`), and reads at most
`max_page_bytes` (default 8 MiB) of a response, counted after decompression;
a larger page is refused with a hint to lower the page size. TLS checks the
chain against the system roots and `ca` (a private CA, or a self-signed
certificate), and the host name; `pins` adds a list of SHA-256 hashes of the
server key's SubjectPublicKeyInfo, as curl writes them (`sha256//<base64>`),
one of which must match. The pin is checked in the TLS handshake, before any
request is sent, and a list lets a key be rotated without downtime. Errors
say which step failed and the HTTP status, never what the backend answered.

#### Mapping

`map` is one jq expression (jaq) from the response to messages. Every
output is an object with `time`, `service` and `text`, and optionally
`level` and `fields` (an object); any other key is an error, so a typo
does not vanish. Defaults are written in the expression
(`service: ($s.app // "unknown")`), never invented by the core. `level` is
a name or a syslog number, mapped as for files; without it, `unknown`.

`time` is RFC 3339, a date and time without a zone (read in `tz`), or a
number in `time_unit` (`s`, `ms`, `us`, `ns`); a string of digits counts as
a number, and a fraction is kept. Numeric time without `time_unit` is an
error at the fetch, never a guess by magnitude: a unit three orders off
moves a message out of the window. `time_unit` is separate from
`time_format`, which writes `{from}` and `{to}` into the request: one
backend may take nanoseconds and answer in milliseconds.

The expression is compiled when urdr starts, and a mistake is reported with
its line and column. Its library has no `env` and `$ENV` (the environment
holds the sources' secrets), no `debug`, `stderr`, `halt` or module loading.
The response is parsed with a nesting limit of 128; a deeper one is refused
as not JSON instead of overflowing the stack. At most `max_messages`
outputs are taken; one more refuses the fetch, which also stops an endless
generator. An expression that loops without output is a configuration
error the core does not catch. Errors give the number of the output and
what is wrong with it (`map output 12: no text`); a runtime error of jq
quotes values from the data, so only `map failed at output 12` is shown.

#### Notices

What a fetch did that changes how to read the result goes into the header,
one `notice:` line each, from fixed templates:

- a field search sent as `contains` because the query language has none;
- `page is full (page_size N) and the source has no paging`: as many
  messages as `page_size` (the value of `{limit}`) from a source without
  `paging`, so the backend may have cut the page;
- messages outside the window, dropped with their count and the farthest
  distance: within a second they are `at the window edges` (backends differ
  on whether the end is included); from 30 minutes on the line adds `check
  tz of source X`, since a whole number of hours is almost always a zone.

#### Paging

`paging` asks for the next page in one of three ways; each needs
`page_size` and `{limit}` in the request, and its placeholder is allowed
only with it:

- `{ kind = "offset" }`: `{offset}` is the number of messages fetched so
  far (Graylog, ClickHouse).
- `{ kind = "cursor", cursor = '<jq>' }`: the jq expression takes the
  continuation from a response (`.hits.hits[-1].sort` for OpenSearch
  `search_after`), compiled at start like `map`. `{cursor}` must be the
  whole value of a parameter or of an object member in the body, checked at
  load: on the first page there is no cursor and that member or parameter
  is left out whole. In the body it takes the cursor's JSON value; in a
  parameter a string goes as is, anything else as JSON text.
- `{ kind = "time" }`: the next page starts at the latest time of the page
  before, so the request must use `{from}` (Loki). The messages at that
  time which the page before already brought are dropped by their internal
  id (the content hash with the number of the occurrence), so truly
  identical messages are counted right: two seen and three returned keep
  the third. It needs the backend to answer in ascending time
  (`direction=forward` for Loki); a page cannot show the order, since Loki
  orders by stream, so the presets set it.

Paging ends at a page with fewer than `page_size` messages, an empty page,
or no cursor (nothing, or `null`). It never loops: a full page that lies
entirely at the current time refuses with `more than page_size N messages
share one timestamp; raise page_size (up to the server limit) or narrow the
window` (Loki caps a response with `max_entries_limit_per_query`), and with
offset or cursor paging a page that repeats the page before refuses too.

Cursor paging is stable only when the sort breaks ties: the time and then
`_doc`, or better a point in time with `_shard_doc` in OpenSearch. Without
that, pages may repeat documents, which the check above catches, or skip
them, which nothing catches; the OpenSearch preset must sort so.

Limits hold for the whole fetch. `max_messages` counts the messages of all
pages. `max_requests` is the number of requests a timeline may send to the
source: the main fetch, its retries and the batches of expansion; by
default twice the pages `max_messages` takes plus ten
(`ceil(max_messages / page_size) * 2 + 10`, 12 without `page_size`).
`max_fetch_time` (default `120s`, at least `timeout`) bounds the whole
fetch, pauses included, so an MCP client's own timeout does not cut the
call without a word; past it the fetch refuses with `fetch from source X
exceeded 120s; narrow the window`. Requests go one at a time.

A 429 or 503 answer is asked again, three attempts in all, within the
budget and the fetch time: after `Retry-After` when it gives seconds (at
most 30), otherwise after 1 and then 2 seconds. A `Retry-After` written as
an HTTP date is not read and gets the default pauses. Other statuses are
not repeated.

A source has one client per session, made at its first fetch: its secrets
are read from the environment then, so a changed variable needs a restart,
and its connections stay open for the next pages and timelines.

Example (Loki):

```toml
[source.loki-dev]
type = "http"
url = "https://loki.example"
tz = "UTC"
query = "logql"
time_format = "epoch_ns"
time_unit = "ns"
max_window = "7d"
auth = { kind = "bearer" }          # URDR_SOURCE_LOKI_DEV_TOKEN
request = { method = "GET", path = "/loki/api/v1/query_range",
            params = { query = '{{job=~".+"}} {query}', start = "{from}",
                       end = "{to}", direction = "forward",
                       limit = "{limit}" } }
page_size = 1000
paging = { kind = "time" }
map = '''
  .data.result[] | .stream as $s | .values[]
  | { time: .[0], service: $s.app, level: $s.level, text: .[1] }
'''
```

ClickHouse takes the key as a query parameter (`{key:String}` in SQL,
`param_key=` in the URL), never spliced into SQL text.

### 2. Built-in file source

JSONL in the normalized form, and line logs parsed with a regex with named
groups. Also replaces the prototype's save/replay of raw messages and serves
as test fixtures.

```toml
[source.app]
type = "file"
path = "/var/log/app.log"
format = "lines"                   # or "jsonl"
pattern = '^(?P<time>\S+ \S+) (?P<service>\S+) (?P<level>\w+) (?P<text>.*)$'
tz = "UTC"
```

- `time`, `service` and `text` are required groups, `level` is optional.
  Time is RFC 3339 with an offset, a date and time without one (read in
  `tz`), or an epoch number in seconds, milliseconds, microseconds or
  nanoseconds, told apart by magnitude. Levels map from names and syslog
  numbers (`ERR`, `warning`, `3`, ...); anything else is `unknown`.
- A line the pattern does not match continues the message before it, as a
  stack trace does; such a line at the start of the file is an error.
- The file is read whole on every fetch; the window and the search terms
  filter it as coarsely as a backend would, and more than `max_messages`
  matching messages refuse the fetch with their count.

### 3. External process (escape hatch, v2)

For what does not fit HTTP + jq: `kubectl logs`, journald, cloud APIs with
request signing. The server runs a command from config, writes the request as
one JSON line to stdin and reads normalized messages from stdout. Any
language works. The plugin then holds credentials and network access itself;
the docs must say so.

Rejected: dynamic libraries (unstable Rust ABI, `unsafe`, fragile). Deferred:
WASM components (sandboxed, host does HTTP and keeps credentials, but a heavy
dependency); revisit when third parties write plugins.

## Testing presets

Translating `contains` / `prefix` into a backend's language is easy to get
wrong (Lucene tokenization, Loki substrings). Every preset has an integration
test against the real engine in a container (Graylog, Loki, OpenSearch,
ClickHouse): known messages in, the same normalized messages out, including
keys with characters that need escaping.

## Grafana

`/api/ds/query` is a plain POST; the response is data frames (columns in
`schema.fields`, values in `data.values`, one array per column). jq turns
columns into rows, so Grafana is a preset, not a source type.

Gives: one credential (a service account) for every data source behind
Grafana, with Grafana enforcing permissions; logs and metrics through the same
mechanism.

Catches:

- the query body depends on the data source behind Grafana (`expr` for Loki,
  `query` for Elasticsearch, `rawSql` for ClickHouse), and so does escaping;
- the frame shape depends on the plugin (Loki: `labels`, `Line`, `tsNs`);
- Grafana limits rows (`maxLines`, `size`) and `ds/query` has no cursor, so
  paging is by time.

Hence presets come in pairs: `grafana-loki`, `grafana-clickhouse`,
`grafana-prometheus`, ...

Grafana with only Prometheus behind it is already enough to test the
`ds/query` -> frames -> jq path on real data, before any logs are connected.

## Presets

Built into the binary as TOML files: `graylog`, `loki`, `opensearch`,
`clickhouse`, `grafana-loki`, `grafana-prometheus`, `files`. A user copies a
preset and overrides fields, or drops a new file into the config directory
(`~/.config/urdr/`).

## Metrics (v2)

Prometheus has no per-key data (keys are not labels), so it cannot build a
timeline. It can tell the state of the system at the moments of the timeline.
A `context(handle)` tool takes the services and the window from a built
timeline and runs PromQL templates from config:

```toml
[[metric]]
label = "restarts"
query = 'increase(kube_pod_container_status_restarts_total{container="{service}"}[5m])'
```

and returns a summary tied to trace events, not raw series. Service names in
logs and in metric labels rarely match, so config maps them.

Until then, ad-hoc metric questions are served by `grafana/mcp-grafana`
connected next to this server in the client -- with metrics data sources only.
Given a logs data source it hands out raw lines and bypasses urdr
(threat-model.md, "Operator responsibilities").
