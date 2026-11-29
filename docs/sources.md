# Sources

Goal: connect Graylog, Loki, OpenSearch/Elasticsearch, ClickHouse,
VictoriaLogs, Grafana, files and others without recompiling.

## Principle: the backend query is a coarse prefilter

Query languages differ (Lucene, LogQL, query DSL, SQL), and so does matching:
Lucene matches tokens, Loki and ClickHouse match substrings. A source answers
only "give me the messages in this window that probably contain the key" and
may return extra ones. Exact matching (the entity pattern, the profile rules)
runs in the core over normalized messages.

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
value can never leave its string. A leaf that is exactly `{from}` or `{to}`
becomes a number when `time_format` is `epoch_s`, `epoch_ms` or `epoch_ns`
(Grafana and OpenSearch range queries want numbers); otherwise times are
RFC 3339 in UTC. The path and headers take no placeholders at all, so
nothing from a key or a log reaches them. Placeholders are `{query}`,
`{key}`, `{from}` and `{to}` (paging adds its own); `{{` and `}}` are
literal braces. A request that uses neither `{query}` nor `{key}` is refused:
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

Time paging has a trap: if more than `limit` messages share one timestamp,
the window start does not move. The engine detects a page that does not
advance and switches to offset paging within that timestamp, or refuses with
an explanation; it never loops.

Example (Loki):

```toml
[source.loki-dev]
type = "http"
url = "https://loki.example"
tz = "UTC"
query = "logql"
time_format = "epoch_ns"
max_window = "7d"
auth = { kind = "bearer" }          # URDR_SOURCE_LOKI_DEV_TOKEN
request = { method = "GET", path = "/loki/api/v1/query_range",
            params = { query = '{{job=~".+"}} {query}', start = "{from}",
                       end = "{to}", direction = "forward" } }
paging = { time = { limit = 1000 } }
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
