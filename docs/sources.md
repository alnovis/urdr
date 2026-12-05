# Sources

Goal: connect Graylog, Loki, OpenSearch/Elasticsearch, ClickHouse,
VictoriaLogs, Grafana, files and others without recompiling. VictoriaLogs
is not reachable yet: it answers in JSON lines, while the HTTP source reads
one JSON document, and its LogsQL is not among the query languages.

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

Its terms replace the profile's `search` for that fetch (OR would widen
it), so messages without the pattern are not fetched; the header names the
pattern and what drops out. It is correct only when every message of the
filtered rows carries the pattern: otherwise events are lost, or attach
without the `(ambiguous)` the rows of other values would have given
(profiles.md, "Row filters").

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

- Values are taken only from the messages of rows after a first pass of the
  engine (origins, events, mentions; not unattached events), read as a
  field search reads them, deduplicated, and each must match `match` whole.
  The first pass gets the messages in the order and with the internal ids
  the final one gets: at equal times the order decides which events join
  a row, and so which values are taken.
  They come from log data and go into a query, so this regex does for them
  what the `key` regex does for keys; a value that fails is skipped and
  counted.
- More than `max_values` values stop the expansion with a notice, never a
  silent cut by taking the first ones.
- The second fetch asks for messages whose field equals any of the values,
  50 values a request, in the same window, with paging, and with the
  timeline's request budget. It is checked against its own condition (the
  field equals one of the values), not the key's terms, which its messages
  do not contain; messages the first fetch already has are dropped by their
  internal id, taken from the message as the source returned it. Identical
  messages are counted once for all batches, and only those kept, so a copy
  one batch's condition leaves out does not change the id of the copy
  another batch keeps. `max_messages` counts both fetches, each message once.
- Its messages only join rows: as events of rules with `bind = "expand"`.
  They create no row, give no mention and are no event of another rule, so
  the rows are those of the first pass, whose values were fetched. The
  engine then runs once more on the merged messages; one level only, the
  second fetch is not expanded again.
- A source whose request carries no `{query}` (a request with only
  `{key}`, `sql` among them) has nowhere to put field terms and skips the
  expansion. A `sql` template with `{query}` gets the values bound as
  parameters (see the table of languages).
- A source with no field search (LogQL) searches the values as text; a
  trace ID kept in labels then finds nothing, and the header says so.
- The window is the first fetch's: a related message logged just after
  `to` (a payment a second later) is not fetched. A later
  `expand.margin` could widen the window for the second fetch only.

The header says what happened, one `notice:` line:

- `expanded by trace_id: 12 values, 40 messages`, with `; 3 values skipped
  (no match)` when some were;
- `expansion by trace_id used text search (source loki has no field
  search): 12 values, 0 messages found`, instead of the field-search notice;
- `expansion by trace_id stopped: 140 values > max_values 100`;
- `expansion by trace_id skipped: source ch sends no {query}`.

## Limits

- `max_messages` per source (default 10 000). Above it the fetch stops and
  the tool answers with the count and a hint to narrow the window (mcp.md,
  "Errors"). Never a silent cut.
- `max_window` per source (`30m`, `24h`, `7d`), optional in the schema; the
  HTTP presets set one, since a month of a production backend is what the
  limits are there to stop. It shortens the default window: no window means
  the last `min(24h, max_window)`. A window the caller set wider is refused.
- `retention` per source (`30d`), optional: how long the installation keeps
  messages, as its administrator says. Presets never set it, since it
  belongs to an installation, not a backend. It is a hint, never a refusal:
  urdr cannot check it (indices rotate by size, policies change), so a
  window that starts before now minus `retention` is fetched as usual and
  gets `notice: window starts before the retention of source qa (30d);
  messages older than 30d may be missing`, whatever the number of
  messages: the old part of the window may be gone even in a large
  result. The `sources` tool shows it when set.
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
| `level` | `error`, `warn`, `info`, `debug`, `unknown`; mapped from a name or a syslog number (`3`, `ERR`, `TRACE`, ...), the same in `map`, line logs and JSONL; anything else is `unknown` |
| `text` | string |
| `fields` | map; only allowed fields survive, see obfuscation.md |

## Three levels

### 1. Declarative HTTP source (main path)

Most log backends speak JSON over HTTP. A source is described by:

- request: `method`, `path`, `params`, fixed `headers`, and a JSON `body`
  written as a TOML table;
- the query language of `{query}`: `lucene`, `logql` or `sql`;
- auth, from a built-in set: `basic`, `bearer`, `header`, `cookie`; secrets
  come from the key store, systemd credentials, or the environment as a
  fallback (see "Secrets"); TLS with a private CA and key pins;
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
| `sql` with `{query}` | `position(Body, {urdr_qN:String}) > 0` | the same, a substring | `toString(column) = {urdr_qN:String}` | the plain value, as a parameter only |
| `sql` without `{query}` | not sent: the key goes as a parameter (`{key:String}` in the SQL, `param_key` in the URL) | not sent | falls back to `contains` | the plain value, as a parameter only |

A SQL template with `{query}` gets the terms as one condition in
parentheses, joined with OR, `(true)` when there are none, so `AND
{query}` keeps every branch inside the template's other conditions. No
value is written into the SQL: each is bound as a ClickHouse query
parameter, `{urdr_q0:String}` in the query and `param_urdr_q0` in the URL,
and a request parameter of such a name is refused at load. ClickHouse reads
a parameter in its escaped format, so a value's backslash, tab, line
break, carriage return and NUL go as escapes, before the URL encoding. A field term
names a column, an identifier (a letter or `_`, then letters, digits or
`_`), compared as text as the core compares a field; any other name is
refused before the request. Text, `contains` and `prefix` alike, is looked
for in `Body`, the column of the OpenTelemetry schema: a template reading
another schema names its text column `Body` or takes no text terms, and a
value kept only in attributes needs a field search, since the text search
never finds it. A template without `{query}` works as before: only the
key goes, as a parameter, and a field term is named in a notice.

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
with it), and with paging `{offset}` or `{cursor}`. A leaf that is exactly
`{offset}` becomes a number too; `{from:str}` and `{to:str}` keep a time a
string even as a whole leaf in a numeric format (Grafana wants epoch
milliseconds as a string). `{{` and `}}` are literal braces, so another
system's own placeholders pass through: `{{key:String}}` sends ClickHouse
`{key:String}`, while `{key}` is urdr's. A request that uses neither
`{query}` nor `{key}` is refused: it would fetch every message.

Auth secrets go by names made of the source's name:
`URDR_SOURCE_<NAME>_TOKEN` for `bearer`, `header` and `cookie`,
`..._USER` and `..._PASSWORD` for `basic`, the name upper-cased with `-`
as `_`. Each is looked up under that name in the system key store, then
among systemd credentials, then in the environment (see "Secrets"). Two
sources whose names give the same variables (`graylog-qa` and
`graylog_qa`) are refused at load: credentials of one environment must never
reach another. An empty value counts as missing, but for the password of
`basic`: a server's user without one, such as ClickHouse's `default`,
takes it set empty, and the server decides whether it accepts that. A
password not set at all is still missing. Every missing one is named in
the error, never a value: `no credentials for source logs-qa
(URDR_SOURCE_LOGS_QA_USER, URDR_SOURCE_LOGS_QA_PASSWORD not in the key
store, systemd credentials or the environment): see urd secret list`.
Credentials over plain `http` are
allowed only to localhost, or with `transport = "private-network"` (see
"Transport").

Credentials never go into `url`, the path included; only into `auth`. The
url takes no user, query or fragment (`url takes no user, query or
fragment; parameters go in request.params, credentials in auth`): the form
is refused, not a list of secret names, which always misses one (`sig`,
`code`, `X-Amz-Signature`). A secret in the path (`/api/<token>/search`) is
not seen by any check; it is a configuration error all the same, and
`urd sources` prints the url whole.

#### Secrets

A secret goes by one name in every place it can live:
`URDR_SOURCE_QA_TOKEN` is the key store entry, the systemd credential and
the environment variable alike. The first place that holds a non-empty
value wins; with none, a place that holds it empty gives the empty
password of `basic`, which `urd sources` and `urd secret list` show as
`environment (empty)` or `systemd credential (empty)`. `urd secret set`
takes no empty value, so an empty password is set in the environment or
as a systemd credential:

1. The system key store, through `keyring`: Keychain on macOS, the Secret
   Service (GNOME Keyring, KWallet) on Linux, Credential Manager on
   Windows; entries under the service `urdr`.
2. systemd credentials: a file of that name in `$CREDENTIALS_DIRECTORY`,
   from `LoadCredential=URDR_SOURCE_QA_TOKEN:/etc/urdr/qa-token` or
   `SetCredentialEncrypted=` in the unit; a trailing newline is dropped.
3. The environment, as a fallback.

`urd secret set qa token` asks for the value at the terminal with echo off
and puts it in the key store; it takes only the secrets the configured
source needs, and never reads stdin. `urd secret remove qa token` takes one
out, also of a source no longer configured. `urd secret list` shows where
each secret comes from, and what it shadows, never a value:

```text
key store: available
qa      user      URDR_SOURCE_QA_USER      key store, shadows environment
qa      password  URDR_SOURCE_QA_PASSWORD  systemd credential
logs    token     URDR_SOURCE_LOGS_TOKEN   missing
master  -         URDR_MASTER              key store
```

A value in the environment that the store shadows stays unused, so
changing it changes nothing; `urd sources --check` warns of it, and of a
secret taken from the environment while a store is there to hold it.

##### Sets of credentials

Sources that log in with one account, such as environments of one
backend, can share their secrets: `credentials = "team-graylog"` on each
of them, or once in their preset, names a set, and the secrets go by
`URDR_CREDENTIALS_TEAM_GRAYLOG_USER` and so on instead of the source's
own name. `auth` still says which of them a source needs and how they are
sent. A source without `credentials` keeps `URDR_SOURCE_<NAME>_*`, so
nothing changes for a config that does not use sets. Two sets whose names
give the same variables (`team-graylog` and `team_graylog`) are refused,
as two sources are.

The store still holds one item per secret: a set with a user and a
password is two items, and a keychain may ask for each once. What a set
saves is the copies: three environments read the same two items instead
of three of each, and a new password goes in once.

`urd secret set qa user` on a source of a set puts the set's secret, and
says first which sources it reaches (`URDR_CREDENTIALS_TEAM_GRAYLOG_USER:
credentials team-graylog, used by dev, preprod, qa`); `--credentials
team-graylog` addresses the set by name. `urd secret remove` takes the
same two forms, and `--own` addresses a source's own secret
(`URDR_SOURCE_QA_USER`) even when the source names a set: what it read
before it moved to one. `urd secret list` shows a secret of a set once,
with the sources that read it.

Moving sources to a set without a moment of missing credentials: a set is
known by the sources that name it, and a source that names it reads only
its secrets from then on, so the set gets its secrets through a source of
its own first:

1. add a temporary source, a copy of one that works with
   `credentials = "team-graylog"` added (`[source.team-graylog-setup]`);
   the working sources still read their own secrets;
2. `urd secret set --credentials team-graylog user`, and the password;
3. `urd sources team-graylog-setup --check`;
4. name the set on the working sources, or in their preset, and remove
   the temporary source;
5. `urd sources --check`;
6. `urd secret remove --own qa user`, and so on for every old secret.

`remove` refuses a key another configured name reads: `--credentials
team_graylog` would give the key of `team-graylog`, and `--own team_qa`
that of source `team-qa`. A key no configured source reads goes.

A key store that cannot be opened -- no Secret Service session on a headless
host, or `URDR_KEY_STORE=off` -- is skipped, and `urd sources` and `urd
secret list` say why: `key store: unavailable (no Secret Service session)`.
A store that opens but does not answer -- a denied keychain prompt, a
locked keyring -- is skipped for source secrets too, but no master secret
is made while it refuses (see "Master secret" in obfuscation.md).

On macOS, the access list of a keychain item names the binaries that may
read it by their code signature. A `urd` built by `cargo install` is
signed ad-hoc, and an ad-hoc signature is the hash of the code, so every
rebuild or update is a new binary to the Keychain. The first time a new
build reads an item -- the master secret, each secret of each source --
macOS asks for the login keychain password, once per item: with three
sources that is up to seven prompts, each when its source is first used.
Choose "Always Allow" and that build reads the item silently from then on.
That is expected, not a broken install; deny instead and urd goes on to the
next place. An MCP client that starts the new build first waits on these
prompts, so after an update run `urd sources` at the terminal, which reads
the secrets of every source, and one timeline, which reads the master
secret.

A build signed with a stable certificate keeps its access across updates:
the access list then names the certificate, not the hash. A self-signed
code-signing certificate of one's own (Keychain Access, Certificate
Assistant, type Code Signing) does it for a local install:
`codesign -f -s "<certificate name>" ~/.local/bin/urd` after each
`cargo install`; the first signed build is prompted once more. Signed and
notarized release binaries are planned for 1.0.

#### Transport

A log backend answers with the logs themselves, personal data as much as
a token is a secret, so the rule covers every plain request, with auth or
without. A source is reached over https with the full check -- the chain
to the system roots or `ca`, the host name, the pins -- or over plain
http to localhost. Inside a company network behind a VPN there are often
no real certificates (an ingress' stand-in, `Kubernetes Ingress
Controller Fake Certificate`, issued to another name) or plain http only,
and urdr has to work there without asking the client to fix its PKI
first:

```toml
[source.qa]
preset = "graylog"
url = "http://graylog.internal:9000"
transport = "private-network"
```

`transport = "private-network"` allows plain http to any host and
`tls_verify` other than `full`, and allows them only to private addresses:
10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7 and loopback (link-local
is not private: 169.254.169.254 is a cloud's metadata service). The
address checked is the one the connection is made to: a resolver of urdr's
own resolves the name as the request goes out and hands the client
exactly the addresses it checked. One public address among them refuses
the name whole (`plain http to a public address 203.0.113.5; use https`),
since a name that also points outside is suspect; so does a VPN that went
down while an outside DNS still answers for the internal name, which turns
a silent leak into a clear refusal. A literal address in the url is
checked at load.

`tls_verify` is `full` by default; with `private-network` it can be:

- `pin-only` -- no chain, no name; the server's key must match one of
  `pins`, which it needs. A stand-in certificate passes, and a changed key
  is refused with the server's own pin in the message (`the server's key
  sha256//... matches no pin; the certificate may have been regenerated`).
  The pin proves "this controller", not "this backend": a stand-in is one
  for every host the controller serves without a real certificate. It
  stops a swap on the path, and it is weaker than a name check.
- `none` -- encrypted, but the server is not verified: no worse than plain
  http on the same network, and the traffic is at least encrypted.

Handshake signatures are checked in every mode. Presets never set
`transport` or `tls_verify`: only a source can, as a decision about its
network. `urd sources` prints the mode (`transport: plain http, private
network only (credentials and logs unencrypted on the wire)`, `tls:
pin-only (no chain or name check)`), and `--check` the address it
reached: `connected to 10.20.3.7 (private)`. A failed handshake says
which: `TLS: the server's certificate is not trusted; set ca, or
tls_verify for a private network`, a pin mismatch, or a public address;
only what is left is `connection failed`.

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

Instead of `map`, a source can take the records out of the answer with
one jq expression, `records`, and read each with a table:

```toml
records = '.results.q1.search_types.m1.messages[].message'

[mapping]
time = "timestamp"
service = ["application", "facility", "source"]
strip_service_prefix = "default-"
level = ["app_level", "log_level", "level"]
text = ["full_message", "message"]
drop = ["timestamp", "level", "message", "_id", "streams"]
drop_prefixes = ["gl2_"]
```

Each part takes the first of its fields that holds a value: a string that
is not blank, kept as it is, or a number, written as text. An empty
`app_level` so leaves the level to `log_level`, while `app_level = "NOISY"`
gives `unknown`: the level is read from the field chosen, and the next is
not tried, so a wrong value shows instead of being covered by another.
Without a field that holds one, the service is `unknown`, the text empty
and the level `unknown`; a record without its time, or with one that is no
timestamp, fails like a `map` output (`map output 3: no time`), read with
`tz` and `time_unit` as above. A field or a list of fields may be given.
Every field of the record stays in `fields`, the ones read included, so a
field search can still check the service's field; `drop` and
`drop_prefixes` leave out the rest. The parity runner reads saved records
the same way.

A source reads its answer one way: either `map`, or `records` with
`[mapping]`. Through presets, a layer that sets `map` takes the inherited
`records` and `[mapping]` away, so a source with a `map` of its own keeps
working over a preset that moved to `records`; a layer that sets `records`
takes the inherited `map` away and keeps an inherited `[mapping]`; a
`[mapping]` alone adds to the one below, by key, each list replaced whole.
A layer that sets `map` together with either of the others is refused with
its name (`source qa: its own table sets map with records or [mapping]`).

#### Logical fields

A source normalizes four parts of a record: time, service, level and text.
Every other field reaches a profile under the name its collector gave it,
so a profile written for one layout finds nothing on another: a search by
`kubernetes_pod_name` on a backend that keeps `kubernetes.pod_name` returns
no messages, and that reads as an answer. `[fields]` gives such fields
names of their own, which a profile with `field_names = "logical"` uses
(profiles.md, "Logical field names"):

```toml
# A backend that keeps Kubernetes metadata as flat fields
[source.apps.fields]
"k8s.pod.name" = { read = "kubernetes_pod_name", search = { field = "kubernetes_pod_name" } }
"app.version" = { read = "kubernetes_labels_version" }

# One that keeps it as JSON in the line, which map parses into fields
[source.lines.fields]
"k8s.pod.name" = { read = "kubernetes.pod_name", search = { text = true } }
```

- `read`: the path of the value in the message's fields, after `map` or
  `[mapping]`.
- `search`: how the backend looks for a value of the field, needed only
  for a field a fetch selects by (the profile's `search`,
  `row.filter_search`, `expand`). `{ field = "<backend field>" }` is a
  field term of a `lucene` query, or a column of a `sql` one;
  `{ field = "<map column>", entry = "<key>" }` is the value of one key of
  a map column of a `sql` query (`LogAttributes`, `ResourceAttributes` of
  the OpenTelemetry schema), the key required to be there, since a map
  gives its type's default for a key it lacks; both need `{query}` in the
  SQL, and a column is an identifier. `{ text = true }` looks for the
  value in the text, with any language and `{query}` (in `Body` for
  `sql`), and the field is then checked exactly on every message
  returned. The text search finds the value only as the backend's line
  writes it: an escaped character in the raw line can hide a value the
  parsed field holds, and the exact check removes what is too much, never
  restores what is missed.
- `{ json = "<path>" }` is a value of the JSON line that a `logql` backend
  extracts: the path is identifiers (a letter or `_`, then letters,
  digits or `_`) joined by dots, one level each, so `order.id` is `id`
  inside `order`. The query has no line filter before the parser, since
  the raw line may write the value with JSON escapes; Loki parses every
  line of the selector's streams in the window, which costs more than a
  text search. Loki compares the extracted value as a string: `1` and
  `1.0` are different values, and the exact check never restores what
  the backend missed.
- A value has one name: two logical names that read one path, a path read
  inside another one read, or a logical name inside another are refused.

Through presets, `read` and `search` merge like other keys, but `search`
is one value: a layer that sets `{ text = true }` replaces a `{ field }`
below whole, and a table with two forms, or `text = false`, is refused.
`urd sources NAME --show` names both with their origin.

A query joins its terms with OR, and LogQL cannot join a field of the
JSON line with a term of another kind that way: a profile's `search`
takes fields searched by `json` only, or none. A row filter replaces the
search with its one term and an expansion batch searches one field, so a
search by `json` and an expansion in the text go together. Each path is
extracted under a label of its own, `urdr_search_N` with `N` from 0; Loki
names it `urdr_search_N_extracted` when a stream already has that label,
so the query drops both names before the parser, compares both after it,
and drops them again so the answer carries neither:

```text
{job="shop"} | drop urdr_search_0, urdr_search_0_extracted | json urdr_search_0="order.id" | urdr_search_0 = "1042" or urdr_search_0_extracted = "1042" | drop urdr_search_0, urdr_search_0_extracted
```

These names are kept for the JSON search. Every answer of a `logql`
source loses the keys of objects named so, at any depth, before `map`,
`errors`, `total` and `cursor` read it; the log line, a string, stays as
it is. No `map` sees such a label, to carry it or to compute another
field from it, so a record has the same fields, and one id, whether a
JSON search or a text search brought it.

Under a profile with logical names a message holds only the declared
fields, each as one key named by its logical name (`k8s.pod.name` is one
key, not three levels); an undeclared field never enters, even one that
happens to carry a logical name. Only a scalar is carried: a declared
field whose value is an object or an array is left out, since a part of
a tree cannot keep the policy of the whole yet; the `sanitized:` line of
the header counts them over the messages the handle keeps, as `fields not
carried N`.

A page of the source goes the same way for the first fetch, every
expansion batch and the data probe: the source's `filter` on the fields as
the collector names them, then only the declared fields under their logical
names, then the exact check of the search under those names. A message
keeps the internal id of what the source returned, so two messages alike
only in their declared fields stay two, and the expansion drops what the
first fetch has by that id.

A field keeps the protection its collector's keys gave it. `read` finds a
value by the longest key at every level, so `meta.operator` may be one key
or two, and the keys the record was actually read by decide, as a walk of
the record under them would have:

- a category of `config.toml` or of the profile on that path keeps the
  value whole, on top of any category of the logical name; two different
  categories for one value hide it, since the order of a walk must not
  choose the token;
- a secret key name on the path, or a person key name on its last key,
  protects the value as it would without renaming;
- a category or a secret key name on a key above the value would have
  kept the whole subtree: the value is hidden, not carried out of it.

A value hidden this way counts as hidden, and once more as `fields hidden
by source policy N` in the `sanitized:` line. `urd profile check --source`
reports what the declarations alone settle: different categories named
on the collector's path and on the logical name, and a `read` inside a
path a category keeps whole. Paths with `*` or `[]`, and keys a record
writes otherwise, are checked on every record.

`urd profile check --source <name> <file>` checks a profile with
`field_names = "logical"` against one source before any request: a field
a fetch selects by must be declared with a search the source can send
(`{ field }` needs `query = "lucene"` or `"sql"` and `{query}` in the
request, a `sql` column an identifier, `{ field, entry }` a `sql` query
with `{query}`, `{ text = true }` `{query}` in any language, `{ json }`
a `logql` query with `{query}`, and a `search` takes `json` fields only
or none); a path of
`allow`, `[categories]` or `service_values` must name a declared field
whole, without `*` or `[]`, or JSON in the text under a root, and a path
that would name both is refused; a rule's `fields.<group>` names a
declared field or JSON under the rule's own `root` (profiles.md,
"Logical field names"). A file source has no `[fields]`.

`profiles/portable` holds one profile in logical names over three
layouts of the same events: flat GELF fields in Graylog (`graylog.toml`,
field searches), a JSON line in the style of Fluent Bit in Loki
(`loki.toml`, its own `map` taking the line apart, the order searched in
the JSON line, the trace as text), and the OpenTelemetry exporter's
`otel_logs` in ClickHouse (`clickhouse.toml`, the order an entry of
`LogAttributes`, the trace the `TraceId` column, the pod a resource
attribute, the run a bound parameter of its own query). The app's stand
test (deploy/engines/README.md) runs it on all three engines and checks
that the report is one: rows, bindings, Services and tokens, and on
ClickHouse that the entry and the column select what they should and a
record both the search and the expansion bring is one. On Loki it also
checks the JSON search: the order written with a JSON escape is found,
stream labels of the reserved names taken by other values do not hide
it, labels equal to the key do not bring another order, and a record
both the search and the text expansion bring is one.

`timeline` and the data probe of `urd sources --check --profile` run a
profile with `field_names = "logical"` alike: the search goes out under
the names the source declares for the backend, and every record is put
under logical names and checked against the terms exactly. A pair `urd
profile check --source` refuses, both refuse before the key, the
credentials and any request (`profile P does not fit source S`); the
check names the reasons. The data probe prints counts only, no notices.

#### Notices

What a fetch did that changes how to read the result goes into the header,
one `notice:` line each, from fixed templates:

- a field search sent as `contains` because the query language has none;
- a logical field declared `{ text = true }`, searched as text as
  configured while other fields of the same query may go as fields, once
  per call; this one and the one above name the field as the profile
  writes it in `search`, a row filter's `filter_search` or `expand`;
- `page is full (page_size N) and the source has no paging`: as many
  messages as `page_size` (the value of `{limit}`) from a source without
  `paging`, so the backend may have cut the page;
- messages outside the window, dropped with their count and the farthest
  distance: within a second they are `at the window edges` (backends differ
  on whether the end is included); from 30 minutes on the line adds `check
  tz of source X`, since a whole number of hours is almost always a zone;
- messages the backend returned that the search terms do not match by the
  reference rule, dropped with their count (`did not match the search
  exactly`), for the first fetch and the expansion alike, so a count that
  differs from the backend's own is explained.

The message count in the header is what went into the report, after these
drops. It reads `N messages (fetch complete)`, with `on <date>` after
`messages` when all fall on one day (mcp.md, "Budget"): limits refuse a fetch rather
than cut it short. Only with the `page is full` notice the mark is left out,
since that page may have lost messages.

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
entirely at the current time refuses with `page_size N messages or more
share one timestamp; raise page_size (up to the server limit) or narrow the
window` (Loki caps a response with `max_entries_limit_per_query`), and with
offset or cursor paging a page that repeats the page before refuses too.
Time paging needs `page_size` of at least 2: every page after the first
starts with the last timestamp of the page before, so a page of one could
hold only that.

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
call, from its start: the wait for the source, pauses and expansion
batches included, so an MCP client's own timeout does not cut the call
without a word; past it the fetch refuses with `fetch from source X
exceeded 120s; narrow the window`. Requests go one at a time, and a
source serves one call's fetch at a time (architecture.md,
"Concurrency"). A call that waited for another one says so: with less
than one `timeout` left after the wait it fetches nothing (`source qa was
busy with another fetch for 1m 50s; 10s of max_fetch_time 2m left is less
than one request; try again`), and when the rest runs out during its fetch,
`source qa was busy with another fetch for 1m 50s, and max_fetch_time 2m
ran out; try again`.

Two optional jq expressions read counts from an answer. `total` gives the
number of messages the query matches, from the first page: above
`max_messages` the fetch refuses at once with the exact count
(`48210 messages > max_messages 10000`), without paging up to the limit;
without it, one message over the limit refuses. `errors` gives the number
of errors a backend reports in an answer it sends as a success (Graylog's
views search, OpenSearch shard failures); above zero the fetch fails with
the count, never the errors' text.

A 429 or 503 answer is asked again, three attempts in all, within the
budget and the fetch time: after `Retry-After` when it gives seconds (at
most 30), otherwise after 1 and then 2 seconds. A `Retry-After` written as
an HTTP date is not read and gets the default pauses. Other statuses are
not repeated.

A source has one client per session, made at its first fetch: its secrets
are looked up then (see "Secrets"), so a changed secret needs a restart of
`urd mcp`, and its connections stay open for the next pages and timelines.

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

ClickHouse takes the search terms as `{query}`, one condition whose values
are query parameters (`{urdr_q0:String}` in SQL, `param_urdr_q0=` in the
URL), and a template's own `{key:String}` as `param_key=`; nothing is
spliced into SQL text.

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

## Checking sources

`urd sources [NAME]` prints what each source is and needs, without the
network: first whether the key store is available, then per source type
and preset, url, `tz`, query language, limits (`max_requests`
as computed; `retention 30d`, or `retention not set` as a nudge to fill it
in), paging and page size, the auth secrets by name with the place each
comes from or `missing`, the CA file and the number of pins, and whether each jq
expression compiles -- every source on its own, so one broken `map` does
not hide the others. It exits 1 when a source fails, 2 when the config or
a name is wrong. It never prints a secret's value, what a backend said, or
a message.

`--check` sends each source one request: the last minute, a term that
matches nothing (`urdr-check-` and random hex), the first page only, no
retries. It proves the connection, TLS and pins, auth, the status and the
shape of the answer, and says so honestly: `check: ok in 312 ms
(connection, auth, response shape); map not exercised on messages`. A file
source is read whole: `check: ok in 1 ms, 22 messages`. A failure prints
the same fixed template as a timeline: the step and the status. Before the
request it warns of secrets in the wrong place (see "Secrets").

`--check NAME --profile P` sends the profile's example key and search over
the last hour, one page, and counts what the map made of the messages:
`data: mapped 12 messages in 280 ms: level set 9, fields 4 distinct keys;
2 outside the window`. That catches a map that reads the wrong field or
unit on real messages, and prints no value, no field name read from a
message and not the key. When the map gives no message on the page, it
says that the map was not exercised; the answer itself may still hold
metadata or empty containers. When the map gave messages and none is
kept, the line says where they went, in the order the steps run, and
leaves out a step that dropped none:

```text
  data: mapped 3 messages in 280 ms, none kept: 1 outside the window, 1 left out by the source's filter, 1 did not match the search exactly
```

`mapped` there is every message the map gave on the page, those outside
the window included.

For a profile with `field_names = "logical"` a line follows for every
field the source declares in `[fields]`, in the order of their names:

```text
  field extra: 0 of 2
  field order.id: 2 of 2
  field payload: 0 of 2; 1 left out (object or array)
  field till: 1 of 2
```

The count is over the messages counted in `mapped`: the first page,
after the source's `filter` and the exact check of the terms. `0 of 2`
says the field is in neither of those two, nothing about the messages
left out; a value of `null`, `""` or `false` counts as present. A field
found as an object or an array is not carried and is counted apart. A
count of 0 is information, not a failure. When nothing is kept, which a
search field missing from every message also gives, the field lines are
left out: the line of the empty page says `field presence unchecked`
instead of `map not exercised`, and the line of `none kept` ends with
`; field presence unchecked`.

`urd sources NAME --show` prints the settings a source runs with, each
with where it comes from: the file under `sources/` that defines it, its
preset, or the default. It answers what a preset and a source made
together without merging TOML by hand:

```text
qa: http, preset graylog, defined in sources/qa.toml
  connection https://graylog.internal (sources/qa.toml)
  transport private-network (sources/qa.toml), tls_verify pin-only (sources/qa.toml), ca none (default), pins 1 (sources/qa.toml)
  auth basic (preset graylog): secrets URDR_SOURCE_QA_USER, URDR_SOURCE_QA_PASSWORD
  request POST (preset graylog), path set (preset graylog)
    params: none
    headers: X-Requested-By (preset graylog)
    body: object: queries (sources/qa.toml)
  query lucene (preset graylog), time_format rfc3339 (preset graylog), time_unit none (default), tz UTC (default)
  jq: map (sources/qa.toml), total (preset graylog), errors (preset graylog)
  paging offset (preset graylog), page_size 500 (preset graylog)
  limits: max_messages 10000 (default), max_window 7d (preset graylog), retention none (default), timeout 30s (default), max_fetch_time 2m (default), max_requests 50 (derived from page_size), max_page_bytes 8 MiB (default)
  parameters: service_field (preset graylog)
```

A table merged from both, such as `request.headers`, gives the origin of
each of its keys; an array, replaced whole, has one. A preset of the
config directory shows with its base (`preset team-graylog on graylog`),
each setting and parameter with the preset that gave it, and a filter by
its field only (`filter field namespace (preset team-graylog)`). It is offline: no
request, and no key store, so it never prompts for a keychain password;
secrets are named, never looked up. Of the url it shows scheme, host and
port and whether a base path is set; of the request its method, whether a
path is set, and the names of its parameters, headers and top-level body
keys, never a value, since any of them may hold an id or a secret written
into the config. A preset's parameters show by name, set by the source or
left at the preset's default. It exits 2 when the config or the name is
wrong.

## Testing presets

Translating `contains` / `prefix` into a backend's language is easy to get
wrong (Lucene tokenization, Loki substrings). Every preset has an integration
test against the real engine in a container (Graylog, Loki, OpenSearch,
ClickHouse, Grafana over Loki): known messages in, the same normalized
messages out, including keys with characters that need escaping, neighbours
that a wrong escaping would let in, paging across pages, and an expansion
batch of 50 values for `loki` (in the URL) and `graylog`. The engines run in
Kubernetes from the kustomize manifests in `deploy/engines` (k3d in CI, any
k3s node locally; its README says how); the tests are
`crates/urdr-source/tests/engines.rs`, ignored by default.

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

Hence presets come in pairs: `grafana-loki`, then `grafana-clickhouse` and
others when needed. Prometheus behind Grafana gives no per-key data and so
no timeline; it comes with metrics in v2.

## Presets

Built into the binary as TOML files in `crates/urdr-source/presets/`:
`graylog`, `loki`, `opensearch`, `clickhouse`, `grafana-loki`, `files`. A
source names one and adds what is its own:

```toml
[source.logs-qa]
preset = "graylog"
url = "https://graylog.example"
# URDR_SOURCE_LOGS_QA_USER = an API token, ..._PASSWORD = "token"
```

The preset's table is merged under the source's: the source wins, tables
(`request`, `params`, `body`) merge by key, so one parameter can change
without rewriting the request, and anything else, arrays included, is
replaced whole. A key the preset sets cannot be removed yet (TOML has no
null); that needs an explicit syntax when the need comes, not an empty
string, which would send an empty value.

A preset declares parameters for what it cannot know, and its strings
refer to them as `{param.<name>}`:

```toml
[parameters]
datasource = { required = true, help = "uid of the Loki data source in Grafana" }
selector = { default = '{job=~".+"}', help = "the LogQL stream selector" }
```

A source sets one with a top-level line (`datasource = "abc"`). Parameters
are filled in at load, before the checks, so the result is an ordinary
source: a value in the path comes from the config, not from a request. In
the request's parameters and body, which are templates, a value's braces
are doubled, so a selector stays text. A missing required parameter is
named with its help (`source logs: preset grafana-loki needs parameter
'datasource' (uid of the Loki data source in Grafana)`); a parameter never
shadows a field of a source.

### Presets of the config directory

Several sources often share one backend: the same url, transport and map,
one environment each. A preset in `presets/<name>.toml` of the config
directory holds what they share, and each source keeps what is its own:

```toml
# presets/team-graylog.toml
preset = "graylog"
url = "https://graylog.internal"
transport = "private-network"

# Lists replace the preset's whole: drop repeats the preset's own names.
[mapping]
service = ["application", "facility", "source"]
strip_service_prefix = "default-"
level = ["app_level", "log_level", "level"]
text = ["full_message", "message"]
drop = [
  "timestamp", "level", "message", "_id", "streams",
  "app_level", "log_level", "full_message",
]
```

`drop_prefixes` (`gl2_`) is a list of its own and stays the preset's.

```toml
# sources/environments.toml
[source.qa]
preset = "team-graylog"
filter = { field = "namespace", equals = "qa" }

[source.dev]
preset = "team-graylog"
filter = { field = "namespace", equals = "dev" }
```

Such a preset holds any field of a source, and may name a built-in preset
as its base; one level only, so a source is always the built-in preset,
then the team's, then its own table, merged in that order by the rules
above. A preset of the config directory cannot build on another one, nor
take the name of a built-in preset. A parameter of the base keeps working
for the source: the team's preset gives it a new default in
`[parameters]`, which a source may still set, and never a value of its own
(`'service_field' is a parameter of its base; give it a default in
[parameters]`). Values are chosen first and filled in once, after the
merge, so a default of the base never ends up in a source that set its
own. A template may leave out what every source sets, such as `url`: the
fields are checked with each source that names the preset.

### Filter

`filter = { field, equals }` limits a source to the messages whose field
equals a value: the environment on a shared backend, a tenant. It is sent
with every query of the source, joined with AND to the search terms, the
narrowed search of a row filter and every batch of an expansion alike,
and it is checked exactly on every message the source returns, as a field
search is (see "Principle"): a message without the field, or with another
value written as text, is dropped and counted in the header (`notice: 2
messages from the source did not meet its filter exactly and were
dropped`). So the field must be one the map puts into the message's
`fields`. A query does not prove equality by itself: on an analyzed field a
phrase matches more than the value. The filter needs `query = "lucene"`
and `{query}` in the request, checked on the merged source, so a filter
from a preset meets the source's own request; another language is refused
with the source named.

What each preset needs and where it is limited:

| Preset | The source sets | Notes |
|---|---|---|
| `graylog` | `url`; secrets `..._USER` (an API token) and `..._PASSWORD` (`token`); `service_field` (default `source`) | Views search (`POST /api/views/search/sync`), offset paging by 500, `total` and `errors`. Elasticsearch under Graylog serves at most `offset + limit` = 10 000, so `max_messages` should stay at or below it. Reads by `records` and `[mapping]`: time `timestamp`, service `service_field`, level `level`, text `message`; `timestamp`, `level`, `message`, `_id`, `streams` and `gl2_*` are dropped, the service's field stays. A `[mapping]` of the source replaces a list whole, a `map` of its own replaces the reading. |
| `loki` | `url`; `selector` (default `{job=~".+"}`) | `query_range` with `direction=forward`, time paging by 1000; Loki caps a response at `max_entries_limit_per_query` (5000 by default). The stream labels become fields, less `service_name`, `level` and `detected_level`, already read as service and level; a profile allows the rest (`job`, `namespace`, `pod`) or they count as hidden. |
| `opensearch` | `url`, `index` | `_search` with `search_after`, sorted by `@timestamp` and `_doc`. `_doc` is unique per shard only, so pages may skip documents that share a timestamp across shards; a point in time with `_shard_doc` needs a request the preset cannot send yet. Shard failures count as errors. The document becomes the fields, less `@timestamp`, `message`, `service.name` and `log.level` (flat or nested) and `level`, already read; an object left empty goes too. |
| `clickhouse` | `url`; secrets `..._USER`, `..._PASSWORD`; `table` (default `otel_logs`) | The OpenTelemetry exporter's schema; the search terms come in as `AND {query}` and the window as parameters, never into the SQL; a field term names a column, text is looked for in `Body`. The time comes back as nanoseconds since the epoch, `toUnixTimestamp64Nano(Timestamp) AS TimestampNs`, so the server's and the column's time zone do not move it; a query of a source's own that keeps the preset's `map` selects that too, or its `Timestamp`, text without a zone, is read in the source's `tz`. `param_key` stays for a query of a source's own that reads `{key:String}`. Another schema rewrites `request.params.query` and `map`. |
| `grafana-loki` | `url`; secret `..._TOKEN` (a service account); `datasource`; `selector` | `ds/query` with `maxLines`, time paging; times as strings of epoch milliseconds; frames become rows in the map. Per-query errors count. The labels become fields, less `service_name`, `level` and `detected_level`, as with `loki`. |
| `files` | `path` | JSONL in the normalized form. |

The HTTP presets set `max_window = "7d"`. The requests are written from
the backends' API documentation; each preset is checked against its real
engine in a container (Graylog 7 among them).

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
