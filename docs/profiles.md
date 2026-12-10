# Profiles

A profile tells the core how to read messages of one domain: what a valid key
is, what an entity looks like in text, which messages are pipeline points,
which mean a rejection, what rows of the trace are, which checks to run and
which sections to show. In v1 a profile is pure config.

The prototype had one profile as config plus a Python module of ~260 lines.
Breaking that module down showed six general mechanisms with domain
parameters and no domain logic that config cannot express. That conclusion
rests on one domain, so it is checked on a second one before the format is
frozen (see "Validation").

## Mechanisms

| Mechanism | Config | Notes |
|---|---|---|
| Description | `description`, one line of at most 200 characters | What the profile is for, as the `profiles` tool shows it; the model chooses a profile by it. Checked at load like every text printed as written (no hidden characters, nothing that reads as a token); `urd profile check` warns when it is missing |
| Key | `key` (regex), `example` (required), `key_category` | The example is shown by `profiles`, validated by `urd profile check`, and run through detectors at load. `key_category` names the category of a sensitive key: the key is then canonicalized by it, shown as a token and asked from a person, never taken from the model (mcp.md, "Sensitive keys"). With a `key_category` the `key` regex describes the canonical form, the one a person's input is turned into and searched by (for a phone, E.164: `^\+\d{10,15}$`); `urd profile check` checks the example in that form |
| Row origin | rule with `role = "origin"`; `fields` are extra regexes, first match anywhere in the text | A message that starts a row of the trace |
| Values from fields | `fields.<group> = { field, match }`; `root` on a rule | A group takes the value of a normalized field, or of a path into decoded JSON, instead of a regex over the text; an optional `match` with one group cuts it. A path names one value: no `*` or `[]`. JSON inside the text has no name of its own: `root`, one plain name, names the first JSON in the text, and paths into it start with that name |
| Group types | `[types]`: `int`, `decimal`, `text`, `{ category }` | A group used in a label, a column or a check reaches output only with a declared type (see "Group values in output") |
| Expansion | `expand = { field, match, max_values }`, `bind = "expand"` | A second fetch by values of a field (a trace ID) taken from messages the profile matched; such messages join the row that shares the value (sources.md, "Expansion"). `max_values` is 1 to 1000, 100 by default |
| Notes | `outcome = "note"` | Shown under the row, not a trace point |
| Field categories | `[categories]`, path -> category | Categories for structured fields in any format, names and addresses included; added to those of `config.toml`, never changing one (obfuscation.md, "Configuration") |
| Allowed fields | `allow`, a list of paths | Structured fields and JSON keys that may reach output; `*` for any key, `[]` for array items, the longest existing key at every level (obfuscation.md, "Allow-list paths") |
| Text mode | `text = "full"` or `"rules-only"` | `"rules-only"` sends no message text and no fields at all; `config.toml` can make it stricter, never looser |
| Quoted values | `quoted_values`, `text_keys` | `"hidden"`: a value in quotes after a key in the message text goes as a token, `opaque` unless a detector takes it whole; `text_keys` names keys whose quoted values are shown; `config.toml` can make it stricter, never looser (obfuscation.md, "Quoted values") |
| JSON roots | `[[json_root]]` with `service`, `root` | Names JSON inside the text of a service's messages for paths; a rule's `root` wins (obfuscation.md, "Allow-list paths") |
| Repeated sub-matches | `each = { group, match }`, `label` template with groups, `tag` | One message yields one event per item of a list |
| Row identity | `identity`, `required`; a value absent on either side matches any, but the two sides must share at least one value | Events attach to rows by values of named groups; `int` groups compare as numbers (`0418` is `418`) |
| Backfill | `backfill` | Missing identity values of a row taken from attached entity matches |
| Row filters | `filters`, optional `filter_search` | Exposed as a tool parameter; `filter_search` pushes the filter into the source query (sources.md) |
| Stages | `stages`; `stage` on a rule | Expected order of stages (services, or steps a rule names); used by `missing` and `latency`; the first columns of the trace (see "Trace") |
| Checks | `[[check]]` with `kind` from a built-in set | `duplicate`, `gaps`, `tag`, `missing`, `latency`; `rejected` and levels always on |
| Row links | `correlate` | Which token categories are reported across rows |
| Service values | `service_values`, a list of paths | Values of fields per service in the services section, with their first and last time (see "Service values") |
| Folded frames | `[[fold]]` with `field` or `text = true`, `frame`, `cause`, `keep`, `head` | `message` prints runs of stack frames as one line with their count; `full` unfolds (see "Folded stack traces") |
| Phrase keys | `key_shown`, `window` | The header shows the key scanned by the detectors, and a fetch needs both ends of its window (see "Phrase keys") |
| Messages in the timeline | `inline_messages`, `card_width`, `edge_messages` | A handle of at most N messages shows their cards at the end of `timeline`; `edge_messages` shows the first and the last after the header when those cards do not all show; `card_width` sets how wide a card is (see "Messages in the timeline") |
| Links | `links` | Groups whose value is a key of another profile; output offers the follow-up call. The target types the value: it must match the target's `key` whole, and is printed as written, or as a token when the target has a `key_category`; otherwise, or when the target is not configured, the link is left out and counted in the header (`links dropped N`). `urd profile check` fails on a missing target for a file inside `profiles/` of the config directory and warns for a file outside it; at start a missing target is a warning |
| Output | `[[column]]` with built-in formats, `layout` | Formats: template, `enum`, `money`, `default`. `layout` selects sections; the core fixes their order |

A message is tried against the rules in profile order, and the first rule
that applies decides what the message is; put specific rules before general
ones.

Fixed engine rule, not configured. Rows are built first and events bound
second, so an event logged before its row (clock skew) still finds it.

- `bind = "group"` and `bind = "entity"`: the candidates are the rows with
  the same identity. A `passed` event or a note goes to the first one; a
  `rejected` event to the last one started at or before it, or to the first
  one if none was. With more than one candidate the event is marked
  `(ambiguous)`: parallel processing can break the rule. An entity-bound
  message gives one event per distinct entity it mentions, and its mention
  fills the `backfill` groups the row lacks.
- `bind = "follows"`: the last row started at or before the event, whatever
  its identity. Marked `(ambiguous)` on a tie in time -- the row started in
  the same instant as the event, or as the row before it -- because messages
  of equal time are ordered by their internal id, which is deterministic but
  says nothing about causality. More rows existing earlier is no ambiguity
  here: following the last one is the rule itself.
- `bind = "expand"`: the event joins the row whose messages carry the same
  expansion value, regardless of time order. These events are bound last,
  after the plain mentions, so a row holds all its messages by then. The
  event is marked `(ambiguous)` when several rows carry the value, and when
  the row holds it only through doubtful bindings (an `(ambiguous)` event or
  a mention with several candidate rows): a doubtful first binding must not
  become a certain one through the trace. With no row it is unattached.
  Only these rules see the messages of the expansion fetch (sources.md,
  "Expansion"); a profile using it must have `expand`.

An event that finds no row is kept and shown as unattached, never dropped.
A message no rule classifies but which mentions the entity still belongs to
the row, chosen as for a `passed` event: in the trace `-` means no log line
of the service, not only no classified one.

Rows are created either by origin rules (`create = "origin"`) or on the first
mention of an entity (`create = "mention"`, the default, which needs
`[entity]`: without one no row is ever made). Every key and its default is
in "Reference" below.

## Group values in output

A value a rule captures from the text into a group has no path, so a path
category (`[categories]`) cannot apply to it, and detectors do not catch
names in free text. A rule `match = '^Shipped to (?P<buyer>.+)$'` with the
label `shipped to {buyer}` would print the buyer's name as is. So a group
used in a label, a column or a check reaches output only if `[types]` says
what it is:

| Type | Output |
|---|---|
| `int` | An integer: an optional sign and ASCII digits, of any length (a 20-digit key is an integer), kept as written |
| `decimal` | A decimal number, `-?[0-9]+(\.[0-9]+)?`; a comma as the decimal separator (`123,45`) is not accepted. `format.money` is for integers in minor units, this is for amounts written with a point |
| `text` | An explicit allow: the value goes through detectors, quoted and capped at 80 visible characters, tokens counted at their widest and never cut; inside the quotes `"`, `\`, newline, tab and carriage return are escaped as JSON escapes them, so a value cannot close its quotes or start a line; written `<omitted>` in `text = "rules-only"` |
| `{ category = "name" }` | A token of that category, or `<key>` when it is the requested key |

An `int` or `decimal` value still goes through the detectors: a card number
is an integer too. A value that does not parse as its type is shown as
`<invalid>` and counted in the header.

A group read from a field with `fields.<group> = { field }`, or cut from
one by `match`, keeps where it was read, and the report applies what
protects that field, as the message card does: a category of the path
(through `*` too, on the keys the record actually holds), a secret or
person key name, and for a logical field what its collector's keys asked
for. The field's protection only narrows what the type shows, never
widens it: a group without a type still reaches no output, a `text` group
under `rules-only` is still `<omitted>`. For a group that may be shown:

- a category, or a secret or person key, prints a token of that category
  (`<key>` when it is the requested key), whatever the type. A group that
  holds the field's whole value gets the card's token, made of the value
  past any decoding (URL, base64), as the card makes it; a part a `match`
  or `each` cut is a token of that part. A link with such a value checks
  its target's key format against that same decoded value;
- a value under a protected key, a field read whole that holds a JWT,
  Basic credentials, an opaque payload or decoded JSON, two categories for
  one value, or a field no longer found prints `<hidden>`, counted in the
  header as `report values hidden N`;
- an open field prints by the type as above.

A value standing for several rows -- a link, a repeated value, its group
-- takes the protection of every field it was read from: one agreed
category gives its token, two give `<hidden>`, whatever the order of the
rows. A link whose value is protected is kept only as a token of the same
category, when its target's `key_category` is that category; otherwise it
is left out and counted in `links dropped`. A missing range of `gaps` is
shown only when no number around it was read from a protected field.

Strings of the profile that output prints as written -- label templates,
rule categories and stages, rule services, `stages`, `compare` names, check
categories, linked profile names -- must hold no control, bidi or
zero-width character and nothing that reads as a token (`<name:hex>`,
`<key>`, `<invalid>`, `<omitted>`, `<hidden>`); `urd profile check` rejects them, so a template copied
from a log carries neither into output. A group used only for identity, binding, filters or
`compare` needs no type: its value does not reach output. A group of
`links` needs none either: the target profile types it (the Links row of
the table above). `urd profile check`
rejects a profile in which a group without a type reaches a label, a column
or a check.

## Row filters

`row.filters` names groups a caller may filter rows by, one filter per
timeline (`filter till = 7`; `urd timeline --filter till=7`). A filter's
group must be typed `int` or `decimal`: the value comes from the caller and
may go into a query, so it is taken only as a number of its type until a
filter has its own regex. Values compare in their type (`007` is `7`), and
output shows the parsed number, never the caller's text.

The core applies the filter after the rows are built and before trace,
checks and expansion values: rows with another value of the group go, rows
with none stay -- a row whose till was never logged may be the very one to
look at -- and the header counts them (`filter till = 7; 3 rows without
till kept`); a column default (`till unknown`) tells them apart in the
table. An event no row took goes too when it names another value. The
services section and the message count still cover the whole fetch.

Without `filter_search` the filter works in the core only: the fetch is
whole, binding sees every row and marks `(ambiguous)` where it should, and
the rows of other values go afterwards. The fetch is no smaller; a
narrower window keeps it under `max_messages`, and the refusal says so.

`row.filter_search` narrows the fetch for a filter: its terms, with the key
and the value put in, replace the profile's `search`, since a backend joins
terms with OR and adding them would widen the fetch. It is correct only
when every message that belongs to the filtered rows carries its pattern.
Otherwise narrowing breaks binding twice over. Messages without the pattern
are not fetched, and among them are often the ones looked for: a rejection
logged with the receipt number but not the till. And the rows of other
values are not fetched either, so an event that binds without the group no
longer meets the rows it competed with: a rejection of till 3, receipt
418, bound by the receipt alone, attaches to till 7's receipt 418 with no
`(ambiguous)`, where the whole fetch would have marked it. The value goes
in its canonical form too, so a log that pads numbers with zeros
(`1042_007_418`) is not found by `1042_7_`.

So the store example above has no `filter_search`: its origins write the
till as `tillId: 7`, not `1042_7_`, and a narrowed run would find no row at
all. A profile whose every message carries the till in one form can use it:

```toml
[row]
filters = ["till"]
filter_search = { till = { prefix = "{key}_{till}_" } }
# every message logs "1042_7_418": the order, the dedup, the ledger
```

A narrowed fetch says so in the header (`fetch narrowed by filter till = 7
to messages containing '1042_7_'; messages without it are not shown,
...`), and `urd profile check` warns for every rule that binds without the
group -- by other groups, by time (`follows`) or by expansion value:
`filter_search on till drops competing rows; events of rule 5
(ledger-etl), bound without till, may be lost or attached without
(ambiguous)`. It cannot see whether a message's text carries the pattern
in another form (`tillId: 7` is not `1042_7_`): an origin rule may lose
its rows under the filter, which only a run shows.

Several filters can come later without a backend limit in the way: the
core can apply them all with AND, and a fetch narrows by one of them that
has a `filter_search`.

## Checks

| Kind | Reports |
|---|---|
| `duplicate` | The same `value` more than once within `group_by`, and which `compare` fields differ |
| `gaps` | Missing values in an integer sequence within `group_by` |
| `tag` | Events of rules with a `tag` (e.g. warnings) |
| `missing` | A row reached stage A but not a later expected stage B |
| `latency` | Delay between two stages above a threshold |
| `rejected` (always) | Events with `outcome = "rejected"` |
| levels (always) | Messages with error and warning levels |

Delays are computed from timestamps of different hosts. A negative delay is
reported as is, marked `skew?`, never clamped.

## Trace

Columns of the trace are stages, not services. The stage of an event is the
`stage` of its rule, by default the name of its service; a message no rule
classifies is at the stage of its service. A rule can so split one service
into steps: `stage = "ledger response"` on the rule that sees the answer to
the client.

- Columns: the stages of `stages` in order, then every other stage that
  touched a row, by the median of its delays and then by name -- a service
  nobody expected is a finding too. A stage with no trace point in any row
  has no column, even when `stages` lists it: a column of nothing but
  `start` would repeat `received`.
- Trace points are the row's messages except the one that created it and
  except notes, which are shown under the row, not on the trace.
- A cell is the delay of the stage's first trace point after the row started
  and whether the stage rejected the row; `start` when the row was created
  at this stage and nothing else happened there; `-` when the stage has no
  event for the row in the window.
- The stage where a row was created is the `stage` of the creating rule, by
  default its service. For `missing` and `latency` the row reached that
  stage at its start, so `latency` from it counts from `received`. Stage
  names in `stages`, `missing` and `latency` must be the `stage` or the
  `service` of some rule; `urd profile check` refuses others, since a typo
  would make a check fire on every row or never.

## Row links

For token categories listed in `correlate`, the core reports tokens that occur
in two or more rows: `<email:3fa91c0e7b2d> appears in r2, r3`. At most 10 such
lines, the most widespread first, each listing at most 10 rows. This is where
stable tokens pay off: the model sees that two rows share a buyer without
seeing the buyer.

## Logical field names

Text and service are normalized by the source, so rules over the text and
names of services hold on any backend. Other fields keep the names of
their collector: `kubernetes_pod_name` in one place, `kubernetes.pod_name`
in another. A profile that names them works on one layout only, and on
another it fails without a word: a search by a missing field finds no
messages, `allow` hides what it meant to show, and a `[categories]` entry
under the old name no longer protects the field.

`field_names = "logical"` makes a profile name structured fields by the
names a source declares in `[fields]` (sources.md, "Logical fields"), so
one profile serves every source that declares them. Without the key a
profile names the collector's fields, as before. With it:

- a field in `search`, `row.filter_search` or `expand` is always a logical
  field, and the source must declare a search it can send;
- a path in `allow`, `[categories]` or `service_values` names a declared
  field whole, without `*` or `[]`, or JSON in the text under a root of
  `[[json_root]]` or of a rule, where `*` and `[]` keep their meaning; a
  path that would name both is refused;
- a rule's `fields.<group>` names a declared field whole, or JSON under
  the rule's own `root`: the engine reads a group under that root only,
  never under a `[[json_root]]`.

`urd profile check --source <name>` checks these against one source
before any request. `timeline` and the data probe of `urd sources
--check --profile` search by the names the source declares for the
backend and refuse, before any request, a pair this check refuses.

## Service values

Some questions are about what changed rather than about one entity: which
version ran after a deploy, which pods or hosts served, when a job moved.
The answer is in fields every message carries, and reading messages one by
one finds it only for a sample. `service_values` names such fields, and the
services section shows, under the count line, one line per service and
field:

```toml
allow = ["version", "pod"]
service_values = ["version", "pod"]
```

```
## Services
api 964 | worker 12
api version: "25.12.5" 07:10:02..07:34:20 (120) | "25.12.6" 07:34:31..16:10:55 (844)
api pod: "api-7d9f8b6c5d-x7k2p" 07:10:02..07:34:20 (120) | "api-6c8d9f7b5c-mvqgj" 07:34:31..16:10:55 (844)
worker version: no field 12
```

- Each value shows its first and last time and how many messages carry
  it, in order of first appearance; values whose times overlap were in use
  at once. A value counts once per message.
- `no field N` counts messages without the field, so a few values never
  pass for the whole fetch. `not scalar N` counts values that were an
  object or an array, which `message` shows empty: the path wants to go
  deeper.
- Values are what `message` shows for the same field, after every
  detector: a token stays a token, text is quoted with quotes and new
  lines escaped. Inside the quotes a value takes at most 80 characters: a
  longer one keeps its first 40 and its last 37 around `...`, since the
  end of an identifier, a path or an image (a tag, a file name) tells
  values apart, and a token or an escape is never split; room a token
  too wide for one side leaves goes to the other. Text with decoded
  payloads inside it goes whole. Two values that differ only in the part
  left out look alike and keep their own times and counts.
- When the times of the response carry dates, an interval writes the
  date at its start and again at its end only when the day changed:
  `2026-12-04 07:34:20..11:07:20`.
- More than eleven values keep the first three and the last seven, with
  `+K more <from>..<to>` between them, so the newest values stay in view.
  There is no next page: the values are in the handle's messages.
- A cut of the section keeps the count line and whole field lines, and ends
  with `Services: fields omitted for K services`.
- A path names one value, with no `*` or `[]`, written as it is in `allow`
  or the profile's `[categories]`: a key a `*` takes comes out as a token,
  so a path cannot name it. JSON inside the text is reached through its
  root name, as for `allow`.
- Under `rules-only` no field reaches output, and there are no field lines.
  `urd profile check` warns about that, and about a `layout` without
  `services`.

## Folded stack traces

A stack trace of a Java service runs to a hundred frames and more of
servlet filters, the security chain and streams; what tells the cause is
the exception, each cause, and a frame or two of the application's own
code. `[[fold]]` makes `message` print a run of other frames as one line
with its count:

```toml
allow = ["stack_trace"]

[[fold]]
field = "stack_trace"
frame = '^\s+at '
cause = '^Caused by: '
keep = ['^\s+at c\.e\.s\.']
```

```
c.e.s.e.BadRequestException: store.not.connected
	at c.e.s.s.OrderService.requireStore(OrderService.java:357)
	at c.e.s.s.OrderService.place(OrderService.java:137)
	at c.e.s.w.OrderController.place(OrderController.java:45)
	... 11 frames
```

and under the message:

```
folded frames: stack_trace 118 of 131; full: message(handle=h-3fa91c0e7b2d4f18, id=m4, full=true)
```

- `field` names a string value among the fields of a message, written as
  it is in `allow`; `text = true` names the message text instead. JSON
  inside the text is not reached by `field`. A message without the value,
  or with an object, an array or text with decoded payloads there, prints
  as it is.
- The first line, the exception and its message, always stays. A line
  `cause` matches stays and starts the next cause, even when `frame`
  matches it too. A frame stays when it is one of the first `head` frames
  of its cause (1 by default) or `keep` matches it; the other frames in a
  row become `... N frames`, a single one `... 1 frame`, and count as
  folded. Any other line stays: `... 42 more`, the rest of a message,
  `Suppressed:`, which starts a cause only when `cause` matches it.
- Patterns match the text as `message` prints it, after every detector.
  Package names here may be shortened by the encoder (`c.e.s.` for
  `com.example.shop`): `keep` follows what the field holds.
- Only `message` folds. Folding comes before the text is cut at 20 000
  characters, so a late cause can show folded and not unfolded.
  `message(..., full=true)` and `urd message --full` print the message
  as without `[[fold]]`; `messages` cards and `contains` see it so too
  (mcp.md, "Filters work on pseudonymized text only").
- The line under the message shows only when a frame was folded.

## Messages in the timeline

A key that touches a handful of messages, such as one request by its trace
id, reads best as those messages in time order; the services section has
second precision and does not show it. `inline_messages = N` makes
`timeline` end with their cards when the handle holds 1 to N messages,
the expansion's included:

```toml
inline_messages = 30
card_width = 300
```

````
## Messages
messages on 2026-11-25 UTC
```
m1 10:03:58.000 order-api info | Order parsed. Order: SALE {...
m2 10:03:58.080 dedup-worker info | accepted 1042_7_417
m3 10:03:58.120 mailer warn | Resolved [org.springframework.http.converter.HttpMessageNotReadableException: ...
```
````

- A card is the one `messages` shows, with the same id and in the same
  order, but only the first line of the text, which ends with `...` when
  the text goes on. Fields are not shown; `message` has them.
- `card_width` (80 to 1000, 200 by default) is the most characters of a
  card, its id, time, service and level included, here and in
  `messages`. A card is cut before a token, never inside it, with one
  `...` whether the line was cut, the text goes on, or both. Without
  `card_width`, `messages` cuts its cards at 200 characters as before.
- The section is the last one and the first to give way to the budget.
  Cut, it keeps its block closed and ends with `Messages: shown 12 of 30,
  next: messages(h-..., offset=12)`; past the budget it keeps its title
  with `Messages: next: messages(h-..., offset=0)`.
- It shows on every page of the timeline (`timeline(handle, offset)`),
  not with `unattached`, and not for a handle of more than N messages or
  of none.
- `edge_messages = true` keeps the first and the last message in view
  when those cards do not all show: the handle holds more than N
  messages, `inline_messages` is not set, or the budget cut the section.
  They follow the header, with the ids of `messages` and the same cards:

  ````
  first and last of 212 messages
  ```
  m1 10:03:58.000 order-api info | Order parsed. Order: SALE {...
  m212 10:41:07.310 ledger-etl info | stored receipt 1042_7_418
  ```
  ````

  For a handle of one message it says `the only message`. The block is
  never cut and counts against the budget as the header does: the page
  is laid out once without it, and when every card of `inline_messages`
  fits, that is the page; otherwise the block comes in and the sections
  are laid out again in the budget left, so `## Messages` may say where
  to go on. Not with `unattached`, nor for an empty handle.
- Under the profile's own `text = "rules-only"` these keys are refused;
  under `rules-only` from `config.toml`, `urd profile check` warns, no
  cards show and cards keep 200 characters.

## Phrase keys

Some lines carry no key at all: a server's own error, logged outside any
request, has no order and no trace id. They are found by their words in a
window of time. A profile keyed by a phrase:

```toml
description = "messages of every service holding a phrase, in a window given"
key = '^\S.{1,198}\S$'
example = "Failed to send"
search = [{ contains = "{key}" }]
key_shown = "scanned"
window = "explicit"
layout = ["checks", "services"]
inline_messages = 30
edge_messages = true
```

- The source looks for the phrase as written; a backend that matches
  tokens (Lucene) finds whole words only, so `Request meth` finds nothing
  that `Request method` would (sources.md, "Principle: the backend query
  is a coarse prefilter").
- `key_shown = "scanned"` shows the phrase in the header through the
  detectors of personal data and secrets, as the audit log writes it:
  `key send failed for <email:3fa91c0e7b2d>`. A message found shows the
  same token where the sanitizer sees the same value. The hints to call
  again do not repeat the phrase: an expired handle says
  `timeline(profile=text, key=(the phrase as given), ...)`, and
  `urd timeline` ends its `rerun:` line with `add --key with the phrase
  as given`. With `key_category` it is refused: such a key is shown as its
  token already.
- A link to a profile with `key_shown = "scanned"` is dropped and counted
  in the header's `links dropped N`: a scanned phrase is no key to follow,
  and a broad key format would print a value of the log as written. `urd
  profile check` warns about such a link and names the target; the
  catalog loads.
- `window = "explicit"` refuses a fetch without both `from` and `to`
  (`profile text requires both from and to`), before anything is asked
  of the source: a phrase carries no time, and a window that ends now
  moves with every call. A page of a handle, `messages` and `message`
  read the window of the handle. `profiles` says `window: from and to
  required` under the key.

## Example: orders of one store

Key: store ID. Entity in text: `<store>_<till>_<seq>`, where `seq` is the
receipt number within a till.

```toml
description = "receipts of one store, from the till through deduplication to the ledger"
key = '^\d{1,20}$'
example = "1042"
search = [{ contains = "{key}" }, { prefix = "{key}_" }]
stages = ["order-api", "dedup-worker", "ledger-etl"]
correlate = ["email", "phone"]
links = [{ group = "payment_id", profile = "payments" }]
layout = ["rows", "trace", "row_links", "checks", "services"]

[entity]
pattern = '{key}_(?P<till>\d+)_(?P<seq>\d+)'
boundary = '[0-9_]'

[row]
identity = ["till", "seq"]
required = ["seq"]
create = "origin"
backfill = ["till"]
filters = ["till"]

[types]
seq = "int"
till = "int"
payment = "int"
total = "int"
tag = "int"
code = "int"
detail = "text"

[[rule]]
service = "order-api"
match = '^Order parsed\. Order: (?P<kind>\w+) \{'
role = "origin"
fields.seq = '(?m)^receiptNumber: "?(\d+)'
fields.till = '(?m)^tillId: "?(\d+)'
fields.payment = '(?m)^paymentType: "?(\d+)'
fields.total = '(?m)^total: "?(\d+)'
fields.payment_id = '(?m)^paymentId: "?([A-Za-z0-9-]+)'

[[rule]]
service = "order-api"
match = '^Store state not found'
bind = "follows"
outcome = "note"
label = "store state not found"

[[rule]]
service = "order-api"
match = '(?s)^Validation warning, .*warning: \[(?P<list>.*)\]'
each = { group = "list", match = '\{(?P<tag>\d+):(?P<code>\d+):(?P<detail>[^}]*)\}' }
bind = "follows"
outcome = "note"
tag = "warning"
label = "warning {tag}:{code} {detail}"

[[rule]]
service = "dedup-worker"
match = 'order is deduplicated'
bind = "entity"
outcome = "rejected"
label = "order is deduplicated"

[[rule]]
service = "ledger-etl"
match = '^Ignoring message from \d+ receipt (?P<seq>\d+) is already processed'
bind = "group"
outcome = "rejected"
label = "receipt is already processed"

[[check]]
kind = "duplicate"
value = "seq"
group_by = "till"
compare = ["kind", "payment", "total"]
title = "Repeated receipt numbers"

[[check]]
kind = "gaps"
value = "seq"
group_by = "till"
title = "Gaps in receipt numbering"

[[check]]
kind = "tag"
tag = "warning"
title = "order-api warnings"

[[check]]
kind = "missing"
from = "order-api"
to = "ledger-etl"

[[check]]
kind = "latency"
from = "order-api"
to = "ledger-etl"
max = "5s"

[[column]]
title = "Till"
value = "{till}"
default = "till unknown"

[[column]]
title = "Payment"
value = "{payment}"
format.enum = { 1 = "card", 2 = "cash", 3 = "voucher" }

[[column]]
title = "Total"
value = "{total}"
format.money = 2

[[column]]
title = "Order ID"
value = "{key}_{till}_{seq}"
```

Top-level keys come before the first table: in TOML a key after `[row]` or
`[[column]]` belongs to that table.

A template that refers to a missing value yields an empty cell. Group values
reach labels and columns only through their types (see "Group values in
output"); `kind` is used only in `compare`, which names the fields that
differ, not their values, and `payment_id` only in `links`.

## Reference

Every key a profile may hold. Any other key is refused at load
(`deny_unknown_fields`). A group is a named capture group, `(?P<name>...)`,
of the entity pattern, of a rule's `match`, of its `each.match`, or a key
of its `fields`. A template is text with `{group}` and `{key}` in it.

### Top level

| Key | Value | Default | What it does |
|---|---|---|---|
| `key` | regex | required | The form of a valid key; a key must match it whole. With `key_category`, the form of the canonical value |
| `example` | text | required | A valid key, matching `key`. `profiles` shows it, `urd profile test` and `urd sources --profile` search for it |
| `key_category` | a category name | none | The key is sensitive: asked from a person, shown as a token (mcp.md, "Sensitive keys") |
| `key_shown` | `"as_written"` or `"scanned"` | `"as_written"` | How output shows the key: as the model wrote it, or through the detectors of personal data and secrets; refused with `key_category` (see "Phrase keys") |
| `window` | `"default"` or `"explicit"` | `"default"` | `"explicit"`: a fetch needs both `from` and `to` (see "Phrase keys") |
| `description` | one line, at most 200 characters | none (a warning) | What the profile is for; the model chooses a profile by it |
| `search` | list of `{ contains }`, `{ prefix }`, `{ field, equals }` | empty | What the source looks for, with `{key}` put in (sources.md). Empty means no terms: the source returns every message of the window, up to `max_messages` |
| `expand` | `{ field, match, max_values }` | none | A second fetch by values of `field` that match `match` whole; `max_values` 1 to 1000, 100 by default |
| `stages` | list of stage names | empty | The expected order of stages, for `missing`, `latency` and the first trace columns; each must be the `stage` or the `service` of a rule |
| `correlate` | list of token category names | empty | Categories whose tokens are reported when they occur in two rows or more. A name of no declared category is refused at load and by `urd profile check`. A built-in turned off in `config.toml` is accepted: the fields `[categories]` assigns it still get its tokens |
| `links` | list of `{ group, profile }` | empty | A group whose value is a key of another profile; the group must be defined by some pattern |
| `layout` | list of `rows`, `trace`, `row_links`, `checks`, `services` | empty: all of them | The sections shown; their order is fixed. `rows` brings the events that found no row with it (`## Unattached`, mcp.md, "Sections") |
| `text` | `"full"` or `"rules-only"` | the mode of `config.toml`, `full` by default | Whether message text and fields go out at all; `config.toml` can make it stricter, never looser |
| `quoted_values` | `"shown"` or `"hidden"` | the setting of `config.toml`, `"shown"` by default | `"hidden"`: values in quotes after a key in the message text go as tokens; `config.toml` can make it stricter, never looser (obfuscation.md, "Quoted values") |
| `text_keys` | list of key names | empty | Keys, compared as written, whose quoted values go to the detectors while quoted values are hidden; a secret or personal key name keeps its detector |
| `allow` | list of paths | empty: no field passes | Fields and JSON keys that may reach output (obfuscation.md, "Allow-list paths") |
| `[categories]` | path = category name | none | Categories of structured fields, added to those of `config.toml` |
| `service_values` | list of paths | empty | Fields whose values the services section shows per service; each written as it is in `allow` or `[categories]`, without `*` or `[]` (see "Service values") |
| `inline_messages` | a whole number, 1 to 100 | none | `timeline` ends with the cards of a handle of 1 to this many messages (see "Messages in the timeline") |
| `card_width` | a whole number, 80 to 1000 | 200 | The most characters of a card, in `messages` and in `timeline` |
| `edge_messages` | `true` or `false` | `false` | `timeline` shows the first and the last message after the header when the cards of `inline_messages` do not all show (see "Messages in the timeline") |
| `field_names` | `"logical"` | the collector's names | Structured fields go by the names a source declares in `[fields]` (see "Logical field names") |
| `[types]` | group = `"int"`, `"decimal"`, `"text"` or `{ category = "name" }` | none | How a group's value may reach output (see "Group values in output") |

### `[entity]`

| Key | Value | Default | What it does |
|---|---|---|---|
| `pattern` | regex | required in `[entity]` | A mention of the entity in message text. `{key}` stands for the requested key, escaped; named groups become the mention's values |
| `boundary` | regex over one character | none | A match counts only when the character before it and the one after it do not match `boundary` (`[0-9_]` keeps `1042_7_418` from matching inside `11042_7_4189`) |

Without `[entity]` there are no mentions: no rows by `create = "mention"`,
and `bind = "entity"` finds nothing.

### `[row]`

| Key | Value | Default | What it does |
|---|---|---|---|
| `identity` | list of groups | empty | Groups that tell rows apart (see "Row identity" above). Empty: no two value sets are one entity, so every mention makes a row and `group` and `entity` events find none. Each must be defined by some pattern |
| `required` | list of groups | empty | A row is made only when all of them have a value. Each must be a group the row has when it is made: of an origin rule's `match` or `fields` under `create = "origin"`, of the `[entity]` pattern under `"mention"`; `each` adds groups to events only, later |
| `create` | `"origin"` or `"mention"` | `"mention"` | Rows come from rules with `role = "origin"`, or from the first mention of each entity |
| `backfill` | list of groups | empty | Identity values a row lacks, taken from the entity mentions bound to it; each must be a group of the `[entity]` pattern |
| `filters` | list of groups typed `int` or `decimal` | empty | Groups a caller may filter rows by (see "Row filters") |
| `filter_search` | group = a search term | none | The terms that replace `search` under a filter; the term uses `{key}` and `{group}` |

### `[[rule]]`

Rules are tried in order; the first one that applies decides what the
message is.

| Key | Value | Default | What it does |
|---|---|---|---|
| `service` | a service name | any service | The rule applies only to messages of this service |
| `match` | regex | required | Matched against the message text after the Unicode step; its named groups are the rule's values |
| `role` | `"origin"` | none | The message starts a row, under `create = "origin"`; refused under `"mention"`, where it would make none |
| `fields` | group = regex, or group = `{ field, match }` | none | Extra values: a regex with exactly one capture group, first match anywhere in the text; or a field of the message or a path into decoded JSON, cut by an optional `match` with one group (see "Values from fields") |
| `root` | one plain name | none | The name of the first JSON in the text, for paths in `fields` |
| `bind` | `"follows"`, `"group"`, `"entity"`, `"expand"` | none | How the event finds its row (above) |
| `outcome` | `"passed"`, `"rejected"`, `"note"` | none | What the event means for the row |
| `label` | template | none: the event has no label | What the event says |
| `tag` | text | none | A tag of the rule's events, for checks of kind `tag`. Not a category of data: those are `[categories]`, `key_category` and `{ category }` |
| `each` | `{ group, match }` | none | One event per match of `match` inside the value of `group`, a group of the rule's `match` |
| `stage` | text | the service | The trace column of the rule's events |

A rule that is not an origin makes an event only with both `bind` and
`outcome`; without them its message still belongs to the row it mentions,
as an unclassified one does. One of the two without the other is refused at
load, and so are `label`, `tag` and `each` on a rule with neither: they
belong to an event the rule never makes. A rule may still set neither, to
classify its message, start a row or name its JSON with `root`.

### `[[check]]`

Every check has `kind` and an optional `title`; without a title the output
names it by its kind (`Duplicates`, `Gaps`, `Missing`, `Latency`), and a
`tag` check by its tag.

| `kind` | Keys | What it reports |
|---|---|---|
| `duplicate` | `value` (group, required), `group_by` (group), `compare` (list of groups) | Rows with the same `value` within the same `group_by`, and which `compare` groups differ between them |
| `gaps` | `value` (group, required), `group_by` (group) | Missing numbers in the integer values of `value` within each `group_by`; values that are not integers are skipped |
| `tag` | `tag` (required) | Events of rules with this `tag`; some rule with `bind` and `outcome` must have it |
| `missing` | `from`, `to` (stages, required) | Rows that reached `from` but not `to` |
| `latency` | `from`, `to` (stages), `max` (required) | Rows whose delay from `from` to `to` is above `max`: a whole number with `ms`, `s` or `m` (`500ms`, `5s`, `2m`) |

Without `group_by`, all rows are one group.

### `[[column]]`

| Key | Value | Default | What it does |
|---|---|---|---|
| `title` | text | required | The column's heading |
| `value` | template | required | The cell |
| `default` | text | none: an empty cell | The cell when none of the template's groups has a value (`{key}` always has one) |
| `format` | `enum = { "1" = "card", ... }` or `money = N` | none | `enum`: an integer value is shown by its label, any other value as it is. `money`: an integer of minor units with `N` digits after the point; a value that is not an integer is `<invalid>` |

### `[[json_root]]`

| Key | Value | Default | What it does |
|---|---|---|---|
| `service` | a service name | required | Whose messages it names |
| `root` | one plain name | required | The name of the first JSON in their text, for paths of `allow` and `[categories]`; a rule's `root` wins. A rule that can match a message of this service (its `service`, or none) must give the same `root` or none: two names for one JSON would let a category under one name miss a value read under the other, and the profile is refused |

### `[[fold]]`

Each names one value; the same value twice is refused, and so is any
`[[fold]]` under the profile's own `text = "rules-only"`. Under
`rules-only` from `config.toml`, `urd profile check` warns and `message`
prints without folding, as no text or field goes out.

| Key | Value | Default | What it does |
|---|---|---|---|
| `field` | a path | one of `field` and `text` | A string value among the fields of a message; no `*` or `[]`, written as it is in `allow` |
| `text` | `true` | one of `field` and `text` | The message text; `false` is refused |
| `frame` | regex | required | A line that is a stack frame |
| `cause` | regex | none | A line that starts the next cause; `head` counts anew after it |
| `keep` | list of regexes | empty | Frames never folded |
| `head` | a whole number | 1 | Frames kept at the top of each cause |

## Regexes

The `regex` crate guarantees linear time and has no lookaround.
`fancy-regex` has lookaround but backtracks, and patterns run over untrusted
log text (ReDoS). So lookaround around the entity is replaced by `boundary`:
the core checks the characters before and after a match itself. `(?s)`,
`(?m)`, lazy `.*?` and named groups are supported by `regex`.

Linear is not free: a multi-megabyte message times dozens of rules is still
seconds. Text past the first 64 KiB of a message is not matched, a fixed
limit, and the header counts the messages cut; patterns are built with
`RegexBuilder::size_limit` and `dfa_size_limit`.

Every pattern of a profile -- `match`, regex `fields`, the entity, `each` --
runs over the message text after the Unicode step (obfuscation.md,
"Pipeline"), which is the text a profile author sees in the logs; decoded
payloads (unescaped JSON, base64, URL encoding) are reached only through
paths, never by these patterns. Decoding added to the pipeline therefore
never shifts what a pattern matches.

The Unicode step changes three things a raw log can show differently:

- hidden characters are gone: control characters (newline and tab stay),
  bidi controls and zero-width characters, so `41<zero-width space>8`
  matches `\d+` as `418`;
- the text is in NFKC: full-width `ABC` is `ABC`, the ligature `fi` is
  `fi`, a superscript `2` is `2`, a Roman numeral `XII` (one character) is
  the three letters `XII`;
- every decimal digit of any script is its ASCII digit, so `\d`, `[0-9]`
  and the `int` type all behave alike, and the key `1042` matches `1042`
  written in Arabic-Indic digits.

A match that surprises against the raw log usually comes from one of
these.

## Tools for profile authors

This is where outside users come in, so it gets its own tooling:

- `urd profile check [--config-dir <dir>] [--deny-warnings] <file>`: the
  profile with `config.toml` of the config directory (by default `urdr` in
  `$XDG_CONFIG_HOME`, else in `~/.config`; without the file a `note:` line
  says the built-in defaults were used). Exit 0 when valid, 1 with every problem on
  its own line, 2 when a file cannot be read; `--deny-warnings` makes
  warnings fail too, for CI. A TOML error is printed as
  `path:line:column: message`, and so is a problem found after parsing,
  as `path:line:column: place: message`: the place is logical
  (`rule 3 label`, `column 'Till' value`, `check 2 from`, `example`,
  `key_category`), the line and column those of its key. Two rules with the
  same mistake are two lines of the file. A problem of a key the file does
  not write points to the nearest one it does, such as the `[[rule]]`
  header; one of the whole profile (no `description`) or of another file
  (`config.toml`, the source of `--source`) has no position:
  `path: message`. A warning is printed as
  `path:line:column: warning: message`.
  - Problems: schema with `deny_unknown_fields`, regex compilation, the
    example key against `key`, `search` and `filter_search` entries (one of
    `{ contains }`, `{ prefix }`, `{ field, equals }`; a plain field name;
    `equals` using `{key}` or the filter's group), `expand` (a plain field
    name, a valid `match`, `max_values` from 1 to 1000), a type for every
    group
    that reaches output, printed strings without hidden characters or token
    shapes, `config.toml` itself, categories of fields (declared, not
    changed by the profile), `correlate` names of declared categories. What would silently do nothing: `bind` without `outcome` or the
    reverse; `label`, `tag` or `each` on a rule that makes no event;
    `role = "origin"` under `create = "mention"`; a group in `required`
    the row does not have when it is made, in `identity` or `links` that
    no pattern defines, in `backfill` that the `[entity]` pattern lacks; a
    `tag` check no event-making rule carries. For `key_category`: it names a declared
    category, not an output mark, not a built-in turned off, and not
    `opaque` (a fallback, not a key category); the example passes the
    category's detector where a bare value can be told (not for `bearer`,
    `connection`, `secret`; a config category with a group `value` checks
    its checksum); with a canonical form of E.164 and `phone_region` set,
    the example must parse as a phone number of the region.
  - Warnings: no `description` (the model chooses profiles by it); a
    `credential` key category cannot start locally until v1.x;
    an E.164 example without a country code and no `phone_region` gives a
    digit-string token; an example the detectors recognize without
    `key_category` (opaque aside); built-in categories turned off;
    `text = "full"` under a `rules-only` config; a config category with a
    checksum over a value whose regex has no length limit (candidates after
    a failed check are cut at 32 groups, obfuscation.md, "Checksum
    primitives"); `expand` with no rule `bind = "expand"`, so no event is
    bound by an expanded value (its messages still show in cards and
    services); `quoted_values = "shown"` under a `"hidden"` config;
    `text_keys` while quoted values are shown; `quoted_values` or
    `text_keys` under `rules-only`; a name of `text_keys` whose value a
    detector of secret or personal key names takes anyway, found by the
    sanitizer's own parse (`user.password` is one; a category turned off
    takes nothing).
  - `--source <name>`: a profile with `field_names = "logical"` is also
    checked against that source of the config directory (see "Logical
    field names"); a profile without it passes this part as it is.
- `urd profile test [--config-dir <dir>] <dir> [--update]`: a golden test.
  The directory holds `profile.toml`, `fixture.jsonl` (normalized messages,
  the file source's `jsonl` format) and `expected.txt`; the profile is named
  after the directory. The test runs `timeline` with the profile's
  `example` as the key and the whole fixture as the window, and compares the
  first page with `expected.txt`: exit 0 when equal, 1 with the first line
  that differs, 2 when the directory or the config cannot be used.
  `--update` writes the output to `expected.txt` instead. A profile with
  `key_category` cannot be tested this way: the test takes the example as
  written, and such a profile takes only a token of its session.
  - A scenario: the directory holds `scenario.toml` instead of
    `profile.toml`, so several fixtures share one profile of the config
    directory. `scenario.toml` names the profile, the key and, optionally,
    the window; times are RFC 3339 strings in quotes, `from` and `to`
    together and `from` before `to`:

    ```toml
    profile = "astronomy-shop"
    key = "bb4b00d7-f0f8-11f1-b1c3-020000000002"
    from = "2026-12-05T22:00:00Z"
    to = "2026-12-05T22:30:00Z"
    ```

    The profile is `<config-dir>/profiles/<profile>.toml`, and
    `--config-dir` is required: a scenario never takes a profile from the
    default directory. The key is the scenario's, never the profile's
    `example`; without a window the test takes the whole fixture, with one
    it takes the window as written, and the timeline's now is its end. A
    directory with both files or neither, or a scenario without
    `--config-dir`, exits 2 and leaves `expected.txt` as it is.
    `cargo xtask record` writes such a directory from a configured source
    of synthetic logs (demo/): the fixture and a scenario with the window
    it fetched, the node of every UUID v1 replaced by a synthetic one in
    both.
  - **Golden fixtures must be synthetic.** The output is the same on every
    run because the master secret is a constant in the binary: anyone can
    recompute the tokens in `expected.txt`, and a phone number or a card
    number from real logs comes back by trying candidates in minutes. The
    header shows `epoch 0000000000000000` for such output; handles are
    counted from `h-0000000000000001`, in the format of real ones.

## Boundary of the declarative model

What config cannot express either becomes a new built-in check kind in the
core -- only if it is domain-neutral (for example `aggregate`: a sum by group)
-- or is left to the model, which works from the tables. No scripts or
plugins for profiles in v1.

## Validation

Before the format is frozen, a second profile is written for a different
domain -- the OpenTelemetry demo (Astronomy Shop) -- and must be expressed
without code. It also becomes the public demo.

Writing it on paper first added two mechanisms: values from fields
(OpenTelemetry keeps IDs in attributes, not in the text) and expansion by
trace ID (some related messages never mention the order).
