# Parity with the prototype

Acceptance check 1: on the prototype's saved fixtures, the urdr engine with
the ported profile gives the same rows, trace cells and checks as the
prototype. This page is the contract between the two sides: the JSON both
write, the file that explains differences, and who may read what. The schema
is defined by `xtask/src/parity.rs`; this page describes it.

## Who reads what

The fixtures, the ported profile, the prototype's output, urdr's dump and the
divergence file are work data: values from logs, and regexes, service names
and message texts of a work system. Whatever an agent reads goes to its model
provider. So:

- the prototype's code, its profile module and the ported profile are read
  and written by a person, or by an agent in a separate session inside the
  work repository, never in an urdr session;
- `cargo xtask parity` prints counts and paths only, never values;
  `--hide-names` also turns profile names in paths (groups, services) into
  numbers, for output that is pasted to an agent;
- a person reads the dumps and writes the divergence file.

Exception, set by the user: data from the QA environment used for debugging
holds nothing secret and may be shown to an agent.

## Running it

A run is described by a local settings file next to the prototype, so it is
reproduced by one command:

```
cargo xtask parity --config <parity.toml> [--hide-names]
```

## Settings

```toml
profile = "fiscal.toml"          # the ported profile
fixtures = "fixtures"            # --save-raw files, one per fixture
dumps = "out"                    # <name>.proto.json is read, <name>.urdr.json written
divergences = "divergences.toml" # optional

[mapping]                        # how saved messages become normalized ones
time = "timestamp"               # default
service = ["application", "facility"]  # first non-empty; default adds "source"
text = ["full_message", "message"]     # first non-empty; default
level = "app_level"              # names and syslog numbers; default "level"
strip_service_prefix = "default-"

[columns]                        # prototype column -> urdr column
"kkm-api" = "kkm-api response"
```

Paths are relative to the settings file. For every `<name>.json` in
`fixtures` the run takes the key the file was saved for, writes urdr's JSON
to `<name>.urdr.json` and compares it with the prototype's
`<name>.proto.json`, which the prototype writes with `--dump-json`; a fixture
without one fails the run. `columns` renames the prototype's cells before the
comparison, for stages the ported profile names differently (profiles.md,
"Trace"). Every field of a saved message other than the mapped ones becomes a
field of the message. Exit codes: 0 when every difference of every fixture
is explained and no entry is stale, 1 otherwise, 2 on bad input.

Output, one line per fixture:

```
parity: close-1: rows urdr 18, prototype 18; differences 0, explained 0, unexplained 0, stale 0
parity: f1: rows urdr 6, prototype 6; differences 2, explained 1, unexplained 1, stale 0
unexplained rows[1].cells.ledger-etl.delay_ms
```

## Schema

What the prototype writes with `--dump-json`, and urdr in `<name>.urdr.json`:

```json
{
  "rows": [
    {
      "identity": { "seq": "418", "till": "7" },
      "values": { "kind": "SALE", "payment": "1", "payment_id": "pay-77", "total": "1500" },
      "start": "2026-11-25T10:04:12Z",
      "cells": {
        "order-api": { "delay_ms": 0, "rejected": false },
        "dedup-worker": { "delay_ms": 1200, "rejected": true },
        "ledger-etl": null
      },
      "events": [
        { "service": "dedup-worker", "outcome": "rejected", "label": "order is deduplicated" }
      ]
    }
  ],
  "unattached": [
    { "service": "order-api", "outcome": "note", "label": "store state not found" }
  ],
  "checks": [
    { "kind": "duplicate", "group": "7", "value": "418", "rows": [1, 2], "differ": ["total"] },
    { "kind": "latency", "from": "order-api", "to": "ledger-etl", "row": 3, "delay_ms": 7000 },
    { "kind": "rejected", "rows": [1, 2, 5, null] }
  ]
}
```

Rows:

- sorted by `start`, then by the identity values in the order of the
  profile's `row.identity`; check entries refer to rows by index in this order;
- `identity`: the groups of `row.identity` the row has; `values`: every
  other group of the message that created the row. Values as written in the
  log, as strings (`"0418"` stays `"0418"`);
- `start`: the time of that message, RFC 3339 in UTC with `Z`, fractional
  seconds only when not zero and without trailing zeros
  (`2026-11-25T10:03:58.08Z`);
- `cells`: one entry per trace column (profiles.md, "Trace"); a missing key
  is the same as `null`: no event of the stage for the row. `"start"`: the
  row was created at this stage and nothing else happened there. Else the
  delay of the stage's first trace point after `start` in whole
  milliseconds, truncated toward zero (negative under clock skew), and
  whether the stage rejected the row;
- `events`: in time order; `label` is the rule's label with the values
  filled in, `{key}` as the key itself; `outcome` is `passed`, `rejected` or
  `note`.

`unattached`: events that found no row, in time order.

`checks`, in any order, and the `rows` lists inside them in any order too
(before comparing, both sides get their row lists sorted and their checks
sorted by kind and JSON text); only checks that found something:

| `kind` | Fields |
|---|---|
| `duplicate` | `group` (value of `group_by`, or `null`), `value`, `rows`, `differ` (the `compare` groups whose values differ) |
| `gaps` | `group`, `missing`: `[first, last]` ranges of missing integers |
| `category` | `category`, `rows`: the row of each event, `null` for an unattached one |
| `missing` | `from`, `to`, `rows` |
| `latency` | `from`, `to`, `row`, `delay_ms`: one entry per row over the limit |
| `rejected` | `rows`: the row of each rejected event, `null` for an unattached one |
| `levels` | `errors`, `warnings`: counts of messages |

Not compared, because only urdr has them: `(ambiguous)` marks and event
categories.

## Divergence file

```toml
[[divergence]]
fixture = "f1.json"                  # optional; without it, every fixture
path = "rows[1].cells.ledger-etl.delay_ms"
prototype = "3000"                   # the prototype's value, as JSON
urdr = "2900"                        # urdr's value, as JSON
reason = "tie in time: equal timestamps ordered differently"
```

An entry explains a difference with the same path and exactly these two
values; when either side changes, the entry stops matching and the
difference shows up again. An entry of the fixture that explains nothing is
stale and fails the run, so the file never keeps explanations for problems
that are gone. Reasons are a prototype bug, a deliberate change, or a tie in
time (urdr marks such bindings `(ambiguous)`). A missing or extra element is
one difference against `null`; when rows differ in number, the rows after
the first difference shift, so fix the first one first.
