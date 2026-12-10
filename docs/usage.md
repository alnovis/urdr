# Usage

The command line does what the MCP tools do, and what a model must never
do: reveal a token, set a secret, write a profile. Every command reads the
config directory (`--config-dir`, by default `~/.config/urdr`).

## A timeline

```bash
urd timeline --profile orders --key 1042 --source app \
  --from 2026-11-25T10:00:00Z --to 2026-11-25T10:30:00Z
```

The page is the one the `timeline` tool returns: a header, then checks,
the trace of each row through the pipeline, rows, links between rows,
services. Times are ISO 8601, UTC when written without a zone. Without
`--to` the window ends now; without `--from` it is the 24 hours before
its end, or the source's `max_window` when that is shorter.

After the page comes the command to go on with, the window explicit:

```
rerun: urd messages --profile orders --key 1042 --source app --from ... --to ... --expect-messages 312
```

## Messages

Each command is its own process: `messages` and `message` fetch the window
again, so they take the arguments of `timeline`, need `--to`, and refuse
with `--expect-messages` when the window now holds another number of
messages.

```bash
urd messages ... --row r2 --level error
urd messages ... --contains "<email:3fa91c0e7b2d>" --offset 50
urd message m12 ...
urd message m12 ... --full
urd timeline ... --offset 40
urd timeline ... --unattached 0
```

Filters match the sanitized text only; `--offset` goes on from a cut page,
for messages and for the rows of a timeline alike. `--unattached N` shows
the events that found no row from event N (from 0) and nothing else; it
needs `--to` and takes no `--offset`. `--full` prints a message with the
stack frames its profile folds unfolded (profiles.md, "Folded stack
traces").

## The interactive session

```bash
urd timeline --profile orders --key 1042 --source app --from ... --to ... -i
```

The first page, then a prompt that takes `timeline`, `messages`, `message`
and `reveal` without the fetch arguments: handles, numbers and tokens stay
in memory and nothing is fetched again. `help` lists the commands; `exit`
or Ctrl-D ends it, Ctrl-C cancels a fetch. Details:
[mcp.md](mcp.md#interactive-session).

## Revealing a token

```bash
urd reveal '<email:3fa91c0e7b2d>' --epoch 7c41a2d9e0b35f18 \
  --profile orders --key 1042 --source app --from ... --to ...
```

`--epoch` and the request come from the header and the `rerun:` line of
the output that showed the token. The messages are fetched again and the
value is shown at the terminal only, after a confirmation; every reveal
goes to the audit log. A credential (card, secret, opaque and the like)
also needs `--credential`. In a session, `reveal <token>` fills all of
that in. How tokens are made: [obfuscation.md](obfuscation.md).

## Sources and secrets

```bash
urd sources
urd sources app --check
urd sources app --check --profile orders
urd sources app --show
urd secret set graylog user
urd secret set graylog password
urd secret list
```

`urd sources` lists each source and what it still needs, secrets by name
only. `--check` sends each source one request that matches nothing:
connection, TLS, auth and the shape of the answer. With `--profile`, the
profile's example key is fetched over the last hour and the mapped
messages are counted. `--show` prints the settings one source runs with
and where each comes from (its file, its preset, the default), offline
and without the key store. `urd secret set` reads the value at the terminal
with echo off. Sources and their secrets: [sources.md](sources.md).

## Writing a profile

```bash
urd profile check ~/.config/urdr/profiles/orders.toml
urd profile test profiles/store
```

`check` validates a profile against the config: schema, patterns, the
example key, group types, categories. `test` runs a profile directory
(`profile.toml`, `fixture.jsonl`, `expected.txt`) over its fixture and
compares the output with the expected text; `--update` writes the actual
output instead. The format: [profiles.md](profiles.md).

## The audit log

Every timeline, page of a timeline, `messages`, `message` and reveal adds
one JSON line to `~/.local/state/urdr/audit.jsonl`: what was asked, never a
value. What it records and why:
[threat-model.md](threat-model.md#audit-log).

## Exit codes

0 with the output, 1 when the request is refused (`error: ...` on
stderr), 2 when the config directory cannot be loaded.
