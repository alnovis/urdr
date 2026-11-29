# What carries over from the prototype

The prototype is ~1700 lines of Python (standard library only) in a work
repository. It builds a timeline by key from Graylog, has two profiles (one
domain-specific, one generic), masks emails and base64, and runs an agent
with a skill and a command guard that whitelists the script's arguments.

| Stays (as ideas, rewritten in Rust) | Goes |
|---|---|
| Graylog client: paging, certificate pinning, per-environment credentials that are never sent to another environment | Running the agent and choosing the model |
| Profiles: key pattern, entity pattern, ordered rules with `bind` (`entity`, `group`, `follows`) and `outcome` | The domain profile module: replaced by config, see profiles.md |
| Trace: first event per service per row, delay from row start, columns ordered by median delay, `-` means "no log line", not "failed" | Backend-specific query in the profile |
| Checks: rejected, error/warn levels; repeats and gaps (now general check kinds) | |
| Masking (becomes pseudonymization, mandatory) | |
| Skill text: becomes server `instructions` and tool descriptions, as in Munin | |
| Save/replay of raw messages: becomes the file source | |
| Exit codes and error texts that tell a person which variable to set | |

## The command guard

The prototype's guard existed because its agent had a shell, and it stopped
the model from reading credentials or calling Graylog directly. Tool schemas
do not replace it: agentic clients (Claude Code, Cursor) give the model a shell
next to any MCP server. The guard's job moves to the threat model -- a team
server as the boundary, key store, TTY-only reveal and shipped client deny
rules as friction (threat-model.md).

## Parity check

The prototype has saved Graylog responses as fixtures. Its output is Markdown
or text only, so it gets a `--dump-json` flag that writes its result (rows,
trace cells, checks) in a schema `xtask parity` defines; the Rust engine with
the ported profile must produce the same JSON on the same fixtures. Compare
content, not Markdown: parsing tables would test the prototype's formatter,
and the output format will change anyway.

Parity would also preserve the prototype's bugs. So differences are allowed
only through a divergence file: each entry names the fixture, the field, the
prototype's value, the new value and the reason (a prototype bug, a deliberate
change, a tie in time: messages of equal timestamps may be ordered
differently, and urdr marks such bindings `(ambiguous)`). An unexplained
difference fails the check.

The fixtures, the ported domain profile and the divergence file hold work
data. The check runs locally, next to the prototype; none of them is committed
to this repository. The schema, the divergence file and who may read what:
[parity.md](parity.md).
