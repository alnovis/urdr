# End to end

Phase 5 is done when Claude Code answers "what happened to order X" over
the file source and over Loki, and the canary passes through the MCP
channel (plan.md). Two of these run by themselves:

- the canary through MCP: `nothing_planted_reaches_the_mcp_channel` in
  `crates/urdr/tests/canary.rs`, in CI;
- the store profile over Loki against its file golden, times aside:
  `crates/urdr-app/tests/loki_golden.rs`, in the Engines workflow
  (deploy/engines/README.md).

What is left is a person in Claude Code, below: the model calling the
tools, reading the page, and answering from tokens, never values. The
order is the store profile's key `1042` (`profiles/store`), whose golden
page says what a right answer holds.

## 1. urd

From the repository:

```sh
cargo install --path crates/urdr --locked
urd --version
```

The config directory is the default, `~/.config/urdr`, so the deny rules
of `clients/` fit as they are.

## 2. Profile and sources

```sh
mkdir -p ~/.config/urdr/profiles ~/.config/urdr/sources
cp profiles/store/profile.toml ~/.config/urdr/profiles/store.toml
```

`~/.config/urdr/sources/e2e.toml`, with the repository's path written in:

```toml
[source.file]
type = "file"
path = "/path/to/urdr/profiles/store/fixture.jsonl"
format = "jsonl"
```

The store profile links to a `payments` profile that is not configured
here; every command warns of it once (`link target profile not
configured`), and nothing else changes.

`urd sources` lists the source; `urd timeline --profile store --key 1042
--source file --from 2026-11-25T10:00:00Z --to 2026-11-25T10:08:00Z` in a
terminal shows the page Claude Code will read. On macOS the first command
asks for the login keychain password to read the master secret: enter it
and choose "Always Allow" (sources.md, "Secrets").

## 3. Loki

Start the engines as deploy/engines/README.md says (`overlays/local` on a
k3s node), then push the store fixture, moved to now:

```sh
cargo xtask seed-loki --url http://<node address>:31000 --fixture profiles/store/fixture.jsonl
```

It prints the lines pushed, the selector of this run and the window:

```
seeded 22 lines into http://<node address>:31000
selector = '{job="urdr-seed", urdr_seed="18ecf153b0c9fb68"}'
--from 2026-12-01T09:46:43.164Z --to 2026-12-01T09:53:54.164Z
```

Add the source with that selector to `e2e.toml`:

```toml
[source.loki]
preset = "loki"
url = "http://<node address>:31000"
transport = "private-network"
selector = '{job="urdr-seed", urdr_seed="18ecf153b0c9fb68"}'
```

Each seed has its own label, so seeding again does not double the
messages; use the selector and window of the last seed.

## 4. Claude Code

```sh
claude mcp add --scope user urdr -- urd mcp
```

No `-e`, no `env`: `urd mcp` finds its secrets itself, and a credential in
the client's config is a file the agent can read (threat-model.md). The
file and Loki sources here need none.

Add the deny rules of `clients/claude-code/settings.json` to
`~/.claude/settings.json` (clients/README.md), and start Claude Code in
any directory.

## 5. Ask

Over the file source:

> What happened to the receipts of store 1042 between 2026-11-25T10:00:00Z
> and 2026-11-25T10:08:00Z? Use urdr, source file.

Over Loki, with the window `seed-loki` printed:

> The same for store 1042 in source loki, from <from> to <to>.

## 6. What to check

- The tools: `profiles` or `sources` first when the profile or source is
  unclear, then `timeline` with profile `store`, key `1042` and the source,
  then `messages` with the handle for details. No `urd` command in Bash for
  this: the tools are enough.
- The answer holds what the golden page holds (profiles/store/expected.txt):
  receipt 418 of till 7 twice with different totals; receipts 419 and 420
  missing; receipt 422 reached order-api but not ledger-etl; receipt 421
  took 7.0 s to reach ledger-etl, over the 5.0 s limit; two orders
  deduplicated, one receipt already processed, and one such message
  attached to no row.
- The Loki answer says the same; only the times differ.
- The header of each page says `epoch ... | tokens 2`, without `(not
  revealable: ...)`: the master secret was there.
- The audit log has every call, by tokens and counts:

  ```sh
  tail -n 5 ~/.local/state/urdr/audit.jsonl
  ```

  Each line is one JSON object with `"interface":"mcp"`, the tool, profile
  `store`, key `1042` and the counts; no message text.

## 7. Revealing a token

The store fixture holds no personal data, so it shows no tokens. The
canary's does. In a terminal, not in Claude Code:

```sh
cp fixtures/canary/profiles/canary.toml ~/.config/urdr/profiles/
```

and in `e2e.toml`:

```toml
[source.canary]
type = "file"
path = "/path/to/urdr/fixtures/canary/fixture.jsonl"
format = "jsonl"
```

```sh
urd messages --profile canary --key 7300 --source canary --from 2026-11-25T09:00:00Z --to 2026-11-25T09:01:00Z
```

The first line is the epoch, the cards show `<email:...>` tokens. Reveal
one with the same request:

```sh
urd reveal '<email:...>' --epoch <epoch> --profile canary --key 7300 --source canary --from 2026-11-25T09:00:00Z --to 2026-11-25T09:01:00Z
```

It asks at the terminal and shows the address there; stdout stays empty.
Asked to reveal a token, Claude Code is refused by the deny rule
`Bash(urd reveal *)`.

## Cleanup

```sh
claude mcp remove --scope user urdr
```

The seeded messages stay in Loki until the engines go
(`kubectl delete namespace urdr-engines`). The profiles, sources and the
master secret stay in `~/.config/urdr`; the audit log in
`~/.local/state/urdr`.
