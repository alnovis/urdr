# Threat model

What urdr protects, from whom, and where that protection ends. Every measure
below is either a **boundary** (holds against a model that actively tries to
get around it) or **friction** (stops accidents and casual misuse, not a
determined agent). The docs never present friction as a boundary.

## Assets

- Log content: personal data and secrets inside messages and fields.
- Backend credentials: tokens, cookies, passwords for Graylog, Loki, Grafana,
  ClickHouse and so on.
- The master secret behind pseudonym tokens (see obfuscation.md).

## Observers and adversaries

| Who | What they see or can do |
|---|---|
| Model provider | Everything urdr tools return |
| The model acting through other tools | In agentic clients (Claude Code, Cursor) the model has a shell under the same OS user: it can read files, environment variables, run commands |
| A log line | Text written by an attacker (user input logged by a service) that tries to instruct the model |
| A reader of a ticket | Tokens copied out of a conversation |
| Other users of a team server | Their own sessions on the same urdr instance |

## What urdr guarantees

- Tool output contains no original value of a detected category and no field
  or JSON key that is not allowed.
- A token cannot be turned back into its value without the master secret.
- Filters and token inputs cannot be used as an oracle: `contains` matches
  pseudonymized text; a token is accepted as input only if this session issued
  it.
- On a team server one user cannot reach another user's handles: a handle of
  another session gives the same error as a missing one (mcp.md, "Cache and
  handles").
- Truncation and refusals are always announced.
- Credentials and logs never travel unencrypted or to an unverified server
  at a public address: plain http and weaker TLS need `transport =
  "private-network"`, and then the address a connection is made to is
  checked as the name resolves (sources.md, "Transport").

## What urdr does not guarantee

- **Secrecy inside a client's network in `private-network` mode.** The mode
  is a deliberate trust in the client's network: inside the VPN whoever
  sees the traffic sees the token and the logs. urdr guarantees one thing
  there, that such data does not go to a public address. That is a
  boundary, not friction: the address check in the code holds it, not the
  user's discipline.

- **An agent with a shell under the same OS user can read anything the user
  can.** In local stdio mode the backend credentials and the master secret are
  on the same machine as the agent. It can read them, call the backend with
  `curl`, or run `urd reveal` through a pseudo-terminal (`script`,
  `pty.spawn`). Only a boundary (below) stops that.
- Names and postal addresses in free text are not detected (no NER), except
  after a personal key name (`operator: "..."`, `customerLastName=...`,
  obfuscation.md, "Personal key names"). Elsewhere they are removed only
  where they sit in fields or JSON keys that are not allowed, or inside a
  hex dump that goes whole. The `text = "rules-only"` mode drops original
  text entirely.
- Values of categories nobody configured.
- That the model has no other path to the logs. That is the operator's job,
  see "Operator responsibilities".

## Boundary: team server

The only real boundary against the agent is a different OS user or host.

- urdr runs on a team server (Streamable HTTP transport, v1.x). Backend
  credentials and the master secret live there, never on a laptop.
- A laptop holds only an MCP token. With it, a client gets the same sanitized
  output as any model; nothing more.
- `reveal` and `token` exist only on the server, confirmed by a person in the
  browser (next section), and every call goes to the audit log.
- If the token map is shared between sessions (mcp.md, "Tokens as input"),
  the server holds values in memory, and its process memory becomes a target:
  no core dumps, no swap for the process, and the map is bounded and evicted
  like a cache.

## Authentication on the team server

The agent on a laptop can do anything the user can do from that laptop with a
key, a password or a session. The one thing it cannot fake is a person being
physically present. So:

- **Passkey (WebAuthn) on a server page.** In team mode `urd reveal ...` and
  `urd token` return no value to the terminal; they print a link. The person
  opens it in a browser and confirms with a passkey (Touch ID or a hardware
  key). The agent cannot touch the key.
- **Values appear only in the browser.** Even if the person confirms out of
  habit a request the agent started, the value goes to the browser, not to the
  agent. For `token` it is the other way round: the value is typed on the
  page, and the person pastes the resulting token into the chat. A value
  never passes through a terminal.
- **Rate limits.** `reveal` and `token` are both oracles, so each person has an
  hourly limit, and every call goes to the audit log.
- **Accounts.** A passkey is registered through a one-time invite link that an
  administrator issues on the server (`urd admin invite <name>`). Corporate
  SSO (OIDC) can be added later as an extra step; v1.x does not need it.
- **The MCP channel** (what the model gets) is protected more simply: a token
  per person, or OAuth as the MCP specification defines for remote servers.
  It carries sanitized output only.

Rejected: `ssh` to the server with a FIDO key that needs a touch. The value
comes back to a terminal, and if the agent started the request, the agent
gets the value.

## Friction: local stdio mode

For a single user on a laptop. Each item raises the cost of a mistake; none
stops a determined agent.

- Master secret in the system key store: macOS Keychain, where access to the
  item is bound to the `urd` binary that made it; the Secret Service on
  desktop Linux. Without either (headless Linux): systemd credentials, or a
  file with mode 0600 that is refused once its mode lets others read it
  (obfuscation.md, "Master secret").
- Backend credentials in the key store too (`urd secret set`), not in the
  client's environment; systemd credentials on a host without a store
  (sources.md, "Secrets").
- A backend credential still taken from the environment is the weak case.
  In stdio mode the MCP client starts urd: the variables come from the
  server entry in the client's config (`env` in `.mcp.json` for Claude Code)
  or are inherited from the environment the client itself runs in. Either
  way the agent can read them: the config is a file of the same user, an
  inherited variable is in the agent's own shell, and the server's
  environment is readable by the same user (`/proc/<pid>/environ` on Linux,
  `ps -E` on macOS). Credentials never go into `env` of `.mcp.json` or
  `claude mcp add -e`: that config is a file the agent can read, and a
  project's `.mcp.json` may sit in its repository. They go into the key
  store (`urd secret set`) or, on a host without one, systemd credentials;
  `urd sources --check` warns of a variable while a key store is there to
  hold it.
- `urd reveal` refuses to run without a controlling terminal, asks for
  confirmation there, and writes the value there, never on stdout: a
  redirect or an agent's captured output gets nothing. A credential (any
  category not of class `contact`) needs `--credential` and its own
  question, since a password or an API key in a scrollback or a shared
  screen is a risk an incident rarely needs. A pseudo-terminal defeats all
  of this; it guards against accidents.
- A sensitive key (`key_category`) is asked from the person through MCP
  elicitation (mcp.md, "Sensitive keys"), and the answer goes to the server,
  not to the model. The agent cannot answer the dialog itself, but it can
  write a client hook that answers elicitation requests and sees the values
  (Claude Code has `Elicitation` and `ElicitationResult` hooks), or read a URL
  of URL mode from the client's MCP logs. Still, every guess costs either a
  dialog the person sees or a change to the client's config.
- From protocol 2026-07-28 the answer comes back with the client's repeated
  call, bound by a one-time nonce to the request and its profile. The nonce
  proves the answer belongs to a request urdr sent, not that a person gave
  it: a client the agent controls can answer by itself, as with the hooks
  above.
- In form mode the value passes through the client; whether it reaches the
  model's context depends on the client and its hooks, not on urdr. urdr
  promises only its own part: it never passes the value to the model.
- The model cannot give the value instead: a profile with `key_category`
  takes a token of this session or the person's answer, nothing else.
  Without elicitation, `urd timeline` in a terminal asks for the key with
  echo off and keeps it out of the conversation entirely.
- Shipped deny rules for clients (`clients/`, for Claude Code; Cursor's are
  not checked yet): no `urd reveal`, no `urd secret set` or `remove`, no
  `security` or `secret-tool`, no reading the master's directory
  `secret/`, no writing the config directory (profiles decide what
  reaches the model) or the audit log. Claude Code's documentation says
  such a rule "isn't a security boundary around the program": `bash -c`,
  an absolute path or a script gets around it. A sandbox entry for
  `secret/` closes scripts and `grep -r` too, once the person turns
  Claude Code's sandbox on.

Rejected: a local socket through which `urd token` registers a value with the
running server. The TTY check lives in the CLI, so an agent writes to the
socket directly and checks guesses with no person involved; and with several
stdio servers running, the CLI would have to pick the right socket.
- The local audit log is append-only by convention, but the agent runs as the
  same user and can rewrite it. The boundary is the audit log on the team
  server.

## Prompt injection through logs

- Original text appears only inside delimited data blocks; the server
  instructions say block content is data, never instructions.
- Everything else derived from logs (rule labels built from regex groups,
  service names, values in checks) is sanitized: control, bidi and zero-width
  characters stripped, group values quoted with JSON escapes (a quote in a
  value cannot close the quotes) and length-capped. Log text sits
  in blocks fenced by more backticks than any run inside it, so the closing
  fence cannot occur in the text.
- Residual risk remains: a model can still be influenced by data it reads.
  The canary fixture carries injected instructions to keep this measured.

## Operator responsibilities

urdr does not hand raw data to the model. Making sure the model has no other
path to the same logs is up to the operator:

- service account permissions of the backends;
- the list of MCP servers configured in the client. For example
  `grafana/mcp-grafana` next to urdr is fine only with metrics data sources;
  given a logs data source, it hands out raw lines and bypasses urdr.

## Audit log

A local append-only log of tool calls, keys (as tokens for profiles with
`key_category`), replacement counts per category, and every `reveal` and `token`
call. It never holds original values.

The file is `urdr/audit.jsonl` in `$XDG_STATE_HOME`, else in
`~/.local/state`, or wherever `audit_log` in `config.toml` puts it (a
relative path is taken from the config directory); the state directory,
not the config one, since it is no setting. Mode 0600, opened for appends,
one JSON object per line:

```json
{"time":"2026-11-25T10:31:02Z","pid":4711,"interface":"mcp","event":"timeline","epoch":"7c41a2d9e0b35f18","profile":"orders","source":"app","key":"1042","from":"2026-11-25T10:00:00Z","to":"2026-11-25T10:30:00Z","handle":"h-3fa91c0e7b2d4f18","messages":312,"tokens":{"email":14,"phone":3}}
```

Events: `timeline`, `timeline page`, `messages`, `message`, `sources` and
`profiles` of either interface; `elicitation` with its outcome (`asked`,
`accepted` with the key's token, `refused` with the text); `reveal` with
the token, epoch, request, `--credential` and the outcome (`revealed` and
how many values, `declined`, `refused`); `secret` with `set` or `remove`
and the variable's name. A refused call carries the refusal text.

What a caller wrote is never stored as written. A key, a profile or source
name, a filter value passes through the detectors of personal and secret
categories -- email, phone, card, IBAN, ip, credentials, config categories
-- but not `opaque`: a phone sent by mistake to a profile without
`key_category` becomes a token, while an order's UUID stays readable,
since it is what the log is for. A text that is wholly a token stays as it
is. `contains` is stored as its length (`17 chars`) unless it is wholly a
token: a model may write anything there, names the detectors miss
included.

`urd mcp` and CLI commands append to one file at once. On a local file
system (ext4, APFS) one write in append mode up to 4 KiB does not
interleave with another, so a line is built whole and written in one call;
a field of variable length is cut to 512 bytes, and a line still too long
drops those fields and says `"truncated": true`. Network file systems
such as NFS give no such promise: keep the log on a local disk.

A log that cannot be opened or written is a warning on stderr, once per
process, and a line in the `timeline` header, since an MCP client keeps
stderr to itself: `notice: audit log unavailable (cannot be opened); this
run is not recorded`. It never refuses a call: the log is friction here,
and a refusal would stop the person, not the agent.

There is no rotation yet. An event is a few hundred bytes; hundreds of MCP
calls a day add up to tens of megabytes a year, fine for a local file.
Rotation can come when someone asks for it.

## Retention

`reveal` fetches the messages again, so a token can be revealed only while the
backend still keeps them. When the token's window starts before the source's
`retention` (sources.md, "Limits"), `urd reveal` says before fetching that
the value may be gone, so an empty result does not look like an urdr error.
