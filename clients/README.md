# Deny rules for clients

An agentic client gives the model a shell under the user's own account, so
it can do whatever the user can: read files, run `urd`, call a log backend
with `curl`. The rules here make the obvious ways to the values urdr hides
cost a refusal. They are friction, not a boundary (threat-model.md,
"Friction: local stdio mode"): the boundary is a team server the agent has
no shell on.

## Claude Code

`claude-code/settings.json` holds deny rules for `~/.claude/settings.json`,
the user's own settings, and one sandbox entry that waits for the sandbox
to be turned on (below). Put them there rather than in a project: a deny in
any settings file beats an allow in every other one, and the paths are
under the home directory, not the project. If the file already has a
`permissions.deny` list, add the entries to it; lists from different
settings files are joined, not replaced.

What each rule stops:

| Rule | Stops |
|---|---|
| `Bash(urd reveal *)` | revealing a token; it needs a terminal anyway, this stops the attempt |
| `Bash(urd secret set *)`, `Bash(urd secret remove *)` | changing the secrets of sources |
| `Bash(security *)` | reading the macOS Keychain behind urdr's back (`find-generic-password`, `dump-keychain` and the rest) |
| `Bash(secret-tool *)` | the same for the Secret Service on Linux |
| `Read(~/.config/urdr/secret/**)` | reading the master secret when it lives in a file: the file, its lock and its copy written aside are all in `secret/` |
| `Edit(~/.config/urdr/**)` | changing profiles, sources and config.toml: a profile decides what reaches the model, so editing one would get around the sanitizer without any denied command |
| `Edit(~/.local/state/urdr/**)` | rewriting the audit log |

`urd secret list` stays allowed: it prints names and places, never a
value. Reading profiles, sources and the audit log stays allowed too: they
hold no secrets and no values.

The paths assume the defaults. With `--config-dir`, `XDG_CONFIG_HOME`,
`XDG_STATE_HOME` or `audit_log` in `config.toml` pointing elsewhere, change
them to match.

### Writing a profile with an agent

The agent drafts a profile anywhere it may write, the project directory
for one, and checks it there: `urd profile check <file>` and `urd profile
test <dir>` take any path. A person reads the result and copies it into
`~/.config/urdr/profiles/`. That is the intended order, not a restriction
to work around: the person, not the agent, decides what reaches the model.

### What the rules do not stop

Claude Code's documentation says it of Bash rules plainly: a rule covers
the usual invocation "and isn't a security boundary around the program".

- The same program in another form: `/usr/local/bin/urd reveal`,
  `bash -c 'urd reveal ...'`, a script that runs it.
- Reading without naming the file: `grep -r` over the directory, a Python
  or Node script that opens `master` itself. Read rules cover Claude
  Code's own file tools and the commands it recognizes (`cat`, `head`,
  `tail`, `sed`, redirections), nothing more. The sandbox below closes
  this, once it is on.
- Secrets in the environment. A source secret taken from an environment
  variable is readable from the `urd mcp` process: `/proc/<pid>/environ`
  on Linux, `ps -E` on macOS. No Read rule covers that. Keep credentials in
  the key store (`urd secret set`) or in systemd credentials, never in
  `env` of `.mcp.json` or `claude mcp add -e`.
- `urd reveal` through a pseudo-terminal (`script`, `pty.spawn`): it checks
  for a controlling terminal, and a pseudo-terminal is one.

### The sandbox

`sandbox.filesystem.denyRead` in the file does nothing while Claude
Code's sandbox is off, and it is off by default: the entry is not
protection until you turn the sandbox on. Turned on, it is enforced by the
operating system on every shell command and every process it starts, so
`grep -r` and scripts cannot read `secret/` either.

Turning it on is your call, since it changes all shell work, not only
urd's: commands write only to the working directory and a temporary one,
and the network goes through a proxy. To turn it on, add to the same
settings:

```json
"sandbox": {
  "enabled": true,
  "allowUnsandboxedCommands": false
}
```

`allowUnsandboxedCommands: false` matters: without it Claude Code may run
a failed command again outside the sandbox, and a command an allow rule
covers does so with no question asked. macOS needs nothing more; Linux
and WSL2 need `bubblewrap` and `socat`. Native Windows has no sandbox.

Inside the sandbox, `urd timeline` run from the agent's shell cannot read
`secret/master`, and maybe not the keychain either (not checked). By the
rule for a missing master it then works with a random one, and its
header says `epoch ... (not revealable: ...)`: tokens shown to the agent
that way cannot be revealed. That is intended, not a broken reveal. `urd
mcp`, which the client starts outside the sandbox, reads the master as
usual.

The sandbox is not a complete isolation boundary either, in the words of
Claude Code's documentation; MCP servers, hooks and commands you type
with `!` run outside it.

## Cursor

Not done: the rules for Cursor have not been checked against Cursor's own
documentation. Until they are, nothing for Cursor ships here.
