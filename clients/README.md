# Deny rules for clients

An agentic client gives the model a shell under the user's own account, so
it can do whatever the user can: read files, run `urd`, call a log backend
with `curl`. The rules here make the obvious ways to the values urdr hides
cost a refusal. They are friction, not a boundary (threat-model.md,
"Friction: local stdio mode"): the boundary is a team server the agent has
no shell on.

## Claude Code

`claude-code/settings.json` holds deny rules for `~/.claude/settings.json`,
the user's own settings. Put them there rather than in a project: a deny in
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
| `Read(~/.config/urdr/master)` and its `.master.tmp`, `.master.lock` | reading the master secret when it lives in a file |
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
  `tail`, `sed`, redirections), nothing more.
- Secrets in the environment. A source secret taken from an environment
  variable is readable from the `urd mcp` process: `/proc/<pid>/environ`
  on Linux, `ps -E` on macOS. No Read rule covers that. Keep credentials in
  the key store (`urd secret set`) or in systemd credentials, never in
  `env` of `.mcp.json` or `claude mcp add -e`.
- `urd reveal` through a pseudo-terminal (`script`, `pty.spawn`): it checks
  for a controlling terminal, and a pseudo-terminal is one.

Claude Code's sandbox (`sandbox.filesystem.denyRead`) would close the
second item for shell commands; it is not in these rules until its
settings are checked against the current documentation.

## Cursor

Not done: the rules for Cursor have not been checked against Cursor's own
documentation. Until they are, nothing for Cursor ships here.
