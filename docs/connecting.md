# Connecting an agent

urdr is an MCP server over stdio: the client starts `urd mcp` and talks to
it on stdin and stdout. Any MCP client that can start a command works.

## Claude Code

```bash
claude mcp add --scope user urdr -- urd mcp
```

With a config directory other than `~/.config/urdr`, pass it before the
subcommand: `-- urd --config-dir /path/to/urdr mcp`.

The server tells the client its rules on connect. The tools are:

| Tool | What it returns |
|------|-----------------|
| `sources` | the configured log sources: name, type, the longest window, the retention |
| `profiles` | the profiles: what each is for, its key format and example, row filters, linked profiles |
| `timeline` | the summary of one key: checks, trace, rows, row links, services, and a handle |
| `messages` | sanitized message cards of a handle, filtered |
| `message` | one message of a handle in full |

How they behave, what a page looks like and how a model goes on from one
is in [mcp.md](mcp.md).

### Before the first session

- Put the secrets of sources into the key store at your terminal (`urd
  secret set <source> <what>`), not into `env` of the MCP config: a
  variable in the server's environment is readable from its process
  ([sources.md](sources.md#secrets)).
- Run `urd sources` and one `urd timeline` at the terminal after every
  install or update. On macOS each secret then asks for the keychain
  password once, at your terminal rather than while the client waits.
- A profile whose key is sensitive (`key_category`) asks the person for
  the key through the client's form (MCP elicitation), never the model.

### Deny rules

An agent with a shell runs as you and could call `urd reveal`, read the
master secret or edit a profile. [clients/README.md](../clients/README.md)
has deny rules for Claude Code that make those ways cost a refusal, what
each rule stops and what it does not, and how Claude Code's sandbox
closes the rest. They are friction, not a boundary:
[threat-model.md](threat-model.md) says where the boundary is.

## Other clients

Start `urd` with the argument `mcp` over stdio, for example:

```json
{
  "mcpServers": {
    "urdr": { "command": "urd", "args": ["mcp"] }
  }
}
```

Deny rules exist only for Claude Code so far; the ones for Cursor have not
been checked against its documentation and do not ship.
