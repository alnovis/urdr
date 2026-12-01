# Install

urdr is one binary, `urd`. The crate is `urdr` (`urd` is taken on
crates.io).

## With Cargo

Rust 1.89 or newer:

```bash
cargo install --locked urdr
urd --version
```

The binary goes to `~/.cargo/bin`; `--root ~/.local` puts it in
`~/.local/bin` instead.

## From source

```bash
git clone https://github.com/alnovis/urdr
cd urdr
cargo install --locked --path crates/urdr
```

## Where things live

| What | Where | Changed with |
|------|-------|--------------|
| Config: `config.toml`, `sources/`, `profiles/` | `~/.config/urdr/` | `--config-dir`, `XDG_CONFIG_HOME` |
| Master secret, when no key store holds it | `secret/master` in the config directory, mode 0600 | -- |
| Secrets of sources | the system key store: Keychain on macOS, the Secret Service on Linux, the Credential Manager on Windows | `urd secret set`, [sources.md](sources.md#secrets) |
| Audit log | `~/.local/state/urdr/audit.jsonl` | `XDG_STATE_HOME`, `audit_log` in `config.toml` |

Nothing else is written: no cache on disk, no telemetry, no network access
except the log backends a source names.

## A first run

`urd sources` prints whether the key store answers, then the configured
sources and what each still needs. To see urdr work without a backend,
run the example profile over its fixture from a clone of the repository:

```bash
urd profile test profiles/store
```

How to describe a source is in [sources.md](sources.md), a profile in
[profiles.md](profiles.md), and the commands in [usage.md](usage.md).

## Upgrading

Install the new version the same way. On macOS a binary built by
`cargo install` is a new application to the Keychain after every update:
the first read of each secret asks for the login keychain password once,
and "Always Allow" keeps it for that build. Answer those prompts at the
terminal (`urd sources` and one `urd timeline`) before an MCP client starts
the new build and waits on them ([sources.md](sources.md#secrets)).

The token scheme version is printed in every header (`tokens 2`). A
release that raises it cannot reveal tokens of the older one; the
changelog says so when it happens.

## Uninstalling

```bash
urd secret list
urd secret remove <source> <what>
cargo uninstall urdr
```

`urd secret list` names every secret and where it is. The master secret
(`URDR_MASTER`) stays in the key store until you delete it there; the
config directory and the audit log are yours to remove.
