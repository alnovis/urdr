# Development

How to check a change to urdr and get it into `main`. How the code is laid
out, and the invariants CI enforces, is in [architecture.md](architecture.md);
releases are in [releasing.md](releasing.md).

## Prerequisites

- Rust, stable toolchain, edition 2024; the minimum supported version is
  1.89 (`rust-version` in `Cargo.toml`).
- A C compiler: `ring` builds parts of itself from C.
- For the engine tests only: a Kubernetes node or `k3d` (below).

## Checks

CI runs these on every push to `main` and every pull request:

```bash
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo xtask check-deps
cargo xtask check-names
cargo deny check
```

`check-deps` holds the dependency rules between the crates of the
workspace (architecture.md); `check-names` keeps backend names out of the
core. A separate job builds the workspace with Rust 1.89.

CI runs the tests under `cargo llvm-cov` and hands the coverage to
SonarQube Cloud (`sonar-project.properties`); the scan runs once the
repository variable `SONAR_ENABLED` is `true` and the secret `SONAR_TOKEN`
is set. CodeQL (`codeql.yml`) analyzes the Rust code and the workflows on
every push, pull request and weekly.

Docs, comments and code are ASCII only, as `LC_ALL=C grep -rn '[^ -~	]'`
over them shows; a change that adds a non-ASCII character gets one of
`->`, `--`, `...`, `x`, `>=`, `<=` instead.

## Tests stay off your machine

Tests never read or write your config, your audit log or your key store:
every test that runs `urd` gives it its own `HOME`, `XDG_CONFIG_HOME` and
`XDG_STATE_HOME` and sets `URDR_KEY_STORE=off` (`crates/urdr/tests/common`).
A new test that starts the binary goes through those helpers.

A test that talks to `urd mcp` waits at most 60 seconds for a response, a
guard against a hang rather than a speed test; `URDR_TEST_TIMEOUT`, in
seconds, sets it for a slower runner. When the time runs out, the failure
shows the last lines of the server's stderr.

Two kinds of tests carry the security promises and fail loudly:

- the canary (`crates/urdr/tests/canary.rs`): planted values of every
  category, in every encoding, must not reach any output, error texts and
  the MCP channel included;
- the property tests of the sanitizer.

## Engines

Every preset is tested against its real engine. The Engines workflow does
it on changes to the sources, the config, the app layer and the crates
under it, the fixtures or the manifests: it starts the engines in `k3d`
from [deploy/engines](../deploy/engines) and runs the preset tests, the
Loki golden test, and the stand of the portable profile on Graylog, Loki
and ClickHouse (`profiles/portable`), in that order. Locally, apply
`deploy/engines/overlays/local` to a node and point the tests at it with
the variables listed in that README.

## Fuzzing

`fuzz/` holds two targets, `decode` and `sanitize`, for `cargo-fuzz`:

```bash
cargo +nightly fuzz run decode
```

## Branches and commits

Branches are `<type>/<short-description>` with the Conventional Commits
types (`feat`, `fix`, `docs`, `refactor`, `test`, `ci`, `chore`); commit
subjects use the same types. A change a user or an agent can notice gets a
line in [CHANGELOG.md](../CHANGELOG.md).
