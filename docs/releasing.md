# Releasing

What a version number promises, and how a release is cut.

## Versions

urdr follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Before 1.0 the minor number plays the role of the major one:

| Change | Before 1.0 | From 1.0 |
|--------|-----------|----------|
| Breaking (see below) | minor: `0.2.3 -> 0.3.0` | major |
| New feature, backward compatible | patch | minor |
| Fix | patch | patch |

A change is breaking when something that worked with the previous release
stops working without the user changing anything:

- **MCP tools.** A tool is renamed or removed; a parameter is renamed,
  removed, made required or given another meaning. Clients and their
  instructions call them by name.
- **CLI.** A command or flag is renamed or removed, or an exit code changes
  meaning. The text of a page is for people and models and may change in
  any release.
- **Configuration.** A key of `config.toml`, a source, a preset or a profile
  is renamed, removed or given another meaning; an environment variable
  (`URDR_*`) or a default path changes. Until a second domain is expressed
  in profiles, their format may still change in a minor release; the
  changelog says how to adapt a profile.
- **Tokens.** The token scheme version (`tokens N` in the header) goes up:
  `urd reveal` of the new release refuses tokens of the old one. That is a
  minor release before 1.0, and the changelog names it under `Changed`.
- **What is hidden.** A detector that finds less than before is breaking:
  a value that was a token may now reach the model. Finding more is not.

## Changelog

[CHANGELOG.md](../CHANGELOG.md) follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/): entries go under
`## [Unreleased]` as changes land, grouped as `Added`, `Changed`, `Fixed`,
`Removed`. Each entry says what changed for the user, not which file was
edited. The GitHub release notes are the version's section, copied as is.

## Cutting a release

1. Set the version in the root `Cargo.toml`: `workspace.package.version`
   and the `version` of every path dependency in `[workspace.dependencies]`.
   Run `cargo check` to update `Cargo.lock`.
2. In `CHANGELOG.md`, add `## [X.Y.Z] - YYYY-MM-DD` right under
   `## [Unreleased]`, so the unreleased entries move into the new version.
3. Run the checks from [development.md](development.md#checks), and
   `cargo publish --workspace --dry-run --allow-dirty`, which takes minutes.
4. Commit as `chore: release vX.Y.Z`, push `main`, wait for CI, then tag and
   push the tag:

```bash
git tag -a vX.Y.Z -m "urdr X.Y.Z"
git push origin vX.Y.Z
```

`release.yml` then:

- fails unless the tag equals `v` + the version in `Cargo.toml` and
  `CHANGELOG.md` has a section for it;
- runs formatting, clippy and tests;
- builds `urd` for `aarch64-apple-darwin` on macOS and
  `x86_64-unknown-linux-musl` on Linux, runs each binary over the example
  profile, and packs it with the licences, `README.md` and `CHANGELOG.md`
  into `urdr-vX.Y.Z-<target>.tar.gz` with a `.sha256` next to it;
- creates the GitHub release with the archives and the changelog section;
- when the repository variable `PUBLISH_CRATES` is `true`, publishes the
  workspace to crates.io through trusted publishing: the job gets a
  short-lived token from crates.io over OIDC, so no API token is stored in
  the repository.

A failed release is fixed with a new patch version. A tag that has been
pushed is never moved or reused.

## crates.io

The crates are published together, in dependency order:
`cargo publish --workspace` skips those marked `publish = false` (`xtask`,
`urdr-seed`).

Trusted publishing is set up once per crate on crates.io, in the crate's
Settings -> Trusted Publishing -> Add -> GitHub: owner `alnovis`,
repository `urdr`, workflow `release.yml`, no environment. It works only for
a crate that already exists: the first version of a new crate is
published by hand, with an API token limited to `urdr*` and
`publish-new`, `publish-update`, typed into `cargo login` by the person who
publishes. crates.io also limits how many new crates one account
publishes in a row; when it answers `429 Too Many Requests`, publish the
rest with `cargo publish -p <crate> ...` after the time it names.

Set `PUBLISH_CRATES` to `true` (GitHub: Settings -> Secrets and variables
-> Actions -> Variables) once every published crate trusts the workflow.
Until then, publish by hand after the release workflow has passed:

```bash
cargo publish --workspace
```

## Archives

| Target | Runs on |
|--------|---------|
| `aarch64-apple-darwin` | Macs with Apple Silicon |
| `x86_64-unknown-linux-musl` | any x86_64 Linux; statically linked, no glibc version requirement |

The macOS binary is not signed with a Developer ID or notarized. Downloaded
with `curl` it runs as is; a browser download is quarantined by Gatekeeper
and needs `xattr -d com.apple.quarantine urd` once. Like a build from
`cargo install`, it asks for the keychain password once per secret after
every update ([sources.md](sources.md#secrets)).
