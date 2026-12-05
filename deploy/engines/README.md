# Engines for the preset tests

Every preset is tested against its real engine (docs/sources.md, "Testing
presets"). The engines run in Kubernetes from these kustomize manifests: in
k3d on the CI runner, and on any k3s node for local runs. Everything lives
in the namespace `urdr-engines`; storage is `emptyDir`, so every deployment
starts clean.

| Engine | NodePort | Test variable |
|---|---|---|
| Loki | 31000 | `URDR_ENGINE_LOKI_URL` |
| OpenSearch | 31001 | `URDR_ENGINE_OPENSEARCH_URL` |
| ClickHouse | 31002 | `URDR_ENGINE_CLICKHOUSE_URL` |
| Grafana, with the Loki above as data source `urdr-loki` | 31003 | `URDR_ENGINE_GRAFANA_URL` (its test also needs the Loki one) |
| Graylog API, with its own MongoDB and OpenSearch | 31004 | `URDR_ENGINE_GRAYLOG_URL` |
| Graylog GELF HTTP input (the test creates it) | 31005 | `URDR_ENGINE_GRAYLOG_GELF_URL` |

OpenSearch, here and under Graylog, needs `vm.max_map_count` of at least
262144 on the node.

`overlays/ci` and `overlays/local` are the entry points; they hold what
differs between the CI runner and a local node. Image versions are pinned in
`base/kustomization.yaml` (`images:`).

`overlays/local` lowers every engine's memory request to 128Mi and keeps the
limits: a shared node may have its requests nearly all promised while most
of its memory is free. Under memory pressure the kernel then kills the
engines first, not the node's other workloads. CI keeps the full requests.
It also raises the memory limit of both OpenSearch to 2Gi, heap unchanged:
on a node that keeps them for hours they grew past 1536Mi and were
OOMKilled; a CI cluster lives half an hour.
Every engine is a single replica updated with `Recreate`: the old pod goes
before the new one comes, so an update never needs room for both.

## Local run

The kubeconfig comes from `KUBECONFIG` in the environment (a shell or an
`.envrc`, both outside the repository).

```sh
kubectl apply -k deploy/engines/overlays/local
kubectl -n urdr-engines wait --for=condition=available deploy --all --timeout=5m
URDR_ENGINE_LOKI_URL=http://<node address>:31000 \
  cargo test -p urdr-source --test engines -- --ignored loki
```

The engines outlive a run, so every test adds a suffix unique to the run to
its keys and labels, and data of earlier runs never meets the expectations.

All Graylog tests send to one GELF HTTP input, `urdr-test gelf` on port
12201, which the first of them makes; runs keep their events apart by the
field `_run`. On a fresh Graylog, run the preset tests and the app's stand
one after the other the first time, until the input is there: two test
binaries at once could both try to make it, and Graylog cannot bind the
port twice. CI runs them in turn.
The tests reach the engines over plain http on a private address, so their
sources set `transport = "private-network"`. Run with `--ignored` but
without the variable, a test fails and points here.

Passwords in these manifests (`test-only-...`) are not secrets: the engines
hold only test data and are reached on a private address or the runner's
localhost. The tests use the same values.

`kubectl delete namespace urdr-engines` removes everything.

The stand of the app puts the events of `profiles/portable` into Graylog,
Loki and ClickHouse, each in its own layout, and checks that the portable
profile gives one report on all three (docs/sources.md, "Logical
fields"):

```sh
URDR_ENGINE_GRAYLOG_URL=http://<node address>:31004 \
URDR_ENGINE_GRAYLOG_GELF_URL=http://<node address>:31005 \
URDR_ENGINE_LOKI_URL=http://<node address>:31000 \
URDR_ENGINE_CLICKHOUSE_URL=http://<node address>:31002 \
  cargo test -p urdr-app --lib stand -- --ignored --nocapture
```

### Another ClickHouse

The ClickHouse tests and the stand also run against a ClickHouse of your
own, a server in another time zone or of another version. Any one of
three variables switches to it, and then all three are required before
any request: `URDR_ENGINE_CLICKHOUSE_USER`,
`URDR_ENGINE_CLICKHOUSE_PASSWORD`, which may be empty, and
`URDR_ENGINE_CLICKHOUSE_DB`, a database for the tests alone (a letter or
`_`, then letters, digits or `_`; not `default`, `system` or
`information_schema`), so nothing lands in a database of the server's
own:

```sh
URDR_ENGINE_CLICKHOUSE_URL=http://<server>:8123 \
URDR_ENGINE_CLICKHOUSE_USER=<user> \
URDR_ENGINE_CLICKHOUSE_PASSWORD=<password> \
URDR_ENGINE_CLICKHOUSE_DB=urdr_test \
  cargo test -p urdr-source --test engines -- --ignored --nocapture clickhouse
```

The tests make the database and, in it, `otel_logs` and `urdr_zoned_logs`
when missing, and keep their rows apart by `run`. They print the type of
`otel_logs.Timestamp` and the server's zone, so a table left by an
earlier run with another schema shows. Nothing is dropped: when done,
`DROP DATABASE urdr_test` removes it all, on a database of the tests' own
only.

## Seeding a fixture

`cargo xtask seed-loki --url http://<node address>:31000 --fixture
profiles/store/fixture.jsonl` pushes a fixture to Loki, moved to now and
under a label of its own run, and prints the selector and window to ask
with. The manual end-to-end check in Claude Code uses it, and so does the
Engines workflow.
