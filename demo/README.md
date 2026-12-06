# The OpenTelemetry demo for urdr

The [OpenTelemetry demo](https://github.com/open-telemetry/opentelemetry-demo)
(Astronomy Shop) is urdr's second domain: an online shop whose order passes
checkout, payment, the email, accounting and fraud detection, the last two
behind Kafka. This directory is a urdr config directory for it and the
stand it runs on.

| File | What it is |
|---|---|
| `config.toml` | the category `address`, for the shipping address inside an order |
| `sources/demo.toml` | the source `demo`: the demo's OpenSearch logs, an explicit list of fields, frontend-proxy left out in the query |
| `profiles/astronomy-shop.toml` | the profile: one order, keyed by its ID |
| `fixtures/<scenario>/` | golden scenarios recorded from the running demo |
| `values.yaml`, `pvc.yaml` | the stand: Helm values and the volumes the chart cannot claim |

Versions: Helm chart `opentelemetry-demo` 0.42.8, demo 3.1.0.

## The stand

`values.yaml` keeps only the services an order passes and their logs in
OpenSearch; Jaeger, Prometheus, Grafana and the LLM features are off. Every
container has a CPU and a memory limit, about 5.3Gi and 4 CPU in all.
OpenSearch, Kafka and Postgres keep their data on volumes of the
StorageClass `local-path`, which k3s provides. On a cluster without it, put
the name of another class in `demo/pvc.yaml` (both claims) and in
`demo/values.yaml` (`opensearch.persistence.storageClass`). Run the stand
only while recording, then remove it.

```sh
kubectl apply -f demo/pvc.yaml
helm repo add open-telemetry https://open-telemetry.github.io/opentelemetry-helm-charts
helm install urdr-demo open-telemetry/opentelemetry-demo --version 0.42.8 \
  -n urdr-demo -f demo/values.yaml
kubectl -n urdr-demo wait --for=condition=Ready pods --all --timeout=10m
```

The chart sets no Deployment strategy, so a change of `values.yaml` is an
uninstall and an install, never an upgrade: two Kafka or Postgres pods must
not share a volume.

OpenSearch runs without authentication; reach it through a port forward,
which `sources/demo.toml` expects at `localhost:9200`:

```sh
kubectl -n urdr-demo port-forward svc/opensearch 9200:9200
```

Remove the stand, its volumes included:

```sh
helm uninstall urdr-demo -n urdr-demo
kubectl delete namespace urdr-demo
```

## A timeline of a real order

The profile's `example` is the synthetic key of the `normal` scenario; the
running demo has no such order. Take the ID of a recent one from checkout's
`order placed`:

```sh
curl -s 'http://localhost:9200/otel-logs-*/_search' -H 'Content-Type: application/json' -d '{
  "size": 3, "sort": [{"@timestamp": "desc"}],
  "_source": ["@timestamp", "attributes.demo.order.id"],
  "query": {"bool": {"filter": [
    {"term": {"resource.service.name.keyword": "checkout"}},
    {"match_phrase": {"body": "order placed"}}]}}}'
```

and ask for its timeline with a window around that time:

```sh
urd timeline --config-dir demo --profile astronomy-shop --source demo \
  --key <order ID> --from <time - 5m> --to <time + 5m>
```

With the system key store off, urd keeps its master secret in the config
directory; use a copy of `demo/` then, so the secret never lands in the
repository.

## Scenarios

```sh
urd profile test --config-dir demo demo/fixtures/<scenario>
```

- `normal`: one order with the flags off: every stage, no check fires.
- `kafka-queue-problems`: an order under the flag `kafkaQueueProblems`.
  Checkout then sends each order to Kafka with 100 copies; accounting
  records the copies and logs a duplicate for each, and fraud detection
  sleeps a second before every record. The order was placed while the
  copies of the one before it were still queued, so fraud detection reached
  it 1m 13s later: the latency check fires, and the 100 duplicates, found
  by expansion over accounting's traces, are rejected events. The fixture
  also holds records of other orders: once the flag went off, fraud
  detection worked off its queue in one trace, and the expansion brought
  that trace back whole.
- `missing`: the same order, with a window that ends before fraud
  detection's first record of it. Fraud detection was running all along;
  its event is absent by the end of the window, not lost, and the missing
  check fires.

The demo's `paymentFailure` flag has no scenario: checkout logs nothing on
a failed charge and the order ID is never logged, so no key finds it.

The flag is switched in the demo's feature flag UI, reached through the
frontend proxy at `/feature`:

```sh
kubectl -n urdr-demo port-forward svc/frontend-proxy 8080:8080
```

Turn it off again once the orders are recorded: every order under it adds
100 records to fraud detection's queue.

## Recording a scenario

`cargo xtask record` fetches the messages of one key the way `timeline`
does and writes a scenario directory: `fixture.jsonl` and `scenario.toml`
with the key and the window it fetched. It replaces the node of every UUID
v1, which names the host that made it, by a synthetic one, in the fixture
and the key alike. Then `urd profile test --update` writes `expected.txt`.

```sh
cargo xtask record --config demo --source demo --profile astronomy-shop \
  --key <order ID> --from <from> --to <to> --out demo/fixtures/<scenario>
urd profile test --config-dir demo --update demo/fixtures/<scenario>
```

Golden fixtures are public, and so are the tokens in their expected
output: record only from the demo, and read the fixture before committing
it.
