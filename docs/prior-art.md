# Prior art (checked 2026-11-28)

Vendors have built MCP into their products and are moving from raw lines
towards aggregates and patterns. None of them correlates by business key or
pseudonymizes inside the server.

| What | Does | Correlation by key | Pseudonymization |
|---|---|---|---|
| Graylog built-in MCP (7.0+, also in Graylog Open) | ~12 tools, including Lucene search with paging and field selection; permissions follow Graylog roles | No | No |
| `grafana/mcp-grafana` (official) | Queries through Grafana data sources: Loki (LogQL, labels, log patterns), ClickHouse, Elasticsearch/OpenSearch, Prometheus, ... | No | No |
| Datadog MCP (hosted) | Logs, traces, metrics; `analyze_datadog_logs` aggregates | Through APM traces, not business keys | Masking at ingestion (Sensitive Data Scanner), not in MCP |
| Community wrappers (graylog-mcp by jperelli, jagadeesh52423, lcaliani; grafana-loki-mcp, ...) | Search, aggregation, sometimes clustering | No | No |
| HolmesGPT (Robusta) | Root-cause agent with toolsets for Loki, OpenSearch, Elasticsearch, VictoriaLogs; Kubernetes-oriented | No | No; it is an agent that drives the model -- the opposite of "the server only prepares data" |
| Generic PII proxies for MCP (mcp-server-conceal, pseudonym-mcp, Lucairn, umbryn) | Sit in front of any MCP server; replace personal data with placeholders or fakes | No | Yes, without knowledge of log structure |
| PII libraries (Microsoft Presidio, Tonic Textual) | Detect personal data in text | No | Detection only |

A review of logging MCP servers (ChatForest, ~100 days old at the time of the
check) states that each server queries one backend and nobody correlates logs
across platforms.

## The first objection: "vendor MCP + a PII proxy"

Graylog's MCP behind mcp-server-conceal looks like it covers the same ground.
It does not:

- the proxy sees only text: no field structure, so no allowlist of fields or
  JSON keys -- it can only look for what it recognizes, which is the opposite
  of deny by default;
- encoded bodies (escaped JSON, base64) pass unless the proxy decodes them;
- its placeholders are not valid tool input, so the model cannot follow a
  related key; with per-call placeholders, links between calls break too;
- the vendor server still returns raw lines from one backend: no
  correlation by key, no trace, no checks.

## Conclusion

Connectors are a commodity, and so are text-level PII proxies. Correlation by
key, plus pseudonymization that knows log structure, keeps links and accepts
tokens as input, are available nowhere.

## Sources

Checked in this design round:

- https://go2docs.graylog.org/current/setting_up_graylog/model_context_protocol__mcp__tools.htm
- https://graylog.org/post/mcp-explained-conversational-ai-for-graylog
- https://www.wwt.com/blog/adding-ai-to-log-aggregators
- https://socket.dev/npm/package/@jperelli/graylog-mcp
- https://github.com/grafana/mcp-grafana
- https://chatforest.com/reviews/logging-tracing-mcp-servers/
- https://github.com/HolmesGPT/holmesgpt
- https://securityboulevard.com/2026/03/announcing-the-tonic-textual-mcp-server-pii-redaction-meets-ai-agents/
- https://pypi.org/project/cloakllm-mcp/

Added from the design review of 2026-11-28 (listed there, not re-checked
here):

- https://grafana.com/docs/grafana/latest/ai-tools/mcp/guides/query-logs-with-loki/
- https://docs.datadoghq.com/mcp_server/
- https://mcp.so/servers/mcp-server-conceal
- https://images.glama.ai/mcp/servers/woladi/pseudonym-mcp
- https://mcpservers.org/servers/declade/lucairn-sdks
- https://raw.githubusercontent.com/rinava/umbryn-mcp/HEAD/README.md
