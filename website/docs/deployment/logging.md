# Logging

The gateway emits one JSON object per line on stdout. Designed to be ingested by Loki via Grafana Alloy without a per-line parser stage — keys are top-level, types are stable.

## Field contract

Every log line has at minimum:

| Field | Type | Notes |
|---|---|---|
| `timestamp` | RFC 3339 string | `tracing-subscriber`'s default |
| `level` | string | `INFO` / `WARN` / `ERROR` / `DEBUG` |
| `message` | string | The static log-line string |

The dispatch-time log line (`message: "tool dispatched"`, one per `tools/call` that reached a tool — after authentication) adds:

| Field | Type | When set |
|---|---|---|
| `request_id` | string | Gateway-minted request id — the same value as `audit_calls.request_id` (not the JSON-RPC `id`) |
| `user_sub` | string | OIDC `sub` claim of the caller, or `service:<name>` for a service token. Always an authenticated identity: unauthenticated requests never reach dispatch (the debug-level `mcp request` line uses `"anonymous"` for them) |
| `tool` | string | `run_query` / `explain` / `list_servers` / … |
| `server` | string | `<server>` from the call args, empty for tools that aren't server-scoped |
| `db` | string | `<database>` from the call args, empty for tools that aren't database-scoped |
| `outcome` | string | The audit outcome code: `success`, `dry_run`, `forbidden`, `forbidden_sql`, `permission_denied`, `undefined_object`, `invalid_arguments`, `reason_required`, `timeout`, `syntax_error`, `unavailable`, `unsupported_backend`, `internal`, `cancelled`, `audit_unavailable`, `stale_fence`, `not_found`, `conflict`, `unsafe_operation` (`abandoned` is written only by the reaper) — the full set, [spec 07 §Outcomes](../initial-idea/07-logging-retention.md#outcomes). `rate_limited` / `service_overloaded` are HTTP rejections before dispatch and never appear here |
| `access` | string | `read` / `write` |
| `upstream_run_id`, `upstream_actor` | string | The service-token attribution headers, when sent ([headless agents](../usage/headless-agents.md)) |
| `duration_ms` | integer | Wall-clock the tool took; `0` for outcomes where the tool didn't start (e.g. forbidden before any work) |

On audit-write failure the line additionally carries `audit_write_duration_ms` (integer) — wall-clock the failed audit insert took. `duration_ms` on that same line keeps the contract above (tool execution time), so `success` and `audit write failed` lines can be compared apples-to-apples.

A call refused because its caller's own calls hold the caller's whole share of a database's pool (`outcome: "unavailable"`) logs a second line, `WARN`, `message` starting `call refused: its caller's own calls hold the caller's whole share of the pool`: `request_id`, `user_sub`, `server`, `db`, `share` (how many calls it may run there at once) and `waited_ms`. The database is not down. Now and then it is one burst; if it keeps coming back, the pool is too small for that caller: raise `pool.max_connections` of the database (the share is all but one of them), or find the slow statements in `audit_calls`. The audit row's `error_message` starts `the caller's share of the connection pool is in use`.

Other code paths emit a subset of these fields when relevant (e.g. the audit pruner emits `rows`, `ttl_days`). Adding new fields is fine; renaming or removing the ones above is a contract break. The canonical contract lives in [docs/initial-idea/07-logging-retention.md](../initial-idea/07-logging-retention.md).

Every line logged while a tool call runs — a target connect failure deep in the exec layer included — also carries the call's dispatch span as a nested `span` object: `{"name": "tool_dispatch", "request_id", "user_sub", "tool", "server", "db", "upstream_run_id", "upstream_actor"}` (absent upstream fields are omitted). Correlate such a line with its audit row by `span.request_id`; Alloy's `stage.json` reads it as `span.request_id`, Loki's `| json` exposes it as `span_request_id`. Lines outside a tool call carry no `span`.

## Boot failures

A gateway that cannot start logs one `ERROR` line and exits `1`. It is JSON like every other line, on the same stream, and no `RUST_LOG` value silences it. Nothing is printed on stderr, except the same cause and remedy as text when stderr is a terminal.

```json
{"timestamp":"…","level":"ERROR","message":"gateway failed to start","code":"secret_unresolved","cause":"1 secret reference(s) did not resolve:\n  - servers[prod].databases[app].password (read tier): …","remedy":"A secret file does not exist: create the Secret and mount it before the config that names it is rolled out, and check the mount path and the key.","config_path":"/etc/gateway/config/config.yml","version":"X.Y.Z","target":"boot"}
```

`code` is stable, for alert rules:

| Code | What stopped boot |
|---|---|
| `config_unreadable` | The config file is not there or not readable |
| `config_invalid` | The config does not parse or validate; every error is in `cause`. Often a config newer than the image: `version` is the running release |
| `secret_unresolved` | An `${ENV:…}` or `${FILE:…}` reference: unset, not mounted, not readable, empty |
| `service_token_invalid` | A service account's token is not one `mint-service-token` makes, or two accounts share one |
| `environment_invalid` | An environment variable is missing or refused |
| `tls_unreadable` | The served certificate or key |
| `syslog_ca_invalid` | The `ca_file` of a `logging.stream` syslog sink: not there, not readable, or no PEM certificate |
| `database_unreachable`, `database_read_only`, `database_refused`, `database_tls_failed`, `database_url_invalid` | The state DB, or the MySQL permissions store, also where the connection was lost while migrating; `cause` names which, and the failure's class. `database_unreachable` with `pool_timed_out` is a server that does not answer, or one that is starting or has no connection left: Postgres is asked again until the time is up |
| `migration_failed` | A migration of either that the database refused, that an earlier start left half done (MySQL), or that is not the one this image has; `remedy` says which |
| `migration_blocked` | A migration waited a minute for another replica that is migrating, or, on the state DB, for a table that another session keeps locked; `remedy` says which. The migration that waited changed nothing |
| `listener_failed` | `GATEWAY_BIND` or `METRICS_BIND` cannot be listened on |
| `unknown` | Anything else; read `cause` |

`cause` and `remedy` never hold a secret: the errors name variables, files and config fields, the state DB's connection URL is withheld, and the credential masker runs over the text. Under Kubernetes the chart sets `terminationMessagePolicy: FallbackToLogsOnError`, so `kubectl describe pod` shows the line too.

## State DB statements

A `slow statement` line (`target: "sqlx::query"`, `WARN`, over 1 s) is always about the gateway's own database, the state DB or the MySQL permissions store, never a target: target statements are not logged. It carries `store: "gateway"`, the statement's first words in `summary`, the whole statement in `db.statement` when it is longer than that, `elapsed_secs`, and a `remedy`. `SELECT 1`, `SELECT current_setting('transaction_read_only')::bool` and `UNLISTEN *` are the gateway's own checks and listener; slow ones mean the state DB stalled. Alert on [`GatewayStateDbPoolWait`](https://github.com/developerz-ai/db-mcp-gateway/blob/main/deploy/runbook.md#gatewaystatedbpoolwait) rather than on these lines.

## Audit stream

`logging.stream` can export a copy of each committed `audit_calls` row, including tool completions and the reaper's `abandoned` rows. These copies omit private columns ([spec 07 §Storage](../initial-idea/07-logging-retention.md#storage)):

- **`kind: stdout`**: one line per row with `target: "audit_stream"` and `message: "audit row streamed"`, carrying fields at the top level: `audit_id`, `request_id`, `user_sub`, `user_email`, `groups` (JSON array string), `tool`, `server`, `database`, `sql`, `sql_truncated`, `reason`, `outcome`, `elapsed_ms`, `row_count`, `truncated`, `rows_affected` (absent for a read), `error_message`, `agent_client`, `ip`, `db_type`, `upstream_actor`, `upstream_run_id`. Other absent values are `""` / `0` / `false`.
- **`kind: syslog`** — RFC 5424 with the row as a JSON body, over `transport: udp` (default), `tcp`, or `tls` with `ca_file` (PEM bundle the receiver's certificate must chain to; required for `tls`). TCP and TLS use RFC 5425 octet-counting framing, which rsyslog (`imtcp` / `imptcp`) and syslog-ng (`syslog()` source) accept.

`sql` is exported verbatim (up to the 64 KiB audit cap, then to the 8 KiB syslog message cap); there is no redaction setting.

Optional result evidence stays in the authoritative state DB completion. Stdout, syslog and the admin NDJSON export omit both the tag and its key ID. To check saved rows, use [operator verification](admin-api.md#verify-saved-result-rows) instead of exporting tags.

## Dropped lines

Sinks are best-effort copies; the durable copy of every row is `audit_calls` in the state DB. Neither sink applies backpressure — a slow log consumer must never slow a request.

Log lines go through a non-blocking queue of 32,768 lines, so a slow stdout consumer never stalls a request. When the queue is full a line is dropped and counted in `log_lines_dropped_total`. That includes `audit_stream` events from the `logging.stream: [{kind: stdout}]` sink: the `audit_stream` target always logs at INFO whatever `RUST_LOG` says, but a row dropped at the queue shows up only in `log_lines_dropped_total` — the queue cannot tell an audit line from another, so it is never in `audit_stream_dropped_total`.

`audit_stream_dropped_total{sink="syslog"}` counts rows the syslog sink did not deliver: a failed DNS lookup, connect, TLS handshake or send, a step past its 5 s ceiling, or more than 1,024 rows already waiting for one receiver. UDP loss after the send is invisible to the gateway; use `tcp` or `tls` to see a down receiver. A stream connection is reused across rows, so a row written into a stream the receiver has half-closed can be lost without a failed send; and a failed send reconnects and resends once, so a row the receiver did take before the failure arrives twice. Delivery is neither exactly-once nor guaranteed: consumers dedupe on `audit_id`, and the `audit_calls` row — committed before the response — is the authority. Alert on the counter, reconcile against `audit_calls`.

## Redaction

No log line carries:

- Connection strings or any `state_db.url`
- Database passwords (the `Password` type has a hand-rolled `Debug` that prints `<redacted>`)
- OIDC client secrets or bearer tokens
- Raw SQL error strings that may contain host:port (sqlx error `Display` is fine — its rendering does not include URLs)
- Postgres notices: a function on a target can `RAISE` any row value, so the driver's `sqlx::postgres::notice` lines are off under every `RUST_LOG`, like the SQL parser's

This is enforced by typed errors (spec 05) rather than a runtime scanner — every site logs typed values (`%err` where `err: thiserror::Error`, span fields whose types have audited `Display`/`Debug` impls). Reviewers of new log sites: if a value isn't a primitive or a type with a known-safe `Display`, don't interpolate it.

## Alloy snippet

The defaults work — Alloy's `loki.source.file` will forward each line verbatim. Add stage hints if you want top-level fields exposed as labels:

```alloy
loki.source.file "gateway" {
  targets    = local.file_match.gateway.targets
  forward_to = [loki.process.gateway.receiver]
}

loki.process "gateway" {
  forward_to = [loki.write.default.receiver]

  stage.json {
    expressions = {
      level    = "level",
      tool     = "tool",
      outcome  = "outcome",
      user_sub = "user_sub",
    }
  }
  stage.labels {
    values = {
      level   = "",
      tool    = "",
      outcome = "",
    }
  }
}
```

Keep label cardinality under control — `user_sub` is high-cardinality (per user), so promote it only if your Loki budget allows.

## Local dev

The JSON formatter runs in every binary, including dev. Pipe through `jq` to read:

```bash
cargo run -- --config config.yml | jq -r '"\(.timestamp) \(.level) \(.tool // "") \(.message)"'
```

`stderr` is intentionally left untouched — `cargo`'s own diagnostics (build progress, panic backtraces) are not JSON and would break `jq`.
