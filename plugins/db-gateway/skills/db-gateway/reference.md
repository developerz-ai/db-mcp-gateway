# db-gateway reference

For what [SKILL.md](SKILL.md) leaves out. The tool descriptions and the server's own instructions are current for your gateway's version; where they differ from this file, they win.

## Connect

Ask the user for the gateway's URL; do not guess it. It ends in `/mcp`.

```bash
claude mcp add --transport http db-gateway https://db.internal.acme.com/mcp
```

`--scope project` writes it to `.mcp.json` for the whole team. Then the user runs `/mcp`, picks the server and signs in with SSO. `401` later means sign in again; `503` means the gateway is busy or its state database is down, so wait.

**No browser** (CI, a fleet, a cron job): the operator issues a service token, sent as `Authorization: Bearer ${DB_GATEWAY_TOKEN}` with an `x-dbmcp-run-id` header. Keep it in a secret store, never in the repository. Setup: [headless agents](https://developerz-ai.github.io/db-mcp-gateway/docs/usage/headless-agents).

Connected but `list_servers` is empty: signed in, no grant. `whoami` shows the groups the gateway sees; a group added after sign-in needs a new sign-in.

## Limits

- Rows: 1,000 unless you pass `limit`; at most 100,000. A grant may lower both. `truncated_by` says what cut the result.
- Time: 30 s a statement, or less by grant.
- Keep a result small for your context: `max_bytes` for the whole, `max_cell_bytes` for long cells, `columns` on `sample_table`.
- Page on a key: `WHERE id > $1 ORDER BY id LIMIT 500`, not `OFFSET`.
- HTTP `429` or `503` with `retry_after_s`: too many calls at once. Wait that long, then send fewer in parallel.

## By server kind

| `kind` | `sql` is |
|---|---|
| `postgres` (YugabyteDB too) | one SQL statement. Quote names with capitals: `"createdAt"` |
| `mongo` | a JSON command as a string: `{"find": "users", "filter": {"active": true}, "limit": 5}` |
| `redis` | a JSON array as a string: `["HGETALL", "user:1"]`; the database is `"0"` |
| `kubernetes` | nothing: no databases, see [Clusters](#clusters) |

`explain`, `table_stats`, `db_activity` and `cancel_query` are for Postgres. `describe_schema` and `sample_table` do not work on Redis. `describe_schema` takes `detail`: `names`, `columns` or `full` (keys, indexes, comments, row estimates).

## Your own queries

`db_activity` lists what the gateway runs for you now, `cancel_query` stops one by `request_id`, `get_query_history` returns your past statements (needs `history_read`). None shows other people's.

## Writes

Only where `list_servers` says `writes` is true, and only when the user asked for the change. One `INSERT`, `UPDATE` or `DELETE` a call. `dry_run` runs it and rolls it back: compare `rows_affected` with what you expect, then run it. Sequences advance and triggers fire in a dry run too, so skip it where a trigger acts outside the database, and count the rows with a `SELECT` instead. Schema changes belong in a migration.

## Other codes

| `code` | Next |
|---|---|
| `invalid_arguments` | Fix the argument the message names |
| `permission_denied` | The database role may not read it. Do not retry; ask the operator |
| `unsupported_backend` | Pick a tool that server lists |
| `audit_unavailable` | Nothing leaves unaudited. Retry if `retryable`, else look at `write` |
| `cancelled` | Stopped on the server; run it again if still needed |
| `stale_fence` | Another worker owns this work now. Stop |
| `not_found` | Check the object's name in the cluster |
| `conflict` | The object changed. Read it again, then decide |
| `unsafe_operation` | The gateway never does this. Do not retry |
| `internal` | Give the operator the `request_id` |

## Clusters

Only if a server in `list_servers` has `capabilities`: they name the tools and the namespaces. One `namespace` a call; no wildcard.

- Look: `k8s_get`, `k8s_events`, `k8s_logs` (`previous` reads the instance before the last restart), `k8s_top`, `rollout_status`.
- Search: `logs_query` and `metrics_query` take the parts (`matchers`, `contains`, `metric`, `function`), not a query string.
- Act: `job_run`, `k8s_restart`. Rehearse with `dry_run`, and only when the user asked.
- Mint: `mint_kube_token` shows a short-lived token once: take it late, keep it out of files and logs. `mint_secret` writes a new random value into a Secret and never shows it.

Acting and minting need the `x-dbmcp-run-id` header, so a service token. What the gateway serves of a cluster, read there and not with `kubectl`.
