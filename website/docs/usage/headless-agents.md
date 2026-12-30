# Headless agents: service tokens, attribution, tiers

For an agent that runs unattended — a coding-agent fleet, a devops runner, a CI job — there is no browser to finish an SSO login. It connects with a **service token** your platform team issues, and tells the gateway, per call, which run it is and who it is acting for. Humans in Claude Code use SSO instead: see [claude-code.md](claude-code.md).

## Connect

Every request carries the token as a bearer, plus two attribution headers:

```http
POST /mcp HTTP/1.1
Host: db.internal.acme.com
Authorization: Bearer dbmcp_svc_...
x-dbmcp-run-id: run-8f3c2a
x-dbmcp-on-behalf-of: alice@acme.com
Content-Type: application/json

{"jsonrpc":"2.0","id":1,"method":"tools/call",
 "params":{"name":"list_servers","arguments":{}}}
```

In an MCP client config that takes static headers:

```json
{
  "mcpServers": {
    "db-gateway": {
      "type": "http",
      "url": "https://db.internal.acme.com/mcp",
      "headers": {
        "Authorization": "Bearer ${DB_GATEWAY_TOKEN}",
        "x-dbmcp-run-id": "${RUN_ID}",
        "x-dbmcp-on-behalf-of": "${REQUESTER}"
      }
    }
  }
}
```

To check what the token resolves to, call `whoami`: it answers `"auth": "service"`, the `service_account` name, its one group and the grants that group holds — no session expiry, since a service token has none.

Keep the token in your secret manager, never in a repo. It does not expire and cannot be revoked in-band — rotation is an operator config edit plus a reload or rollout ([spec 14](../initial-idea/14-service-tokens.md)).

## Rules to give the agent

Failed calls of unattended agents are mostly five mistakes: a guessed name, a namespace outside the grant, a column that does not exist, another engine's SQL, and the same call sent again. The gateway says all this in its `initialize` instructions, but not every client passes those on, so put it in the agent's own prompt:

```text
Databases and clusters are reached through the db-gateway MCP server.
1. Call list_servers first. Use only the server, database and namespace names it
   returns, and on each only the tools it lists there. Never guess a name.
2. A server of kind "kubernetes" has no databases: use the tools in its
   `capabilities`, never run_query, list_databases or describe_schema.
3. Give every cluster call one `namespace` from that capability's `scope`. There is
   no wildcard: for three namespaces make three calls. Leave `namespace` out only
   where the scope is "cluster_wide".
4. Before the first query on a table, call describe_schema with `table` or `search`
   and copy the names from the answer. On Postgres, double-quote any name with a
   capital letter: "createdAt".
5. Give every call a `reason`: the ticket or task it is for. Some grants refuse a call
   without one.
6. When a call fails, read `code`, `message` and `hint` (and `near_misses`,
   `position`, `db_hint` when present), then change the call. Send the same call
   again only if `retryable` is true, after `retry_after_s` seconds if it is there.
   After two failures with the same code, stop and report the code and the request_id.
7. If the gateway is down or does not list the database, stop and say so. Do not
   connect to it any other way.
```

### From the list to the first query

Against the [demo](../deployment/quickstart.md#run-it-locally), abridged. `list_servers` with `{}` answers where the token can go and what it may do there:

```json
{"servers": [{"name": "demo", "kind": "postgres", "databases": [{
  "name": "shop", "description": "Demo shop: customers, products, orders",
  "actions": ["schema_read", "query_read", "history_read"], "writes": false,
  "tools": ["cancel_query", "db_activity", "describe_schema", "explain", "get_query_history", "run_query", "sample_table", "table_stats"],
  "limits": [{"action": "query_read", "require_reason": false, "row_limit": 1000, "statement_timeout_ms": 30000}]}]}]}
```

`describe_schema` with `search` finds a table by its name or by a column's, in every schema:

```json
{"name": "describe_schema", "arguments": {"server": "demo", "database": "shop", "search": "customer"}}
```

It lists `customers`, and `orders` for its `customer_id`, each with every column. Only now write the query:

```json
{"name": "run_query", "arguments": {
  "server": "demo", "database": "shop",
  "sql": "SELECT c.country, count(*) FROM orders o JOIN customers c ON c.id = o.customer_id GROUP BY 1 ORDER BY 2 DESC"}}
```

`sql` depends on the server's `kind`: SQL for `postgres`, a JSON command document for `mongo`, a JSON array for `redis` ([multi-db](multi-db.md#what-the-llm-sees)). Always a string, and so is a Redis database: `"database": "0"`.

### Reading an error

```json
{"code": "undefined_object", "message": "42703 column does not exist: custmer_id",
 "hint": "take the name from `near_misses` or `db_hint` if what you meant is there, else call describe_schema with `search` set to a part of it",
 "retryable": false,
 "position": 8, "near_misses": ["customer_id"], "request_id": "…"}
```

| Code | What happened | Next call |
|---|---|---|
| `undefined_object` | No such table or column that the read role can see | A name from `near_misses`, spelled as it stands there, quotes included; else `describe_schema` with `search` |
| `syntax_error` | The database refused the statement; `position` is the character it stopped at | Fix that spot. `42883` in the message is a function this engine does not have: on Postgres `coalesce`, not `ifnull`; `now() - interval '7 days'`, not `date_sub`; `a::date - b::date`, not `datediff` |
| `forbidden_sql` | The gateway refused the statement before the database saw it | One plain `SELECT`: no second statement, no `SET`, no backticks. For tables use `describe_schema`, for a plan `explain` with the bare statement, for what is running `db_activity` |
| `forbidden` | No grant for that name, or no such name: the answer is the same on purpose | Back to `list_servers`. Do not try variants of the name |
| `unsupported_backend` | The tool is not offered on this server | A tool from this server's own list |
| `invalid_arguments` (JSON-RPC `-32602`) | An argument is unknown, missing or of the wrong type; the message names it | Fix that argument |
| `reason_required` | The grant wants a reason | The same call with `reason`: the ticket or task it is for |
| `timeout` | The statement hit its time budget and would again. For a Postgres read the `hint` can name the table that took the time and its indexes | Filter on one of those, or on a shorter range; else `explain` it |
| `not_found` | The cluster has no such object | A name from `near_misses`, else the `k8s_get` list |
| `unavailable`, `audit_unavailable`, `cancelled` | Transient, if `retryable` is true. The message says so when it was your own calls that held the connections | The same call after `retry_after_s`, or a backoff without it. If `write` is `unknown` or `applied`, read the row first |

Every code: [spec 03 §Errors](../initial-idea/03-mcp-tools.md#errors).

## The two headers

| Header | What to send | Lands in |
|---|---|---|
| `x-dbmcp-run-id` | Your task / run / job id — one per agent run | `audit_calls.upstream_run_id` |
| `x-dbmcp-on-behalf-of` | The person or system the run works for | `audit_calls.upstream_actor` |

- Each value: 1–128 characters from `A-Z a-z 0-9 . _ : @ / + = -`, sent once. Anything else refuses the call with `invalid_arguments` (JSON-RPC `-32602`) — fix the header, don't retry blindly.
- They are **claims**. The gateway records and logs them; it never uses them to decide access. Access is exactly your token's permissions group, and the audit subject is always `service:<name>`.
- If your account is configured with `require_upstream: true`, a call missing either header is refused with `invalid_arguments`.
- `get_query_history` with `x-dbmcp-run-id` returns only that run's queries — runs sharing a token don't see each other's history. Leave the header off to see everything your token ran.
- SSO sessions don't need them: the headers are ignored when a human is logged in.

Each token has its own concurrency budget — 16 in-flight requests by default, or the account's `max_concurrent_requests`. Every `/mcp` answer to an accepted token reports it in `x-dbmcp-concurrency-limit` and `x-dbmcp-concurrency-remaining`, except a `504`, a `500`, the `503` of a saturated gateway and a refusal for want of memory, below. Past it the gateway answers `429` with `Retry-After: 1` and a JSON-RPC error (`code` `-32000`, `data.code` `concurrency_limit_exceeded`, `data.retry_after_s`); a saturated gateway answers `503` the same way with `data.code` `service_overloaded`. Back off for `retry_after_s` and retry — nothing ran and nothing was audited.

The same two answers with your call's own `id`, not `null`, and without those two headers mean that a read ran and there was no memory for its answer. It changed nothing, and its audit row says `unavailable`. The answers being made for a token or not yet read by it share half of the gateway's `ANSWER_MEMORY_MIB`, 48 MiB by default, for all agents behind that token together; an answer of up to 64 KiB always goes through. Retry as above, read every answer to its end, and ask for less at a time: fewer columns, a smaller `limit`, `max_cell_bytes`. A write is never refused this way: it answers as made, with `rows` left out and a `hint`.

## Tiers

Your token's group decides the tier. Both tiers use the same server and database names; the difference is the database role your statements run as.

| Tier | Grant | Can | Runs as |
|---|---|---|---|
| Inspect | `schema_read` | `list_*`, `describe_schema`, `table_stats`, `db_activity` | read-only role |
| Read (coding agents) | `query_read` | the above, plus `run_query` reads, `sample_table`, `explain` (incl. `analyze: true`), `cancel_query` | read-only role, read-only transaction |
| Read + write (devops agents) | `query_write` | the above, plus single `INSERT` / `UPDATE` / `DELETE`, `dry_run`, `advance_fence`, `explain` of DML | reads: read-only role; writes: the database's write role |

`get_query_history` is in none of them: it needs a `history_read` grant of its own.

A read-tier token cannot write even if the SQL guard had a bug: its statements never reach a role that holds write privileges.

`tools/list` says so too, to a token and to a signed-in person whom no grant could let write: a caller that cannot write to any database gets `run_query` and `explain` annotated `readOnlyHint: true`, so a client that holds or refuses non-read-only tools when nobody is there to approve can let its queries through. A token with a usable `query_write` grant gets `run_query` as `destructiveHint: true`. Where every grant of the caller demands a `reason`, the tool lists `reason` as required, too (from 2.11.0). Both describe the caller's grants at the time of the call; list the tools again after a config change, and never reuse one token's list for another ([spec 03](../initial-idea/03-mcp-tools.md#handshake-and-tool-metadata)).

## Write semantics

- **One statement per call.** A single `INSERT`, `UPDATE` or `DELETE`, committed before the response returns. No DDL, no `BEGIN`/`COMMIT`, no multi-statement bodies, no Mongo or Redis writes — those are refused `forbidden_sql`.
- **`rows_affected`** is in every write result and in the audit row. With `RETURNING`, rows past the limit are cut from the response (`truncated: true`) but the write itself is never cut short.
- **Rehearse with `dry_run: true`.** The write runs, reports `rows_affected`, and is rolled back, but sequences advance and triggers fire, so not where a trigger acts outside the database; the response says `"dry_run": true` and the audit row's outcome is `dry_run`.
- **Fence writes from leased work.** When workers hold leases on units of work, pass `fence: {"key": "<unit>", "epoch": <lease epoch>}` on each write, and call `advance_fence` with the new epoch when a worker takes a unit over. A write whose epoch is below the recorded one is refused `stale_fence` and never reaches the database ([spec 03 §Write fences](../initial-idea/03-mcp-tools.md#write-fences)).

  ```json
  {"name": "run_query", "arguments": {
    "server": "prod", "database": "app",
    "sql": "UPDATE orders SET status = 'cancelled' WHERE id = 1042",
    "dry_run": true, "reason": "INC-311 stuck order"}}
  ```

- **Plan first with `explain`.** Plain `EXPLAIN` of a write never executes it. `analyze: true` executes, so it is allowed only for reads.
- **Reasons.** An effective `require_reason` in the database's `limits` means you need a nonblank `reason`. A grant may also require a format, such as an incident ticket prefix. If you get `reason_required`, use the reference format named in the refusal, or ask the operator if it gives no format. Use the actual ticket or other reference for the work. The reason is stored with the audit row.

## Find and stop your own queries

`db_activity` lists what the gateway is running for *you* on a database (`pid`, `request_id`, `state`, `wait_event`, `running_ms`). `cancel_query` with one of those `request_id`s stops it; the stopped call answers `cancelled`. You can only see and cancel your own token's requests.

With `x-dbmcp-run-id` both cover only that run. Without it they cover every run that shares the token — but only if your account does not set `require_upstream` and `run_scoped` is `false` or absent; otherwise the call is refused. Pass `run_scoped: true` when the call must stay within your run:

```json
{"name": "cancel_query", "arguments": {
  "server": "prod", "database": "app",
  "request_id": "7c9e6679-7425-40de-944b-e07fc1f90ae7", "run_scoped": true}}
```

- The gateway answers only if the call carries the run header; otherwise it refuses with `invalid_arguments` (`-32602`) and lists or cancels nothing. An SSO session is always refused.
- A gateway too old to know the argument refuses it the same way, so send it without checking versions. Treat the refusal as final: do not retry without `run_scoped`.
- The run id is a claim, so this is a filter, not isolation. Runs that must not reach each other's statements need separate service accounts.

## Clusters and short-lived credentials

`list_servers` shows a `capabilities` entry for each cluster or mint grant your token holds: the server, the namespaces (`scope`) and the tools. `tools/list` offers those tools only if you hold the grant and the server is set up for them. They are never part of a `"*"` grant, so ask your platform team for each by name.

- **Send `x-dbmcp-run-id`.** Every cluster act or mint tool refuses a call without it. Cluster act always needs a nonblank `reason`; minting needs one only when policy requires it. `require_reason` in `capabilities` can reflect a pattern, not just a boolean on the grant. For either action, follow any reference format named in the refusal.
- **Look before you act.** `k8s_events`, `k8s_logs` with `previous: true` and `rollout_status` usually name the cause; `k8s_get` and `k8s_events` show reasons and counts, never free-text messages, so the log is where the words are. Stop waiting on `rollout_status` at `complete` or at `failed`. Then rehearse with `dry_run: true`.

  ```json
  {"name": "job_run", "arguments": {
    "server": "prod-cluster", "namespace": "web", "cronjob": "nightly-report",
    "dry_run": true, "reason": "INC-311 report missing"}}
  ```

- **Read a list to its end.** A `k8s_get` list with `truncated: true` carries `continue`: send it back unchanged, with the same arguments. `k8s_events` with `scan_complete: false` had too many to read; name an `object` or set `warnings_only`.

- **Query one namespace by parts.** Give `logs_query` / `metrics_query` a `namespace` and the parts; the gateway writes the query and returns it as `query`. Free LogQL or PromQL in `query` needs a `cluster_wide` grant and goes without a `namespace`.

  ```json
  {"name": "logs_query", "arguments": {
    "server": "prod-cluster", "namespace": "web",
    "matchers": [{"label": "app", "value": "web"}], "contains": ["error"],
    "since_seconds": 3600, "limit": 50}}
  ```

  ```json
  {"name": "metrics_query", "arguments": {
    "server": "prod-cluster", "namespace": "web", "metric": "http_requests_total",
    "matchers": [{"label": "code", "op": "=~", "value": "5.."}],
    "function": "rate", "aggregate": "sum", "by": ["pod"], "since_seconds": 3600}}
  ```

  What goes wrong most: `matchers`, `contains`, `excludes` and `by` are lists, also for one entry. Put the namespace in `namespace`, not in a matcher. `metric` is a bare name; `rate(…[5m])` is `function` and `window_seconds: 300`. `by` needs an `aggregate`, `window_seconds` a `function`, `step_seconds` a `since_seconds`. Times are whole seconds in `since_seconds`: at most 86400 for logs, 604800 for metrics. A label is spelled as Loki or Prometheus stores it, usually `app_kubernetes_io_name` for `app.kubernetes.io/name`.

- **Mint late.** `mint_kube_token` shows the token once and never again, and it ends by itself at `expires_at`, 11 to 16 minutes later (the life asked for plus the API server's minute of leeway). The gateway cannot revoke one token: deleting its service account ends it sooner, with every other token of that account. Keep it out of logs and commits, and mint another when the work outlives it.
- **`write: "unknown"` means look first.** The answer was lost, not necessarily the change: read the object before you send the call again. A `job_run` failure names the Job it may have made.
- **`audit_unavailable` says by `write` what happened.** `not_applied`: the record could not be started and nothing was sent; call again after a backoff. `applied`: the change was made and only its record failed; do not send it again.
- **Every refusal names a next step**: `hint` in a tool error, `error.data.hint` in a JSON-RPC `invalid_params` error.
- **`capabilities`** (in `whoami` and `list_servers`) lists, per grant, the tools this server offers: `logs_query` and `metrics_query` only with their backend, `job_run` and `mint_kube_token` only with an operator list the grant reaches.
- **`unsafe_operation` and `conflict` are not transient.** Do not retry them unchanged. The first is something the gateway never does, the second means the object is no longer as you read it.

Every tool and argument: [spec 03](../initial-idea/03-mcp-tools.md#cluster-and-minting-tools).

## See also

- [Make every agent use the gateway](prefer-the-gateway.md) — no DSN in the runner's environment, and the rest
- [Other MCP-aware agents](other-agents.md) — client config shapes
- [MCP tool surface](../initial-idea/03-mcp-tools.md) — every tool, argument and error code
- [Service tokens](../initial-idea/14-service-tokens.md) — design and operator runbook
