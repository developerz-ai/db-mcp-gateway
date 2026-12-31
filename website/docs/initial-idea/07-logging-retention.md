# 07 — Logging & Retention

Two distinct streams. Don't confuse them.

| Stream | Where | Purpose |
|---|---|---|
| **Audit log** | State Postgres: `audit_calls` (one row per call) and `audit_call_intents` (one row per target call, written first) | Forensic record. Synchronous, mandatory, append-only. |
| **Stdout log** | Process stdout, one JSON object per line | Operational observability. Ingested by Loki / Splunk / etc. via Alloy. |

The audit log is the system of record. The stdout log is a sidecar for operators; it MUST NOT be the only place a tool call leaves a trace.

## What "audit log" means here

Append-only record of every tool invocation, written synchronously **before** results return to the agent. If the audit write fails, the request fails. There is no "best effort" audit.

Every `tools/call` gets one `audit_calls` row — including calls rejected before a tool ran (unknown tool, arguments that do not parse: `outcome = invalid_arguments`, `server_name`/`database_name` NULL). The one carve-out: a request shed at the concurrency caps (`429 rate_limited`, `503 service_overloaded`) is a log line and a metric only, so overload never adds a state-DB write per rejected request (spec [03](03-mcp-tools.md) §Errors). A read that ran and was refused for want of memory answers with the same codes and has its row, `unavailable`.

### Authorization provenance

`audit_calls.authorization_grants` is a JSON array of the matching grants that made the evaluated decision or contributed to its limits. YAML entries carry `source: yaml`, `subject_kind`, `subject_name`, configured `server`, `database`, `action`, and zero-based `block` and `position` indexes in the loaded policy. Credential-looking names are withheld. Dynamic entries carry `source: dynamic` and `grant_id`.

`permissions_version` identifies the evaluated policy with `yaml` and `dynamic` fingerprints. `dynamic` is null when no dynamic source was consulted. The two columns are null together for gateway refusals, pre-upgrade rows, and operations that do not evaluate grants, such as an SSO admin audit export. A successful empty discovery view has an empty array and a version. A target failure after approval does not erase the decision.

The two-phase intent carries the initial decision. Fenced operations append approval checkpoints to `audit_fence_decisions` before proceeding. Each durable checkpoint stores only its own grants, version and `phase`, not earlier phases. Their completion version includes `phases`, with each phase's grants and version, and `send_approval_index` when a fenced write selects a final approval for send. Each checkpoint stage permits at most three verification attempts, persists again only when its decision changes, and rechecks grants after durable writes. A final hold proof follows the grant read before sending. Continued policy churn refuses the call without sending a statement. An approval is not proof of target execution. The reaper uses the latest durable checkpoint or the original intent, not current policy. Retention removes old checkpoints after their intents are gone. Syslog records indicate when they omitted the decisions; the stored row remains complete. No results, result digests or credentials are recorded in these fields.

### Intent and completion (two-phase)

A call that reaches a target database is written twice:

1. **Intent** — after authz, before the gateway opens the target pool, it commits an `audit_call_intents` row: `request_id`, `occurred_at`, `user_sub`, `user_email`, `tool`, `server_name`, `database_name`, `db_type`, `access` (`read` or `write`), the caller's claimed `upstream_actor` / `upstream_run_id` (migration 0014), and the `sql` (capped like the completion row's, `sql_truncated` when cut) and `reason` the completion row would carry (migration 0018), and the bound `params` capped as the completion row caps them (migration 0025). The reaper copies all of them into the `abandoned` row, so a write that may have committed is still recorded with what it was. If that write fails, the call is refused with `audit_unavailable` and the target is never reached.
2. **Completion** — after the tool's work, the `audit_calls` row with the outcome, under the same `request_id`. If that write fails, the client gets `audit_unavailable`; a drop guard retries the row with outcome `audit_unavailable` and the tool's own outcome in `error_message`.

Every target call writes an intent — reads and writes alike (owner decision). Revisit writes-only if the benchmark shows the extra insert matters; production volume today is tens of calls a day.

**Reaper.** An intent with no `audit_calls` row of the same `request_id` means the gateway stopped between the two writes (crash, OOM kill, a shutdown drain that ran out of time). Every replica runs a sweep each minute under a transaction-scoped advisory lock (one sweep at a time across replicas); it writes an `audit_calls` row with `outcome = abandoned`, `occurred_at` from the intent, and `error_message` naming the access (`access: write` means the statement may have committed). A sweep only considers intents older than the grace — target open allowance (60 s) + statement ceiling (30 s) + two audit-write deadlines (2 × 15 s) + shutdown drain (20 s) = 140 s — so a call still running is never reaped. A sweep walks aged intents oldest first, `(occurred_at, request_id)` order, in batches of 1,000 from a per-process cursor, so each statement stays bounded however much retention holds, and a sweep that goes on from the last one's cursor examines no settled intent again. The cursor advances only past committed batches — a failed sweep resumes where the last good one stopped, so no intent is skipped — and lives in process memory: a restarted replica catches up from the oldest intent, batch by batch. So does a replica that finds its cursor ahead of what the state DB's clock allows it to examine: that clock went back, as after a failover to a server that is behind, and intents written since would sort before the cursor for good. A clock that is right again before a sweep comes by shows nothing, so once a day each replica starts over from the oldest intent. When a batch commits but the answer is lost, the next one looks its rows up, so they still reach `audit_abandoned_total` and the stream sinks. Only a replica that stops in between leaves them out of both; the `audit_calls` rows are there either way. Between batches it pauses for as long as the last one took (at most 1 s), so catching up leaves the state DB to live requests.

**Indeterminate writes.** A write-access call that ends `cancelled` may have been cut off mid-commit, so its `rows_affected` is `NULL` but the change may be durable. One that ends `timeout` ran out of time before its `COMMIT` was sent and changed nothing; it is told with the same caution. The `error_message` of both (and, for `timeout` / `cancel_query`, the client's message) ends with `(access: write; the statement may have committed)` — unless the call ran under `dry_run`, which rolls the transaction back and cannot commit, so its outcome is never indeterminate. A write whose `COMMIT` was sent and gets no definitive answer from the server (the call's time ran out, connection lost, unreadable reply, a pooler's or an internal error) is answered `unavailable` with the message `the commit was not confirmed; the write may or may not have been applied`, carrying the same note; a commit the server refused rolled back and keeps its ordinary code. A client disconnect drops the tool before it can say so; the drop guard reads the intent's `access`, for up to 10 s when the state DB is slow to answer (at shutdown the other half of the drain is for the row itself), and adds the same note to the `cancelled` row. If it cannot be read, the row ends with `(access: not known; if it was a write, the statement may have committed)`: a `cancelled` row without a note changed nothing.

**Shutdown drain.** The drop guard's retry, stream-sink deliveries and the exec layer's cancels run on a tracked task set, not bare `tokio::spawn`. After the server stops accepting work, `main` waits for that set for up to 20 s; anything still running past it is left to the reaper.

**Client disconnect.** The dispatch future is dropped; the guard writes `outcome = cancelled` with `error_message = "client disconnected before completion"`.

### When the state DB stalls

Every state-DB call but a migration is bounded on the gateway's side, because a server that has stopped answering also stops enforcing its own `statement_timeout`.

- **Audit writes** get 15 s each, and a try 5 s for a pooled connection and 5 s on it, at most 4.5 s of them waiting for a lock: the server then ends the statement itself, so that no try leaves a backend waiting behind it. A completion is tried again after any transient failure (no free connection, a lost one, a server restarting) until its 15 s are over, with pauses that grow from 0.1 s to 2 s, however fast the server refuses: the tool's work is done, and a late answer beats an `audit_unavailable` for a write that is in the target. An intent is tried again only after a lost connection or a lock that did not come free, and gets three tries; nothing has run yet, so when the pool has no connection to give the call is refused after one 5 s wait. A write refused as read-only (`25006`) counts as a lost connection, and so does what a pooler answers in the server's place: any `FATAL`, and a `58000` that names no place in the server's source. A repeated try writes the same primary key, so a try whose answer was lost cannot leave a second row. When the tries run out the request fails, as above.
- **Pooled connections** are pinged before use only after more than 5 s of idleness, so a call's two audit writes cost one round trip each. A read, a login step and an admin change ask an idle connection first, whenever it was last used: on one that died without a word they would wait until their time was up. The ping, and the same check when a connection comes back to the pool, give up after 2 s and replace the connection: one that died silently does not hold its slot until TCP gives up. They replace a connection to a server that takes no writes too, however well it answers reads, and `/readyz` asks the same question: a gateway that cannot write an audit row can serve nothing. A new connection is asked before it serves anybody. After a failover the name can lead to a standby for a while, and what that one does not know, a session just opened or just revoked, must not pass for an answer. The gateway connects again until it reaches a server that takes writes, or until the caller's wait for a connection is over; the caller is then answered as when the state DB is down (`audit_unavailable`, or `503` at the session check and on the login routes), and nothing is remembered. A gateway that starts meanwhile waits as for a state DB it cannot reach. The log names the reason once per pool and failover, as a `WARN`: `error_class=io/ReadOnlyFilesystem`. The driver's own `ERROR` for each connection turned away, dozens in a failover, is off in the default `RUST_LOG`, and a call that tries again says so once.
- **A lost connection** seldom goes alone, so the first call that meets one closes the pool's idle connections as well, and its next try opens a new one. The reads get that second try too, within 15 s: those every tool call starts with (session, stored grants), the caller's history, and the admin API's of users, databases and grants.
- **Background sweeps** (reaper, pruner, write-fence sweep) run on their own two connections. A batch the state DB does not serve is retried with doubling, jittered pauses (1 s to 30 s) for five minutes, each retry a `WARN` line. A sweep that still fails is an outage or a defect, not a stall, and logs `ERROR`; a failure no wait can cure (a missing table or privilege) does so at once. `audit_reaper_last_success_timestamp` and `audit_pruner_last_success_timestamp` go stale meanwhile, and are what to alert on. The first reaper sweep after a start walks every retained intent and can take minutes; `audit_reaper_last_progress_timestamp` moves with each batch it commits. A batch with nothing to record moves it too: a read-only server, or a role without the right to insert, refuses the batch all the same, but a full disk shows only when there is a row to write. Each batch's calls are counted in `audit_abandoned_total` as it commits, whatever becomes of the sweep.
- **Fenced writes** ([03 §Write fences](03-mcp-tools.md#write-fences)) keep a state-DB connection until the target has answered. They have a pool of 4 of their own, so slow ones never take the connections every other call's audit writes need, and one caller may hold 3 of them, so its slow ones leave one to everybody else. When none is left for it, the next fenced write waits up to 5 s in all and is then refused `unavailable`, with nothing sent. A call waiting its turn on a key asks every 50 ms at first and every 500 ms from the fifth second on, `advance_fence` every 20 to 200 ms, for up to 30 s, and holds no connection in between. A connection that goes silent costs it 7 s and another try, not its request.
- **Migrations** run on a connection of their own without the request pool's 10 s statement ceiling, so a backfill or an index build on a large audit table finishes. One replica migrates at a time, under an advisory lock, the one `sqlx migrate run` and earlier releases take, that a second connection holds in a transaction: it ends with the replica, also one that was killed, and behind a pooler that keeps the server's session. They wait at most 3 s for a lock, then let the writers queued behind them through and ask again, for a minute: while they wait, the release still running keeps auditing. A turn that finds no server, loses its connection or meets a server that takes no writes is taken again within the same minute. While a migration runs, however long, the gateway looks after both connections every 2 s: when the one with the lock no longer answers, or the server has had nothing to do for the other for 10 s, the try is over and the migration under way is rolled back. Once a migration has its lock it keeps it to the end, and one that fills or indexes `audit_calls` (0026 and 0027) stops every audit write meanwhile: the calls of replicas still running are answered `audit_unavailable`. On a table of millions of rows, stop those replicas first ([operations](../deployment/operations.md#upgrade)).

## Fields

`audit_calls` columns:

| Column | Source |
|---|---|
| `id` | Gateway-minted UUID per row |
| `request_id` | Gateway-minted UUID per request (also the `x-request-id` header and the dispatch log line's `request_id`) |
| `occurred_at` | Server-side `now()` at insert |
| `user_sub`, `user_email`, `groups` | From the session (see [04-auth-sso](04-auth-sso.md)); `groups` is a JSONB snapshot at request time |
| `agent_client` | Self-reported MCP client banner: `User-Agent`, else `x-mcp-client`, cut to the 128-byte upstream-header cap on a character boundary — one oversized banner must not make a huge row in the store or the SIEM export |
| `ip` | Request socket, as text |
| `server_name`, `database_name` | Logical names (for a cluster tool, `database_name` is the namespace, `*` when the call spans the cluster); NULL for tools that address neither, or when the arguments never parsed |
| `db_type` | `postgres` / `mongo` / `redis` / `kubernetes` (the configured `server.kind`, so a YugabyteDB target records `postgres`); NULL when no backend kind was resolved: tools that take no server, and a `run_scoped: true` refusal ([03](03-mcp-tools.md#run_scoped)), which comes before the server is looked up |
| `tool` | `run_query`, `describe_schema`, …; `unknown` for an unknown or missing tool name |
| `sql` | What the call read: the agent's `sql` argument for `run_query` / `explain` — a SQL statement on Postgres, the JSON command document on Mongo, the JSON argv array on Redis (e.g. `["HGETALL","user:1"]`), as sent; `schema.table` for `sample_table` / `table_stats` (on Mongo, `sample_table` stores the `find` it runs, e.g. `{"find":"events","filter":{}}`); `schema` or `schema.table` for `describe_schema` (`database[.collection]` on Mongo), in the completion row with ` [schemas listed]` after it when the call read the schema names too; the target `request_id` for `cancel_query`; NULL for tools that read no table |
| `sql_truncated` | `sql` was cut at the 64 KiB stored-SQL cap (on a character boundary) — one huge statement must not make a huge row in the store or the SIEM export |
| `sql_sha256` | SHA-256 of the stored `sql` (NULL without `sql`), set by a `BEFORE INSERT` trigger in the state DB whatever the writer sent, so every insert path — completion row, reaper, an older release mid-rollout — carries a digest that matches; `get_query_history`'s hash filter seeks it through `audit_calls_history_sha_idx`. Migrations 0026 (column, trigger, backfill) / 0027 (index) |
| `params` | The positional `params` of a `run_query` / `explain` call (spec 03), as the caller sent them: a JSONB array. A different shape on an admin read: an `admin.audit_calls` row holds the export's filters as a JSON **object** (`user`, `server`, `db`, `tool`, `outcome`, `since`, `until`, `limit`, `include_sql`), never positional params — a consumer keys on `tool` before reading `params` as an array. Under the same 64 KiB cap as `sql`: when the array's JSON is longer, the column holds that JSON text's prefix (cut on a character boundary) as a JSONB **string** — a string here is a cut array. NULL for a call without params and a call refused at the argument edge. The intent row carries them too, capped the same way (migration 0025), and the reaper copies them into the `abandoned` row and its stream event, so a parameterized write that may have committed keeps its values; an intent written by a release before 0025 has none. Migration 0024 |
| `reason` | User-provided reason string, if any |
| `row_count` | Final row count returned (after truncation) |
| `result_digest`, `result_digest_key_id` | Private versioned HMAC (`BYTEA`) and nonsecret key ID (`TEXT`), both nullable; see [Result digests](#result-digests) |
| `rows_affected` | Rows a write changed (rolled back again under `dry_run`); NULL for reads |
| `upstream_actor`, `upstream_run_id` | `x-dbmcp-on-behalf-of` / `x-dbmcp-run-id` a **service-token** caller claimed ([14-service-tokens](14-service-tokens.md)). Unverified — stored for attribution, never used for authz; `user_sub` stays `service:<name>`. NULL for SSO sessions |
| `truncated` | Whether the row cap cut the result |
| `elapsed_ms` | Wall-clock of the tool's work |
| `outcome` | One of the closed set in [Outcomes](#outcomes) |
| `error_message` | The sanitized message the client got — no credentials or raw connection details |

`sql` and `params` are stored verbatim up to the cap, literals included, and every stream sink carries them the same way (`stdout` as the JSON text, `""` without params; `syslog` in the JSON body). The `sql_capture` policy (redacted / metadata-only per database) proposed with the stream sinks (#218) was never built: there is no setting that keeps literals out of `audit_calls` or the export. A database whose literals must not be stored should not be reachable through `run_query`.

### Result digests

The two evidence columns are null on existing and undigested rows. Enable signing through [config](08-config.md#result-digest-keys). Only the authoritative completion INSERT contains evidence; stdout, syslog, admin NDJSON and agent responses omit it. The returned rows and verification candidate are not stored for verification.

Format v2 stores byte `0x02` followed by the 32-byte HMAC-SHA-256 tag. The MAC input is ASCII `dbmcp:audit-result:rows:v2`, one NUL, the gateway request UUID's 16 bytes in network byte order, then the compact UTF-8 JSON `rows` array as rendered by the gateway, including `[]`. Evidence copied from another request cannot match. Unbound v1 evidence is unsupported. Row and column order, object member order, nulls, JSON types, numeric spellings and string escaping are significant. The verifier ignores only insignificant JSON whitespace outside strings. The input excludes all surrounding fields, including column metadata, truncation flags and timing.

Signing covers `run_query` (including successful dry runs with a `rows` array), `sample_table`, `table_stats` and `db_activity`, after caps and final cell shaping. An audit count alone does not identify a row response. Signing or completion-write failure withholds the result; failed work and cancellation fallback do not create a tag. A primary commit that races a disconnect attests to the completed payload, not socket delivery.

Use the operator [verification endpoint](../deployment/admin-api.md#verify-saved-result-rows) with the gateway `x-request-id`. It returns `match`, `mismatch`, `no_digest` (also unknown or pruned), or `historical_key_unavailable`. Matching requires both the retained audit row and its historical key. Audit retention prunes evidence with the row.

### Outcomes

`audit_calls.outcome` holds exactly one of these 20 values (`src/audit/outcome.rs`; spec [03](03-mcp-tools.md) §Errors for the client-facing ones):

| Outcome | Written by | Meaning |
|---|---|---|
| `success` | tool | The call did its work |
| `dry_run` | tool | A write ran and was rolled back on request |
| `forbidden` | tool | No grant allows the call |
| `forbidden_sql` | tool | The statement guard refused the SQL |
| `permission_denied` | tool | The target role lacks a privilege the statement needs |
| `undefined_object` | tool | The statement names a table or column that does not exist |
| `invalid_arguments` | tool / dispatch | Arguments failed validation, or the tool name is unknown |
| `reason_required` | tool | The grant requires a `reason` and none was given |
| `timeout` | tool | Statement timeout or wall-clock budget hit |
| `syntax_error` | tool | The target rejected the statement |
| `unavailable` | tool | Target unreachable, credentials rejected, or no pooled connection in time |
| `unsupported_backend` | tool | The tool does not support that server kind |
| `internal` | tool | Gateway bug; details in the operational log only |
| `cancelled` | drop guard / tool | Client disconnected, or another call's `cancel_query` stopped it |
| `audit_unavailable` | dispatch | The audit store refused a write; the drop-guard retry records it |
| `stale_fence` | tool | A `run_query` write or `advance_fence` whose write-fence epoch is below the recorded one ([03 §Write fences](03-mcp-tools.md#write-fences)); nothing reached the target |
| `not_found` | tool | The cluster holds no such object or resource |
| `conflict` | tool | The object changed or already holds the value; nothing was overwritten |
| `unsafe_operation` | tool | Allowed by the grant, refused for its effect ([15 §Acting](15-clusters-and-minting.md#acting)); nothing changed |
| `abandoned` | reaper | An intent never got a completion row |

`rate_limited` and `service_overloaded` are HTTP rejections before dispatch and never reach this column (see the carve-out above).

## Storage

| Tier | Where | TTL | Purpose | Status |
|---|---|---|---|---|
| **Hot** | Gateway's state Postgres | 90 days (configurable) | Fast operator queries, dashboards | Shipped |
| **Archive** | S3 / GCS / Azure Blob, optional | 1y / 7y / forever | Compliance retention | Not shipped — [roadmap Phase 4](11-roadmap.md) |
| **Stream** | Optional sink: `stdout`, `syslog` (config: `logging.stream: [{kind: stdout}, {kind: syslog, host: ..., port: ..., transport: udp\|tcp\|tls, ca_file: ...}]`), OTLP, Kafka | live | Plug into existing SIEM/Splunk/Datadog | `stdout` + `syslog` shipped (#218); OTLP/Kafka not shipped |

Hot and stream are independent: you can send public audit events to Splunk *and* keep 90 days in Postgres. A row is streamed only after its durable write commits. Every `audit_calls` row is streamed: tool completions, fallback rows, and the reaper's `abandoned` rows (sent once their batch commits). Every sink carries every public `audit_calls` field (pinned by a parity test against the row type), excluding the private `result_digest` and `result_digest_key_id` columns.

**Sinks are best-effort copies.** The state-DB row is the authority; a sink that cannot keep up drops rows and counts them, and never slows or fails the request. A dropped row is not sent again, and retention does not wait for a sink: a row a sink missed is in `audit_calls` for the whole hot TTL, and `GET /admin/v1/audit/calls` ([admin API](../deployment/admin-api.md)) exports the gap by time range before it is pruned. Both sinks drop rather than apply backpressure, because backpressure would put a slow log consumer on the request path.

**Stdout sink.** One `target: "audit_stream"` event per row on the gateway's JSON-per-line stdout, every public row field top-level, excluding `result_digest` and `result_digest_key_id` (`id` as `audit_id`, `groups` as a JSON array string, absent optionals as `""` / `0` / `false`, except `rows_affected`, which is left out for a read because `0` is a real write count). Lines pass through the same bounded non-blocking queue as every log line; a full queue drops the line and counts it in `log_lines_dropped_total` (the queue cannot tell an audit line from another, so it is not in `audit_stream_dropped_total`).

**Syslog sink.** RFC 5424, MSG body = the public row as JSON, excluding `result_digest` and `result_digest_key_id`. `transport` picks the wire (default `udp`):

| `transport` | Wire | Framing | Notes |
|---|---|---|---|
| `udp` | RFC 5426 datagram | one row per datagram | Loss on a down receiver is silent |
| `tcp` | RFC 6587 | octet counting (`LEN SP MSG`) | A refused or reset connection is a counted drop |
| `tls` | RFC 5425 | octet counting | Receiver verified against `ca_file` (PEM, required); system roots are not trusted; the receiver's certificate must name `host` |

Before the identity-only fallback below, a row still oversized after free-text cuts is retried without both `authorization_grants` and `permissions_version`, with `authorization_truncated: true`. Other audit fields are restored to their original values if that fits; otherwise their marked cuts are retained. Only a row still oversized after this omission uses the identity-only fallback, which also carries `authorization_truncated` to indicate whether it omitted a decision. The durable row remains complete.

Octet counting, not newline framing: `sql` can carry a newline. The connection is opened once and reused; a failed send forgets it, and a stream transport reconnects and resends once. Delivery is at-most-twice, not exactly-once: a row written into a stream the receiver half-closed can be lost with no failed send, and a resend can duplicate a row the receiver already took. Consumers dedupe on the row id — `id` in a syslog message (the identity-only fallback below keeps it), `audit_id` on the `stdout` stream; the durable `audit_calls` row is the authority. A message is at most 8 KiB on every transport (rsyslog's default `maxMessageSize`): an oversized row has its free text cut, field by field until it fits, in the order `sql`, `params` (their JSON text's prefix, as a string), `agent_client`, `upstream_run_id`, `upstream_actor`, `reason`, `error_message`. Every cut field is a prefix suffixed `...[truncated]`. The first pass leaves each field at least 512 bytes of JSON, so a long `error_message` beside a long `sql` loses neither; a second pass, for a row whose other fields leave no room for that, may cut a field to the suffix alone. A row still oversized (its groups or email alone pass the cap) is sent as `{id, request_id, tool, outcome, error_message, message_truncated: true}`, with `error_message` cut the same way to 512 bytes, or `null`. The body is a valid JSON object in every case. DNS resolution and each send have a 5 s ceiling; connecting shares one 5 s budget across the resolved addresses in order, and over TLS an address counts only once its verified handshake completes (one that accepts TCP but fails the handshake falls through to the next); a row waits at most 10 s for the connection a previous row holds, and at most 1,024 rows per sink are queued or in delivery — past that, new rows are dropped. A CA file that cannot be read or holds no certificate fails boot (or the reload). A row a sink cannot deliver increments `audit_stream_dropped_total{sink="syslog"}`; the error log is rate-limited to one line a minute carrying the count dropped since the last one and the transport.

## Retention pruning

A background task runs hourly and deletes `audit_call_intents` rows, then `audit_calls` rows, then `permissions_audit` rows (the admin API's change trail, [12](12-dynamic-permissions.md#permissions_audit-table)) older than the hot TTL — `AUDIT_RETENTION_DAYS`, default 90. One cutoff, read from the state DB's clock once per run, applies to every batch of every table (`occurred_at` for the call tables, `ts` for `permissions_audit`), so no row inside the window is ever deleted. Every expired intent is deleted before any completion, and a completion stays while its intent is there, whichever of the two is older (after a failover to a server whose clock is behind it can be the completion), so the reaper never records a finished call as `abandoned`. A run that loses the lock stops there — it never touches a later table — and the replica holding the lock finishes the job. TTL is floored at one day. Deletes run in batches of 5,000 rows, oldest first, each in its own transaction under a transaction-scoped advisory lock — a large backlog never becomes one long transaction, and a replica that finds the lock held leaves the pruning to the replica holding it. After a batch of its own was cut off it asks again instead: the server may still be at work on that one, and hold its lock. Between batches the pruner pauses for as long as the last one took (at most 1 s). Autovacuum's defaults return to a table once a fifth of it has changed, which at the default retention is every two to three weeks; [Operations](../deployment/operations.md#autovacuum-on-the-audit-tables) has the statement that makes it a fiftieth. No archive tier is shipped, so nothing is exported before the delete. Pruning is logged.

The same run then hard-deletes dead permissions rows on the same cutoff: grants whose `revoked_at` is past it, then databases and users whose `deleted_at` is past it — children before parents, so the foreign keys hold. Live (not revoked, not soft-deleted) rows are never touched. A soft-deleted user or database that a grant still references is skipped and the run logs a `WARN` with the count; the admin API revokes a parent's grants in the transaction that soft-deletes it, so such a row can only come from a write outside the gateway. The deletion itself was already recorded in `permissions_audit`, which ages out on the same horizon. The batches walk partial indexes on the dead rows (migration `0020`).

The MySQL permissions store is not pruned — neither its `permissions_audit` table (`migrations-mysql/0002`) nor its soft-deleted rows. The gateway never writes that store (boot rejects `driver: mysql` with `admin.enabled`); the operator's own tooling fills it and owns its retention.

### What bounds every table the gateway writes

| Data | Bound | Max age |
|---|---|---|
| `audit_calls`, `audit_call_intents`, `permissions_audit` (state DB) | hourly pruner | `AUDIT_RETENTION_DAYS` (default 90) + ≤ 1 h tick (+ ≤ 5 min first-tick jitter) |
| `sessions` (incl. revoked rows — the session denylist) | auth GC, every 5 min | `expires_at` + 1 h grace; `SESSION_TTL_HOURS` ≤ 168 |
| `oauth_refresh_tokens`, `oauth_refresh_rotated` | auth GC, every 5 min | chain birth + `REFRESH_TTL_DAYS` (default 1, ≤ 366) |
| `oauth_clients` | auth GC, every 5 min | 90 days after last use (1 h if never authorised) |
| `permissions_grants` (revoked), `permissions_users` / `permissions_databases` (soft-deleted) | hourly pruner, after `permissions_audit` | `revoked_at` / `deleted_at` + `AUDIT_RETENTION_DAYS`; live rows are never touched |
| Pending OAuth flows, auth codes, session cache | process memory, TTL-swept | minutes; gone on restart |

### Retention surfaces outside the gateway

`AUDIT_RETENTION_DAYS` bounds only the live state DB. The operator must set each of these to match, or audit data outlives the window there:

- **State-DB backups / snapshots / PITR WAL archives** — a 1-year backup retention keeps 1 year of audit rows, however short the hot TTL.
- **Stdout log stores** (Loki, Splunk, CloudWatch, …) — every dispatch line and every `stdout` stream-sink row lands there under that store's own retention.
- **Syslog receivers / SIEM** fed by the `syslog` stream sink.
- **Error tracking** (GlitchTip / Sentry) event retention.

## Operator queries

Common questions, runnable directly against the state DB:

```sql
-- Who ran what against prod in the last hour?
select occurred_at, user_email, database_name, sql, row_count, outcome
from audit_calls
where server_name = 'prod' and occurred_at > now() - interval '1 hour'
order by occurred_at desc;

-- Top callers for the week
select user_email, count(*) from audit_calls
where occurred_at > now() - interval '7 days'
group by user_email order by 2 desc;

-- Find every query that touched a sensitive table
select occurred_at, request_id, user_email, server_name, database_name, tool, outcome from audit_calls
where sql ilike '%customer_pii%'
and occurred_at > now() - interval '30 days';

-- Calls the gateway never finished recording (crash between target and audit)
select occurred_at, user_email, server_name, database_name, error_message
from audit_calls
where outcome = 'abandoned'
order by occurred_at desc;
```

`db-mcp-gateway report` ([operator CLI](../deployment/cli.md#report-what-to-look-at-next)) answers the questions that take more than one query: which refusals the same caller got past on its next call, which grants no call needed, which calls were abandoned or slow. It reads `audit_calls` and `audit_call_intents` in one read-only transaction and holds them against the YAML and store grants with the evaluator that judges calls, so "used" means what "allowed" means. It never shows `sql`, `reason`, `params` or `user_email`. An `error_message` can repeat what a caller typed, so none leaves the database: the report prints the one of its own fixed shapes that the message has, or that it has none. People remove grants on the strength of it, so it judges one only by what the rows prove. A call that was not refused for what it asked needed a grant, whatever became of it. It is credited to every grant that took part, to allow it or in the limits it ran under. One whose row does not say what it asked for, or in which groups, is credited to every grant that may have. No grant is judged when the log does not cover the window (longer than `AUDIT_RETENTION_DAYS`, oldest row younger than its start, or no row at all): a missing row then proves nothing.

## What is *not* in the audit log

- The DB password / connection string. Never.
- A minted token or secret value. A mint's row holds the service account, the namespace and the life asked for.
- Result row contents. Counts only.
- Anything that would re-identify a user beyond what's already in the session.

## Stdout log — dispatch line contract

Every tool dispatch emits exactly one JSON-per-line record on stdout, in addition to (not in place of) the audit row. Loki / Alloy ingest this without per-line parsing; the keys are top-level and the types are stable. Operator-facing detail lives in [docs/deployment/logging.md](../deployment/logging.md); this section is the canonical field contract.

Baseline keys on every log line:

| Field | Type | Notes |
|---|---|---|
| `timestamp` | RFC 3339 string | Subscriber default |
| `level` | string | `INFO` / `WARN` / `ERROR` / `DEBUG` |
| `message` | string | Static log-line string |

The dispatch line (`message = "tool dispatched"`) carries additionally:

| Field | Type | When set |
|---|---|---|
| `request_id` | string | JSON-RPC request id |
| `user_sub` | string | OIDC `sub` of the caller; `"anonymous"` on unauthenticated paths |
| `tool` | string | Tool name (`run_query`, `explain`, …) |
| `server` | string | Logical server name from call args, empty for tools that aren't server-scoped |
| `db` | string | Logical database name from call args, empty for tools that aren't database-scoped |
| `outcome` | string | The spec 03 code the client saw (`success` / `forbidden` / `forbidden_sql` / `invalid_arguments` / `timeout` / `syntax_error` / `unavailable` / `audit_unavailable` / `internal` / …). Emitted after the audit write, so an audit failure logs `audit_unavailable` |
| `duration_ms` | integer | Wall-clock the tool itself took. `0` for outcomes where no tool work ran (e.g. `forbidden` before dispatch). |
| `access` | string | `write` when the call ran with write access (a data write, or EXPLAIN of one, under `query_write`), else `read` |
| `upstream_run_id`, `upstream_actor` | string | Only on a service-token call that claimed them; unverified |

The audit-write-failure line adds:

| Field | Type | Notes |
|---|---|---|
| `audit_write_duration_ms` | integer | Wall-clock the failed audit insert took. `duration_ms` on the same line keeps the contract above — tool execution time, not audit latency. |
| `class` | string | Credential-free cause (`pool_timed_out`, `database/<sqlstate>`, `timeout`, …) — never the driver error's text |
| `tool_outcome` | string | The outcome the tool produced before the audit write failed |

Audit metrics: `tool_calls{tool,outcome,access}` (outcome as above; `access` is `read`, `write`, or `unknown` for a call dropped before its tool decided), `audit_write_duration_seconds`, `audit_fallback_failures_total` (a drop-guard retry that also failed — that call's row exists only if its intent is reaped), `audit_stream_dropped_total{sink}`.

Renames or removals of any field above are contract breaks. Additions are fine.

## Error reporting (GlitchTip)

Unhandled panics and unexpected errors are shipped to a **GlitchTip** instance (self-hosted Sentry-compatible) for error tracking. This is a third stream, distinct from the audit log and the stdout log, and it carries **no DB credentials** — see the scrubber contract below.

### Initialization order

Sentry inits **first** in `fn main`, *before* the tokio runtime is built. The init returns a guard (`ClientInitGuard`) bound to a variable that lives for the whole process; dropping it early stops event delivery, so it is held until `main` returns. Only then is the multi-thread runtime constructed and the async entry (`run()`) `block_on`'d. This guarantees a panic during runtime setup is still captured.

### Configuration

| Knob | Source | Notes |
|---|---|---|
| `dsn` | `SENTRY_DSN` env var | Unset / empty → client initializes **disabled**; the app runs normally and ships nothing. The DSN is never hardcoded. |
| `environment` | `SENTRY_ENVIRONMENT` env var | Falls back to `development`. |
| `release` | `CARGO_PKG_VERSION` | Pinned to the crate version at build time. |
| `send_default_pii` | — | Hard-coded `false`. The gateway never sends PII. |

**Error tracking only.** GlitchTip supports neither performance tracing nor profiling nor replay. `traces_sample_rate` is pinned to `0.0`; no spans or transactions are created. Adding tracing/profiling/replay options is a contract break against this section.

### `before_send` scrubber (mandatory)

Every outbound event passes through a `before_send` hook that redacts secrets. This is defense-in-depth on top of the typed-error discipline in the stdout contract — GlitchTip payloads cross the process boundary and must never carry a credential. Redacted text becomes `***REDACTED***`.

**In a text, the first marker of a credential gives up everything behind it, to the end of the text.** Where a value ends is not asked: quotes, brackets, comments and line breaks end it in one language and belong to it in the next. What stands before the marker stays, and says what happened. Markers are:

- a **name** and what gives it a value: `=`, `:`, `=>`, a quote, a bracket or a brace, an XML tag, also escaped (`%3D`, `\"`, `\u003d`), or an item on the next line. One list of names serves every place: `password`, `passwd`, `passphrase`, `pwd`, `pass`, `secret`, `token`, `dsn`, `credential`, `authorization`, `cookie`, and `api` / `private` / `signing` / `encryption` / `account` / `access` / `shared` with `_key`. Case, what parts the words (`_`, `-`, `.`, a space, nothing) and whatever is written on to a name in front or behind do not matter (`X-Api-Key`, `SecretString`, `password_prod`, `userpass`, `password[0]`); only behind `pass` the rest has to be set off (`passHash`, not `passed`). `STATE_DB_URL` and `TARGET_DB_URL` count too, as whole words;
- an argument: `--password x`, typed or in a list;
- SQL: `PASSWORD 'x'`, `SET PASSWORD FOR … =`, `IDENTIFIED … 'x'`, in every quoting, with comments anywhere;
- Redis' `AUTH x`, in lower case only as `"auth", "x"` or `auth("x")`; `Bearer x`, `Basic x`; the first line of a PEM private key.

Three things show their own end, and the text behind them stays:

- URL userinfo — from the first `://` to the last `@` of the text, percent-encoded or with JSON's `\/` too. In a URL cut short before its `@` the rest goes once what follows `host:` is no port;
- a login without a scheme — `user:pass@host` to the last `@` before a space, `user:pass@tcp(host:3306)` with spaces too;
- bare service tokens (`dbmcp_svc_…`, truncated ones included) and JWTs (`eyJ…`).

**In a JSON tree** a key that holds one of the names, or that a text would mask an assignment to, loses its whole value, whatever its type (`null` and booleans stay). A list is one text: behind `"--password"`, `"AUTH"` or a name every item goes. So does the `value` of an object that names a credential (`{"name":"DB_PASSWORD","value":…}`).

A name with more prose behind it is no marker: `password authentication failed for user "app"`, `session token is invalid or expired` stay whole. So a secret that only prose introduces (`the password is x`, `.netrc`'s `password x`) is not found. `AUTH`, `Basic`, `Bearer`, `PASSWORD FOR` and a quote behind `PASSWORD` are markers whatever follows: `basic authentication is …` loses its end. These have a sign behind them and stay as well, since the text itself decides:

- names that end in `file`, `path`, `endpoint`, `method` or `type` (`token_file: /run/token`): they say where or how. As a key of a JSON tree they are masked;
- the gateway's own report of a secret reference that does not resolve (`….password (read tier): env var …`), and its module paths (`db_mcp_gateway::auth::token::…`);
- `bypass`, `compass`, `surpass`, `trespass`.

What only reads like a credential is redacted too: the text does not say whether `user:x@example.com` is a mail address or a login. So `sub:alice@example.com` loses the name, `app:2.9.1@sha256:…` the tag, `https://idp:8443/login?hint=alice@example.com` its host and path, `invalid token: …` its reason, `using password: YES` the answer.

The hook serialises the whole event to JSON, walks it once, and deserialises it, so every protocol field is covered — `message`, `logentry.message/params`, `culprit`, `transaction`, `fingerprint`, exception `type`/`value`/`module`/`mechanism.data`, stack-frame `vars`, breadcrumbs, `tags`, `user`, `request` (headers, cookies, env), `extra`, `contexts` — including fields a future SDK adds. An event that cannot round-trip is **dropped**, never shipped unscrubbed.

Env keys whose values must never leak (the scrubber targets their shapes, not the values themselves):

```text
STATE_DB_URL  TARGET_DB_URL  PERMISSIONS_DB_DSN  OIDC_CLIENT_SECRET  SESSION_SIGNING_KEY
```

Scrubber contract:

| Rule | Detail |
|---|---|
| Keep what stands before a credential | The value is replaced and the rest of that text given up; behind a login or a token the text goes on. |
| Non-matching text is preserved byte-for-byte | An event that carries no secret ships exactly as the SDK built it. |
| A whole field collapsing to `***REDACTED***` is a failure, not a scrub | It destroys the event and fingerprints every distinct error into one issue. |
| Patterns compile once, at boot | A pattern that does not compile **aborts the process** — a scrubber that cannot scrub is a build defect, and the gateway must not open an event stream it cannot clean. |
| The `regex` features the patterns use are named explicitly | `unicode-case` for `(?i)`, `unicode-perl` for `\w` / `\s` / `\b`; `perf-dfa` and `perf-backtrack` for speed and memory. |
| `bin/check-scrub-features` asserts those features in the **no-dev-dependency** graph | That is the graph the release image builds; dev-dependencies mask a missing feature from `cargo test`. |

### Runtime injection

The DSN is injected at runtime via a Kubernetes sealed-secret (not baked into the image). Operator setup lives in [deployment/logging](../deployment/logging.md). With no secret mounted, `SENTRY_DSN` is absent and the client is a no-op — a missing GlitchTip config must never prevent the gateway from serving traffic.
