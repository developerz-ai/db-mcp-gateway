# 05 — Credentials

Where the target databases' passwords come from, which roles they belong to, and what keeps one caller's session out of the next one's.

## The promise

**No DB credential ever leaves the gateway.** Not in responses, not in logs, not in errors. The agent — and the developer — has no way to obtain a connection string from this system.

## What the gateway holds

For every `(server, database)` pair declared in config, the gateway needs:

- host, port, db name
- a role on the target (a login on Postgres, a user on MongoDB, an ACL user on Redis)
- the password for that role

These come from one of four sources, resolved at config load. Unresolved references abort boot — the gateway never serves a request it can't authenticate to.

1. **Inline literal** in `config.yaml` (dev only — `gateway.env: production` rejects it at boot, naming the field, never the value; applies to service-account tokens too).
2. **Environment variable reference** — `${ENV:DB_PROD_RO_PASSWORD}` — resolved from the process env at startup.
3. **File reference** — `${FILE:/run/secrets/db-prod-ro-password}` — read from disk at startup. Pairs with k8s sealed-secrets / external-secrets-operator / Vault Agent sidecar (all of which materialise secrets as files). Re-read on pool open so file rotation works without a restart.
4. **Secret manager reference** — `vault:secret/prod/db/ro_password`, `aws-sm:arn:...`, `gcp-sm:projects/.../secrets/...`. Recognised today; backend integrations land later. Until then, the gateway refuses to start rather than failing on first DB connect.

## Per-database role design

Every database gets its **own** Postgres role. Not one role per server. Not one role for everything.

| Aspect | Choice |
|---|---|
| Privilege | `SELECT` on intended schemas; nothing else by default |
| `statement_timeout` | Set on the role (`ALTER ROLE … SET statement_timeout`) — defense in depth on top of the gateway's own timeout |
| `idle_in_transaction_session_timeout` | Short — read-only debugging doesn't need long transactions |
| Row cap | Enforced gateway-side by streaming the cursor, breaking at N, and cancelling the backend so it stops generating rows nobody asked for (see below) |
| Naming | `mcp_gateway_<env>_<db>_ro` — boring, traceable in DB-side logs |

The SQL for these roles is in [target roles](../deployment/target-roles.md); `db-mcp-gateway roles` prints it for your config ([CLI](../deployment/cli.md)).

### Row cap: cancel on truncate

`row_limit` must bound **server-side** work, not just the client-visible row count. sqlx always issues the extended-protocol portal `Execute` with `limit: 0` (no server-side row cap — deliberate, to avoid parallel-worker pessimization), so breaking the Rust-side read loop at N does NOT stop Postgres from generating and queueing the rest of the result. The pooled connection cannot accept the next command (`COMMIT` included) until that queued traffic is fully read — `wait_until_ready` drains it silently on the next `.await`. That defeats the row cap on exactly the queries where it matters.

Contract:

- Applies to **reads**. A truncated write is drained and committed instead — rolling it back would report rows as written that were not (see [03-mcp-tools](03-mcp-tools.md) §`run_query`). The byte cap (32 MiB of decoded values) truncates the same way as the row cap.
- A read that is all but done is let finish: past the cap the gateway reads on for at most 20 ms and 256 KiB, keeping nothing, and a statement that ends there is not cancelled. A `sample_table` cut at its row cap, which asks for one row past it, as a rule ends there.
- One still running is cancelled: the exec layer fires an identity-checked `pg_cancel_backend` through the dedicated **cancel pool** — same mechanism used for a client disconnect, invoked inline. The backend then aborts server-side rather than continuing to produce rows nobody asked for.
- **A cut read is rolled back, however it ended.** A read-only transaction can still queue a `NOTIFY`, which its commit would send; that must not hang on those 20 ms. After a cancel the exec layer first reads the cancelled statement to its end: the driver would otherwise answer the rollback with that statement's `57014` and not send it until the connection is released. The rollback is attempted, and its answer waited for, before the rows are returned; it is confirmed only when that cleanup succeeds (next bullet).
- **Cleanup failures do not fail the request.** The truncated rows already collected are the result. A cancel that finds no backend is a success and is not logged. Neither is the cancelled statement's own `57014`. Cancellation execution errors, any other error the statement ends with, and `rollback` errors are logged at `warn` level for observability, never surfaced to the client — a valid truncated read must not be turned into a failure by cleanup noise. Nor by its silence: the cleanup gets what is left of the call's time, then the rows are returned without it. A connection whose rollback was not confirmed is closed, not returned to the pool.
- The non-truncated path is unchanged: plain `tx.commit()`, errors propagated as typed `ExecError`s.
- **A write is only called not applied when that is known.** From the moment its `COMMIT` is sent until the server's own answer is read, the change may be in the target. When the call's time runs out in between, the connection is lost, a pooler answers in the server's place (whatever its code) or the server answers with an internal error (`XX`), the call is `unavailable` with `write: unknown`, never `timeout`. A cancel of the `COMMIT` is `cancelled`, also `unknown`, and the audit row of a call dropped by its client says the same. A dry run sends no `COMMIT`, so it is `not_applied` even when its `ROLLBACK` is not answered. Postgres does not run `statement_timeout` during a `COMMIT`: a slow deferred trigger or a synchronous standby is bounded by the gateway's limit alone, which then also cancels it.
- **A cancel only hits the query it was meant for.** A PID is reused across pooled callers, so a late cancel by PID could land on the next caller's statement. Each transaction sets `SET LOCAL application_name = 'dbmcp-<request id>-<nonce>'`, a tag no other transaction has, and the cancel is `SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE usename = session_user AND application_name = '<tag>'`: it finds a backend only while that transaction is still running, and the gateway never asks for the PID. Only the login's own backends count, because every login can see a tag and copy it. `cancel_query` matches the request's part of the tag and signals only a backend that is not idle: Postgres ignores a cancel between two statements of a transaction, so there it looks again. What has not ended after 3 s is answered `timeout`.

### No session state survives a pooled connection

Two separate mechanisms, with different reach:

- **Transaction-local pins** — what a call depends on. `BEGIN READ ONLY; SET LOCAL statement_timeout = …; SET LOCAL application_name = …; SET LOCAL standard_conforming_strings = on` opens each call's own transaction as one message (`READ WRITE` for a write), so the pins hold on whichever backend runs the statement, end with it, and leave no moment in which a statement could run without them. `standard_conforming_strings` is pinned because the SQL guard lexes string literals the way Postgres does only with it on.
- **Session cleanup** — what a caller could leave behind for the next. Every connection returned to the gateway's pool runs `RESET ALL; RESET SESSION AUTHORIZATION; RESET ROLE; DEALLOCATE ALL; DISCARD SEQUENCES; DISCARD TEMP; SET standard_conforming_strings = on; SELECT pg_advisory_unlock_all()` before the next caller gets it; a connection whose reset fails, or takes longer than 5 s, is closed, not reused. `RESET ALL` leaves `role` and `session_authorization` alone, so both are reset by name; `DEALLOCATE ALL` drops anything still prepared (the gateway's own statements are unnamed, see [03-mcp-tools](03-mcp-tools.md)), so one caller's SQL never shows up in the next caller's `pg_prepared_statements`; `DISCARD SEQUENCES` forgets `lastval()` / `currval()`, so a key one write-tier caller generated is not readable by the next; `DISCARD TEMP` drops temporary tables, rows included. `DISCARD ALL` is not used: it cannot run inside the multi-statement batch. `standard_conforming_strings` is also set at connect and at the end of this batch, as a second layer under the transaction-local pin.

**Session cleanup is a guarantee only when the gateway's connection is one backend for its whole life**: a direct connection, or a pooler in *session* mode. Behind a *transaction-mode* pooler the server connection goes back to the pooler's pool at `COMMIT` / `ROLLBACK`, so the cleanup batch — sent afterwards, outside a transaction — may run on a different backend from the one the caller used, and the backend the caller dirtied may next serve anyone, including a client that is not the gateway. There the gateway cannot provide session isolation; the pooler must: a server reset of `DISCARD ALL` applied after **every** transaction (PgBouncer: `server_reset_query = DISCARD ALL` with `server_reset_query_always = 1`). A transaction-mode pooler with no such reset policy is unsupported for isolation — the transaction-local pins still hold, the session cleanup does not. Operator-facing form: [pooler contract](../deployment/pooler-contract.md).

**Cost of `DISCARD SEQUENCES`.** It also drops the sequence values a backend preallocated: a sequence declared with `CACHE n` (n > 1) hands each session n values at a time, and the unused remainder is thrown away at every return to the pool instead of at disconnect. A write-tier call that draws from such a sequence therefore burns up to n − 1 values, and reaches the sequence itself (a WAL-logged update) on its next `nextval` instead of the session cache. Sequences with the default `CACHE 1`, and every call that draws no sequence value, are unaffected; gaps are already permitted by sequence semantics. Isolation wins: the cache lives in the same per-session state that holds `currval()` / `lastval()`, and Postgres offers no way to forget one without the other. On YugabyteDB, where a larger cache (`ysql_sequence_cache_minval`, default 100) saves a round trip to the master, prefer server-side caching (`ysql_sequence_cache_method=server`) for sequences a `write_role` draws from.

Cancellation safety (src/CLAUDE.md §Cancellation safety) still holds: if the request future is dropped mid-query (agent disconnect / outer `tokio::time::timeout`), the `CancelOnDrop` guard fires `pg_cancel_backend` from a detached task. Disarming happens only after the inline cleanup returns, so a hang during rollback still hands the cancel off to the guard on outer-timeout kick-in.

## IAM database authentication

Not supported: the gateway logs in with a password. AWS RDS and Cloud SQL can replace it with a short-lived IAM token; that would be one more credential *source*, and the per-database role would stay.

## Write access

Off by default. To enable:

1. The role granted to the gateway must have the write grants — gateway will not provision them for you.
2. The database must name that role as `write_role` + `write_password`, beside its read `role`.
3. A grant must carry the action `query_write` for that database ([06](06-permissions.md)); `require_reason: true` is recommended.
4. Audit log captures the full SQL of every write.

This is intentionally several steps so it can't be enabled by accident.

## Connection pool

Per `(server, database)`:

- Max connections in config (default 4, sized from the 2026-11-12 production baseline: per-database concurrency 0–1)
- Min connections 0 and idle timeout 5 min: the pool opens on first use and an idle gateway holds no target connection
- Acquire timeout 5 s — fail fast so the agent gets `unavailable`. It is spent before the statement timeout starts, never counted against it. Opening the call's transaction does count: the gateway stops a call 0.5 s past its statement timeout, measured from the start of the opening on the connection that carries it. An opening that takes all of that, or 5 s with all attempts together, is `unavailable`, not `timeout`: nothing of the caller's was sent. Idle connections are not pinged first: the opening message tests them, and nothing of the caller's has been sent when one proves dead. They get the first 2 s of the 5 between them, or the call's own limit when that is shorter, then the call goes to a new connection
- A separate cancel pool (`PG_CANCEL_POOL_SIZE` connections, default 2, lazy) carries `pg_cancel_backend`, so cancels never queue behind the queries they are cancelling. Its idle connections get 0.5 s to answer, all together, then the cancel goes over a new one
- Mongo: the same sizing, plus a 5 s server-selection and connect timeout. A pooled connection that was closed while it sat idle is replaced once and the command run again, inside the same budget: every command the gateway sends is a read
- Redis: `max_connections` and `idle_timeout_s` as above; `min_connections` is ignored (nothing is opened ahead of use). One connection per in-flight command (no shared multiplexed connection). A connection returns to the pool only after a complete reply or a server error reply; one hit by a timeout, a client disconnect or an I/O error is closed, never reused — its reply may still be in flight. One the server closed while it sat idle is replaced once and the command run again, as on Mongo
- YugabyteDB (as `kind: postgres`): the Postgres pool unchanged. On release a connection gets the same reset as Postgres; a server without advisory locks rejects the unlock as `feature_not_supported`, and the gateway then repeats the resets without the unlock and keeps the connection (since 2.0.1)
- TLS required by default; reject non-TLS unless explicitly opted out for local dev

## Rotation

A rotated password needs no restart. When the target rejects the credentials (SQLSTATE class `28` on Postgres and YugabyteDB, an authentication error on Mongo, `WRONGPASS` / `NOAUTH` at connect on Redis), the adapter for that `(server, database)` is marked stale and the registry replaces it on the next call, resolving the password reference again — so a rewritten `${FILE:…}` mount takes effect on its own. The call that hit the rejection fails `unavailable`; the next one uses the new password. On Postgres the two tiers of a database with a `write_role` go stale apart: the write tier resolves `write_password` when the first call needs it (a write, or a `db_activity` / `cancel_query` reaching another replica's writes) and is replaced on its own when the target refuses it, so a write credential that does not resolve or is rejected fails writes only — reads, and the read tier's pool, are untouched.

## Redis scan cursors and adapter errors

The gateway's Redis adapter uses opaque scan cursors for pagination, as documented in [03-mcp-tools](03-mcp-tools.md) §Opaque Redis scan cursors. The cursor format `<from>-<hash>-<next>` is implementation-specific and must be passed back exactly as received from the server. A cursor never points past a row the page left out, so following `next_cursor` through all pages and finally reaching `"0"` retrieves all keys that existed at the start of pagination.

Client-visible adapter error codes for Redis are also documented in [03-mcp-tools](03-mcp-tools.md) §Client-visible adapter error codes:

| Server reply type | Gateway error code | Meaning |
|---|---|---|
| `NOPERM` (ACL user lacks the command or key) | `permission_denied` | The ACL user does not have permission for this command or key pattern
| Any other error reply (`WRONGTYPE`, `ERR …`) | `syntax_error` | Server error carrying the server's code and message, with the ACL username replaced by `<role>`
| Connection or I/O failure | `unavailable` | The adapter is unreachable or the connection was lost
| Reply the gateway cannot parse | `internal` | A bug in the gateway; has a request ID that matches a server-side log line
| Server's state reply (`MOVED`, `ASK`, `TRYAGAIN`, `CLUSTERDOWN`, `MASTERDOWN`, `LOADING`, `BUSY`) | `unavailable` | The dataset is still loading or the server cannot serve; `MOVED`/`ASK` carry another node's address; retry later
| Connect-time rejection (`WRONGPASS`, `NOAUTH`) | `unavailable` | Marks the adapter stale; the next call reconnects with a freshly resolved password ([05-credentials](05-credentials.md)); connect-time server messages are never passed through

Timeouts are client-side only. Redis has no per-command server timeout, so `statement_timeout_ms` (clamped to the 30 s ceiling) is enforced by the gateway's Tokio deadline alone, at exactly the effective timeout. A connection goes back to the pool only after a complete reply or a server error reply; one whose command was cut off by the deadline or a client disconnect, or that hit an I/O error, is **closed**, never reused. The server finishes the command on its own — Redis cannot cancel one in flight — which the allowlist keeps short: no blocking commands, no scripts, no `KEYS`, clamped `SCAN` counts.

Credentials are re-read from their source on `SIGHUP` (config reload). Live connections aren't killed — new connections will use the new credential, old ones drain naturally. A reload that changes where or how a database is reached (host, port, TLS, `connect_name`, a role, a password reference, pool sizes) replaces its pools. For forced rotation, restart the gateway; with two replicas, this is zero-downtime.

## What this rules out

- No "share my session credential with my coworker" — there's nothing to share.
- No connection-string export tool. Ever.
- No "let me see what credential you're using" admin endpoint. Logs show role name (not password) and only to operators.
- No DSN in a boot failure. A driver connect error can quote the URL it was handed (and thus the password); the gateway logs the error *type* only and exits with a credential-free message. Same discipline as the admin handlers.
