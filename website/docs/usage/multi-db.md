# Multi-DB targets: Postgres, YugabyteDB, MongoDB, Redis

One gateway fronts Postgres, YugabyteDB, MongoDB and Redis-protocol databases; the `kind` of a server decides what a query looks like. YugabyteDB (YSQL) speaks the Postgres wire protocol and is declared `kind: postgres`; Dragonfly, Valkey and KeyDB speak RESP and are declared `kind: redis`. Tools, permissions and audit rows are the same for all; the agent only has to know which payload shape to send. A Kubernetes cluster is a `kind` too, but holds no database and has tools of its own ([spec 15](../initial-idea/15-clusters-and-minting.md)).

Pair with [`first-query.md`](first-query.md) for the Postgres-only walkthrough; this page is what *changes* when you add a second target kind.

## Status: what works today

| Target | `kind` | Status |
|---|---|---|
| PostgreSQL | `postgres` | works — reads, opt-in writes, every tool |
| YugabyteDB (YSQL) | `postgres` | works, CI-tested on 2.25.2.0-b359 (own `yugabyte` job, gates publishing; locally `bin/test-yugabyte`) and production-proven. No `NOTIFY`, no large objects; point `host` at one tserver. See [YugabyteDB](#yugabytedb) |
| MongoDB | `mongo` | works, read-only — `find` / `aggregate` / `count` / `distinct` / `listCollections` / `listIndexes`, `describe_schema`, `sample_table` |
| Redis | `redis` | works, read-only — `run_query` with a read-command allowlist. CI-tested |
| Dragonfly | `redis` | works, read-only, same as Redis. CI-tested |
| Valkey, KeyDB | `redis` | expected to work (same RESP protocol and commands); not CI-tested |
| MySQL, MSSQL | `mysql`, `mssql` | not implemented; **rejected at boot** — the gateway refuses to start rather than accepting a config every query would fail |

Tool coverage per target:

| Tool | Postgres / YugabyteDB | MongoDB | Redis |
|---|---|---|---|
| `run_query` | yes (writes with `query_write`) | yes, read-only | yes, read-only |
| `describe_schema` | yes (`names` / `columns` / `full`, `search`) | yes (collections + indexes; `full` adds sampled fields) | `unsupported_backend` |
| `sample_table` | yes | yes (limited `find`) | `unsupported_backend` |
| `explain` | yes | `unsupported_backend` | `unsupported_backend` |
| `table_stats`, `db_activity`, `cancel_query` | yes | `unsupported_backend` | `unsupported_backend` |
| `get_query_history` | yes | yes | yes |
| `list_servers`, `list_databases`, `whoami` | yes | yes | yes |

## What the LLM sees

The MCP `list_servers` tool surfaces every kind with its label:

```text
You:    What databases can I see?

Claude: [calls list_servers]

        You have access to:
        • prod        (postgres) — prod/billing (read-only, reason required)
        • prod-mongo  (mongo)    — prod-mongo/orders, prod-mongo/customers
        • prod-cache  (redis)    — prod-cache/0
```

`run_query` accepts every target. The agent picks the payload shape from the `kind` label:

| Backend | `sql` field carries |
|---|---|
| Postgres, YugabyteDB | a SQL statement, e.g. `SELECT count(*) FROM users` |
| MongoDB | a JSON-encoded command document, e.g. `{"find":"users","filter":{"active":true}}` |
| Redis, Dragonfly | a JSON array — the command and its arguments, e.g. `["HGETALL","user:1"]` |

Same tool, three payload shapes. The agent does not have to guess: the gateway's `initialize` instructions and the `run_query` `sql` argument description both spell out the shape per kind, and each tool's description says which kinds offer it.

## YugabyteDB

A YugabyteDB YSQL endpoint is a Postgres target — declare it `kind: postgres` (YSQL's default port is `5433`, so set `port:`). Everything on the Postgres path applies: the SQL guard, read-only transactions, the write tier, every tool.

```yaml
servers:
  - name: ledger
    kind: postgres
    host: yb-tserver-1.internal    # one tserver, not a load balancer (see Cancellation below)
    port: 5433
    tls: verify_full
    databases:
      - name: ledger
        role: mcp_gateway_ledger_ro  # not `yugabyte`, YSQL's superuser
        password: ${FILE:/run/secrets/ledger-ro-password}
```

Differences from stock Postgres:

- **Connection reset.** Before a pooled connection serves the next caller the gateway resets the session — settings, role, session authorization, prepared statements, sequences, temp tables and advisory locks (the exact batch is in [spec 05](../initial-idea/05-credentials.md)). A YugabyteDB cluster without advisory locks enabled rejects the unlock as `feature_not_supported` (SQLSTATE `0A000`); since 2.0.1 the gateway then repeats the reset without the unlock and keeps the connection (such a server can hold no advisory lock to leak).
- **Superuser.** The boot check rejects the role `postgres` by name; YSQL's own superuser is `yugabyte`, which the `postgres` kind does not know about. Provision a least-privilege role as on any target.
- **`NOTIFY` is ignored.** YugabyteDB accepts `NOTIFY` but does nothing ("NOTIFY not supported yet and will be ignored", [yugabyte-db#1872](https://github.com/yugabyte/yugabyte-db/issues/1872)). The SQL guard refuses `pg_notify` on every target anyway; only the two integration tests that prove a `pg_notify` side effect would otherwise escape are excluded on YugabyteDB, and the guard's denial stays unit-tested.
- **No large objects.** `lo_from_bytea` and the other `lo_*` functions don't work on YugabyteDB. The guard denies them on every target; one read-only test sub-case that needs them is skipped there.
- **Cancellation behind a load balancer.** The cancel pool connects to the same `host` as the query pool, and YugabyteDB backend pids and `pg_stat_activity` are local to each tserver. If `host` is a load balancer spreading connections across tservers, a cancel (from `cancel_query` or a client disconnect) can land on a different node: the lookup matches nothing, the statement keeps running until its `statement_timeout_ms`, and the audit row still records `cancelled`. **Point `host` at a single tserver for a YugabyteDB target**, and rely on the statement timeout as the hard bound.

**What CI proves.** The `yugabyte` CI job runs the Postgres query-path integration suite against YugabyteDB 2.25.2.0-b359 and gates image publishing. Only the `NOTIFY` pair above is excluded. Verified there: statement timeout → `timeout`; row cap, truncation and the byte budget; the read-only transaction rejecting writes (SQLSTATE `25006`); the write tier; `pg_cancel_backend` cancelling a running statement (outcome `cancelled`, the backend leaves `active`); and the connection reset keeping the connection through the advisory-lock fallback. Run it locally with `bin/test-yugabyte`; the default `bin/test` does not include YugabyteDB.

## Declaring a mongo target

A mongo server in YAML looks identical to a pg one, with `kind: mongo` and an optional `auth_database` field on the per-database row:

```yaml
servers:
  - name: prod-mongo
    kind: mongo
    host: mongo.prod.internal
    port: 27017
    tls: required
    databases:
      - name: orders
        role: ro_orders
        password: ${ENV:MONGO_RO_ORDERS_PASSWORD}
        # `auth_database` defaults to `name` — the per-db least-privilege
        # pattern. Set this only when the role lives elsewhere (e.g. `admin`
        # for container-bootstrapped users).
        auth_database: orders
```

Set `port:` explicitly — an omitted port defaults to `6379` for `redis`, `443` for `kubernetes` and `5432` for every other kind.

> **Least-privilege role.** The connection still uses a least-privilege mongo role (read-only on the target DB) — defense in depth, same posture as the pg `ro_*` roles. The rejector is the secondary guardrail, not the only one.

## Allowed mongo commands

Six top-level commands pass the rejector:

| Command | Use |
|---|---|
| `find` | Read documents matching a filter |
| `aggregate` | Run a read-only aggregation pipeline |
| `count` | Return a document count |
| `distinct` | Return unique values for a field |
| `listCollections` | List the database's collections |
| `listIndexes` | List one collection's indexes |

Each command also has its own allowlist of top-level fields (shape and read options only — no `$db`, no session or transaction fields, no `writeConcern`). Anything else — `insert`, `update`, `delete`, `findAndModify`, `bulkWrite`, `createIndex`, `drop`, `dropDatabase`, … — is rejected at the gateway with tool error code `forbidden_sql` (mirroring pg's `sql_guard` posture). The mongo wire layer never sees them. A `sql` that is not a JSON object naming a command is the caller's argument error, `invalid_arguments`, before any connection is opened.

## Blocked mongo operators

Even within an allowed command, these are rejected at any depth (pipeline stage, projection, filter, `$facet` branch, `$lookup` sub-pipeline):

| Operator | Why it's blocked |
|---|---|
| `$out` | Writes the pipeline output to a collection |
| `$merge` | Writes the pipeline output to a collection (mongo's `$out` successor) |
| `$function` | Server-side JS evaluation — arbitrary side effects |
| `$accumulator` | Server-side JS inside `$group` — same risk class as `$function` |
| `$where` | JS predicate evaluation — can have side effects; static analysis of arbitrary JS for purity is impossible, so the conservative choice is reject all |
| `$_…` | Operators the server keeps for itself |
| `$currentOp`, `$planCacheStats`, `$queryStats`, `$listSessions`, … | Answer with other sessions' operations, not documents; `$listCatalog` and its like, with other databases |
| `$changeStream` | Never ends, and the gateway has no equivalent. Where documents are only added and `_id` grows, `find` with a `sort` and a `filter` on `_id` reads what is new; updates and deletes do not show that way |

A blocked operator returns `forbidden_sql` with the operator name; the *values* in the command are not in the error message (so a `$where` clause that referenced PII doesn't leak it).

Also `forbidden_sql`: reading a `system.*` collection (`system.profile` holds other sessions' queries), whether the command names it or a `$lookup`, `$graphLookup` or `$unionWith` does, and a stage that names a collection in another database.

When a read finds nothing, the gateway looks its collection up by name, for at most a second. If the collection is not there the read is an error, not an empty result: `undefined_object`, with the closest names in `near_misses`. (Mongo itself answers "no documents", which reads like "no data".) If that lookup fails or takes too long, you get Mongo's empty result as it is. If only listing the other names does, the error comes without `near_misses`.

## Mongo result shape

Mongo documents are schemaless; the gateway flattens them into the `(columns, rows)` shape MCP tools share:

| Command | `columns` | `rows` (each row is `[Value]`) |
|---|---|---|
| `find` / `aggregate` | `["document"]` | One row per result document; the cell is the document as JSON |
| `count` | `["count"]` | One row, one cell: the integer count |
| `distinct` | `["value"]` | One row per unique value |
| `listCollections` / `listIndexes` | `["document"]` | One row per collection or index |

Types JSON lacks render as extended JSON:

| BSON | JSON |
|---|---|
| `ObjectId(…)` | `{"$oid":"507f…"}` |
| `Date(…)` | `{"$date":{"$numberLong":"1781784000000"}}`, milliseconds since 1970 as text. For a readable one, `$project` it through `{"$dateToString":{"date":"$at"}}` |
| `Decimal128(…)` | `{"$numberDecimal":"123.45"}` |
| `Double` NaN, ±Infinity | `{"$numberDouble":"NaN"}`, `{"$numberDouble":"Infinity"}`, `{"$numberDouble":"-Infinity"}` — JSON has no number for them; never `null` |
| `BinData(0, …)`, the generic kind | `[222,173]`, a plain array of its bytes. The one form a filter does not take: there an array is an array, so send `{"$binary":{"base64":"3q0=","subType":"00"}}` |
| `BinData` of any other kind | `{"$binary":{"base64":"…","subType":"04"}}`, with the value's own subtype; `04` is a UUID |

A filter takes the same forms but for that one, and for a date also ISO text. A plain string never matches a date or an id:

```json
{"find": "users", "filter": {"at": {"$gte": {"$date": "2026-01-01T00:00:00Z"}}, "owner": {"$oid": "507f1f77bcf86cd799439011"}}}
```

## Declaring a redis target

`kind: redis` covers Redis, Dragonfly, Valkey and KeyDB. Three things differ from a SQL target:

- **`databases[].name` is the logical DB index** as a plain decimal string — `"0"`, `"1"`, … (`"00"`, `"+1"`, `"-1"` fail boot). Grants address it as `prod-cache/0`. A non-zero index needs `+select` on the ACL user.
- **`role` is an ACL username.** The stock `default` user is refused at boot in any letter case, like `postgres` on Postgres. Create a dedicated read-only ACL user — recipe in [config-reference §Redis](../deployment/config-reference.md#redis).
- **`port` defaults to `6379`.** `auth_database` and `write_role` fail boot. `tls: required` and `verify_full` both verify the certificate.

```yaml
servers:
  - name: prod-cache
    kind: redis
    host: cache.prod.internal
    tls: verify_full
    databases:
      - name: "0"
        role: gateway_ro
        password: ${FILE:/run/secrets/prod-cache-ro-password}
```

The ACL user is also how you scope **keys**: there is no key filter on a grant. `ACL SETUSER gateway_ro … %R~app:* …` lets the gateway read values under `app:*` and nothing else, and Redis enforces it on every command that names a key. It does **not** hide key *names*: `SCAN` still lists every key in the database and `DBSIZE` counts them all. Add `-scan -dbsize` to the ACL user when names are sensitive.

## Allowed redis commands

Deny by default. The command name (the first array element, case-insensitive) must be one of:

| Type | Commands |
|---|---|
| Strings / keys | `GET` `MGET` `STRLEN` `GETRANGE` `SUBSTR` `GETBIT` `BITCOUNT` `BITPOS` `EXISTS` `TYPE` `TTL` `PTTL` `EXPIRETIME` `PEXPIRETIME` `DBSIZE` |
| Hashes | `HGET` `HMGET` `HGETALL` `HKEYS` `HVALS` `HLEN` `HEXISTS` `HSTRLEN` `HRANDFIELD` `HSCAN` |
| Lists | `LRANGE` `LLEN` `LINDEX` `LPOS` |
| Sets | `SMEMBERS` `SISMEMBER` `SMISMEMBER` `SCARD` `SRANDMEMBER` `SSCAN` `SINTER` `SUNION` `SDIFF` `SINTERCARD` |
| Sorted sets | `ZRANGE` `ZRANGEBYSCORE` `ZRANGEBYLEX` `ZREVRANGE` `ZREVRANGEBYSCORE` `ZREVRANGEBYLEX` `ZSCORE` `ZMSCORE` `ZCARD` `ZCOUNT` `ZLEXCOUNT` `ZRANK` `ZREVRANK` `ZRANDMEMBER` `ZSCAN` |
| Streams | `XRANGE` `XREVRANGE` `XLEN` |
| Keyspace | `SCAN` |

Everything else is rejected at the gateway with `forbidden_sql`, before any network call; the message names the command. Notable refusals:

| Refused | Why |
|---|---|
| every write (`SET`, `DEL`, `HSET`, `EXPIRE`, …) | Redis targets are read-only whatever the grant |
| `KEYS` | Walks the whole keyspace in one blocking call — use `SCAN` with `MATCH` |
| `SORT` | Can write (`STORE`) |
| `EVAL*`, `FCALL*`, `FUNCTION` | Scripts and functions can write and run unbounded |
| `MONITOR`, `SUBSCRIBE`, `PSUBSCRIBE` | Unbounded streams, not a query |
| `BLPOP`, `BRPOP`, `BLMOVE`, `BZPOPMIN`, …, `WAIT*` | Block a connection waiting for data |
| `SELECT`, `AUTH`, `HELLO`, `MULTI` / `EXEC` | Change connection state behind the pool's back |
| `CLIENT`, `CONFIG`, `DEBUG`, `INFO`, `OBJECT`, `MEMORY` | Server administration and introspection |
| module commands (`JSON.*`, `FT.*`, …) | Not reviewed; deny by default |

A `sql` that is not a non-empty JSON array of strings (numbers are accepted and sent as their decimal string), or a `SCAN`-family call missing its cursor or an option's value or with a bad `COUNT`, is `invalid_arguments` (``"`sql`: <reason>"``) — refused at the argument edge, before any network call; the audit row records `invalid_arguments`. Error messages name the command or option, never your argument values.

**`SCAN` is clamped.** `SCAN`, `HSCAN`, `SSCAN` and `ZSCAN` accept `MATCH` and `COUNT`; `TYPE` works on `SCAN` only; any other option (e.g. `HSCAN … NOVALUES`) is `forbidden_sql`. `COUNT 1000` is appended when absent, a larger `COUNT` is lowered to 1,000, and a page is fitted to your row limit:

```json
["SCAN", "0", "MATCH", "app:session:*", "TYPE", "hash", "COUNT", "500"]
```

Pass the returned `next_cursor` back as the cursor, exactly as it came: it is usually the server's number, and `<number>-<hash>-<number>` where one step of the scan held more rows than your limit. `"0"` means the scan is done. An empty page with another cursor means about a second of searching matched nothing: go on.

## Redis result shape

| Reply | `columns` | `rows` |
|---|---|---|
| Scalar (string, integer, nil) | `["value"]` | one row |
| Array (`MGET`, `LRANGE`, `SMEMBERS`, …) | `["value"]` | one row per element; nested arrays are one JSON value |
| `HGETALL`, `HRANDFIELD … WITHVALUES` | `["field","value"]` | one row per field |
| `ZRANGE*` / `ZRANDMEMBER … WITHSCORES` | `["member","score"]` | one row per member |
| `SCAN` | `["next_cursor","key"]` | one row per key |
| `SSCAN` | `["next_cursor","member"]` | one row per member |
| `HSCAN` | `["next_cursor","field","value"]` | one row per field |
| `ZSCAN` | `["next_cursor","member","score"]` | one row per member |
| `XRANGE` / `XREVRANGE` | `["id","fields"]` | one row per entry; `fields` is a JSON object |

A `score` is the server's decimal text — `"2.5"`, not `2.5` — so no precision is lost. An empty `SCAN`-family page is one row with `next_cursor` set and the item columns `null`, so the cursor is never lost. Following it to `"0"` finds everything that was there all along, whatever your limit; a row may come twice if the collection is resized meanwhile. Elsewhere `null` is Redis' nil reply (missing key or field). A value that is not valid UTF-8 comes back as `{"base64": "…"}`; a non-UTF-8 stream field name becomes the key `base64:<encoded>`.

**Big replies are bounded before they are sent.** The gateway never asks Redis for more than `row_limit + 1` items (the extra one detects truncation) or 32 MiB:

- `LRANGE`, `ZRANGE` (index, `BYSCORE`, `BYLEX`, `REV`), `ZREVRANGE*`, `ZRANGEBY*`, `XRANGE` / `XREVRANGE`, `LPOS`: the stop index, `LIMIT` or `COUNT` is clamped to the cap (or appended); past 100 elements, only as many as fit 32 MiB by the weight of the first 100. `LPOS` looks at 100,000 elements at most. When it finds fewer matches than you asked for and the list is longer, it is `forbidden_sql` and names the `LRANGE` that reads on; with a `MAXLEN` of your own (up to 100,000) you get what was found within it. Telling a longer list takes `LLEN`, so an ACL user with `+lpos` and not `+llen` gets that refusal whenever a match is missing: grant `+llen`, or set `MAXLEN`.
- `HRANDFIELD`, `SRANDMEMBER`, `ZRANDMEMBER`: the count is clamped to the cap, sign kept. An index, `LIMIT` or count that is not a plain integer is `invalid_arguments`.
- `HGETALL`, `HKEYS`, `HVALS`, `SMEMBERS`: run as an internal `HSCAN` / `SSCAN` loop that stops at the cap or 32 MiB. Same output shape; `HGETALL` order is scan order. Redis authorizes each of them as the `HSCAN` or `SSCAN` it becomes: a custom ACL must allow those (both are in `+@read`), and one that should keep a hash or set from being read whole must deny those, not `HGETALL`. Every other command is authorized under its own name, and some need the command that tells their size as well (next table).
- `SUNION`, `SINTER`, `SDIFF`: refused `forbidden_sql` when `SCARD` says the result could exceed `row_limit`, or `MEMORY USAGE` that the sets behind it (all, the smallest, the first) take more than 32 MiB — read the sets with `SSCAN`, or count with `SINTERCARD`.
- `GET`, `HGET`, `GETRANGE`, `SUBSTR`: a value over 32 MiB is never fetched. The call is `forbidden_sql` and tells the size; read a long string in parts with `GETRANGE`. `MGET`, `HMGET`: at most the cap's worth of keys, and only as many as fit 32 MiB; when the first value alone does not, the call is refused the same way.

These reads ask for a size first. `+@read` allows all of it; an ACL user whose commands are listed one by one needs the second column too, or the call is `permission_denied` and names a command you did not send:

| You send | Also needed |
|---|---|
| `GET`, `GETRANGE`, `SUBSTR`, `MGET` | `STRLEN` |
| `HGET`, `HMGET` | `HSTRLEN` |
| `LRANGE` with an index from the end, other than `0 -1` | `LLEN` |
| `ZRANGE`, `ZREVRANGE` by such an index | `ZCARD` |
| `SUNION`, `SINTER`, `SDIFF` | `SCARD` and `MEMORY USAGE`; without the latter the call is `forbidden_sql` |
| `LPOS` without a `MAXLEN` | `LLEN`, when it finds fewer matches than asked for |

A key that grows between the size check and the read is caught by the timeout. A saturated pool (no connection within 5 s) or a refused TLS handshake is `unavailable`.

Server errors map to the shared codes: `NOPERM` → `permission_denied`; `WRONGTYPE` and other `ERR …` replies → `syntax_error` (code and message, ACL username shown as `<role>`); connection trouble → `unavailable`.

## Timeout + row cap

Both ride on the grant's `constraints`, whatever the target:

```yaml
permissions:
  - group: analysts
    grants:
      - server: prod-mongo
        database: orders
        action: query_read
        constraints:
          row_limit: 1000
          statement_timeout_ms: 5000
```

| Constraint | Postgres / YugabyteDB | MongoDB | Redis |
|---|---|---|---|
| `statement_timeout_ms` (clamped to 30 s) | `SET LOCAL statement_timeout` + Tokio deadline | `maxTimeMS` on the command (code 50 `MaxTimeMSExpired` → `timeout`) + Tokio deadline | Tokio deadline only, at exactly the effective timeout — Redis has no per-command server timeout. The connection of a command cut off is closed, never reused |
| `row_limit` | Stop collecting at the limit, `truncated: true` | Server-side limit of `row_limit + 1` on `find` / `aggregate`, then stop collecting; `truncated: true` | Each command is bounded before it is sent ([above](#redis-result-shape)); `truncated: true` when the cap cut anything; `SCAN` `COUNT` ≤ 1,000 |
| 32 MiB result budget | yes | yes | yes |

The Tokio deadline is belt-and-suspenders on Postgres and Mongo — if the server ignores its own cap, the future still completes. On Redis it is the only bound, which is why the allowlist excludes everything that blocks or runs unbounded.

## Cancellation

Agent disconnect → axum drops the dispatch future. What happens to the running operation depends on the target:

| Target | On disconnect |
|---|---|
| Postgres / YugabyteDB | `pg_cancel_backend` on the backend running the statement. YugabyteDB: only reliable when `host` is a single tserver — see [YugabyteDB](#yugabytedb) |
| MongoDB | The connection is closed, and `currentOp` + `killOp` stop the operation. The read-only role is enough on a standalone or replica set; through a `mongos` it needs `inprog` + `killop` ([config-reference §Mongo](../deployment/config-reference.md#mongo)). `maxTimeMS` ends it in any case |
| Redis | No cancel exists in the protocol. The connection is closed; the server finishes the command, which the allowlist keeps short |

On every target the audit row still lands: the drop-guard in `audit_dispatch` spawns a detached task that writes `outcome = "cancelled"` with `error_message = "client disconnected before completion"` even though the parent future died. Pinned by `tests/it_db/audit_dispatch_cancellation_real_db.rs` (and `mongo_cancel_killop_real_db.rs` for Mongo).

## Audit row shape

Same envelope on every target. Per-target fields:

| Target | `db_type` | `sql` for `run_query` |
|---|---|---|
| Postgres | `postgres` | the SQL statement |
| YugabyteDB | `postgres` (it is a `kind: postgres` server) | the SQL statement |
| MongoDB | `mongo` | the command document as JSON text |
| Redis, Dragonfly | `redis` | the argv as a JSON array, e.g. `["HGETALL","user:1"]` |

`sql` is the string the agent sent, stored verbatim (up to the 64 KiB cap). There is no redaction policy on any target ([spec 07](../initial-idea/07-logging-retention.md)).

```sql
-- "Show me all redis activity in the last hour"
SELECT occurred_at, user_email, tool, server_name, database_name, sql, outcome
  FROM audit_calls
 WHERE db_type = 'redis'
   AND occurred_at > now() - interval '1 hour'
 ORDER BY occurred_at DESC;
```

To tell a YugabyteDB server from a Postgres one in the audit log, filter on `server_name`.

## Gotchas

### `kind: mongo` but my role lives in `admin`

Container-bootstrapped mongo deployments (the `MONGO_INITDB_ROOT_*` env pattern) create the root user inside the `admin` database. The gateway's default `auth_database` (= the target DB name) won't authenticate. Set:

```yaml
auth_database: admin
```

on the affected database. Boot rejects `auth_database: ""` or whitespace — set to a real value or omit the field.

### My write command is rejected even though my role can write

The Mongo and Redis rejectors run **before** any wire call, so a role or ACL user with write privileges still can't issue `insert` / `update` / `SET` / `DEL` through the gateway, and a `query_write` grant does not change that. This is intentional: the gateway enforces read-only on top of the least-privilege role, not instead of it. Writes on these targets are out of scope ([spec 10](../initial-idea/10-non-goals.md)).

### `$where` with no side effects is still blocked

Yes — we reject all `$where`. Static analysis of arbitrary JS for purity is impossible, so the conservative choice is "all of it." Use `$expr` with read-only operators (`$gt`, `$eq`, etc.) instead — those compile to safe BSON and aren't on the deny list.

### `KEYS app:*` is rejected

Use `["SCAN","0","MATCH","app:*"]` and follow `next_cursor`. `KEYS` blocks the server for the whole keyspace walk; `SCAN` does it in bounded steps.

### Redis says `NOPERM`

The call answers `permission_denied`: the ACL user lacks that command or key pattern. That is the ACL doing its job — the gateway forwarded an allowed command and Redis refused it for this user. Widen the ACL (`%R~pattern`) if the agent should see those keys.
