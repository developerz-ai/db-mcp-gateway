# Config reference

Single-page reference for the gateway's YAML config — every key the parser
accepts today, with type, requirement, and a short description. The spec at
[`../initial-idea/08-config.md`](../initial-idea/08-config.md) covers
*intended* shape (including an `auth:` section that is still env-driven);
this page is what the binary actually checks at boot.

Boot-time validation (issue #16):

- Unknown keys anywhere — the top level and every section below — are
  **errors** with a line:column pointer and the list of expected fields. A
  typo like `statemnt_timeout_ms` aborts startup rather than silently
  dropping the constraint, and `auth:` or a misspelled section name aborts
  it too. The one exception, until 3.0: another key on a `kind: stdout` sink
  is a `WARN`, and an error in `--check`.
- Every `${ENV:…}` / `${FILE:…}` ref must resolve cleanly; an unset or empty
  env var, or a missing or empty file, aborts startup (issue #15).
- Server and database names may not be `*` (reserved for the grant wildcard).
- Errors are reported together, each with the `file:line:column` of the server,
  database, grant, account or sink it is about: first every entry that cannot be
  read by itself (a missing `ca_file`, an unknown profile, an account without a
  token), then, once those are fixed, everything else in the file. Every unresolved
  secret ref is named by its site
  (`servers[prod].databases[app].write_password (write tier)`), its path or
  variable and the cause, never its value; after those come a service token of the
  wrong shape or used twice, and a syslog sink's `ca_file` that holds no CA.
- A mistake that a released 2.x boots with is a `WARN` at boot and at each
  reload, and an error only in `--check`, until 3.0 refuses it: other keys on a
  `kind: stdout` sink, `session_max_age_secs: 0`, white space around
  `admin.group`, a `tls_ca_file` that cannot be read as a file, holds no
  usable certificate or is larger than 1 MiB, and a `password` that is almost a secret reference.
  What each does until then: [spec 08](../initial-idea/08-config.md#refused-from-30).
- An unknown key or value names the gateway's version. If the config is for a
  newer gateway, roll out that image first, then the config.

Check a config without booting — every error, warnings (unverified TLS,
inert constraints, expired grants, mistyped env vars) and the connection budget — with
`db-mcp-gateway --config config.yml --check [--no-secrets] [--json]`; see the
[operator CLI](cli.md#--check--validate-a-config-without-booting). The
shape of this page is also published as a JSON Schema,
[`config.schema.json`](pathname:///config.schema.json), for editor
completion (`# yaml-language-server: $schema=https://developerz-ai.github.io/db-mcp-gateway/config.schema.json`);
a test pins its keys to the parser's.

## Top level

| Key | Type | Required | Notes |
|---|---|---|---|
| `gateway` | `{ env: production \| development }` | no (defaults `development`) | `production` rejects inline literal secrets (DB passwords, service tokens) at boot. |
| `servers` | list of [Server](#server) | no (defaults `[]`) | Target DBs the gateway can dispatch to. |
| `permissions` | list of [Permission](#permission) | no (defaults `[]`) | Group (or single-user) → grant mapping. An empty list removes only the YAML grants: with a permissions store (`pg`, the default, or `mysql`) its grants still apply, so an empty list denies every caller only with `permissions_store.driver: none`. |
| `constraint_profiles` | map of name → [Constraints](#constraints) | no (defaults `{}`) | Named constraint sets a [Grant](#grant) references with `profile:`. See [Constraint profiles](#constraint-profiles). |
| `admin` | [Admin](#admin) | no | `/admin/v1/*` surface gating — see [admin-api.md](admin-api.md). |
| `permissions_store` | [PermissionsStore](#permissionsstore) | no | Storage backend for users/databases/grants. Absent → state DB (pg). |
| `service_accounts` | list of [ServiceAccount](#serviceaccount) | no (defaults `[]`) | Static bearer tokens for headless clients — see [spec 14](../initial-idea/14-service-tokens.md). |
| `logging` | [Logging](#logging) | no | Audit stream sinks. Absent → none. |

> The top level denies unknown keys: `auth:`, `gateway.bind` or a misspelled
> section name abort boot. Listener, state DB, TLS and OIDC settings come from
> environment variables — see [`.env.example`](https://github.com/developerz-ai/db-mcp-gateway/blob/main/.env.example)
> and the [quickstart env table](quickstart.md#the-environment-variables-the-gateway-reads).

## Server

`#[serde(deny_unknown_fields)]` — unknown keys here are boot errors.

| Key | Type | Required | Default | Notes |
|---|---|---|---|---|
| `name` | string | **yes** | — | Stable identifier used in grants, audit, and `list_servers`. |
| `kind` | `postgres` \| `mongo` \| `redis` \| `kubernetes` \| `mysql` \| `mssql` | **yes** | — | `postgres`, `mongo` and `redis` work today; `kubernetes` is a cluster, see [Kubernetes](#kubernetes); `mysql` / `mssql` parse but are **rejected by boot validation** — the process refuses to start (`ServerKind::has_adapter`). YugabyteDB (YSQL) is `postgres`; Dragonfly, Valkey and KeyDB are `redis` — see [multi-db.md](../usage/multi-db.md). Unrelated to `permissions_store.driver: mysql`, which is supported. |
| `host` | string | **yes** | — | DNS or IP of the target DB. |
| `port` | u16 | no | `6379` for `redis`, `443` for `kubernetes`, else `5432` | Set it for Mongo (`27017`) and YugabyteDB YSQL (`5433`) — the default is the Postgres port. |
| `tls` | `required` \| `verify_full` \| `insecure` | no | `required` | `required` encrypts; on Postgres it does **not** verify the certificate (boot warns), on Mongo and Redis it verifies chain + hostname. `verify_full` verifies chain + hostname. `insecure` is plaintext (boot warns). No client certificates (mTLS) on any target. |
| `tls_ca_file` | path | no | system roots | CA bundle (PEM) for `verify_full`. Boot error when set without `verify_full` or when the file is missing; one that cannot be read or holds no usable certificate is a boot error from 3.0 and fails `--check` today ([list](../initial-idea/08-config.md#refused-from-30)). Rotated in place, a Redis target picks it up by itself: the call that meets a certificate the old file does not verify fails `unavailable`, the next one reads the file again. A MongoDB target reads it once, when its pool opens: after rotating it, restart the gateway. |
| `pool` | [Pool](#pool) | no | built-in defaults | Applies to every database on the server; a database's own `pool` wins per field. |
| `role` | string | no | none | Default read `role` for every database entry that names none. Same checks as a database's `role`, applied to each database it reaches. |
| `password` | [secret ref](#secret-references) | no | none | Default `password` for those entries. Same forms and production-literal rule. A database that ends up with no `role` or no `password` (neither its own nor the server's) aborts boot, naming the database. |
| `description` | string | no | `""` | Human-readable purpose; surfaced by `list_servers`. |
| `databases` | list of [Database](#database) | no | `[]` | Per-DB definitions. An entry may be a bare name — `databases: [app, billing]` (Redis: `[0, 1]`) — which takes `role` / `password` from the server; mappings and names mix freely. |

### Kubernetes

A `kind: kubernetes` server ([spec 15](../initial-idea/15-clusters-and-minting.md)) sets `name`, `host`, `port` and the block below. It takes no `databases`, `role`, `password`, `pool` or `tls_ca_file`; the connection is always verified TLS. RBAC for the token: [Kubernetes §Cluster access](kubernetes.md#cluster-access).

```yaml
servers:
  - name: prod-cluster
    kind: kubernetes
    host: k8s.example.internal        # port: 443 by default
    kubernetes:
      ca_file: /run/secrets/cluster/ca.crt
      token_file: /run/secrets/cluster/token
      loki_url: http://loki.example.internal:3100
      loki_tenant: prod                                # Loki with auth_enabled: true
      loki_selector: { label: cluster, value: prod }   # Loki shared with other clusters
      prometheus_url: http://prometheus.example.internal:9090
      prometheus_tenant: prod                          # Mimir or Cortex
      prometheus_selector: { label: cluster, value: prod }   # Prometheus shared with other clusters
      job_run:
        - { namespace: web, cronjob: nightly-report }
      mint_service_accounts:
        - { namespace: web, name: deployer }
```

| Key | Type | Required | Default | Notes |
|---|---|---|---|---|
| `ca_file` | path | **yes** | | PEM bundle the API server's certificate must chain to; system roots are not used. Read once, when the config is loaded, and not again: a missing file, one that is not a regular file, one over 1 MiB, or one without a usable certificate is a boot error. A new CA takes a reload. |
| `token_file` | path | **yes** | | The gateway's service-account token. Read again for every call, so a rotated token needs no reload. Missing or empty is a boot error. |
| `loki_url` | URL | no | none | Behind `logs_query`; without it the tool answers `unsupported_backend`. http(s), no credentials, query or fragment. Never receives the cluster token. |
| `loki_tenant` | string | when Loki runs with `auth_enabled: true` | none | The one tenant whose logs are this cluster's. Sent as `X-Scope-OrgID` with every request to `loki_url`; no argument of a call reaches it. 1 to 150 letters, digits and `!-_.*'()`, not `.` or `..`; needs `loki_url`. `\|`, which reads several tenants at once, fails boot: one server is one cluster. It does not replace `loki_selector` where servers share a URL: a Loki with `auth_enabled: false` ignores the header, and the gateway cannot tell. |
| `loki_selector` | `{ label, value }` | when another server has the same `loki_url` | none | The stream label that is this cluster's in a shared Loki. Every `logs_query` of the server carries it, a caller's matcher on it may only repeat it, and free LogQL is refused. `label` is a label name other than `namespace`; `value` is not empty; needs `loki_url`. All servers with the same `loki_url` are checked as one group: each needs one, all on the same `label`, each with a `value` no other has, or boot fails. |
| `prometheus_url` | URL | no | none | Behind `metrics_query`, same rules. |
| `prometheus_tenant` | string | when it is a Mimir or Cortex with tenants | none | As `loki_tenant`. A plain Prometheus has no tenants and ignores the header. |
| `prometheus_selector` | `{ label, value }` | when another server has the same `prometheus_url` | none | As `loki_selector`, for `metrics_query` and free PromQL. `label` may not be `namespace` or `exported_namespace`. |
| `job_run` | list of `{ namespace, cronjob }` | no | `[]` | The CronJobs `job_run` may start. |
| `mint_service_accounts` | list of `{ namespace, name }` | no | `[]` | The service accounts `mint_kube_token` may issue a token for. |

## Database

`#[serde(deny_unknown_fields)]` — unknown keys here are boot errors.

| Key | Type | Required | Default | Notes |
|---|---|---|---|---|
| `name` | string | **yes** | — | DB name on the target server. On `redis`, the logical DB index in plain decimal (`"0"`, `"1"`; not `"00"`) — anything else fails boot. |
| `role` | string | **yes**, unless the server sets `role` | server's `role` | Postgres role / mongo username / Redis ACL username (`^[A-Za-z_][A-Za-z0-9_]*$`). Typo here is caught at boot. The backend's stock superuser is refused: `postgres`, `root` / `admin` (Mongo), `default` (Redis). |
| `password` | [secret ref](#secret-references) | **yes**, unless the server sets `password` | server's `password` | `${ENV:…}` / `${FILE:…}` / `vault:…` / `aws-sm:…` / `gcp-sm:…` / inline literal. |
| `connect_name` | string | no | `name` | The database's real name on the server when the logical `name` (what grants, tools and the audit log use) differs — e.g. `name: app`, `connect_name: app_prod_v2`. Postgres connects to it; Mongo uses it as the default database and the `authSource` fallback. Blank is a boot error; a boot error on `redis` (address a Redis DB by its index `name`). |
| `description` | string | no | `""` | |
| `pool` | [Pool](#pool) | no | server's `pool`, then built-in defaults | Per-field override of the server's `pool`. |
| `auth_database` | string | no | `None` (falls back to `name`) | Mongo `authSource`. Set to `"admin"` when the role lives outside the target DB (container-bootstrapped users). Empty/whitespace is a boot error — omit to fall back. Ignored by pg; a boot error on `redis` (ACL users are server-wide). See [multi-db.md](../usage/multi-db.md). |
| `write_role` | string | no | none | Postgres only. The role a `query_write` grant runs as; every read — under any grant — still connects as `role` in a read-only transaction. Same shape and stock-superuser checks as `role`, and must differ from it. Set together with `write_password` (one without the other aborts boot). Absent → the database is read-only through the gateway. See [Write tier](#write-tier). |
| `write_password` | [secret ref](#secret-references) | with `write_role` | none | Password of `write_role`. Same forms and production-literal rule as `password`. |

### Write tier

A database with `write_role` gets a second pool, keyed by the same
`(server, database)` and sized by the same `pool` settings, that connects as
`write_role`. Only `run_query` under a `query_write` grant (including
`dry_run`) and `explain` of an `INSERT`/`UPDATE`/`DELETE` use it; `explain`
there runs in a read-only transaction, so the statement is planned, never
executed. Everything else — reads, `describe_schema`, `sample_table`,
`table_stats`, `explain` of a `SELECT` — runs as `role`. So a read-tier token
cannot reach a write-capable role at all: the guarantee rests on the
database's privileges, not on the SQL guard.

Boot rules:

- A `query_write` grant on a database without `write_role` aborts boot.
  Wildcards expand against the configured databases, so
  `{ server: "*", database: "*", action: query_write }` needs a `write_role`
  on every database. A `query_write` grant added later through the admin API
  on such a database fails each write with `forbidden`.
- `write_role` on a non-postgres server aborts boot (Mongo and Redis stay read-only).
- `write_role` equal to `role` aborts boot.

Upgrading: a deployment that wired a write-capable role as `role` for a
`query_write` grant now fails boot. Move that role to `write_role` +
`write_password` and provision a read-only `role` (no compatibility shim).

The gateway never creates or grants either role — see
[quickstart §1](quickstart.md#1-provision-read-only-roles-on-each-target-db).

> Spec also defines `sql_capture` on Database. It isn't enforced yet — it's
> commented out in `config/example.yaml` because the parser rejects it.

## Pool

`#[serde(deny_unknown_fields)]`, on [Server](#server) and [Database](#database). Each field resolves database → server → built-in default independently.

| Key | Type | Required | Notes |
|---|---|---|---|
| `max_connections` | u32 > 0 | no | `0` is a boot error. |
| `min_connections` | u32 | no | Connections kept while idle; `0` = fully lazy. Above `max_connections` at the same level is a boot error. |
| `idle_timeout_s` | u64 > 0 | no | Seconds an idle connection above the minimum lives. |

### Mongo

- **Minimum server version: 4.4.** The gateway stamps a `comment` field on
  every command so a disconnected agent's operation can be found in
  `currentOp` and cancelled — `comment` on an arbitrary command requires
  MongoDB 4.4+. Older servers are unsupported; there is no compatibility
  fallback.
- **Cancellation needs no extra privilege** on a standalone or replica set:
  there a user may see and kill its own operations, and the gateway only ever
  looks for its own. Through a `mongos` the role also needs `inprog` +
  `killop` on the `cluster` resource, best in a custom role: of the built-in
  roles `clusterMonitor` holds only the first and `hostManager` only the
  second, each beside much more. Either way it is a lookup and then a kill,
  so `statement_timeout_ms` remains the guaranteed bound.

### Redis

`kind: redis` — Redis, Dragonfly, Valkey, KeyDB (any RESP server). Read-only
whatever the grant; the command allowlist and result shapes are in
[multi-db.md](../usage/multi-db.md#allowed-redis-commands).

```yaml
servers:
  - name: prod-cache
    kind: redis
    host: cache.prod.internal
    # port defaults to 6379
    tls: verify_full
    databases:
      - name: "0"              # logical DB index
        role: gateway_ro       # ACL user
        password: ${FILE:/run/secrets/prod-cache-ro-password}
```

- **`databases[].name` is the logical DB index**, canonical decimal (`"0"`,
  `"1"`, …; `"00"`, `"+1"`, `"-1"` fail boot). Grants and audit rows address
  it as `prod-cache/0`. A non-zero index needs `+select` on the ACL user. A
  Redis Cluster serves only DB `0`.
- **`role` is an ACL username, never `default`.** `default` is the user
  every Redis-protocol server starts with (`+@all ~* &*` unless restricted);
  boot refuses it in any letter case. `password` is required, same secret-ref forms as any
  target.
- **TLS** is `rediss://`-equivalent over rustls. `required` and
  `verify_full` both verify chain and hostname, like Mongo; `tls_ca_file`
  (with `verify_full` only) replaces the system roots. `insecure` is plain
  TCP, with the usual boot warning. A wrong CA, a hostname mismatch or a CA
  outside the trusted roots is refused before `AUTH` is sent (`unavailable`;
  covered by tests). No client certificates (mTLS). The
  client is built from `host` / `port` / `tls` / `role` / `password` — the
  gateway never assembles a `redis://` URL, so no connection string exists
  to leak into a log or error.
- **No `auth_database`, no `write_role`** — both fail boot.
- **Timeouts are client-side only.** Redis has no per-command server
  timeout; `statement_timeout_ms` is a gateway deadline at exactly the
  effective timeout. The server still finishes a command the deadline cut
  off.
- **Pool** — per `(server, database)`. `max_connections` and
  `idle_timeout_s` apply; `min_connections` is ignored (nothing is opened
  ahead of use). One connection per in-flight command, so a slow command
  never queues another caller behind it. A connection is reused only after
  a complete reply or a server error reply; a timeout, client disconnect or
  I/O error closes it. A connection the server closed while idle is
  replaced once and the command, always a read, run again.
- **Errors.** `WRONGPASS` / `NOAUTH` at connect → `unavailable`, and the
  adapter reconnects with a freshly resolved password on the next call
  (rotation without restart); a certificate that does not verify →
  `unavailable`, and the next call reads `tls_ca_file` again; other connect
  failures → `unavailable`. The
  server's connect-time message is never passed through. `NOPERM` on a
  command → `permission_denied`.

**Provision a read-only ACL user.** The gateway does not create it. Key
scoping is the ACL's job — there is no key filter on a grant
([spec 06](../initial-idea/06-permissions.md)):

```text
ACL SETUSER gateway_ro on >*** resetkeys %R~app:* resetchannels -@all +@read -keys
```

Add `-scan -dbsize` when key names are sensitive, and `+select` when the
database index is not `0` (see the security note below the table).

| Part | Effect |
|---|---|
| `gateway_ro` | The username; put it in `role`. |
| `on` | Enables the user (a new user is `off` and cannot log in). |
| `>***` | Adds a password — replace `***` with the secret the gateway's `password` ref resolves to. Prefer `#<sha256-hex>` to keep the plaintext out of `ACL LIST` and shell history. |
| `resetkeys` | Drops any key patterns the user already had, so the next pattern is the only one. |
| `%R~app:*` | **Read-only** access to keys matching `app:*`. `%R~` (Redis 7+) grants read permission only, so even a command that slipped past the gateway's allowlist could not write those keys. Repeat for more patterns; use `%R~*` for the whole keyspace. |
| `resetchannels` | No Pub/Sub channels — the gateway never subscribes. |
| `-@all` | Starts from no commands at all. |
| `+@read` | Adds the read-only command category. It includes `HSCAN` / `SSCAN`, which the gateway uses internally to serve `HGETALL`, `HKEYS`, `HVALS` and `SMEMBERS` in bounded steps — a hand-written ACL that lists commands one by one must allow them too, and beside each read the command that tells its size: `STRLEN` for `GET`, `MGET`, `GETRANGE` and `SUBSTR`; `HSTRLEN` for `HGET` and `HMGET`; `LLEN` for `LRANGE` and `LPOS`; `ZCARD` for `ZRANGE` and `ZREVRANGE`; `SCARD` and `MEMORY USAGE` for `SUNION`, `SINTER` and `SDIFF` ([when each is asked](../usage/multi-db.md#redis-result-shape)). |
| `-keys` | Removes `KEYS` again (it is in `@read`); it blocks the server for the whole keyspace walk. The gateway refuses it too — this makes the ACL agree. |
| `-scan -dbsize` (optional) | Removes `SCAN` and `DBSIZE`. Add them when key *names* are sensitive — see below. Leave `HSCAN` / `SSCAN` in place. Agents then cannot list keys and must know them. |
| `+select` (non-zero DB only) | The gateway selects the configured index on connect; without it a DB other than `0` fails to connect. |

> **ACL key patterns do not filter `SCAN` or `DBSIZE`.** A user limited to
> `~app:*` (or `%R~app:*`) still sees every key *name* in the database
> through `SCAN`, and `DBSIZE` counts all of them — verified on Redis and
> Dragonfly. Values outside the pattern stay unreadable (`NOPERM`). If the
> names themselves are sensitive, add `-scan -dbsize`, or keep sensitive
> keys in a logical DB the gateway is not configured for.

Check it with `ACL GETUSER gateway_ro` and, logged in as that user,
`SET app:x 1` (expect `NOPERM`). Dragonfly honours the same syntax,
`%R~` included (verified); Valkey accepts it too.

## Permission

`#[serde(deny_unknown_fields)]`.

| Key | Type | Required | Default | Notes |
|---|---|---|---|---|
| `group` | string | exactly one of `group` / `user` | — | Group claim from the IdP token (e.g. `engineers`, `oncall`). Unique across blocks; non-blank. |
| `user` | string | exactly one of `group` / `user` | — | One SSO subject (`sub` claim). The block applies to an SSO session with exactly that `sub` — never to a service token. Unique across `user:` blocks; non-blank. Its grants merge with the user's group grants most-restrictively per action (spec 06). A service account's `group` must name a `group:` block, not a `user:` one. |
| `grants` | list of [Grant](#grant) | no | `[]` | Empty means the subject is recognized but granted nothing. |

## Admin

`#[serde(deny_unknown_fields)]`. Gates the `/admin/v1/*` surface — full reference at [admin-api.md](admin-api.md).

| Key | Type | Required | Default | Notes |
|---|---|---|---|---|
| `enabled` | bool | no | `false` | When `false` (or `admin:` absent), `/admin/*` returns 404 — the route never mounts. |
| `group` | string | **yes when `enabled: true`** | — | SSO group claim that authorizes admin calls. Required and non-blank when `enabled: true` — empty/whitespace aborts boot (every authenticated user would otherwise be an admin). Optional and ignored when disabled. |
| `session_max_age_secs` | u64 | no | no cap | Reject admin requests from sessions older than this many seconds, forcing a re-login. `0` refuses every admin session: a `WARN` at boot, refused from 3.0 on. Group membership is frozen at login, so this caps how long someone removed from the admin group in the IdP keeps admin access (otherwise up to `SESSION_TTL_HOURS`). See [spec 04](../initial-idea/04-auth-sso.md). |

## PermissionsStore

`#[serde(deny_unknown_fields)]`. Selects the backend for users / databases / grants — see [admin-api.md §Storage backend](admin-api.md#storage-backend).

| Key | Type | Required | Default | Notes |
|---|---|---|---|---|
| `driver` | `pg` \| `mysql` \| `none` | **yes** | — | `pg` (default if the block is absent) shares the state DB. `mysql` opens a separate pool via `PERMISSIONS_DB_DSN` env at boot. `none` is YAML-only: grants come from `permissions:` alone and no store is ever read — no grant query, no `LISTEN` connection. |

> **Boot-gate**: `admin.enabled: true` needs `driver: pg` (or no block). With `driver: mysql` it is rejected — admin handlers haven't been ported to mysql — and with `driver: none` too, since the admin API edits a store a YAML-only install does not have. The driver is boot-fixed: a reload that changes it (absent → `pg` included) is refused.

## ServiceAccount

`#[serde(deny_unknown_fields)]`. A static bearer credential for a headless client (CI job, agent runner). Full design + mint/rotate/revoke runbook: [spec 14](../initial-idea/14-service-tokens.md).

| Key | Type | Required | Default | Notes |
|---|---|---|---|---|
| `name` | string | **yes** | — | Stable service identity; becomes the audit identity `service:<name>`. Must match `^[a-z0-9][a-z0-9-]{0,62}$`, unique across the list. |
| `group` | string | **yes** | — | The single permissions group the token acts as. Must be declared in `permissions:` (an empty `grants:` list recognizes a group that grants nothing) and must not equal `admin.group` when the admin surface is enabled — both abort boot. |
| `token` | [secret ref](#secret-references) | one of `token` / `tokens` | — | `${ENV:…}` or `${FILE:…}` (spec 14 — YAML carries the secret reference, never the bearer value). An inline literal token is accepted under the default `gateway.env: development` (dev/test parity with `password:`) and **rejected at boot under `gateway.env: production`**. Committed config is also checked in CI by the `secret-scan` job, which blocks the merge on any literal `dbmcp_svc_<64hex>` in a tracked file. Resolved value must match `dbmcp_svc_` followed by exactly 64 lowercase hexadecimal characters (`0-9a-f`) — mint with `db-mcp-gateway mint-service-token <name>` (or the `bin/mint-service-token` wrapper). Short, overlong, non-hex, or mixed-case bodies abort boot with `ServiceTokenError::WeakToken`. Two accounts resolving to the same value abort boot (audit attribution would be ambiguous). |
| `tokens` | list of [secret ref](#secret-references) | one of `token` / `tokens` | — | Several tokens for one account — the same-name rotation window ([spec 14 §Rotate](../initial-idea/14-service-tokens.md#mint--rotate--revoke)). Every entry obeys the `token` rules and authenticates as the same `service:<name>`, group and limits. Setting both `token` and `tokens`, neither, or an empty list aborts boot; a value repeated within the list or shared with another account aborts boot too. |
| `max_concurrent_requests` | u32 > 0 | no | `MAX_CONCURRENT_PER_IDENTITY` (16) | In-flight request cap for this token, replacing the per-identity cap so a fleet of agents behind one token is not throttled as one user. It raises the number of requests only: for the memory of their answers the whole fleet is one caller, with half of `ANSWER_MEMORY_MIB`, so raise that too where agents read large results side by side. The global `MAX_CONCURRENT_REQUESTS` cap still applies. `0` aborts boot. |
| `require_upstream` | bool | no | `false` | Reject calls that lack the `x-dbmcp-run-id` and `x-dbmcp-on-behalf-of` headers (`invalid_arguments`). The headers are **claimed** by the caller: stored on the audit row, never verified, never used for authorization. The audit identity stays `service:<name>`. |

Minting the first production token is an operator action, not a deploy side effect: run `bin/mint-service-token <name>`, store the value in the secret store, deliver it as a SealedSecret env/file, PR the stanza, roll.

## Logging

`#[serde(deny_unknown_fields)]`. Spec 07 §Storage.

| Key | Type | Required | Default | Notes |
|---|---|---|---|---|
| `stream` | list of [StreamSink](#streamsink) | no | `[]` | Fire-and-forget copies of every audit row, in addition to the mandatory synchronous state-DB write. A sink outage never fails a request. |

Hot-tier retention stays env-driven (`AUDIT_RETENTION_DAYS`, default 90; it
covers `audit_calls`, `audit_call_intents` and `permissions_audit`); there is no
`archive` key yet. Backups of the state DB and the stores that ingest stdout or
syslog (Loki etc.) are separate retention surfaces — set them to match.

### StreamSink

Tagged by `kind`. Unknown keys on a `syslog` sink and unshipped kinds (`otlp`, `kafka`) abort boot.

| `kind` | Other keys | Notes |
|---|---|---|
| `stdout` | none (others are ignored with a `WARN`; refused from 3.0 on) | Emits the full audit row as a tracing event with `target: "audit_stream"` on the JSON stdout log. That target always logs at INFO, whatever `RUST_LOG` says. Lines dropped by a full log queue count in `log_lines_dropped_total` — see [logging.md](logging.md). |
| `syslog` | `host` (string, non-blank), `port` (u16, non-zero), `transport` (`udp` \| `tcp` \| `tls`, default `udp`), `ca_file` (path) | RFC 5424 over the chosen transport. `tls` verifies the receiver's certificate against the PEM CA bundle in `ca_file` only — never system roots — so `ca_file` is required with `tls` and rejected with `udp`/`tcp` (either mistake aborts boot, as do a blank `host` or `port: 0`). An unreadable or certificate-less `ca_file` fails boot, or keeps the running config on reload. |

## Grant

`#[serde(deny_unknown_fields)]`.

| Key | Type | Required | Default | Notes |
|---|---|---|---|---|
| `server` | string | **yes** | — | Must match a `servers[].name`, or `"*"` for all visible servers. |
| `database` | string | **yes**, except on a `kubernetes` server, which takes none | — | Must match a `databases[].name` somewhere, or `"*"`. Catches typos at boot. |
| `action` | `schema_read` \| `query_read` \| `query_write` \| `history_read` \| `cluster_read` \| `cluster_act` \| `mint` | **yes** | — | Misspelled variants (e.g. `query_reed`) fail at boot with the expected list. |
| `constraints` | [Constraints](#constraints) | no | empty | Most-restrictive-merged across all matching grants (spec 06). |
| `profile` | string | no | none | Name of a `constraint_profiles:` entry, merged with `constraints` most-restrictively when the config is parsed. An unknown name aborts boot. |
| `except` | list of string | no | `[]` | Only with `database: "*"`: databases the wildcard leaves out. Each must name a declared database (on `server`, or on any server for `server: "*"`); otherwise boot fails. A `query_write` wildcard needs a `write_role` only on the databases it still covers. |
| `scope` | `cluster_wide` \| `{ namespaces: [..] }` | with `cluster_read`, `cluster_act`, `mint`; refused elsewhere | | How far the grant reaches on its server. |
| `expires_at` | RFC 3339 time with an offset (`2030-01-31T18:00:00Z`) | no | never | From this instant on the grant gives nothing: judged at every call, so it ends without a reload. No offset, an empty value or one that does not parse aborts boot; one already past is a `WARN` at boot and at each reload. When a grant ends, its constraints end with it, so put the tighter limit on the grant that stays ([spec 06](../initial-idea/06-permissions.md#expiry)). |

### Actions granted by name only

`cluster_read`, `cluster_act` and `mint` need a named `kubernetes` server: a `"*"` or a database server there is a boot error, and no existing `"*"` grant gives any of them. They cannot be granted through the admin API. What each unlocks: [spec 15](../initial-idea/15-clusters-and-minting.md#three-actions-by-name-only).

```yaml
permissions:
  - group: svc-incident-agents
    grants:
      - { server: prod-cluster, action: cluster_read, scope: cluster_wide }
      - { server: prod-cluster, action: cluster_act, scope: { namespaces: [web] }, expires_at: 2030-01-31T18:00:00Z }
      - { server: prod-cluster, action: mint, scope: { namespaces: [web] } }
```

### Action hierarchy

`query_write` ⊇ `query_read` ⊇ `schema_read`. `history_read` is its own track.
A `query_write` grant needs a `write_role` on every database it matches —
see [Write tier](#write-tier).

### Constraint profiles

```yaml
constraint_profiles:
  prod-read: { row_limit: 1000, statement_timeout_ms: 5000, require_reason: true }
permissions:
  - group: support
    grants:
      - { server: prod, database: "*", except: [billing], action: query_read, profile: prod-read }
  - user: "okta|00u1oncall"
    grants:
      - { server: prod, database: billing, action: query_read, profile: prod-read,
          constraints: { row_limit: 100 } }   # → row_limit 100 (tighter wins)
```

## Constraints

`#[serde(deny_unknown_fields)]` — this is where the headline typo case from
issue #16 lives. Unknown keys here used to silently drop the constraint;
now they abort boot.

| Key | Type | Required | Default | Notes |
|---|---|---|---|---|
| `require_reason` | bool | no | `false` | Caller must pass a non-empty `reason` arg. |
| `reason_pattern` | string | no | none | Requires a nonblank `reason` matching this Rust regex, even without `require_reason`. Matches the original text, including whitespace, anywhere unless anchored. Example: `'^(INC\|JOB)-[0-9]+'`. |
| `row_limit` | u32 | no | none | Truncate cap. Combined with caller's `limit`, most-restrictive wins. `0` aborts boot. |
| `statement_timeout_ms` | u32 | no | none | Postgres-side `SET LOCAL statement_timeout` for queries under this grant. `0` aborts boot (Postgres reads it as no timeout). |

Patterns must be nonblank and at most 256 UTF-8 bytes. The gateway compiles them when it loads YAML and rejects invalid or over-budget patterns, including in unused profiles. If an inline constraint, its profile or other live grants matching the same target and authorization action supply different patterns, the reason must match all of them.

## Secret references

Used wherever the schema expects a password.

| Form | When to use | Resolution timing |
|---|---|---|
| `${ENV:NAME}` | dev / CI; secret is in process env | startup + every pool open |
| `${FILE:/path}` | k8s sealed-secret, file-projected secret, Vault Agent sidecar | startup + every pool open (so rotation works) |
| `vault:secret/...` | recognized, not implemented; aborts boot | — |
| `aws-sm:arn:...` | recognized, not implemented; aborts boot | — |
| `gcp-sm:projects/...` | recognized, not implemented; aborts boot | — |
| anything else | inline literal (dev/test only) | startup |

Boot-time guarantees (issue #15):

- Missing env var → boot abort with `EnvNotSet(name)`.
- Missing or empty file → boot abort with `FileUnreadable` / `FileEmpty(path)`,
  naming the path and the cause (`No such file or directory`, `Permission denied`).
- A `${FILE:…}` value drops its trailing `\n` / `\r`; a file that is only a
  newline counts as empty. A `${ENV:…}` value is used byte for byte.
- Every unresolved ref is reported in one abort, each naming its site:
  `servers[<server>].databases[<db>].password (read tier)`,
  `….write_password (write tier)`, `service_accounts[<name>].tokens[<i>]`.
- Malformed `${…}` ref (legacy `${VAR}` syntax, empty `${ENV:}`, unknown
  scheme) → YAML parse error pointing at the line. A `password` with text
  before or after the braces, or without the closing one, is used as a literal
  password, with a `WARN` that names the key and never the value.

## Hot reload

`SIGHUP` re-reads the file, validates it and resolves every secret ref; any
failure keeps the running config whole, logs `config reload failed; keeping
previous config` at `ERROR` with every reason, and counts in
`config_reloads_total{result="error"}`. A successful reload swaps
permissions, service accounts, stream sinks and changed target pools at once.
Some settings are fixed at boot, and a reload that changes them is refused:
`admin` (enabled, `group`, `session_max_age_secs`), `permissions_store.driver`,
and — while the admin API is mounted — the set of server names (adding,
removing or renaming a server). Reordering `servers:` is not a boot-fixed
change.

## What the parser does NOT validate (yet)

- Network reachability — boot doesn't try to connect to listed servers;
  pools open lazily on first use.

When any of those fields ship, this page gets the corresponding row.
