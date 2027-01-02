# 08 — Configuration

The YAML file: its shape, how references to secrets are resolved, what a load refuses, and how it is reloaded. Every key is in the [config reference](../deployment/config-reference.md).

## Shape

A single YAML file. Everything operational lives here. No per-environment forks of the binary; one binary, many configs.

```yaml
# config.yaml — illustrative, not final schema

# Listener, state DB, TLS and OIDC settings are environment variables
# (GATEWAY_BIND, METRICS_BIND, STATE_DB_URL, STATE_DB_POOL_SIZE, TLS_*, OIDC_*,
# SESSION_TTL_HOURS, ANSWER_MEMORY_MIB) — see
# website/docs/deployment/quickstart.md §"The environment
# variables the gateway reads". ANSWER_MEMORY_MIB
# (96, at least 80) bounds what answers may hold until they are read: spec 03
# §Resource safety.
gateway:
  env: production               # rejects inline literal secrets; default: development

servers:
  - name: prod
    kind: postgres
    host: prod-rw.db.internal
    port: 5432
    tls: required
    databases:
      - name: app
        role: mcp_gateway_prod_app_ro
        password: vault:secret/prod/db/app_ro_password
        description: "Main customer-facing app DB"
        sql_capture: redacted
        pool:
          max_connections: 5
          idle_timeout_s: 300

      - name: billing
        role: mcp_gateway_prod_billing_ro
        password: vault:secret/prod/db/billing_ro_password
        sql_capture: metadata_only
        pool: { max_connections: 3 }

  - name: staging
    kind: postgres
    host: staging.db.internal
    port: 5432
    tls: required
    databases:
      - name: app
        role: mcp_gateway_staging_app_ro
        password: ${FILE:/run/secrets/staging-app-ro-password}
        # Optional write tier (postgres only). Present ⇒ `query_write` grants
        # on this database run as this role; every read still runs as `role`.
        write_role: mcp_gateway_staging_app_rw
        write_password: ${FILE:/run/secrets/staging-app-rw-password}

  - name: prod-cache              # Redis, Dragonfly, Valkey or KeyDB
    kind: redis
    host: cache.db.internal
    port: 6379
    tls: verify_full
    databases:
      - name: "0"                 # logical DB index; grants address it as prod-cache/0
        role: gateway_ro          # ACL user, never `default`
        password: ${FILE:/run/secrets/prod-cache-ro-password}
        pool: { max_connections: 4 }

  - name: prod-cluster            # spec 15: a cluster, not a database
    kind: kubernetes
    host: k8s.example.internal    # port defaults to 443
    kubernetes:
      ca_file: /run/secrets/cluster/ca.crt
      token_file: /run/secrets/cluster/token   # read again for every call

permissions:
  - group: backend-engineers
    grants:
      - { server: staging, database: "*", action: query_read }
      - { server: prod,    database: "*", action: schema_read }

  - group: oncall
    grants:
      - server: prod
        database: "*"
        action: query_read
        constraints:
          require_reason: true
          statement_timeout_ms: 5000
          row_limit: 1000

  # Service-token group (spec 14). Each entry is the single permissions
  # group a `service_accounts:` token acts as. Empty `grants:` is valid —
  # it recognizes a group that authorizes nothing (authentication never
  # implies authorization).
  - group: svc-ci-bot
    grants: []               # fill in the minimal grants this service needs

# Optional. Absent ⇒ /admin/v1/* returns 404, YAML-only permissions path.
admin:
  enabled: true
  group: db-admins           # SSO group claim authorising admin calls

# Optional. Absent ⇒ pg (state DB) backs users/databases/grants.
permissions_store:
  driver: pg                 # or 'mysql' — see boot-gate below

# Optional. Absent ⇒ no static bearer tokens accepted (OIDC sessions only).
# Headless-client credentials — name + one permissions group + secret ref.
# Full design: 14-service-tokens.md.
service_accounts:
  - name: ci-bot
    group: svc-ci-bot        # must exist in permissions:; never the admin group
    token: ${ENV:SERVICE_TOKEN_CI_BOT}
    max_concurrent_requests: 64   # optional; replaces the per-identity cap (16) for this token
    require_upstream: true        # optional; refuse calls without x-dbmcp-run-id + x-dbmcp-on-behalf-of

logging:
  hot_retention_days: 90
  archive:
    kind: s3
    bucket: acme-db-mcp-audit
    prefix: gateway/
    region: us-east-1
  stream:
    - kind: otlp
      endpoint: https://otel.internal:4317
```

### Result digest keys

`logging.result_digest` is optional and off by default. The following block enables signing with `v2` and retains `v1` for verification:

```yaml
logging:
  result_digest:
    active_key_id: v2
    keys:
      v2: '${FILE:/run/secrets/audit-result-v2}'
      v1: '${ENV:AUDIT_RESULT_V1}'
```

IDs are 1 to 64 ASCII letters, digits, underscores or hyphens. At most 32 keys are accepted. Each reference must resolve to 64 lowercase hexadecimal characters encoding 32 independently generated cryptographically random bytes. Inline values and unsupported secret backends are refused. Generate and provision keys through the authorized secret store; never put their values in YAML. Leave out `active_key_id` to verify with retained keys without signing new calls.

A key ID must always identify the same bytes. Live reload refuses changed bytes for any ID present in both configurations and keeps the previous configuration. Never reuse an ID, even after removing it, restarting the gateway, or moving to another replica. For a rolling rotation, provision the new ID and key on all replicas before making it active. Retain the old ID and key as long as its audit rows need verification. A missing historical ID is never replaced by the active key. See [result digest format and lifecycle](07-logging-retention.md#result-digests).

## Resolution order

1. File at `--config` flag, else `$DB_MCP_GATEWAY_CONFIG`. The binary has no default path — with neither set it exits. The published image sets `DB_MCP_GATEWAY_CONFIG=/etc/gateway/config.yml`.
2. `${ENV:NAME}` placeholders expanded from process env; `${FILE:/path}` placeholders read from disk (trailing newline stripped from `${FILE:…}` values; a `${ENV:…}` value is used byte for byte). A `${ENV:…}` ref whose variable is unset or empty aborts boot, as does a missing or empty file.
3. `vault:`, `aws-sm:`, `gcp-sm:` references resolved from the named backend (when backend integrations land — until then, recognised refs also abort boot rather than silently failing at first DB connect).
4. Final config validated against the schema. Errors at this stage refuse to start the process — no half-loaded state. Errors are reported together, not one per boot, each with the `file:line:column` of its server, database, grant, account or sink. They come in stages, each checked once the one before is clean: the YAML itself (its first mistake only); every entry that cannot be read by itself (a missing `kubernetes.ca_file`, a `permissions` entry with both `group:` and `user:`, an unknown constraint profile, an account without a token); everything the other rules find; every unresolved secret ref, named by server, database and tier, with the path or variable and the cause (`No such file or directory`: a mount that is not there yet).
5. What the gateway serves from is made of the config: the service tokens, the DSN of a MySQL permissions store, the `logging.stream` sinks with their CAs. Resolving the references and making these is one list of steps in the code (`src/config/ready.rs`), which boot, a reload and `--check` all run, so none of them can leave one out. Boot and a reload stop at the first that fails, in this order and before anything is connected to or listened on; `--check` reports them all.

## Validation rules (non-exhaustive)

- Unknown keys fail boot — at the top level and in every section, but for a `kind: stdout` sink, where one is a `WARN` until 3.0 and fails `--check` ([below](#refused-from-30)). A misspelled `permisions:` is a boot error naming the line, never a silently ignored block.
- A key set twice, a second YAML document and a missing required key fail the parse, naming the line.
- `grants[*].expires_at` must be an RFC 3339 time with an offset; one already past is a warning, not an error ([06 §Expiry](06-permissions.md#expiry)).
- `gateway.env: production` ⇒ inline literal secrets rejected: every `servers[].databases[].password` and `service_accounts[].token` must be a `${ENV:…}` / `${FILE:…}` reference. The error names the field, never the value. `gateway.env` defaults to `development`, which tolerates literals (local dev, tests).
- Zero and blank values that parse but mean nothing are rejected: blank server/database `name` or `host`, `port: 0`, and `row_limit: 0` / `statement_timeout_ms: 0` in grant constraints (Postgres reads a zero statement timeout as *no* timeout). Env side: `STATE_DB_POOL_SIZE=0` and a pool larger than the concurrent-request ceiling abort boot; `METRICS_BIND` may not equal `GATEWAY_BIND`.
- Every `permissions[*].group` must be non-blank. The gateway never checks whether any IdP user is in the group — groups can be defined ahead of population, and no warning is logged.
- Every `permissions[*].grants[*].server` / `database` must exist in `servers`, or be the literal `"*"`. A grant past its `expires_at` decides nothing, so nothing it points at has to exist: its server, its databases (`except:` too), their `write_role`. How it is written is checked all the same.
- Server and database names may not be `*` (reserved for the grant wildcard).
- `pool:` (on a server and/or a database: `max_connections` > 0, `min_connections` ≥ 0, `idle_timeout_s` > 0) — `min_connections` above `max_connections` at the same level fails boot. Each field resolves database → server → built-in default.
- `tls_ca_file` is valid only with `tls: verify_full` and must exist at boot.
- Group names in `permissions[].group` and `service_accounts[].group` are trimmed at load, then compared to the IdP's claims exactly.
- Target TLS: on Postgres, `tls: required` (the default) encrypts but does **not** verify the server certificate (`sslmode=require`); on Mongo it verifies chain and hostname. On Redis, `tls` is the `rediss://` equivalent over rustls (the client is built from the structured fields, never a URL string), and like Mongo both `required` and `verify_full` verify chain and hostname; there is no client-certificate (mTLS) option. `tls: verify_full` verifies chain and hostname on all three (Postgres `sslmode=verify-full`), against `tls_ca_file` or, without one, the trusted roots — the setting to use for Postgres in production. On Mongo and Redis `tls_ca_file` replaces the system roots; on Postgres it is trusted beside the public roots built into the driver. `tls: insecure` is plaintext (plain TCP on Redis). Boot logs one warning per unverified or plaintext server, naming it.
- `write_role` and `write_password` come as a pair, on `postgres` databases only; `write_role` follows the role-name and superuser rules below and must differ from `role` (the read role must not hold write privileges). In `gateway.env: production`, `write_password` must be a secret reference like `password`.
- Every database a YAML `query_write` grant matches — wildcards expanded against the configured databases — must declare a `write_role`; otherwise boot fails naming the group, database and server. (A DB-backed `query_write` grant on such a database is refused at request time with `forbidden`.)
- On a `redis` server, every database `name` is the logical DB index in canonical decimal form (`"0"`, `"1"`, … — not `"00"` or `"+0"`, so one index has one grant address); anything else fails boot naming the database and server. `auth_database` has no Redis meaning (ACL users are server-wide) and fails boot. `port` defaults to `6379` for `kind: redis`, `443` for `kind: kubernetes` and `5432` for every other kind. `write_role` on a Redis database fails boot like on Mongo: it is read-only through the gateway. `default` is refused in any letter case. A non-zero DB index needs `+select` on the ACL user (the connection selects the index at connect time). Of `pool:`, `max_connections` and `idle_timeout_s` apply; `min_connections` is ignored on Redis (no connection is opened ahead of use).
- `kubernetes:` is required on, and only on, a `kind: kubernetes` server, which takes no `databases`, `role`, `password`, `pool` or `tls_ca_file` and refuses `tls: insecure`. `ca_file` must be a regular file of at most 1 MiB holding PEM certificates; it is read then, not per call, and `token_file` must not be empty at boot; `loki_url` / `prometheus_url` must be http(s) without credentials, query or fragment; `loki_tenant` / `prometheus_tenant` need their URL and are one tenant id (1 to 150 letters, digits and `!-_.*'()`, not `.` or `..`; `|` would read several tenants and is refused); `loki_selector` / `prometheus_selector` need their URL, a label other than `namespace` (or `exported_namespace`) and a value, and all servers with the same `loki_url` (or `prometheus_url`) must each set one, on one common label, with values no two share. A tenant does not replace the selector.
- `cluster_read`, `cluster_act` and `mint` grants name one server (never `*`), carry a `scope:` that fits it, and take no `except:`; every other action refuses `scope:` and a `kubernetes` server. They apply to `kubernetes` servers only; on a database server they fail boot.
- `service_accounts[].max_concurrent_requests`, when set, must be ≥ 1; `require_upstream` defaults to `false`.
- Role names must match `^[a-zA-Z_][a-zA-Z0-9_]*$`. Catch typos before they become connection failures.
- A database's `role` must not be the stock superuser account its backend ships with (`postgres` for Postgres, `root` for MySQL, `sa` for MSSQL, `root`/`admin` for Mongo, `default` for Redis — the ACL user every Redis-protocol server starts with, holding `+@all ~* &*` unless restricted). YugabyteDB YSQL ships `yugabyte` as its superuser; it is declared `kind: postgres`, so only `postgres` is caught by name — provision a least-privilege role anyway. Matched case-insensitively on the name only — a superuser renamed to `app` still passes; the real least-privilege guarantee lives target-side. Rejected at boot so the "never run as DB superuser" rule (see [05-credentials.md](05-credentials.md)) can't be defeated by a config typo.
- Every database server's `kind` must have a query adapter wired (today `postgres`, `mongo` and `redis`); `kubernetes` is served by its own tools. YugabyteDB (YSQL) is a `postgres` target, not a kind of its own. A `mysql`/`mssql` target is rejected at boot rather than parsing clean and failing every query at runtime — these kinds are reserved for the roadmap adapters and only become valid when their adapters land.
- `MCP_PATH` (env-driven for now, folded into YAML with #16) must not collide with a path the gateway already mounts. Reserved exact paths: `/healthz`, `/readyz`, `/metrics`, `/auth/login`, `/auth/callback`, `/auth/logout`, `/authorize`, `/authorize/consent`, `/token`, `/revoke`, `/register`. Reserved route families (the path and anything under `<prefix>/…`): `/admin` (owned by the admin API — reserved unconditionally so toggling `admin.enabled` can't turn a working config into a boot panic) and `/.well-known` (RFC 8414/9728 discovery metadata). Segment-based match: `/adminy` or `/tokens` are fine. A path no request can reach (`?`, `#`) or the router cannot mount as it is written (a segment starting with `:` or `*`, a `{` or `}` anywhere) is refused. Overlap surfaces as a typed boot error naming the offending path, not an axum router panic.
- `admin.enabled` defaults to `false` — absent or false leaves `/admin/v1/*` unmounted (404). When `enabled: true`, `admin.group` is required and must be non-empty/non-whitespace, else boot aborts (every authenticated caller would otherwise be an admin); when disabled it is optional and ignored. Full surface in [12-dynamic-permissions.md](12-dynamic-permissions.md).
- Auth env (until #16 folds it into YAML): `OIDC_ISSUER` and `OIDC_CLIENT_ID` are required (absent or blank aborts boot). `SESSION_TTL_HOURS` must be a whole number in `1..=168`, `REFRESH_TTL_DAYS` in `1..=366`; anything else — `0`, out of range, overflow, non-numeric — aborts boot with the variable named. `SESSION_SIGNING_KEY` must be at least 32 bytes and not the committed dev default, unless `ALLOW_INSECURE_SIGNING_KEY=true`, which is accepted only with a loopback `OIDC_ISSUER` (local dev against a mock or local IdP) **and** a loopback `GATEWAY_BIND`, and logs a `WARN` at boot; with any other issuer or bind it aborts boot. `ALLOW_INSECURE_SIGNING_KEY` and `TLS_DISABLED` share one strict boolean parser: `true`/`false`, `1`/`0` or `yes`/`no` (ASCII case-insensitive; empty reads as `false`), anything else aborts boot naming the variable. `SESSION_CACHE_TTL_SECONDS` above `300` is clamped to `300` with a `WARN`.
- `permissions_store.driver: mysql` combined with `admin.enabled: true` is rejected at boot — admin handlers are pg-only today. Use `driver: pg` (the default when the block is absent) for the admin path, or `mysql` with YAML grants only.

### Refused from 3.0

A minor is additive ([releasing](../deployment/releasing.md)): a config that a released 2.x boots with boots with every later 2.x, even where part of it never worked. A mistake found after release is therefore a `WARN` at boot and at each reload, and an **error in `--check`**, where failing costs no outage. Both name the key, its `file:line:column` and that 3.0 will not boot with it. Until then it does what it always did:

| Written | What 2.x does with it |
|---|---|
| A key other than `kind` on a `kind: stdout` sink | Ignores it; a syslog receiver left there hears nothing. |
| `admin.session_max_age_secs: 0` | Refuses every admin session. |
| `admin.group` with white space around it | Matches only a claim spelled with the same white space, so usually nobody. |
| A `tls_ca_file` that exists but is no regular file, cannot be opened, or holds no usable PEM certificate | Verifies no server certificate against it, so connections to that server fail. |
| A `tls_ca_file` larger than 1 MiB | Reads it whole and uses it. |
| A `password` or `write_password` that holds a reference but is not one: `"${ENV:PW} "`, `pg-${ENV:PW}`, a lost brace | Logs in with that text as a literal password. (`env: production` refuses it as the literal it is, and a service-account token written so is refused everywhere: both always were.) |

`--check` has no separate severity or flag for these: they are errors, exit `1`.

## YAML parser

Config YAML is parsed **only** through `config::yaml::non_leaking_options` — never `serde_saphyr::from_str`. A config file is mostly credentials, so a parse failure is a disclosure risk.

Crate: `serde-saphyr`, the serde front-end for [saphyr](https://github.com/saphyr-rs/saphyr) (`yaml-rust2` successor).

| Candidate | Status | Verdict |
|---|---|---|
| `serde_yaml` | archived Mar 2024 | rejected — no fixes, and it parses every boot |
| `serde_yml` | archived | rejected — the popular fork is dead too |
| `serde_yaml_ng` | ~1 yr idle | rejected — less audit surface than what it replaces |
| `serde_norway` | ~1 yr idle | rejected — same |
| **`serde-saphyr`** | **1.0, active** | **chosen** |

The ecosystem never migrated off `serde_yaml`; it still outpulls every fork combined. Swapping to an idle fork trades a scrutinised frozen crate for an unscrutinised quiet one.

## Parse errors never quote the file

A parse error carries a **position and the schema's expectations, never the file's content**. Both come from the gateway's own types:

```text
Error: /etc/gateway/config.yml:3:11: invalid configuration (expected one of postgres, mysql, mssql, mongo, redis, kubernetes): gateway 2.9.0 does not know this value; if the config was written for a newer version, roll out that image first
```

The version is there because an unknown `kind` or key is as often a config that reached the cluster before its image as it is a typo, and that ends in a crash loop.

Three independent controls enforce this. Each has been observed to fail alone.

| Control | Without it |
|---|---|
| Snippet rendering disabled (`non_leaking_options`) | Parser attaches a window of *surrounding* source — discloses neighbouring credentials even when the error is elsewhere |
| Error copies no parser text — only its position, the fields the parser types as `&'static str` (the schema's own names) and wording of ours | The offending scalar rides along in the message |
| `Parse` has no `#[source]` | `main` returns `anyhow::Result`; `anyhow` prints every `source()` link under `Caused by:`, so a "suppressed" message still reaches the terminal |

The third was missed originally: suppressing at `Display` is not sufficient, the chain must be severed. Re-attaching a `#[source]` reopens it, so a test asserts the chain has no second link.

Extraction is an allowlist, not a redaction (`src/config/yaml/parse_detail.rs`): the parser's typed error is matched, and a value read from the file can never be a `&'static str`, so the compiler holds the rule. A refusal the schema words itself (a malformed secret reference, an `expires_at` without an offset) is recognised by comparing the whole message with our constant, and the constant is what prints.

Validation errors name the server, database, group or account, which is what an operator looks for. A value that failed its own shape check is not echoed (`role`, a service-account name): it may be a credential pasted into the wrong key. Neither is an account's `group:` that no `permissions:` block declares, nor, in any other name, reference or path, a value that looks like a credential (it holds `dbmcp_svc_` or anything else the credential masker hides, such as a URL with a password, or is nothing but 32 or more hex digits): the message then gives its place, by index (`service_accounts[0]`, `permissions[2].grants[0]`) and `file:line:column`.

Operators lose nothing: `:line:column` points at the offending value in a file they already have, and the list names what the field accepts.

## Hot reload

Result digest references are resolved during boot and reload, off the request runtime. Calls use the immutable configuration snapshot they acquired; a refused reload keeps the previous snapshot. Deploy a consistent keyring on every replica. For rotation, distribute the new ID and key across replicas before making it active, then keep the old key for the required verification window. Environment refs use the process environment; changing one requires a deployment roll.

`SIGHUP` re-reads the file (and, with TLS on, the cert + key). The reload runs the boot path — parse, validate, resolve every secret ref, build the service-token store and the `logging.stream` sinks — and only then publishes, past a point where nothing can fail, the service tokens, the config snapshot and the `logging.stream` sinks, invalidates every cached grant, and retires the target pool of each `(server, database)` whose connection settings (host, port, `tls`, `tls_ca_file`, role, `auth_database`, password ref, `pool`) changed or that was removed: pools no request holds close at once; the rest close when their last request lets go, checked by a sweep every 10 s and bounded by the 5-minute snapshot lifetime. Any failure before the swap keeps the running config whole and logs the error — never half-applies. Each request reads one snapshot, so a request in flight finishes on the config it started with; retired pools serve their in-flight queries and close, new ones open lazily. A database with an inline literal password is always retired (the literal is never compared).

The publication is not one atomic swap: each piece is its own pointer, stored in that order — service tokens, config snapshot, sinks, then the grant-cache invalidation and pool retirement. A request that lands between two stores sees a mix, and the order makes every mix fail closed:

- **Tokens before config.** A service account the new file removes stops authenticating before the config that removed it is visible, so no request authenticates with it against a config that no longer lists it. An account the new file adds (or moves to another group) authenticates a moment early and is evaluated against the old config's grants for the group the new file assigns it. For a moved account that can be broader than what it held before, for that window; a group the new file introduces grants nothing yet, so the request is `forbidden` (and audited). Removing access is the direction that never lags.
- **Config before the grant cache.** Until the invalidation lands, a request may still be served from a grant cached under the previous config — the same staleness any cached grant has between two reloads, bounded by that one step.
- **Sinks after config.** An audit row written in the window goes to the previous `logging.stream` sinks; the state-DB row, which is the audit of record, is unaffected.

Outcomes count in `config_reloads_total{result="ok"|"error"}`. A `SIGHUP` with TLS off reloads the config too; the handler is always installed, so the signal never terminates the process.

**Fixed at boot — a reload that changes them is refused whole** (restart instead):

- the admin API: whether it is mounted, its `group`, `session_max_age_secs`;
- the admin API's known-server list (wildcard grants and server checks in `/admin/v1/*`) — while the admin API is mounted, renaming, adding or removing a server is refused; reordering `servers:` is not a change;
- `permissions_store.driver`.

Env-driven settings (listeners, state DB, TLS paths, OIDC) are read once at boot.

## Operator CLI

The binary is its own operator tool (reference: [deployment/cli](../deployment/cli.md)). Every mode below runs without booting — no listener or Sentry stream, and no state DB but for `report` — and exits `0` success, `1` a negative answer, `2` usage, `3` could not run.

- **`--check [--no-secrets] [--json]`** validates without booting, a file or, with `--config -`, stdin (exit `3` if that cannot be read): parse, validate, and every step boot takes with the config ([§Resolution order](#resolution-order); `--no-secrets` leaves out those that need a secret's value: the refs, the service tokens, the permissions store's DSN), reporting every error, those boot only warns about until 3.0 included ([§Refused from 3.0](#refused-from-30)); warnings for unverified/plaintext target TLS, constraints no tool under their action reads (`row_limit` on `schema_read`, `cluster_act` and `mint`, `row_limit`/`statement_timeout_ms` on `history_read`), YAML grants past their `expires_at`, and set env vars that share a gateway prefix but are not read (typos); the served certificate and key, loaded as boot loads them, or a warning where neither file exists; and the per-replica connection budget (read + write tiers + Postgres cancel pools per server; state DB request + write-fence + background + listener pools). Messages carry field and object names, never values. `--json` prints the result as one object instead of the text, without the budget; its keys (`gateway_version`, `git_sha`, `config`, `valid`, `secrets_resolved`, `errors`, `warnings`, `secret_refs`) are what CI jobs parse, so they change like any other interface ([reference](../deployment/cli.md#in-ci-against-the-image-you-deploy)). A hand-written JSON Schema (`website/static/config.schema.json`) mirrors the keys; a test pins it to the parser through a fixture that uses every key.
- **`--healthcheck`** GETs the local `/healthz` (from `GATEWAY_BIND`; TLS unverified on loopback, no credential sent) and exits `0`/`1` — the healthcheck for the distroless image.
- **`login`, `grants list|apply`, `sessions revoke`, `audit query|export`** are clients of the audited admin API (spec 12) and hold no privilege of their own. `login` is the gateway's own OAuth flow run as a native app (RFC 8252: DCR with a loopback redirect, PKCE S256); the session token is stored in a `0600` file and a group- or world-readable one is refused.
- **`mint-service-token <name>`** replaces the shell script's logic (spec 14); `bin/mint-service-token` is a wrapper.
- **`report [--since 14d] [--json]`** reads the audit log in one read-only transaction and holds it against the YAML and store grants: refusals and what the same caller did next, callers, grants no call needed, abandoned and slow calls. Never prints `sql`, `reason` or `params`; exits `0` whatever it finds.
- **`roles`** prints the provisioning SQL for each configured database's read and write roles and never connects. **`doctor`** connects to each database's `connect_name` as each configured Postgres role and reports superuser/admin attributes (including `BYPASSRLS`), write or `CREATE` privileges on the read role, and relations it cannot read in the schemas selected by `--schema`. A separate finding lists schema-qualified tables across user schemas that the read role owns directly or through privileges it already inherits in the session, with RLS enabled but not forced. It is independent of write grants and recommends transferring ownership to a role whose privileges the read role does not inherit or using `ALTER TABLE ... FORCE ROW LEVEL SECURITY`. Doctor compares `max_connections` against the budget and runs unnamed catalog reads in a rolled-back `READ ONLY` transaction. Neither grants anything (MUST #3).

## What is *not* in config

- Anything user-facing. No UI strings, no branding, no email templates (this isn't that kind of product).
- DB schemas. The gateway reads the DB's own schema; it doesn't maintain a separate model.
