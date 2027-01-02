# Operator CLI

The gateway binary is also its operator tool. Without a subcommand it serves; everything below runs, prints, and exits without booting the gateway — no listener, no Sentry stream, and no state DB connection but the one [`report`](#report-what-to-look-at-next) reads through. The same commands ship in the image:

```bash
docker run --rm -v "$PWD/config.yml:/etc/gateway/config.yml:ro" \
  ghcr.io/developerz-ai/db-mcp-gateway --check --no-secrets
```

None of them prints a credential: errors name the field, server, database and tier, never a value; the admin commands keep their session token in an owner-only file.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success: config valid, gateway healthy, no doctor findings, admin call accepted, a report made (whatever it found) |
| `1` | A negative answer: config invalid, unhealthy, doctor findings, an admin call the gateway refused |
| `2` | Usage error (unknown flag, missing argument, invalid service name) |
| `3` | The command could not run: I/O, network, a database it could not reach |

## `--check` — validate a config without booting

```bash
db-mcp-gateway --config config.yml --check               # also resolves every secret ref
db-mcp-gateway --config config.yml --check --no-secrets  # CI: no secrets needed
db-mcp-gateway --config - --check --json < config.yml    # from stdin, as one JSON object
```

Parses and validates the file and reports the errors together, not just the first, as boot does: every entry that cannot be read by itself, or, when there is none, everything the other rules find. When there is no such error it takes the steps boot takes with the config, from the same list, and reports every one that fails:

- every `${ENV:…}` / `${FILE:…}` reference resolves; a failure names its site — `servers[prod].databases[app].write_password (write tier)`, `service_accounts[ci-bot].tokens[0]`;
- every service token is one `mint-service-token` makes, and no two are the same;
- `PERMISSIONS_DB_DSN` is set and parses, with `permissions_store.driver: mysql`;
- the `ca_file` of every `logging.stream` syslog sink holds a CA.

`--no-secrets` leaves out the first three, which need a secret's value, and says so, so a CI job can validate the committed YAML with none of the production secrets. Exit `0` when there is no error (warnings allowed), `1` otherwise.

It also runs the environment parsing boot does, through boot's own parsers — the listener and metrics binds, `MCP_PATH`, the concurrency caps, `ANSWER_MEMORY_MIB` and `STATE_DB_POOL_SIZE`, the retention and cache TTLs, `TLS_DISABLED` and `ALLOW_INSECURE_SIGNING_KEY`, `SESSION_TTL_HOURS` / `REFRESH_TTL_DAYS`, the login options (`OIDC_SCOPES`, `OIDC_GROUPS_PREFIX`, `OIDC_TOKEN_AUTH_METHOD`, `GROUPS_MAX_AGE`, `GATEWAY_SUPPORT_CONTACT`), `TRUSTED_PROXIES`, `MCP_ALLOWED_ORIGINS`, `PG_CANCEL_POOL_SIZE` and `STATE_DB_CONNECT_TIMEOUT_SECONDS` — and reports every variable **set** to a value boot would refuse, by name only, never the value: `error: environment variable GROUPS_MAX_AGE: boot refuses its value`. `--no-secrets` does not skip this. The certificate and key at `TLS_CERT_PATH` and `TLS_KEY_PATH` are loaded as boot loads them, and a pair that does not load is an error. Where neither file exists that is a warning, and a required variable left unset (`OIDC_ISSUER`, `OIDC_CLIENT_ID`, the TLS cert and key paths) is not reported: CI runs `--check` without the deployment's environment and volumes, and boot still refuses them. The strength of `SESSION_SIGNING_KEY` is a secret's property and is checked only at boot.

An error here is not always a failed boot. A mistake that a released 2.x boots with, such as a key a `kind: stdout` sink ignores, is only a `WARN` at boot and at a reload until 3.0 refuses it; `--check` fails on it now, and the message says so ([the list](../initial-idea/08-config.md#refused-from-30)).

Warnings, which never fail the check:

- **Target TLS** — a Postgres server on `tls: required` (encrypted, certificate not verified) or any server on `tls: insecure`. Boot logs the same lines.
- **Inert constraints** — a constraint no tool under its action reads: `row_limit` on a `schema_read`, `cluster_act` or `mint` grant, `row_limit` or `statement_timeout_ms` on a `history_read` grant.
- **Expired grants** — a YAML grant past its `expires_at`, by its place (`permissions[0].grants[2]`), subject, action and target: it gives nothing. Boot and a reload log the same line.
- **Unknown environment variables** — a variable that shares a prefix with the gateway's own (`OIDC_`, `TLS_`, `STATE_DB_`, …) but is not one of them, e.g. `OIDC_ISUER`: the setting it was meant for silently keeps its default. Only names are read. A variable the config references as `${ENV:…}` is never flagged.

Then the **connection budget**: for each target server, the connections one replica may open with every pool full — per database the read tier, the write tier when `write_role` is set, and each Postgres tier's two-connection cancel pool — and for the state DB the request pool (`STATE_DB_POOL_SIZE`, default 10) plus a fixed 9: 4 for write fences, 2 for background jobs, 2 for the permissions `LISTEN` and its ping, and 1 that `/readyz` opens while the request pool is full. Pools are lazy, so this is the ceiling, not the steady state. Sum every `servers:` entry that points at the same database instance (same host and port), multiply that sum by the replica count, and keep it under the instance's `max_connections` (`doctor` reads that live). `--check` totals each entry on its own and cannot tell that two entries share an instance.

```text
config: config.yml
secrets: not resolved, service tokens not checked (--no-secrets)
warning: server `prod`: target TLS is encrypted but the server certificate is NOT verified (set `tls: verify_full`)
warning: env `OIDC_ISUER` is set but the gateway reads no such variable (known: OIDC_ISSUER, OIDC_CLIENT_ID, …)
connection budget (one replica, every pool full; multiply by replicas):
  prod/app: read 6 + cancel 2, write 6 + cancel 2 = 16
  prod total: 16 — keep below the target's max_connections (`db-mcp-gateway doctor` reads it)
  state DB: request 10 (STATE_DB_POOL_SIZE) + write fences 4 + background 2 + listener 2 + readiness 1 = 19
result: valid (0 error(s), 2 warning(s))
```

### In CI, against the image you deploy

A config is valid for a release, not in general: an image refuses a key or value a later release added, and a pod started with such a config crash-loops. So let the image that will run be the judge, in the pipeline that ships the config. `--config -` reads the config from stdin, and `--json` prints the result as one object:

```bash
image=ghcr.io/developerz-ai/db-mcp-gateway:X.Y.Z     # the tag the deployment pins
docker run --rm -i "$image" --config - --check --no-secrets --json < config.yml
```

With kustomize or Helm, take both from what will be applied, so the two cannot drift apart:

```bash
kubectl kustomize overlays/production > rendered.yaml       # or: helm template …
image=$(yq 'select(.kind == "Deployment") | .spec.template.spec.containers[0].image' rendered.yaml)
yq 'select(.kind == "ConfigMap") | .data["config.yml"] | select(.)' rendered.yaml |
  docker run --rm -i "$image" --config - --check --no-secrets --json
```

```json
{
  "gateway_version": "X.Y.Z",
  "git_sha": "…",
  "config": "-",
  "valid": true,
  "secrets_resolved": false,
  "errors": [],
  "warnings": [],
  "secret_refs": [
    { "used_by": "servers[prod].databases[app].password", "file": "/etc/gateway/secrets/prod-app-ro/password" },
    { "used_by": "service_accounts[ci-bot].tokens[0]", "env": "SERVICE_TOKEN_CI_BOT" }
  ]
}
```

The exit code is `--check`'s (`0` valid, `1` not, `3` and no object when stdin could not be read as text). `errors` and `warnings` hold the lines the text output prints after `error:` and `warning:`; the connection budget is in the text output only. `secret_refs` lists every secret the config needs at boot by the file or environment variable that holds it (`PERMISSIONS_DB_DSN` too, with `permissions_store.driver: mysql`), names only: hold it against what the deployment mounts, since a file that is not there yet stops boot too. CA files (`tls_ca_file`, a cluster's `ca_file`, the `ca_file` of a syslog sink) are no secrets and are read by the check itself, also with `--no-secrets`, so mount them at their configured paths (`-v ./ca.crt:/etc/gateway/ca/ca.crt:ro`).

The Helm chart can do the same inside the cluster, secrets included: `configCheck.enabled: true` runs `--check` as a pre-install and pre-upgrade hook with the release's image, environment, `secretMounts` and TLS Secret, and a failure stops the upgrade before any pod changes.

### JSON Schema

[`config.schema.json`](pathname:///config.schema.json) (served at `/config.schema.json` on this site) describes every key, with types, enums and defaults, for editor completion and pre-commit checks — e.g. `# yaml-language-server: $schema=https://developerz-ai.github.io/db-mcp-gateway/config.schema.json` at the top of the file. It covers the shape only; cross-field rules (unique names, grants naming declared servers, `write_role` pairing, production literals) are `--check`'s job. A test pins the schema's keys to the parser's.

## `--healthcheck` — self-probe for the distroless image

```bash
db-mcp-gateway --healthcheck
```

GETs this host's own `/healthz` — the address from `GATEWAY_BIND` (a wildcard bind is probed on loopback), `https` unless `TLS_DISABLED` — and exits `0` on a 200 from that endpoint itself, `1` otherwise — proxy environment variables are ignored and a redirect is not followed. The runtime image has no shell, curl or wget, so this is the container healthcheck:

```yaml
healthcheck:
  test: ["CMD", "/usr/local/bin/db-mcp-gateway", "--healthcheck"]
  interval: 10s
  timeout: 6s
```

The probe runs with the container's environment, so it reads the listener exactly as boot does. Over TLS it does not verify the certificate (it names the public host, not `127.0.0.1`); it sends no credential and reads only the status.

## Admin commands

Thin clients of the [admin API](admin-api.md): they hold no privilege of their own. Your session must carry the admin group, and every write lands in `permissions_audit` server-side, exactly as any other admin API call.

### `login`

```bash
db-mcp-gateway login --url https://gateway.example.com
```

Runs the gateway's own OAuth 2.1 flow as a native app (RFC 8252): registers a client with a loopback redirect (`POST /register`), prints the `/authorize` URL (PKCE S256) to open in a browser, catches the authorization code on `127.0.0.1`, and redeems it at `/token`. The session token lands in `$XDG_CONFIG_HOME/db-mcp-gateway/session.json` (else `~/.config/…`; `--token-file` to choose), written to a fresh `0600` file and renamed into place (a process holding the old file open never sees the new token). A session file other users can read is refused. The session lasts `SESSION_TTL_HOURS`; log in again when a command answers `401`.

Every admin command takes `--token-file` and `--url`. The session belongs to the gateway `login` stored, so `--url` may only restate it: a different URL is refused rather than sent the token — log in to the other gateway with its own `--token-file`. The URL must be `https://`, or `http://` to a loopback host (`127.0.0.1`, `[::1]`, `localhost`); any other `http://` URL is refused before a request is sent, so a bearer never crosses the network in clear text. A loopback `http://` gateway is reached directly, never through `HTTP_PROXY`/`ALL_PROXY`; an `https://` one honours the proxy environment. A URL carrying `user:password@`, a `?query` or a `#fragment` is refused too, and a diagnostic names only the gateway's `scheme://host:port`, never the URL as typed.

### `grants list` / `grants apply`

```bash
db-mcp-gateway grants list [--user-id UUID] [--database-id UUID] [--limit N] [--offset N]
db-mcp-gateway grants apply grants.json
```

`list` prints `GET /admin/v1/grants` as JSON. `apply` reads a JSON array of create-grant bodies ([admin API §Grants](admin-api.md)) and POSTs each in order, printing the id of each created grant; it stops at the first refusal (exit `1`), and the grants created before it stay — it is not a transaction.

### `sessions revoke`

```bash
db-mcp-gateway sessions revoke alice@example.com   # or a user_sub, or the user's id
```

`POST /admin/v1/users/:id/revoke-sessions`: every live session, refresh chain and login in progress (unanswered consents, unredeemed codes) of that subject, in one audited transaction. The argument is matched against each user's id, `user_sub` and email through `GET /admin/v1/users`; `--by id|sub|email` restricts it to one field, and a value that matches two different users (a UUID-shaped `user_sub` equal to another user's id) is refused until you pass `--by`.

### `audit query` / `audit export`

```bash
db-mcp-gateway audit query --param user=alice@example.com --param limit=100
db-mcp-gateway audit export --param since=2026-11-01T00:00:00Z --out audit.ndjson
```

`GET /admin/v1/audit/calls` (NDJSON). Each `--param key=value` is passed through as a query parameter — the filters are the endpoint's ([admin API](admin-api.md)). Both stream the response chunk by chunk. `query` prints to stdout; `export` writes an owner-only temp file beside `--out` and links it to `--out` only once the whole export arrived, so a cut transfer leaves nothing behind and never replaces an existing file.

## `mint-service-token`

```bash
db-mcp-gateway mint-service-token ci-bot
```

Prints a fresh `dbmcp_svc_<64 hex>` token from the OS CSPRNG — shown once — plus the `service_accounts:` stanza (carrying `${ENV:SERVICE_TOKEN_CI_BOT}`, never the value) and the rotation and revocation steps of [spec 14](../initial-idea/14-service-tokens.md). The name must match `^[a-z0-9][a-z0-9-]{0,62}$` (exit `2` otherwise). `bin/mint-service-token` in a checkout is a wrapper over this command.

## `roles` — provisioning SQL

```bash
db-mcp-gateway roles --config config.yml [--server S] [--database D] [--owner app_owner] [--schema public]...
```

Prints, for each configured database, the statements that provision its read role — `CREATE ROLE … LOGIN`, `GRANT CONNECT`, then `\connect -reuse-previous=on 'dbname=…'` (every later grant is database-local, so psql must be in the right database; the name goes as an explicit, escaped `dbname` value, so a name with `=` or a `postgresql://` prefix is never read as a connection string), `GRANT USAGE` and `GRANT SELECT ON ALL TABLES` per `--schema`, `ALTER DEFAULT PRIVILEGES FOR ROLE <owner>` so tables the owner creates later stay readable, `default_transaction_read_only = on`, and the statement and idle timeouts — and, when `write_role` is set, the write role's. Mongo databases get `db.getSiblingDB(…)` and the `db.createUser` call, Redis databases the `ACL SETUSER` line — `reset` first, so an existing user's earlier rules and ACL selectors are cleared, then an explicit allowlist of the gateway's read commands without `SCAN`, `KEYS` or `DBSIZE`, which ignore key patterns and would list keys outside them. Every statement names the database the gateway connects to (`connect_name`, when set); the comment above it also gives the logical `name`. Names in comments are escaped onto one line; a database or Redis user name with a control character is refused. It never connects: review the output and run it with your own admin credentials (the gateway does not provision roles — MUST #3). The recipes are explained in [target roles](target-roles.md).

## `doctor` — live privilege check

```bash
db-mcp-gateway doctor --config config.yml [--server S] [--database D] [--schema public]...
```

Connects to each configured Postgres database (its `connect_name`, when set) as each configured role (resolving its secret like boot does) and reports, as findings:

- the role is a superuser or holds `BYPASSRLS` / `CREATEROLE` / `CREATEDB` (both tiers);
- the read role can `INSERT` / `UPDATE` / `DELETE` / `TRUNCATE` any relation (a column-level `INSERT` / `UPDATE` grant counts), or `CREATE` in the database or a schema;
- the read role has no `USAGE` on an in-scope schema or cannot `SELECT` an in-scope relation (`--schema`, default `public`);
- the read role owns a table with row-level security (RLS) enabled but not forced, either directly or through privileges it already inherits in the session. Membership that requires `SET ROLE` does not count. Doctor checks user schemas across the database regardless of `--schema` and reports up to 20 schema-qualified table names, even if write privileges were revoked. This finding is separate from `BYPASSRLS`. PostgreSQL skips RLS for the owner: transfer ownership to a role whose privileges the read role does not inherit, or use `ALTER TABLE ... FORCE ROW LEVEL SECURITY`.

It notes a read role without `default_transaction_read_only = on`, and prints the target's `max_connections` beside this config's per-replica budget for the server. Exit `0` with no findings, `1` with any, `3` when a database cannot be reached. Doctor runs catalog queries only, in a `READ ONLY` transaction it rolls back, as unnamed statements, so it also works through a transaction-mode pooler; it never grants or revokes anything — the fix is yours, e.g. from `roles`. Mongo and Redis targets are skipped.

## `report`: what to look at next

```bash
db-mcp-gateway report --config config.yml [--since 14d] [--json]
kubectl exec deploy/db-mcp-gateway -- /usr/local/bin/db-mcp-gateway report --json
```

Reads the audit log and holds it against the grants: which calls fail and whether the caller recovered, who calls, which grants nobody used, what was abandoned and what was slow. `--since` takes whole days or hours (`14d`, `36h`; default `14d`), counted back on the state DB's clock.

It connects to `STATE_DB_URL` as boot reads it. In the gateway's pod the environment and the config path are already set, and the image needs no shell for it. Anywhere else pass `STATE_DB_URL`, the config the gateway runs, `AUDIT_RETENTION_DAYS` if you set it there, and `PERMISSIONS_DB_DSN` with `permissions_store.driver: mysql`. No other secret is resolved. Use the build the gateway runs: another one's schema may differ, and the report says so and stops.

```text
report: 2026-11-02T08:00:00Z to 2026-11-16T08:00:00Z (14d; the log keeps 90 days)

calls by tool and outcome (ms):
     calls       p50       p95       max  tool / outcome
      4120        14       210      8804  run_query / success
       310        22        95       640  describe_schema / success
        96         -         -         -  run_query / forbidden_sql

refusals and errors, and what the same caller did next:
  96x forbidden_sql: function … is not allowed
      4 caller(s); next call mostly run_query, worked 12.5%, none 5.2%
  81x undefined_object: 42P01 relation does not exist
      9 caller(s); next call mostly run_query, worked 86.4%, none 2.5%

callers:
     calls    errors  last call             user_sub
      3977      4.2%  2026-11-16T07:58:12Z  service:report-bot
       549      1.8%  2026-11-13T16:20:44Z  okta|00u1alice

abandoned calls (no completion recorded):
  2026-11-09T03:12:40Z  0f6b2c7e-6f0a-4b8e-9d53-2f6f0a1c9b11  run_query on shop/orders (access: write)

slowest calls that worked:
      8804 ms  7c1d5a90-1c55-4b0e-8a52-90f3f7f5b1aa  run_query on shop/orders

grants nobody needed:
  unused: group analysts, query_read on shop/billing (permissions[1].grants[0])
  used for query_read only: group bots, query_write on shop/orders (permissions[2].grants[0])

service accounts without a call:
  service:old-importer
```

### Reading it

- **Refusals and errors** are grouped by outcome and by the shape of the message: the gateway's own words up to where the message starts to vary, with `…` for what varies inside them. What a message names or quotes, a function, a table, a field or a value, is in the audit log only. An argument error that quotes a long value is cut before it says which type was expected, so it has a line of its own. A message this build has no shape for, such as one an older release wrote, is counted as `(a message this build does not know)`. A caller is a `user_sub` and the run it claims (`x-dbmcp-run-id`), so agents that share a service account are followed apart. "Next call" is the first one that caller began once the refusal was recorded, whatever its tool; a call it ran beside the refused one is not it. A refusal whose next call rarely works leads nowhere: its message, a grant or the agent's instructions need work. `abandoned` calls are listed on their own.
- **Grants nobody needed** is the least-privilege review. A call counts unless the gateway refused it for what it asked (`forbidden`, `forbidden_sql`, `invalid_arguments`, `reason_required`, `unsupported_backend`): one that timed out or was abandoned needed its grant too. It asks for `schema_read` with `describe_schema`, `table_stats`, `db_activity` and a `list_databases` of one `server`; for `query_read` with `run_query`, `explain`, `sample_table` and `cancel_query`; for `query_write` with `advance_fence`; for `history_read` with `get_query_history`; with a cluster tool for the action that unlocks it. Two ask for two: a `run_query` or `explain` of a write for `query_write` and for `query_read`, whose limits it runs under, and a Mongo `describe_schema` that read documents for `schema_read` and `query_read`. `whoami`, `list_servers` and a `list_databases` without a `server` answer whoever asks, so they count for no grant. A call is credited to every live grant that covers what it asked for, by the evaluation that allowed it: `query_read` covers a `describe_schema`, and `database: "*"` covers every database but its `except:`. Two grants that cover the same call were both needed, since the tighter limits of either applied.
  - `unused`: no such call fell under the grant. One that is still running is not in the log yet.
  - `used for X only`: a grant of `X` with the same limits would have done.
  - Where a row does not say what the call needed, every grant that may have taken part is credited. An abandoned call names no groups, so it counts for every group's grant on its target; a `list_databases` of a `server` counts for each of the caller's grants there that include `schema_read`.
- Both come from the YAML and from the permissions store (`permissions[0].grants[2]`, or the store grant's id); a grant in the store that has expired is left out. A group grant is matched by the groups each call was recorded with. A grant is judged as it reads now, and one added during the window had less time to be used: look at its age before you remove it.
- No grant and no service account is judged when the log does not cover the window, since a missing call then proves nothing: the window is longer than `AUDIT_RETENTION_DAYS`, the oldest call in the log is younger than the window, or the log is empty, as after a restore. The report says which. Keep `--since` shorter than the retention: at exactly the retention the oldest calls are just being deleted.
- The lists are cut at 50 refusals, 50 callers, 100 grants, 20 abandoned calls and 10 slow ones, and say how many there are.

### What it costs, and what it shows

One connection: a look at how far the log reaches, a read of the store's grants, then one read-only transaction over the audit log, with no parallel workers, 30 s for each query and a minute for all of it, so that it does not keep a new release's migration waiting. The grouping happens in Postgres, so the command itself stays small. Fourteen days of a log of a million rows take a few seconds; a window that holds a million rows takes about half a minute, so run that one at a quiet hour.

What the roles need to read depends on `permissions_store.driver`:

| Driver | Role in `STATE_DB_URL` | Role in `PERMISSIONS_DB_DSN` |
|---|---|---|
| `pg` | `SELECT` on `audit_calls`, `audit_call_intents`, `permissions_users`, `permissions_databases` and `permissions_grants` | not used |
| `mysql` | `SELECT` on `audit_calls` and `audit_call_intents` | `SELECT` on `permissions_users`, `permissions_databases` and `permissions_grants` |
| `none` | `SELECT` on `audit_calls` and `audit_call_intents` | not used |

The store is read only when grants are judged.

It never prints a statement, a `reason`, a param, an email address or anything of an error message but the gateway's own words. `user_sub` is shown as the [admin API](admin-api.md) shows it. For a person that is personal data: keep the report where you keep the audit log.

### `--json`

One object. Keys may be added, never renamed.

| Key | Holds |
|---|---|
| `since`, `from`, `to` | The window as asked for, and its two ends |
| `log_starts` | The oldest call in the log, `null` when it is empty |
| `retention_days` | `AUDIT_RETENTION_DAYS` |
| `calls` | List of `tool`, `outcome`, `calls`, `p50_ms`, `p95_ms`, `max_ms` (`null` when no call of the group got as far as doing work) |
| `refusals` | List of `outcome`, `message` (its shape, `null` when the calls had none), `calls`, `callers`, `next_succeeded` and `next_none` (counts out of `calls`), `next_tool` |
| `callers` | List of `user_sub`, `calls`, `errors`, `last_call` |
| `abandoned` | List of `occurred_at`, `request_id`, `tool`, `server`, `database`, `access` |
| `slowest` | Plain array of `occurred_at`, `request_id`, `tool`, `server`, `database`, `elapsed_ms` |
| `grants.not_judged` | Why no grant was judged, else `null` |
| `grants.unneeded` | List of `grant`, `group` or `user` (the other is `null`), `server`, `database`, `except`, `scope`, `action`, `expires_at`, `used_for` (`null`: unused) |
| `grants.silent_service_accounts` | Plain array of `service:<name>` |

A "list" is `{ "total": 75, "cut": true, "items": [ … ] }`; `cut` says that `items` is not all of it. Exit `0` whatever it found, `1` for a config or a setting it cannot use, `3` when a database did not answer or refused a read.
