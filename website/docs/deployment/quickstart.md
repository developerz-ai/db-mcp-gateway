# Quickstart

From nothing to a first audited query on your own machine, in about a minute. It needs Docker with Compose v2 and nothing else.

| You want to | Go to |
|---|---|
| Try it on your machine | [Run it locally](#run-it-locally), right below |
| Connect to a gateway your team already runs | [Your first query](../usage/first-query.md) |
| Deploy it for a team | [Deploy it for a team](#deploy-it-for-a-team), or [Kubernetes](kubernetes.md) |
| Look up a variable, a probe or a metric | [Settings](#settings), [Probes & metrics](#probes--metrics) |

## Run it locally

`examples/demo/` is a gateway, its state DB, a small shop database to query and a service token of its own. It listens on `127.0.0.1` only.

```bash
git clone https://github.com/developerz-ai/db-mcp-gateway && cd db-mcp-gateway/examples/demo
docker compose up -d --wait
docker compose run --rm ready   # prints a `claude mcp add …` line with the demo token in it
```

Port 8443 taken? `export DEMO_PORT=18443` first.

**Ask through Claude Code.** Paste the printed line, start `claude` in the same directory and ask: *list the servers you can see, then the 5 latest orders*.

**Or without any client:**

```bash
TOKEN=$(docker compose run --rm -T ready 2>/dev/null | grep -o 'dbmcp_svc_[0-9a-f]*')
curl -s "http://localhost:${DEMO_PORT:-8443}/mcp" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_query","arguments":{
        "server":"demo","database":"shop","sql":"SELECT name, country FROM customers ORDER BY id LIMIT 2"}}}'
# … \"rows\":[[\"Ada Lovelace\",\"GB\"],[\"Grace Hopper\",\"US\"]] …
```

Change the `sql` to `DELETE FROM orders` and the answer is `forbidden_sql`. **Both calls are in the audit log**, written before each answer went out:

```bash
docker compose exec state-db psql -U gateway -d gateway \
  -c "select occurred_at, user_email, tool, outcome, sql from audit_calls order by occurred_at desc limit 5"
```

That is the whole path: a call, an answer, a row. To remove it all: `docker compose --profile sso down -v`.

### Sign in with a browser

People do not use a token, they sign in. The demo brings a local identity provider, [Dex](https://dexidp.io), for that (ports 8443 and 5556 must be free):

```bash
docker compose --profile sso up -d --wait
claude mcp add --transport http demo-sso http://localhost:8443/mcp
```

In Claude Code, `/mcp` → `demo-sso` → *Authenticate*, and sign in as `dev@example.com` / `dev-only-password`. Now the audit rows carry that person.

### Point the demo at your own database

Real data, still on your machine only. In `examples/demo/gateway.yaml` add a server, and a grant for it under `svc-demo`:

```yaml
servers:
  # … the demo server stays …
  - name: mine
    kind: postgres
    host: db.example.internal   # a name the container can reach; this machine is host.docker.internal
    port: 5432
    tls: required               # or insecure, if the server has no TLS
    databases:
      - name: app
        role: mine_ro           # a read-only role, never your own login
        password: ${ENV:MINE_RO_PASSWORD}

permissions:
  - group: svc-demo
    grants:
      - { server: mine, database: "*", action: query_read, constraints: { row_limit: 1000 } }
      # … the demo grants stay …
```

A Postgres on a Linux machine itself must also listen on Docker's bridge address, not only on `localhost`.

The gateway prints the SQL for that role and never runs it. `app_owner` is the role that owns the tables; run the output as an admin, then give the role its password with `\password mine_ro`:

```bash
docker run --rm --user "$(id -u)" -v "$PWD/gateway.yaml:/etc/gateway/config.yml:ro" \
  ghcr.io/developerz-ai/db-mcp-gateway:2.10.1 roles --server mine --owner app_owner
```

Hand the password to the container and restart it, with the same line after each later edit of `gateway.yaml`:

```bash
cat > docker-compose.override.yml <<'YAML'
services:
  gateway:
    environment:
      MINE_RO_PASSWORD:      # taken from your shell
YAML
export MINE_RO_PASSWORD=…
docker compose up -d --wait --force-recreate gateway
```

A config error stops the gateway at boot and is in `docker compose logs gateway`, with its line and column. A wrong host or password shows on the first query instead, as `unavailable`.

### From source

For work on the gateway itself: `bin/setup` once (Rust toolchain, dependencies, dev databases), then `bin/run`, then `bin/mcp-call run_query '{"server":"local","database":"shop","sql":"SELECT count(*) FROM orders"}'` in a second terminal. See [CONTRIBUTING](https://github.com/developerz-ai/db-mcp-gateway/blob/main/CONTRIBUTING.md).

## Deploy it for a team

This part assumes that you know Docker and Postgres and can create a database role and an OIDC application. The *why* behind the choices is in [spec 09](../initial-idea/09-deployment.md). Two things a config may lead you to expect are not there yet ([roadmap](../initial-idea/11-roadmap.md)): `vault:`, `aws-sm:` and `gcp-sm:` secret references abort boot (use `${ENV:…}` or `${FILE:…}`), and listener, state DB, TLS and OIDC settings are environment variables, not YAML keys.

What you'll end up with:

```
┌──────────────────────────────────────────────────────────┐
│  Your network                                            │
│                                                          │
│    ┌──────────┐       ┌─────────────┐    ┌───────────┐  │
│    │ Gateway  │───────▶│ state DB    │    │ target    │  │
│    │ (docker) │       │ (postgres)  │    │ DBs (yours) │
│    └────┬─────┘       └─────────────┘    └─────▲─────┘  │
│         │                                       │        │
│         └───── read-only role per DB ───────────┘        │
│         ▲                                                │
└─────────┼────────────────────────────────────────────────┘
          │ HTTPS (MCP)
       ┌──┴───┐
       │ devs │  ── via Claude Code / Cursor / etc.
       └──────┘
```

### Prerequisites

| You need | Why |
|---|---|
| Docker with Compose, or Kubernetes | Run the gateway image. On Kubernetes, use the published Helm chart or the in-repo kustomize base: [Kubernetes](kubernetes.md). |
| One Postgres instance for *gateway state* (sessions + audit) | Keep gateway state separate from your prod DBs |
| A network path from the gateway to each target DB | It connects on the first query, not at boot |
| An OIDC IdP whose ID token carries a verified `email` and a `groups` claim | Identity. Guides: [Okta](idp/okta.md), [Entra ID](idp/entra.md), [Google Workspace](idp/google.md) (needs a broker), [Keycloak](idp/keycloak.md), [Zitadel](idp/zitadel.md) |
| Admin access to each target DB | Create the read-only roles |
| A secret manager | Recommended. It fills the environment variables or files the config refers to |
| A DNS name + TLS cert for the gateway | Devs hit it over HTTPS |

### 1. Provision read-only roles on each target DB

Run this once **per database** the gateway will access (Postgres example; MongoDB, Redis and YugabyteDB recipes are in [target-roles.md](target-roles.md)). `app_owner` stands for the role that owns your tables — the one your migrations run as:

```sql
create role mcp_gateway_prod_app_ro with login password :'pw';
grant connect on database app to mcp_gateway_prod_app_ro;
grant usage on schema public to mcp_gateway_prod_app_ro;
grant select on all tables in schema public to mcp_gateway_prod_app_ro;
-- tables app_owner creates later: without `for role`, this would cover only
-- tables created by whoever runs this statement
alter default privileges for role app_owner in schema public
  grant select on tables to mcp_gateway_prod_app_ro;

-- defense in depth — gateway also enforces these
alter role mcp_gateway_prod_app_ro set statement_timeout = '30s';
alter role mcp_gateway_prod_app_ro set idle_in_transaction_session_timeout = '60s';
```

Store the password in your secret manager. Never paste it into config.

#### Optional: a write role for `query_write`

Writes are opt-in, and the gateway never provisions them (MUST #3). For a
database where some group should be able to `INSERT`/`UPDATE`/`DELETE`,
create a **second** role and wire it as `write_role` — never widen the
read-only role, which every read keeps using:

```sql
create role mcp_gateway_prod_app_rw with login password :'rw_pw';
grant connect on database app to mcp_gateway_prod_app_rw;
grant usage on schema public to mcp_gateway_prod_app_rw;
-- data writes only: no CREATE, no TRUNCATE, no ownership
grant select, insert, update, delete on all tables in schema public
  to mcp_gateway_prod_app_rw;
grant usage on all sequences in schema public to mcp_gateway_prod_app_rw;
alter default privileges for role app_owner in schema public
  grant select, insert, update, delete on tables to mcp_gateway_prod_app_rw;
alter default privileges for role app_owner in schema public
  grant usage on sequences to mcp_gateway_prod_app_rw;

alter role mcp_gateway_prod_app_rw set statement_timeout = '30s';
alter role mcp_gateway_prod_app_rw set idle_in_transaction_session_timeout = '60s';
```

```yaml
      - name: app
        role: mcp_gateway_prod_app_ro
        password: ${ENV:PROD_APP_RO_PASSWORD}
        write_role: mcp_gateway_prod_app_rw
        write_password: ${ENV:PROD_APP_RW_PASSWORD}
```

Narrow the write role's table grants as far as the use case allows: table
scoping is the role's job, not the gateway's. The introspection tools need
nothing extra — `table_stats` only lists tables the read role can `SELECT`,
and `db_activity` / `cancel_query` see and cancel only the gateway's own
roles' backends, which a role may always do for itself.

### 2. Register an OIDC application

In your IdP, create an OIDC app for the gateway:

| Setting | Value |
|---|---|
| Application type | Web / OIDC |
| Redirect URI | `https://<your-gateway>/auth/callback` |
| Grant types | Authorization code + refresh token |
| Scopes | `openid email profile groups` |
| Group claim | A `groups` claim (array of strings, or an object keyed by group name as Zitadel emits) in the **ID token**; another claim name works with `OIDC_GROUPS_CLAIM` |
| Email | The ID token must carry `email` and `email_verified: true`, or the login is refused |
| Client authentication | Client secret, sent in the token request body (`client_secret_post`), or in a Basic header with `OIDC_TOKEN_AUTH_METHOD=client_secret_basic` |

Note the `client_id` and `client_secret`. The gateway requests `openid email profile groups` (change with `OIDC_SCOPES`) and uses PKCE (S256). Per-IdP walkthroughs: [Okta](idp/okta.md), [Microsoft Entra ID](idp/entra.md), [Google Workspace](idp/google.md), [Keycloak](idp/keycloak.md), [Zitadel](idp/zitadel.md). There is no SCIM sync: groups come from the ID token at login.

> **MCP OAuth — what a reverse proxy / WAF must allow.** The gateway speaks the
> MCP Authorization spec (OAuth 2.1 + PKCE) so clients like Claude Code
> authenticate with zero manual credential wiring. A `401` on `/mcp` carries a
> `WWW-Authenticate` header; the client discovers and completes the flow against
> endpoints the gateway serves itself. If you front the gateway with a proxy or
> WAF, the following **unauthenticated** paths must reach it:
>
> ```text
> GET  /.well-known/oauth-protected-resource        (also the <mcp-path>-suffixed variant)
> GET  /.well-known/oauth-authorization-server
> GET  /.well-known/openid-configuration
> GET  /authorize
> POST /token
> POST /register
> ```
>
> The gateway **is** the authorization server — it brokers the IdP login
> internally. Do **not** add a second OAuth/SSO layer (e.g. an access proxy) in
> front of `/mcp`; that would break client auto-discovery. See
> [../initial-idea/04-auth-sso.md](../initial-idea/04-auth-sso.md) for the full
> OAuth bridge spec.

### 3. Configure the gateway

`config.yml` holds servers and permissions. Start from [`examples/gateway.yaml`](https://github.com/developerz-ai/db-mcp-gateway/blob/main/examples/gateway.yaml), which is commented, or from this. An unknown key aborts boot with a `line:column` pointer (on a `kind: stdout` sink it only [warns until 3.0](../initial-idea/08-config.md#refused-from-30)). A `password` is `${ENV:NAME}` or `${FILE:/path}`, resolved at boot.

```yaml
gateway:
  env: production        # inline literal secrets abort boot

servers:
  - name: prod
    kind: postgres
    host: prod-rw.db.internal
    port: 5432
    tls: verify_full     # Postgres `required` encrypts but does not verify the cert
    databases:
      - name: app
        role: mcp_gateway_prod_app_ro
        password: ${ENV:PROD_APP_RO_PASSWORD}   # or ${FILE:/run/secrets/prod-app-ro}
        pool: { max_connections: 4 }            # optional; per (server, database)

permissions:
  - group: backend-engineers
    grants:
      - { server: prod, database: "*", action: schema_read }

  - group: oncall
    grants:
      - server: prod
        database: "*"
        action: query_read
        constraints:
          require_reason: true
          statement_timeout_ms: 5000
          row_limit: 1000
```

Check it before you deploy it: `docker run --rm --user "$(id -u)" -v "$PWD/config.yml:/etc/gateway/config.yml:ro" ghcr.io/developerz-ai/db-mcp-gateway:2.10.1 --check --no-secrets`. Every key: [config reference](config-reference.md).

#### Permissions in a nutshell

Every grant is `group × server × database × action`, with optional constraints. `group` is a group from the ID token, and `"*"` matches any server or database. Actions build on each other: `query_write` holds `query_read`, and `query_read` holds `schema_read`. `history_read` stands alone. Where several grants match, the strictest value of each constraint wins ([permissions](../initial-idea/06-permissions.md)).

### 4. Bring it up with docker-compose

A fuller version, with comments, is [`examples/docker-compose.yml`](https://github.com/developerz-ai/db-mcp-gateway/blob/main/examples/docker-compose.yml). Every variable below is one the gateway refuses to boot without (or, for `OIDC_REDIRECT_URL` and `OIDC_CLIENT_SECRET`, one the login breaks without). The gateway terminates TLS itself here; behind a TLS-terminating proxy, drop the two cert variables and the volume, and set `TLS_DISABLED=true` only if the proxy-to-gateway hop never leaves a trusted network.

```yaml
# docker-compose.yml
services:
  gateway:
    image: ghcr.io/developerz-ai/db-mcp-gateway:2.10.1   # pin a release
    ports: ["8443:8443"]
    environment:
      DB_MCP_GATEWAY_CONFIG: /etc/gateway/config.yml
      STATE_DB_URL: postgres://gateway:${STATE_DB_PW}@state-db:5432/gateway
      OIDC_ISSUER: ${OIDC_ISSUER}                     # e.g. https://acme.okta.com
      OIDC_CLIENT_ID: ${OIDC_CLIENT_ID}
      OIDC_CLIENT_SECRET: ${OIDC_CLIENT_SECRET}
      OIDC_REDIRECT_URL: https://db.internal.acme.com/auth/callback
      SESSION_SIGNING_KEY: ${SESSION_SIGNING_KEY}     # >= 32 bytes: openssl rand -hex 32
      TLS_CERT_PATH: /etc/gateway/tls/tls.crt
      TLS_KEY_PATH: /etc/gateway/tls/tls.key
      PROD_APP_RO_PASSWORD: ${PROD_APP_RO_PASSWORD}
    volumes:
      - ./config.yml:/etc/gateway/config.yml:ro
      - ./tls:/etc/gateway/tls:ro
    depends_on:
      state-db:
        condition: service_healthy
    restart: unless-stopped
    stop_grace_period: 120s   # to finish calls and their audit rows; Docker's default is 10 s
    # The image is distroless (no shell, curl or wget): the binary probes its
    # own /healthz (see the operator CLI page). Readiness (/readyz) is for
    # your load balancer or orchestrator.
    healthcheck:
      test: ["CMD", "/usr/local/bin/db-mcp-gateway", "--healthcheck"]
      interval: 10s
      timeout: 6s
      start_period: 60s

  state-db:
    image: postgres:16
    environment:
      POSTGRES_DB: gateway
      POSTGRES_USER: gateway
      POSTGRES_PASSWORD: ${STATE_DB_PW}
    healthcheck:
      # TCP, not the unix socket: first-boot init runs a socket-only temporary server.
      test: ["CMD-SHELL", "pg_isready -h 127.0.0.1 -U gateway -d gateway"]
      interval: 5s
      retries: 10
    restart: unless-stopped
    volumes:
      - state-db-data:/var/lib/postgresql/data

volumes:
  state-db-data:
```

`.env` next to it:

```env
STATE_DB_PW=...            # openssl rand -hex 24: it goes into a URL, so letters and digits only
OIDC_ISSUER=...
OIDC_CLIENT_ID=...
OIDC_CLIENT_SECRET=...
SESSION_SIGNING_KEY=...    # openssl rand -hex 32
PROD_APP_RO_PASSWORD=...
```

Don't commit `.env`. In real deploys, inject the values from your orchestrator's secret store, or mount them as files and use `${FILE:/run/secrets/prod-app-ro}`. `SESSION_SIGNING_KEY` signs every session JWT: rotating it signs everyone out.

The `tls/` directory holds the PEM cert (with intermediates) and key for the gateway's DNS name. The container runs as uid `65532` and must be able to read what you mount. Most tools write a key only its owner can read, which stops the boot with `failed to read from file … Permission denied`: `sudo chown 65532 tls/tls.key`. Under a strict umask (`077`) it cannot read `config.yml` and the certificate either; neither is a secret: `chmod 755 tls && chmod 644 config.yml tls/tls.crt`.

```bash
docker compose up -d --wait      # returns once /healthz answers
docker compose logs gateway
```

You should see `config loaded; all secret refs resolved`, `state DB connected, migrations applied` and `db-mcp-gateway listening (TLS)`. The gateway does not contact the IdP or the target databases at boot: OIDC discovery runs at the first login, and each target pool opens on its first query. A bad IdP setting shows up as a `502` from the login; a bad target credential as `unavailable` on the first tool call.

### 5. Smoke test

The gateway's MCP endpoint is bearer-gated, so an unauthenticated POST returning `401` confirms it's up and the auth gate is live:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://db.internal.acme.com/mcp \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
# 401
```

Then add the gateway to your own Claude Code and try a query — start with the 5-minute [first-query walkthrough](../usage/first-query.md), or jump to the full [Claude Code reference](../usage/claude-code.md). For monitoring, see [Probes & metrics](#probes--metrics).

### 6. Hand it to the team

Tell your engineers:

```bash
claude mcp add --transport http db-gateway --scope project https://db.internal.acme.com/mcp
```

The URL is the gateway origin **plus `/mcp`** (your `MCP_PATH`); the bare origin answers `404`. Commit the resulting `.mcp.json` to whichever repo they should have access from. First call triggers SSO.

Point them at [../usage/first-query.md](../usage/first-query.md) — 5-minute happy path that takes them from `mcp add` to a real query against a real DB with their own audit row.

### Production hardening checklist

- [ ] All DB passwords sourced from secret manager, not env literals.
- [ ] A unique `SESSION_SIGNING_KEY` (≥ 32 bytes); `ALLOW_INSECURE_SIGNING_KEY` unset.
- [ ] Postgres targets on `tls: verify_full` — `required` encrypts but does not verify the server certificate.
- [ ] `gateway: { env: production }` in config — inline literal secrets abort boot.
- [ ] TLS terminating on the gateway or fronting proxy; never plain HTTP from devs.
- [ ] State DB on its own volume, backed up ([operations.md](operations.md#backup)).
- [ ] Two replicas behind a load balancer for HA — no sticky routing for any route: login state lives in the state DB. Give every replica the same `SESSION_SIGNING_KEY` and `OIDC_REDIRECT_URL`. See [../initial-idea/02-architecture.md](../initial-idea/02-architecture.md#ha).

### Helm / Kubernetes

The Helm chart (`deploy/helm/db-mcp-gateway`, published as `oci://ghcr.io/developerz-ai/db-mcp-gateway/charts/db-mcp-gateway`) and a kustomize base ship in this repository, with Prometheus alerts, a Grafana dashboard and a runbook: see [Kubernetes](kubernetes.md).

## Day-2

| Task | How |
|---|---|
| Change permissions / service accounts | PR against the gateway config repo. Operator merges and sends `SIGHUP` to every replica (`docker kill --signal=HUP <container>`; the distroless image has no `kill` inside). The reload is atomic: a bad file is logged, counted in `config_reloads_total{result="error"}`, and the old config keeps serving. Admin API mount/group and `permissions_store` need a restart. |
| Rotate a DB password | Update in secret manager. `${FILE:…}` refs are re-read whenever a pool opens; to force it, change the ref (or anything else on that database) and send `SIGHUP` — changed databases get a fresh pool, old connections drain. |
| Revoke a user's sessions | With the admin API on: `POST /admin/v1/users/<id>/revoke-sessions` — every session, refresh chain and login in progress of that subject, audited ([admin-api.md](admin-api.md#revoke-a-users-sessions)). Without it: [in the state DB](#revoke-sessions-without-the-admin-api) (unaudited — prefer the API). Either way other replicas stop honouring a cached session within `SESSION_CACHE_TTL_SECONDS` (30 s). |
| Audit a query | `psql` into the state DB → `select occurred_at, user_email, tool, server_name, database_name, outcome, sql from audit_calls where ... order by occurred_at desc;` (see [../initial-idea/07-logging-retention.md](../initial-idea/07-logging-retention.md)) |
| Back up, restore, upgrade, roll back | [operations.md](operations.md) |

### Revoke sessions without the admin API

With `psql` in the state DB. Write a quote or a backslash in the `user_sub` twice (`O''Connor`):

```sql
\set sub '<user_sub>'
begin isolation level read committed;
select pg_advisory_xact_lock(hashtextextended('oauth_subject:' || :'sub', 0));
update sessions set revoked_at = now() where user_sub = :'sub' and revoked_at is null;
delete from oauth_refresh_tokens where user_sub = :'sub';
delete from oauth_pending_consents where user_sub = :'sub';
delete from oauth_auth_codes where user_sub = :'sub';
commit;
```

The lock comes first: it waits for a login or refresh of that user that is being stored, whose new session the statements after it would otherwise not see. At a stricter isolation level they would not see it even so. The last two tables hold logins in progress, which would sign the user in again.

## Settings

### The environment variables the gateway reads

Listener, state DB, TLS, OIDC and session settings come from the environment; servers, permissions, service accounts and log streams from the YAML file ([config reference](config-reference.md)). Boot fails, naming every unresolved reference by its place and never its value, when something is missing; `db-mcp-gateway --config config.yml --check` says so beforehand ([CLI](cli.md)).

| Variable | Default | Purpose |
|---|---|---|
| `DB_MCP_GATEWAY_CONFIG` | — (image: `/etc/gateway/config.yml`) | YAML config path; same as `--config`. One of the two is required |
| `STATE_DB_URL` | `postgres://gateway:gateway-dev-only@localhost:5433/gateway` | Gateway's own Postgres (sessions + audit) |
| `PERMISSIONS_DB_DSN` | — | DSN of the MySQL 8 permissions store; required only with `permissions_store.driver: mysql` |
| `GATEWAY_BIND` | `127.0.0.1:8443` (image: `0.0.0.0:8443`) | Listen address |
| `MCP_ALLOWED_ORIGINS` | unset (none) | Comma-separated browser origins (`https://host[:port]`, no path or wildcard) allowed to call `POST /mcp` (MCP spec: servers MUST validate `Origin` against DNS rebinding). A request **without** `Origin` (every non-browser agent) always passes; one **with** an `Origin` not listed gets `403` before authentication — no tool runs, no audit row is written, a `WARN` `rejected a request from a disallowed Origin` line is logged. With `GATEWAY_BIND` on loopback, loopback origins (`localhost`, `127.0.0.0/8`, `[::1]`, any port) are also allowed. A malformed entry aborts boot |
| `TRUSTED_PROXIES` | unset (none) | Comma-separated IPs/CIDRs (`10.0.0.0/8,fd00::/8`) of reverse proxies in front of the gateway. When the TCP peer is one of them, the audit row's `ip` is the right-most `X-Forwarded-For` hop not itself a trusted proxy; otherwise `ip` is the TCP peer and `X-Forwarded-For` is ignored. List only proxies that overwrite or append to `X-Forwarded-For` — a listed address can claim any client IP. A malformed entry aborts boot |
| `MCP_PATH` | `/mcp` | Absolute path the MCP endpoint mounts at. A path the gateway already serves (`/healthz`, `/auth/…`, `/admin…`, `/.well-known…`, …) aborts boot |
| `METRICS_BIND` | `127.0.0.1:9090` | Internal listener: Prometheus `/metrics`, plus `/healthz` and `/readyz` for probes that should not reach the public port — separate from `GATEWAY_BIND`, which does not serve `/metrics`. Set `0.0.0.0:9090` for an in-cluster scrape and fence the port with a NetworkPolicy; must differ from `GATEWAY_BIND` |
| `MAX_CONCURRENT_REQUESTS` / `MAX_CONCURRENT_PER_IDENTITY` | `512` / `16` | In-flight ceilings (global → 503, per caller → 429). `0` aborts boot |
| `ANSWER_MEMORY_MIB` | `96` | Memory for answers being made and not yet read by their clients, and for what a cluster sends for them. One caller gets at most half (its share full → 429, all of it → 503), a service account with all agents behind its token included, which always suffices for one answer of the largest size. The default fits a 512 MiB container ([Memory](../initial-idea/03-mcp-tools.md#resource-safety)); boot warns when the container's limit is below this budget, what the gateway needs beside it and the rows of one database with the default pool together (493 MiB with the default). 512 MiB is the least; take 1 GiB with several databases, MongoDB or a cluster. Outside the published image also set `MALLOC_MMAP_THRESHOLD_=1048576` and `MALLOC_ARENA_MAX=2`, as the image does: glibc otherwise keeps freed buffers instead of returning them, and the budget no longer bounds the process. Anything but a whole number from `80` aborts boot |
| `STATE_DB_POOL_SIZE` | `10` | Request-path state-DB pool. `0`, or more than the concurrent-request ceiling (512), aborts boot. `1` works: pruner/GC/reaper use a separate fixed pool of 2, write fences one of 4 (opened on the first fenced call), the permissions `LISTEN` and its liveness ping 2 connections of their own, and `/readyz` one while this pool is busy. A replica therefore opens at most this many + 9. Behind a pooler, see the [pooler contract](pooler-contract.md#the-state-db-behind-a-pooler) |
| `PG_CANCEL_POOL_SIZE` | `2` | Connections in each Postgres tier's dedicated cancel pool (the pool `pg_cancel_backend` runs on, so a cancel never queues behind the queries it cancels). One per tier per database: a database with a `write_role` holds two. Integer `1`–`32`; anything else aborts boot |
| `STATE_DB_CONNECT_TIMEOUT_SECONDS` | `60` | How long boot keeps retrying the state DB (backoff 0.5 s doubling to 8 s; each attempt waits up to 5 s, never past the budget; no attempt starts with under 0.5 s left) before exiting. `0` = one attempt. Whole seconds, `0`–`3600`; anything else aborts boot. A malformed `STATE_DB_URL` or a failed migration is not retried. The gateway port opens only once the state DB is up and migrated; the probes on `METRICS_BIND` answer from the start |
| `OIDC_ISSUER` | — (required) | IdP issuer URL (OIDC discovery base). A trailing slash is ignored |
| `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | — (client id required) | Gateway's OIDC client credentials |
| `OIDC_AUDIENCE` | `OIDC_CLIENT_ID` | Expected `aud` of IdP ID tokens |
| `OIDC_REDIRECT_URL` | `http://localhost:8443/auth/callback` | Must match the IdP app's redirect URI |
| `OIDC_GROUPS_CLAIM` | `groups` | ID-token claim carrying group membership |
| `OIDC_SCOPES` | `openid email profile groups` | Space-separated scopes requested at the IdP. Must include `openid`; RFC 6749 scope characters only, anything else aborts boot. Google: `openid email profile` (it rejects an unknown `groups` scope) |
| `OIDC_GROUPS_PREFIX` | unset | Only groups starting with this prefix count, matched against `permissions[].group` / `admin.group` with the prefix removed (`dbmcp-oncall` → `oncall`). ≤128 characters, no whitespace; empty = unset |
| `OIDC_TOKEN_AUTH_METHOD` | `client_secret_post` | How the gateway authenticates at the IdP's token endpoint: `client_secret_post` (secret in the form body) or `client_secret_basic` (HTTP Basic, for IdP apps that accept only that, e.g. some Okta apps). Anything else aborts boot |
| `GROUPS_MAX_AGE` | unset | Longest a session may run on the groups read at its login, e.g. `12h` (`s`/`m`/`h`/`d`, `1m`–`366d`; anything else aborts boot). Caps each session's lifetime, and a refresh past it is refused with `invalid_grant` + `"code": "relogin_required"`, so the next login reads the user's current IdP groups. Unset = groups refresh only when the refresh chain (`REFRESH_TTL_DAYS`) ends. See [auth & SSO](../initial-idea/04-auth-sso.md#token-endpoint--post-token) |
| `GATEWAY_SUPPORT_CONTACT` | unset | One line (≤200 characters) shown on the gateway's login error pages next to the request id — an address, a channel, a URL. Empty = unset |
| `SESSION_SIGNING_KEY` | dev-only default | HMAC key for gateway-issued session JWTs — **set this in any real deploy**. Minimum 32 bytes; empty, shorter or the dev default are refused at boot |
| `ALLOW_INSECURE_SIGNING_KEY` | `false` | Local dev only: accept a short or dev-default `SESSION_SIGNING_KEY`. Refused at boot unless `OIDC_ISSUER` is a loopback URL **and** `GATEWAY_BIND` is a loopback address (the dev key is public: on a reachable listener anyone could mint bearers); logs a `WARN` when set. Strict boolean: `true`/`false`/`1`/`0`, anything else aborts boot |
| `SESSION_TTL_HOURS` | `8` | Session (access token) lifetime, `1`–`168` |
| `REFRESH_TTL_DAYS` | `1` | Absolute refresh-chain lifetime, `1`–`366`; see [auth & SSO](../initial-idea/04-auth-sso.md#token-endpoint--post-token) |
| `TLS_CERT_PATH` | — | PEM-encoded leaf cert (+ intermediates). Required unless `TLS_DISABLED=true` |
| `TLS_KEY_PATH` | — | PEM-encoded private key. Required unless `TLS_DISABLED=true` |
| `TLS_DISABLED` | `false` | Dev-only escape. `true` serves plain HTTP and emits a `WARN` log on startup. Strict boolean: `true`/`false`, `1`/`0` or `yes`/`no` (case-insensitive; empty = `false`); anything else aborts boot |
| `AUDIT_RETENTION_DAYS` | `90` | Hot-retention window for `audit_calls`, `audit_call_intents` and `permissions_audit`; the hourly pruner deletes older rows. State-DB backups and log stores (Loki etc.) keep their own retention — set them to match ([spec 07](../initial-idea/07-logging-retention.md#retention-surfaces-outside-the-gateway)) |
| `PERMISSIONS_CACHE_TTL_SECONDS` | `60` | Per-user DB-grant cache TTL; bounds how long a revoked grant is honoured on a replica that missed the invalidation. Above `300` aborts boot |
| `SESSION_CACHE_TTL_SECONDS` | `30` | Freshness window for the in-memory session cache. Bounds how long a revoked session stays honored on *other* HA replicas; `0` re-validates every request. Values above `300` are clamped to `300` with a `WARN`. See [auth & SSO](../initial-idea/04-auth-sso.md#session-tokens) |
| `SENTRY_DSN` / `SENTRY_ENVIRONMENT` | unset (disabled) / `development` | GlitchTip/Sentry error tracking; every event passes a credential scrubber |
| `RUST_LOG` | `info,sqlx::query=warn,sqlx_core::pool::inner=off` | Log filter. The last part leaves out the driver's `ERROR` for each connection a pool turns away and replaces, dozens in a failover of the state DB, which the gateway reports in one `WARN`. Invalid directives are skipped. Whatever it says, the `audit_stream` target logs at INFO and a failed boot says why (`boot`, at ERROR) |
| `GIT_SHA` | `unknown` | The commit the image was built from; the published images set it, so you normally do not. Reported as `build_info{git_sha}` on `/metrics`. Anything but 7 to 40 hex characters reads as `unknown` |

> **Shutdown.** On `SIGTERM` the gateway stops accepting work, gives in-flight requests up to 80 s (the 75 s `/mcp` request timeout + 5 s), waits up to 20 s for detached audit writes, then closes its request, fence and background state-DB pools (≤ 10 s, all at once). The `METRICS_BIND` listener serves until that is done. Give it 120 s or more, or it is killed mid-drain: `terminationGracePeriodSeconds: 120` under Kubernetes, `stop_grace_period: 120s` in Compose, `docker stop -t 120` by hand (Docker waits 10 s by default).

> **Cert rotation.** A `SIGHUP` re-reads `TLS_CERT_PATH` + `TLS_KEY_PATH` in place. The `SIGHUP` handler is installed with TLS off too, so the signal never kills the process. Send it from outside the container — the image is distroless, with no shell and no `kill`: `docker kill --signal=HUP <container>` under Docker; under Kubernetes a reload sidecar in a pod with `shareProcessNamespace: true`, or a rolling restart. In-flight connections keep their old cert until they close; new handshakes pick up the new one. Kubernetes does not send `SIGHUP` on its own, so wire the reload or a restart to the renewal yourself; the Helm chart's options are in [Kubernetes](kubernetes.md).

## Probes & metrics

Three unauthenticated ops endpoints. `/healthz` and `/readyz` are mounted alongside `/mcp` **and** on the internal `METRICS_BIND` listener (default `127.0.0.1:9090`); `/metrics` is served only on `METRICS_BIND` — never on the public listener, because its labels name every configured database:

| Endpoint | Returns | What's behind it |
|---|---|---|
| `/healthz` | `200 ok` while running; `503 shutting down` once the process catches SIGTERM/Ctrl-C. On `METRICS_BIND` also `200 starting` while boot is still connecting to the state DB | Process liveness only — does not touch the state DB |
| `/readyz` | Answers within 0.5 s: `503` once the state DB has not answered or has taken no writes (a standby) for 15 s, or never has, and during shutdown; else `200 ok`. On `METRICS_BIND` also `503 starting` until boot completes | Takes the pod out of the Service when the state DB is down, not for a short stall; no restart |
| `/metrics` (on `METRICS_BIND`) | Prometheus text exposition (`text/plain; version=0.0.4`) | See the metric catalogue below |

`METRICS_BIND` binds before boot connects to the state DB, so probes pointed at it answer during `STATE_DB_CONNECT_TIMEOUT_SECONDS` retries (liveness `200 starting`, readiness `503 starting`) — no `startupProbe` budget needed for that window. `GATEWAY_BIND` is taken before that too, so a port in use stops boot before anything is migrated, but refuses connections until the gateway serves.

### Metric catalogue

Names are fixed — dashboards and alerts are written against them. No label carries a user, email, SQL text or request id.

| Series | Type | Labels |
|---|---|---|
| `tool_calls` | counter | `tool`, `outcome` (the spec 03 code the client saw — an intent or completion write that failed shows as `audit_unavailable`), `access` (`read`/`write`/`unknown` for a call dropped before it decided) |
| `tool_calls_by_db` | counter | `db` (`server/database`), `outcome`, `access` — only calls that named a database the config holds; a name the caller made up never becomes a label |
| `query_duration_seconds` | histogram (fixed buckets 5 ms – 60 s) | `tool`, `db` (empty when the call named no configured database) |
| `audit_write_duration_seconds` | histogram (fixed buckets 1 ms – 5 s) | — |
| `audit_fallback_failures_total` | counter | — (a call's detached audit write failed, after a disconnect or after its completion write failed. The reaper records the call as `abandoned` if it committed an intent, i.e. was about to reach a target; otherwise, e.g. `list_servers`, only the log has it) |
| `audit_failure_recent` | gauge (`0`/`1`) | `kind` (`write`: an MCP tool call answered `audit_unavailable`, or an admin API request whose audit row could not be written, held 15 min; `fallback`: a detached write failed, after a disconnect or after the completion write failed, held 30 min) — `1` from a failure until the hold after the last one ends, timed on the gateway's monotonic clock; evaluated on every scrape, `0` from boot. A restart drops it, so a failure on a pod replaced before any scrape is not seen. This listener serves through the shutdown drain, so a failure during it is seen if a scrape lands before the process exits |
| `audit_abandoned_total` | counter | — (intents the reaper recorded as `abandoned`; only the lock-holding replica increments it, so `sum()` across replicas counts each once. A replica that stops right after a batch commits can leave that batch out; `audit_calls` is the authority) |
| `audit_reaper_last_success_timestamp` | gauge | — (Unix seconds of the last completed reaper sweep; alert when it falls behind) |
| `audit_reaper_last_progress_timestamp` | gauge | — (Unix seconds of the last batch a reaper sweep committed, whether or not the sweep is done or the batch had a call to record: the state DB answers and is not read-only. The first sweep after a start, and one a day, walks every retained intent, so it can move for minutes before the one above does) |
| `audit_pruner_runs_total` | counter | `result` (`ok`/`error`) |
| `audit_pruner_last_success_timestamp` | gauge (unix seconds) | — |
| `audit_stream_dropped_total` | counter | `sink` (`syslog`) |
| `requests_shed_total` | counter | `scope` (`global`/`identity`/`oauth`: a concurrency cap; `answers_global`/`answers_identity`: no memory for the answer of a read that ran) |
| `handler_panics_total` | counter | `layer` (`http`: a route handler, answered `500`; `tool_work`: a tool's work, answered and audited `internal`) |
| `pool_size` | gauge (configured max connections) | `db`, `pool_kind` (`query`/`cancel`, plus `write_query`/`write_cancel` when `write_role` is set; Mongo and Redis: `query`) |
| `pool_connections_in_use` | gauge | `db`, `pool_kind` |
| `pool_connections_idle` | gauge | `db`, `pool_kind` (Postgres and Redis; the Mongo driver does not expose it) |
| `pool_acquire_wait_seconds` | histogram (fixed buckets 0.5 ms – 5 s) | `db`, `pool_kind` — every acquire, timed-out waits included (they sit at the 5 s acquire timeout) |
| `state_db_pool_size` / `state_db_pool_connections_in_use` / `state_db_pool_connections_idle` | gauge | `pool` (`request`, `background`, `fence`: write fences, `permissions_mysql`) |
| `state_db_pool_acquire_wait_seconds` | histogram (fixed buckets 0.5 ms – 5 s) | `pool` — a connection taken every 15 s the way a request takes one, timed-out waits included; not for `fence`, which opens none before a fenced call |
| `state_db_pool_acquire_failures_total` | counter | `pool` — how many of those got no connection: timed out, or refused at once (a rotated password, DNS, TLS), which is no wait and so not in the histogram |
| `sessions_created_total` / `sessions_revoked_total` | counter | — |
| `login_failures_total` | counter | `code` (`email_unverified`, `id_token`, `idp_exchange`, `state_unavailable`) |
| `config_reloads_total` | counter | `result` (`ok`/`error`) |
| `config_reload_last_success_timestamp` | gauge (unix seconds) | — (boot load or last successful SIGHUP reload) |
| `config_info` | gauge (`1`) | `hash` (first 12 hex of the SHA-256 of the parsed config with every credential field (`password`, `write_password`, `token`, `tokens`) removed; `${…}` references are never resolved) |
| `tls_cert_not_after_timestamp` | gauge (unix seconds) | — (the served leaf certificate; absent with `TLS_DISABLED`) |
| `build_info` | gauge (`1`) | `version`, `git_sha` (`GIT_SHA` at run time, else at build time; `unknown` without either) |
| `process_start_time_seconds` | gauge (unix seconds) | — (set at boot) |
| `log_lines_dropped_total` | counter | — |

`audit_stream_dropped_total` counts only syslog deliveries that failed. The `stdout` stream sink writes through the same non-blocking log queue as every other log line, so an audit row it drops when that queue is full is counted only in `log_lines_dropped_total` — the two are not separable by metric. Every stream sink is a best-effort copy; the state DB row is the record.

Every counter is exported at `0` from boot for each stable label set — `tool_calls` for every tool × outcome, `tool_calls_by_db` for every configured database × outcome (a reload adds new databases' series) — so `increase()` sees the first event. Histograms use fixed buckets so they aggregate across replicas. Pool gauges are sampled every 15 s while the pool is open; the other gauges are re-set every minute. A gauge or histogram untouched for an hour leaves the output, so a database removed by a reload stops being reported an hour after its pool closes; counters never expire. The source of truth for names, types and labels is `src/startup/metrics/catalogue.rs`.

### k8s probes

```yaml
# METRICS_BIND=0.0.0.0:9090: it answers from the start of boot, so a long
# migration is not killed half-way. Plain HTTP.
livenessProbe:
  httpGet: { path: /healthz, port: 9090 }
  periodSeconds: 10
  timeoutSeconds: 3
# scheme: HTTPS while the gateway terminates TLS (drop it with TLS_DISABLED=true)
readinessProbe:
  httpGet: { path: /readyz, port: 8443, scheme: HTTPS }
  periodSeconds: 5
  timeoutSeconds: 3
  failureThreshold: 4
```

### Prometheus scrape

```yaml
# METRICS_BIND=0.0.0.0:9090 on the pod; port 9090 reachable only from the
# Prometheus namespace (NetworkPolicy). Never route it through the ingress.
- job_name: db-mcp-gateway
  metrics_path: /metrics
  static_configs:
    - targets: ['db-mcp-gateway.gateway.svc:9090']
```

Smoke test (from inside the pod or cluster — the public hostname returns 404):

```bash
curl -s http://127.0.0.1:9090/metrics | head
# # TYPE tool_calls counter
# tool_calls{tool="list_servers",outcome="success"} 4
# …
```
