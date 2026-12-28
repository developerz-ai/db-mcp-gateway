# 09 — Deployment

How the gateway is shipped, configured, run and stopped: the image and chart, the topologies it supports, its probes and metrics, and its shutdown.

## Distribution

- **OCI image**: `ghcr.io/developerz-ai/db-mcp-gateway:<version>` on GitHub Container Registry (also pushed to DigitalOcean's registry). Multi-arch (amd64, arm64). Distroless Debian base (glibc and the CA certificates; no OpenSSL, no shell, no `kill`, no `curl`), running as `nonroot`. One binary inside. Public, free, no Docker Hub rate limits.
- **Release trigger**: pushing a `v*` git tag fires `.github/workflows/release.yml`, which re-tags the multi-arch image `ci.yml` already built and tested for that commit in both registries, publishes the Helm chart, and cuts a GitHub Release with auto-generated notes. Then it lists a stable release, never a prerelease, in the official MCP registry (`server.json`); a failure there does not touch the release.
- **GitHub Releases**: release notes pointing at the image tags. No standalone binaries are attached — build from source (`cargo build --release`) if you need one outside a container.
- **Helm chart / kustomize base**: `deploy/helm/db-mcp-gateway` and `deploy/kustomize/base` in this repository, versioned with the image (`appVersion` is the crate version, pinned by `tests/deploy_catalogue.rs`); `release.yml` publishes the chart, once the release's image is published (so only for a tag on `main` whose CI run is green and whose image exists), as a cosign-signed OCI artifact, `oci://ghcr.io/developerz-ai/db-mcp-gateway/charts/db-mcp-gateway`, at the release version (a path of its own, never the image's; GHCR only). Kubernetes ≥ 1.30 (the `preStop` hook is the native `sleep` action — the image has no shell). Grace period ≥ 130 s (10 s preStop + 120 s for the [shutdown](#shutdown)), readiness on the gateway port, startup and liveness on the metrics listener (it answers while boot waits for the state DB and migrates, so the kubelet never kills a migration), an optional pre-upgrade Job that runs `--check` with the release's own image, config and secret mounts (`configCheck.enabled`), the `restricted` security context, a NetworkPolicy, ServiceMonitor and a PrometheusRule built from `deploy/prometheus/rules.yaml`. Guide: [Kubernetes](../deployment/kubernetes.md).
- **Examples**: `examples/` in this repository (`docker-compose.yml`, `gateway.yaml`). Provisioning SQL per engine lives in the docs ([target roles](../deployment/target-roles.md)), not as shipped templates.

## Minimum viable deployment

```yaml
# docker-compose.yml — minimal
services:
  gateway:
    image: ghcr.io/developerz-ai/db-mcp-gateway:latest
    ports: ["8443:8443"]
    environment:
      STATE_DB_URL: postgres://gateway:${STATE_DB_PW}@state-db:5432/gateway
      OIDC_ISSUER: ${OIDC_ISSUER}
      OIDC_CLIENT_ID: ${OIDC_CLIENT_ID}
      OIDC_CLIENT_SECRET: ${OIDC_CLIENT_SECRET}
      OIDC_REDIRECT_URL: https://${GATEWAY_HOST}/auth/callback
      SESSION_SIGNING_KEY: ${SESSION_SIGNING_KEY}   # >= 32 bytes
      TLS_CERT_PATH: /etc/gateway/tls/tls.crt
      TLS_KEY_PATH: /etc/gateway/tls/tls.key
    volumes:
      - ./config.yml:/etc/gateway/config.yml:ro
      - ./tls:/etc/gateway/tls:ro
    depends_on: [state-db]

  state-db:
    image: postgres:16
    environment:
      POSTGRES_DB: gateway
      POSTGRES_USER: gateway
      POSTGRES_PASSWORD: ${STATE_DB_PW}
    volumes:
      - state-db-data:/var/lib/postgresql/data

volumes:
  state-db-data:
```

That's the whole thing: each variable above is one boot refuses to start without (the redirect URL is one login breaks without). It exposes 8443 with the gateway's built-in TLS; behind a TLS-terminating proxy on a trusted network, replace the two cert variables with `TLS_DISABLED=true`. The full walkthrough is the [deployment quickstart](../deployment/quickstart.md#4-bring-it-up-with-docker-compose).

## Provisioning the target databases

The repo ships no SQL templates; the per-engine recipes (Postgres, YugabyteDB, MongoDB, Redis) are in [target roles](../deployment/target-roles.md). For Postgres (`app_owner` = the role that owns the tables):

```sql
-- run once per database the gateway will access
create role mcp_gateway_prod_app_ro with login password :'pw';
grant connect on database app to mcp_gateway_prod_app_ro;
grant usage on schema public to mcp_gateway_prod_app_ro;
grant select on all tables in schema public to mcp_gateway_prod_app_ro;
alter default privileges for role app_owner in schema public
  grant select on tables to mcp_gateway_prod_app_ro;
alter role mcp_gateway_prod_app_ro set statement_timeout = '30s';
alter role mcp_gateway_prod_app_ro set idle_in_transaction_session_timeout = '60s';
```

Operators run this with their own admin credentials. The gateway never gets superuser.

**Write tier.** A database that should accept `query_write` gets a *second* role holding only the data privileges it needs, declared as `write_role` / `write_password` next to the read `role`. The gateway never creates or widens it (MUST #3); reads keep using the read-only role.

```sql
create role mcp_gateway_prod_app_rw with login password :'pw';
grant connect on database app to mcp_gateway_prod_app_rw;
grant usage on schema public to mcp_gateway_prod_app_rw;
grant select, insert, update, delete on table orders, order_items to mcp_gateway_prod_app_rw;
alter role mcp_gateway_prod_app_rw set statement_timeout = '30s';
```

Table scoping is these grants — the gateway has no table allow/deny list ([06-permissions](06-permissions.md)).

## State DB

Co-deployed Postgres. Tiny — audit log is the bulky table and it's pruned (see [07-logging-retention](07-logging-retention.md)). One disk, hourly backups, nothing exotic. Can be the host's existing Postgres if there's a good reason; not recommended because mixing security-sensitive audit data with general app data is asking for trouble.

## TLS

- Gateway terminates TLS in-process via rustls. Reads cert + key paths from `TLS_CERT_PATH` / `TLS_KEY_PATH`.
- Refuses to boot without TLS unless `TLS_DISABLED=true` (dev-only escape; loud `WARN` log on every startup).
- `SIGHUP` reloads the cert + key from the same paths without dropping live connections — rustls re-reads the handshake material atomically, in-flight sessions keep the old cert until they close. Matches cert-manager's rotation contract.
- Reload failures (malformed PEM after a swap, wrong permissions) log the error and keep the previous cert serving; the next `SIGHUP` retries.
- In a Kubernetes deployment, cert-manager mounts the cert as a `Certificate` resource. Cert-manager does NOT send `SIGHUP` itself — a reload controller (e.g. `stakater/reloader`) or a lifecycle/sidecar hook must be wired in to translate the renewal into a `SIGHUP` on the pod. Without that wiring the gateway will keep serving the previous cert until restart.
- For docker-compose without cert-manager, mount your PEMs into the container and `docker kill --signal=HUP <container>` after rotating them. The distroless image has no `kill` binary, so `docker exec … kill` does not work.

## Networking

Two paths must be open:

| From | To | Why |
|---|---|---|
| Developer laptop | Gateway | Agents talk to gateway over HTTPS |
| Gateway | Target DBs | Gateway connects to each DB on its port |
| Gateway | IdP | OIDC discovery, code exchange, JWKS |
| Gateway | State DB | Sessions, audit, permissions |
| Gateway | Syslog receiver (optional) | `logging.stream` syslog sink |

`POST /mcp` validates `Origin` (MCP Streamable HTTP, against DNS rebinding): a request without one passes (non-browser agents), one whose `Origin` is not a bare `scheme://host[:port]` (checked on the raw header before URL parsing: a path, even `/` or `/.`, a `\`, userinfo, whitespace or non-ASCII is refused — the same rule as a listed entry) or not in `MCP_ALLOWED_ORIGINS` — or, on a loopback bind, not a loopback origin — gets `403` before authentication, with no audit row and a `WARN` log line carrying the request id and the reason, never the header value (it may carry URL credentials). A request with more than one `Origin` header is refused the same way, even when the first is allowed.

Behind a reverse proxy, set `TRUSTED_PROXIES` to the proxies' addresses: when the TCP peer is one of them, the audit row's `ip` is the right-most `X-Forwarded-For` hop that is not itself a trusted proxy. Hops are split as bytes, so a non-ASCII entry a client forged does not hide the hops proxies appended after it; a hop that is not an IP (non-UTF-8 included) ends the walk at the trusted hop before it — the gateway records the proxy rather than guess past it. An IPv4-mapped IPv6 entry (`::ffff:10.0.0.0/104`) keeps its IPv6 prefix length and matches the IPv4 peers it maps; only such an entry (inside `::ffff:0:0/96`) matches an IPv4 peer — a plain IPv6 range like `::/0` trusts no IPv4 peer. Unset, `ip` is the TCP peer and `X-Forwarded-For` is ignored.

No secrets-backend or object-storage path is needed today: secrets arrive as env vars or mounted files (`vault:` / `aws-sm:` / `gcp-sm:` refs abort boot), and there is no archive exporter ([11-roadmap](11-roadmap.md) phase 4).

Run the gateway in the network segment that already reaches the DBs. Most installs put it next to existing internal tools.

## Connection pooling and proxies

Rule: When fronting databases with a connection pool proxy (e.g. pgcat), route the gateway through the proxy endpoint and set TLS based on network scope.

| Scenario | `config.servers[*].host` | `port` | `tls` | Notes |
|---|---|---|---|---|
| Direct to Postgres (no proxy) | `prod-rw.db.example.com` | `5432` | `required` | Standard database connection. |
| Via cluster-internal proxy (Kubernetes) | `pgcat.pgcat.svc.cluster.local` | `6432` | `insecure` | Gateway → proxy → DB legs are mesh traffic; TLS terminates at the gateway or its ingress. Boot logs one `WARN` per `tls: insecure` server. |
| Via cloud-managed proxy (RDS Proxy) | `prod-proxy.proxy.us-east-1.rds.amazonaws.com` | `5432` | `required` | Encryption in-transit expected; network isolation managed by cloud provider. |

What the gateway needs from the proxy (transaction-mode prepared statements, one Postgres server per endpoint for cancellation, the configured role passed through) is the [pooler contract](../deployment/pooler-contract.md). Verify the proxy endpoint and port with your infrastructure team. Proxy unavailability will appear in the gateway's startup logs and connection-attempt logs, or the proxy's own health endpoint — not in the gateway's `/readyz` probe (which only checks state DB reachability and the shutdown flag).

## Replicas

Run as many replicas as you like behind a plain load balancer: no route needs sticky sessions. Sessions, refresh tokens, audit, permissions and the OAuth bridge's login state (pending logins, consents and authorization codes, migration 0022) all live in the shared state DB, so each step of a login may land on a different replica. Every replica must run with the same `SESSION_SIGNING_KEY` and the same `OIDC_REDIRECT_URL` (the load balancer's `/auth/callback`): bearers and the IdP-side login secrets are derived from the key, and the IdP sends every login back to that one URL. See [02-architecture §HA](02-architecture.md#ha).

## Upgrades

- Containers: tag-pinned pulls; the operator bumps the tag and redeploys.
- Migrations: the gateway runs its own state-DB (and MySQL permissions-store) migrations on startup. They follow expand/contract: a migration that drops or narrows an object ships only in a release after the one that stopped using it has run everywhere, so release N-1 runs on schema N. An image therefore boots on a schema a newer release migrated, skipping the versions it does not know and logging `schema was migrated by a newer gateway release`. That makes a one-release rollback an image swap (from 2.0.3). A migration that already ran and was later edited (checksum mismatch) still refuses boot. Procedure: [upgrading-to-2 §Rollback](../deployment/upgrading-to-2.md#rollback).
- Rolling from 2.3.x or earlier to the release with migration 0022: older replicas keep pending logins, consents and authorization codes in process memory and never read the shared tables, so while both versions serve traffic a login started on one version and continued on the other fails. Each such step fails cleanly and nothing is issued: an IdP callback whose `state` the replica does not know shows the "Login session expired" page (400), a consent link it does not know the "Authorization not completed" page (400), and `/token` with a code it does not know answers `400 invalid_grant` — the client restarts authorization. Established sessions and refresh tokens are unaffected. To avoid even that, finish the rollout before users log in again, or scale to one replica (or pin login routes `/authorize`, `/auth/*`, `/token` to one version) for the rollout window; once every replica runs the new release no route needs sticky routing.
- Config compatibility: there is no deprecation window, except for [the few mistakes a 2.x only warns about until 3.0](08-config.md#refused-from-30). An unknown or renamed YAML key aborts boot with a `line:column` pointer, so a config change that drops or renames a key is a breaking change, listed in the release notes and the upgrade guide. The other direction holds too: an image refuses a key or value a later release added, so the image rolls out before the config that needs it. `--check --no-secrets`, run by the image that will be deployed, answers it before the rollout ([operator CLI](../deployment/cli.md#in-ci-against-the-image-you-deploy)). Procedures: [operations](../deployment/operations.md).

## Observability

- `/healthz` (liveness) — 200 while the process runs, whatever the state DB does; 503 once it is shutting down.
- `/readyz` (readiness) — answers within 0.5 s. 503 once the state DB has not answered or has taken no writes (a standby, after a failover) for 15 s, or never has, and during shutdown; 200 otherwise. The state DB is asked only when a checker asks, so the 15 s run from the first probe it fails, whatever the checker's interval. Every replica shares the state DB, so a shorter stall must not take them all out of rotation: a ready gateway answers with a retryable error instead.
- Boot retries an unreachable state DB with backoff for `STATE_DB_CONNECT_TIMEOUT_SECONDS` (default 60 s), then exits. The gateway port is taken before that, so that one already in use stops boot with nothing migrated. It opens only after the state DB is up and migrated: until then connections to it, probes included, are refused.
- `/metrics` (Prometheus) on its own listener, `METRICS_BIND` (default `127.0.0.1:9090`) — not on the public listener, whose hostname returns 404 for it. Catalogue: [deployment quickstart](../deployment/quickstart.md#metric-catalogue); the source of truth is `src/startup/metrics/catalogue.rs`, pinned to the emit sites by a test.
- `/healthz` and `/readyz` are also served on `METRICS_BIND`, so probes need not reach the public port. That listener binds before boot reaches the state DB: until boot completes it answers liveness `200 starting` and readiness `503 starting`. Point startup and liveness probes there: asked on the public port, a migration that outlasts the `startupProbe` is killed half-way, on every restart.
- A boot that fails logs one `ERROR` record on the same stdout stream, whatever `RUST_LOG` says: `message: "gateway failed to start"`, a stable `code`, the `cause`, a `remedy`, the config path and the running version ([logging](../deployment/logging.md#boot-failures)). The typed errors carry no secret and the credential masker runs over the text. Nothing goes to stderr unless it is a terminal. The exit code is `1`.
- Metric contract: no label carries a user, email, SQL text, request id or host; a `db` label is a configured `server/database`, never a caller-typed name. Every counter is exported at `0` from boot for each stable label set (per tool × outcome, and per configured database × outcome — a reload adds new databases), so `increase()` sees the first event. Target pools (every adapter) and the state DB pools publish size, in-use and idle gauges, sampled every 15 s while the pool is open, plus an acquire-wait histogram: per acquire for a target pool, a probe every 15 s for a state DB pool (`state_db_pool_acquire_wait_seconds`; a probe that got no connection counts in `state_db_pool_acquire_failures_total`, and one refused at once only there, since nothing was waited for). The fence pool has the gauges and no probe, which would open a connection for writes nobody may send. Gauges that change only on an event — `build_info`, `process_start_time_seconds`, `config_info{hash}`, `config_reload_last_success_timestamp`, `tls_cert_not_after_timestamp`, `audit_pruner_last_success_timestamp` — are re-set every minute, so the exporter's one-hour idle eviction (which retires a removed database's series) never drops a live value.
- `audit_failure_recent{kind}` is `1` from a failed audit write until 15 min (`write`: an MCP tool call refused `audit_unavailable`, or an admin API request whose audit row — `permissions_audit` for a write, `audit_calls` for an audited read — could not be written or committed) or 30 min (`fallback`: the detached write of a call's row failed, after a disconnect or after its completion write failed) after the last one, else `0`, exported from boot. The gateway times it on its monotonic clock and evaluates it on each scrape, so a failure shows on the next scrape, a late first scrape still alerts while the hold lasts, and no wall clock moves it. After a `fallback` failure the reaper can record only calls that committed an intent (as `abandoned`); a call without one — `list_servers`, `list_databases`, `get_query_history`, `whoami`, or any call that ended before or at its intent — has no audit row, only log lines. Roll the image before the rules: 2.4.1 and older lack the gauge and keep only `increase()`, so a failure before such a replica's first scrape is missed; `GatewayOlderThanRules` names one that stays up 15 min (2.4.0 and newer: older images export no `build_info`). The alerts on it look at the last 5 min of scrapes, so they clear up to 5 min after the hold, plus one evaluation interval. One failure warns (`GatewayAuditWriteFailed`). The page (`GatewayAuditUnavailable`) waits until it is not a stall that has passed: the reaper has committed nothing for 4 min, or most calls have been refused for more than about 2 min, counted anew once most are answered. It does **not** cover a failure no scrape saw while its hold lasted (a pod replaced or restarted first, as the hold is in memory; a later first scrape; a longer scrape outage; a failure while the pod drains that no scrape reaches before the process exits, or after Prometheus dropped the terminating pod from its targets). An admin API failure sets the gauge but counts in no `tool_calls` series. An admin request that fails before its audit row (the state DB cannot open a transaction) and a concurrency `409` set nothing.
- `PG_CANCEL_POOL_SIZE` (default 2, `1`–`32`) sizes each Postgres tier's cancel pool; out of range aborts boot.
- Structured JSON logs to stdout; `RUST_LOG` defaults to `info,sqlx::query=warn,sqlx_core::pool::inner=off`: without the statements the driver logs, and without its line for each connection a pool replaces. A value of your own replaces all of it. Two targets are on whatever it says: `audit_stream`, and `boot`, the record of a failed start. No `RUST_LOG` turns on the SQL parser's lines or Postgres notices: both carry statement text or row values a caller's function raised.

## Shutdown

The signal handlers are installed first thing in boot: in its container the gateway is PID 1, for which the kernel drops a signal that has no handler, so a `SIGTERM` sent while boot waited for the state DB used to be lost and the pod served on until `SIGKILL`. A signal during that wait ends the process at once, exit code `0`. A `SIGHUP` during it is kept, and the config read again once the gateway serves.

A new connection has 30 s to send the head of its first request. A head may take 64 KiB over HTTP/1.1 and 32 KiB over HTTP/2, where a connection has at most 100 requests open; a longer one is answered `431`. That holds an OIDC token of 16 KiB with all that proxies add. An idle HTTP/1.1 connection is closed after 61 minutes: a proxy in front has to give its idle connections up earlier (Envoy's hour is the longest common default), or a request it sends in that moment fails. A later head that never ends has no limit of its own: its connection is closed with the idle ones, after the same 61 minutes.

Over HTTP/2 a client not heard from for 60 s is sent a ping, and its connection is closed when no answer comes within 2 minutes: its host is gone. HTTP/2 libraries answer by themselves, also while a call takes its full 75 s, so nobody who is there loses a call. A client in the middle of a head cannot answer, so that ping also ends a head that never does. A client that goes on answering keeps its connection, idle and without a login: there is no limit on its age, nor on the number of connections. Each costs the gateway a socket and its buffers and nothing else, since permits, pool connections and answer memory belong to requests: measured without TLS, about 16 KiB when idle and 90 KiB with the largest head under way. The `METRICS_BIND` listener holds its connections to the same limits, and cuts off an answer nobody reads as the public one does. Where strangers can reach the port, limit connections per client in the proxy or load balancer in front. A listener that cannot accept, as with too many open files, logs a `WARN` with the number of failures, at most once a minute.

`SIGTERM` flips `/healthz` and `/readyz` to 503, stops background loops, and gives in-flight requests an 80 s drain window: the 75 s `/mcp` request timeout (caller pool-share wait 5 s + target pool acquire 5 s + statement ceiling 30 s + two audit writes of 15 s + 5 s slack, out of which opening the target's transaction comes) plus 5 s, so a call that times out still writes its outcome row. A read may wait longer than 5 s for its share, until 20 s after its request began ([02 §Concurrency](02-architecture.md#concurrency)). That is what the 75 s leave when all that can follow is set aside: 2 s for idle connections that turn out dead, 5 s for a new one, 30.5 s of statement, 1 s to look why it ran out of time, 1.5 s to make the answer and 15 s for the outcome row. The gateway computes the 20 s from these, so changing one moves it, and it does not build if they do not fit. A write keeps to 5 s for its share: with 2 + 5 s to a connection and 30.5 s of statement it takes at most 42.5 s, which a fenced one begins at most 30 s into its request, when its turn on the key has come. The permissions `LISTEN`/`NOTIFY` listener stays up through the drain, so a revoke announced during shutdown still reaches this replica's cache. So do the metrics — listener, recorder upkeep, pool samplers — until the pools are closed, so an audit write that fails during the drain can still be scraped; that adds no time to the shutdown. Detached audit writes then get up to 20 s, and the state-DB pools (request, fence, background) close together (≤ 10 s; the listener's connections end with the drain). Worst case 80 + 20 + 10 = 110 s, plus the error-tracker flush (2 s): `terminationGracePeriodSeconds` must be ≥ 120 (plus any preStop sleep). A test holds the chart's default to that sum. `SIGHUP` never terminates the process — the handler is installed whether TLS is on or off.

See [11-roadmap](11-roadmap.md) for what's deferred (k8s operator, multi-replica leader election, etc.).
