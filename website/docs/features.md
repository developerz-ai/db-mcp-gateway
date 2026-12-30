# Features

What the gateway does today, with a pointer to the page that specifies each part. What it does not do yet is in the [roadmap](initial-idea/11-roadmap.md), what it never will in the [non-goals](initial-idea/10-non-goals.md).

## Credentials

- **The gateway holds them.** Database passwords come from environment variables or files on the gateway's side. No tool, error, log line or admin endpoint returns one ([credentials](initial-idea/05-credentials.md)).
- **Clients hold a session instead.** People get a short-lived token from their SSO login (8 hours by default, renewed for a day). Unattended agents get a [service token](usage/headless-agents.md) that opens the gateway and nothing else.
- **Rotation happens in one place.** `${FILE:…}` references are read again whenever a connection pool opens, so a changed password is picked up without a restart.

## Identity

- **Any OIDC provider** whose ID token carries a verified email and a groups claim: [Okta](deployment/idp/okta.md), [Entra ID](deployment/idp/entra.md), [Keycloak](deployment/idp/keycloak.md), [Zitadel](deployment/idp/zitadel.md), and [Google Workspace](deployment/idp/google.md) through a broker. The gateway keeps no accounts of its own and speaks no SAML or SCIM.
- **Every call has a name on it.** The audit row carries the person's subject, email and groups, or `service:<name>`. A service token can add which run it is and who asked for it; both are recorded as claims, never used for access.
- **Groups are read at login.** Someone removed from a group keeps the old one until their last session ends: up to `REFRESH_TTL_DAYS` plus `SESSION_TTL_HOURS` after the login, 32 hours by default. `GROUPS_MAX_AGE` shortens that, and an admin can end a person's sessions at once.

## Permissions

- **A grant is group × server × database × action**, in YAML that goes through review, or through the SSO-gated, audited [admin API](deployment/admin-api.md). There is no web UI for it. Nothing granted means nothing visible.
- **Four database actions.** `schema_read`, `query_read` and `query_write`, each including the one before it, and `history_read` on its own. Three more, `cluster_read`, `cluster_act` and `mint`, exist for Kubernetes and are never covered by a wildcard.
- **Four constraints.** `require_reason`, `reason_pattern`, `row_limit` and `statement_timeout_ms`. Where several grants match, the strictest limits win and the reason must match every applicable pattern ([permissions](initial-idea/06-permissions.md)).
- **A grant can end by itself.** `expires_at` is judged at every call, so access lent for one incident needs no second change.
- **Tables and schemas are the database role's job.** The gateway has no table filter: a SQL parser cannot see through views, functions or `search_path`, and the database can. Give each role exactly the tables it may read ([target roles](deployment/target-roles.md)).

## Query safety

- **Read-only by default.** On Postgres every read runs as a read-only role, in a `READ ONLY` transaction, behind a statement guard that refuses writes, DDL, several statements at once and a list of functions with side effects. MongoDB and Redis run allowlisted read commands only, whatever the grant.
- **Writes are opt-in twice.** They need a `query_write` grant and a separate write role on that database, which the gateway never creates. Then one `INSERT`, `UPDATE` or `DELETE` per call, with `dry_run` to rehearse it and [write fences](initial-idea/03-mcp-tools.md#write-fences) for work that moves between workers. Never schema changes.
- **Every query ends.** 30 seconds at most, less where the grant says so, enforced by the database and by the gateway (on Redis by the gateway alone). When the agent disconnects, the statement is cancelled on Postgres and MongoDB (through a `mongos`, if the role may).
- **Every result is bounded.** 1,000 rows unless the caller asks for more, 100,000 at most, less where the grant says so, and 32 MiB in any case. A cut result says `truncated: true`, which cap cut it and how to page on. The gateway stops reading; it does not add a `LIMIT` to your SQL. The cap limits what the agent sees, never how many rows a write changes.
- **One caller cannot take a database.** 16 calls in flight per identity, and at most all but one of a pool's connections. Its other calls wait for their turn.

## Answers an agent can act on

- **An error says what to do next.** A stable `code`, a `hint`, whether the same call is worth sending again (`retryable`) and when. A name that does not exist is answered with those that are close, a syntax error with its position ([reading an error](usage/headless-agents.md#reading-an-error)).
- **A timeout says why.** When a Postgres read runs out of time, the `hint` names the table that took it and the indexes a filter there could use, where the plan shows it within a second. From 2.11.0.
- **A needed reason is advertised when known.** Where every use of a tool requires a `reason`, the tool list marks it required. For a person whose grants may also come from the permissions store, the tool list gives a conditional hint. The call checks any required format for its target.
- **The gateway comes first.** It tells every client that connects to use it before `psql`, `kubectl exec` or a DSN, and a [Claude Code plugin](usage/prefer-the-gateway.md#2-the-claude-code-plugin) teaches the same to each project. From 2.11.0.

## Audit

- **The row is written first.** Identity, SQL, reason, row count, duration and outcome commit before the answer leaves. If the write fails, the call fails. A call the gateway refuses is recorded too. One shed for load (`429`, `503`) is a log line and a metric, unless it had already run and only the memory for its answer was missing: that one has its row.
- **A call that was cut off still shows.** An intent row commits before a target is reached, so a crash in between is recorded as `abandoned` ([logging and retention](initial-idea/07-logging-retention.md)).
- **People can read their own history** with `get_query_history`, never anybody else's. Operators query the table, or `GET /admin/v1/audit/calls`.
- **90 days by default** (`AUDIT_RETENTION_DAYS`), pruned hourly. Each row can also go to `stdout` or to a syslog receiver over UDP, TCP or TLS ([logging](deployment/logging.md)). OTLP, Kafka and archiving to object storage are not built.

## Tools

What an agent sees depends on the database's kind and on its grants; `list_servers` tells it, per database, which tools and limits apply. Arguments and answers: [MCP tool surface](initial-idea/03-mcp-tools.md).

| Tool | What it answers | Needs |
|---|---|---|
| `list_servers` | The servers and databases you can reach, with actions, tools and limits | any grant |
| `list_databases` | The same for one server | `schema_read` |
| `whoami` | Your identity, groups, session expiry and grants | nothing |
| `describe_schema` | Tables, columns, keys, indexes; `search` finds a table by a column's name | `schema_read` |
| `table_stats` | Table and index sizes, row estimates, vacuum state (Postgres) | `schema_read` |
| `db_activity` | Your own statements running right now (Postgres) | `schema_read` |
| `sample_table` | A few rows of one table | `query_read` |
| `run_query` | One statement: SQL, a MongoDB command document or a Redis command | `query_read`, for writes `query_write` |
| `explain` | The query plan, with real timings for reads if asked (Postgres) | `query_read` |
| `cancel_query` | Stops one of your own running statements (Postgres) | `query_read` |
| `advance_fence` | Records a new lease holder's epoch, so the old holder's late write is refused | `query_write` |
| `get_query_history` | Your own past queries | `history_read` |
| `k8s_get` | Kubernetes objects, cut to a list of safe fields; key names only for a Secret or ConfigMap | `cluster_read` |
| `k8s_logs` | The tail of a container's log | `cluster_read` |
| `k8s_events` | Recent events, newest first | `cluster_read` |
| `k8s_top` | CPU and memory of pods or nodes now | `cluster_read` |
| `rollout_status` | Whether a Deployment finished rolling out, or failed to | `cluster_read` |
| `logs_query` | Loki, held to one namespace | `cluster_read` |
| `metrics_query` | Prometheus, held to one namespace | `cluster_read` |
| `job_run` | Starts a CronJob the operator listed | `cluster_act` |
| `k8s_restart` | Restarts a Deployment's pods, refusing when a claim would be lost | `cluster_act` |
| `mint_kube_token` | A cluster token that ends by itself within 16 minutes | `mint` |
| `mint_secret` | Writes a random value into a Secret; the answer is its fingerprint | `mint` |

The cluster and minting tools are listed only to a caller who can use them.

## Databases

PostgreSQL, YugabyteDB, MongoDB and Redis-protocol servers (Redis, Dragonfly, Valkey, KeyDB) behind one gateway. MySQL and SQL Server are refused at boot. What differs between them: [multi-DB targets](usage/multi-db.md).

## Clusters

- **Look, act and mint are three grants**, by cluster and by namespace: read state, logs and metrics; start a listed CronJob or restart a Deployment; issue a token that ends by itself. A Secret's values are never shown ([clusters and minting](initial-idea/15-clusters-and-minting.md)).
- **A shared Loki or Prometheus stays apart.** Name the label that is this cluster's: then no call reads another cluster's logs or metrics. A Loki, Mimir or Cortex with tenants can be used too (`loki_tenant`, `prometheus_tenant`, from 2.11.0); a tenant does not replace the label ([config reference](deployment/config-reference.md#kubernetes)).

## Operations

- **One container and one Postgres** for its own state. Amd64 and arm64 images, signed, with an SBOM and build provenance ([releasing](deployment/releasing.md)). A Helm chart, a kustomize base, alerts and a dashboard ship in the repository ([Kubernetes](deployment/kubernetes.md)).
- **Replicas need no sticky routing.** Sessions and logins live in the state DB.
- **Config errors stop the boot** and name their place in the file. `--check` finds them in CI, without the secrets ([CLI](deployment/cli.md)). `SIGHUP` reloads config and certificates in place.
- **A report on how it is used.** `db-mcp-gateway report` reads the audit log and shows refusals that led nowhere, slow and abandoned calls, and grants that nobody needed ([CLI](deployment/cli.md#report-what-to-look-at-next)). From 2.11.0.
- **Probes and metrics.** `/healthz`, `/readyz` (rides out a state-DB stall of up to 15 s, counted from the first probe that fails; a target's outage never takes the gateway out of rotation) and Prometheus metrics on a listener of their own ([metric catalogue](deployment/quickstart.md#probes--metrics)).
