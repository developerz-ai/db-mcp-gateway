# Features

Comprehensive feature breakdown of db-mcp-gateway with technical benefits and implementation details.

---

## 🔐 Credential Security

### Credentials Never Leave the Gateway
- **What it does:** Database credentials are stored exclusively in the gateway's configuration and never exposed to clients or logs
- **How it works:** Clients receive JWT tokens via SSO, gateway authenticates to databases using its own credentials
- **Security benefit:** No database URLs, passwords, or connection strings ever reach AI agents or developer laptops
- **Audit benefit:** Credential rotation only required at gateway, not across every developer's machine

### Token-Based Authentication
- **What it does:** Clients authenticate via SSO and receive short-lived gateway-signed session JWTs (8h default) plus a refresh token
- **How it works:** Generic OIDC authorization-code flow with PKCE against any IdP whose ID token carries a verified `email` and a groups claim — see the [IdP guides](deployment/idp/okta.md)
- **Security benefit:** No shared passwords, tokens expire automatically, no credential cleanup required
- **Operations benefit:** SSO integration leverages existing corporate directory and group memberships

---

## 👤 Identity and Attribution

### End-to-End User Identity
- **What it does:** Every database query is attributed to the specific SSO user who initiated it
- **How it works:** The session (stored in the state DB, referenced by the JWT) carries the user identity and the group snapshot taken at login; both land on every audit row
- **Security benefit:** Complete attribution for compliance and security investigations
- **Operations benefit:** No more "who ran this query?" investigations

### Group-Based Authorization
- **What it does:** Database access granted via group memberships defined in YAML configuration
- **How it works:** Users inherit grants from all groups they belong to, evaluated per-query
- **Security benefit:** Access control follows organizational structure (teams, departments)
- **Operations benefit:** User onboarding/offboarding handled via SSO, not database permissions

---

## 🛡️ Query Safety and Resource Limits

### Read-Only Enforcement
- **What it does:** All queries default to read-only access unless explicitly granted write permissions
- **How it works:** On Postgres, every read runs as the database's read-only role inside a `READ ONLY` transaction, and a statement guard rejects writes and DDL first; Mongo and Redis targets run only allowlisted read commands
- **Security benefit:** AI agents cannot accidentally modify data, even if prompted incorrectly
- **Operations benefit:** Production data protection without monitoring every agent conversation

### Statement Timeouts
- **What it does:** Every query has an execution time limit — 30,000 ms by default, which is also the ceiling; a grant's `statement_timeout_ms` can only tighten it
- **How it works:** A gateway-side deadline on every backend, plus `SET LOCAL statement_timeout` on Postgres and `maxTimeMS` on Mongo (Redis has only the gateway deadline)
- **Performance benefit:** Prevents runaway queries from impacting database performance
- **Operations benefit:** No more "who locked up production?" incidents

### Row Limits
- **What it does:** Result sets are truncated at the effective row cap (grant `row_limit`, caller `limit`, else 1000 rows) or at a result-size cap, and flagged `truncated: true`
- **How it works:** The gateway stops returning rows at the cap — it never rewrites your SQL to add a `LIMIT`. On Postgres a **read** the adapter cuts (row cap or the 32 MiB budget) is cancelled; one cut only by the caller's `max_bytes` has already finished, and shaping just drops rows. A write with truncated `RETURNING` rows runs to completion and commits — unless it is a `dry_run`, which always rolls back — so the cap limits what the agent sees, never how many rows a write changes
- **Performance benefit:** Prevents large result sets from overwhelming network or agent context
- **Operations benefit:** Cost control on databases that charge per query byte

### Schema and Table Scoping
- **What it does:** Which schemas and tables a caller can read is decided by the target-DB role the grant connects as — there is no `allowed_schemas` / `denied_tables` grant constraint
- **How it works:** Grant each read-only role exactly the tables it may `SELECT` (`GRANT SELECT ON …`); the database enforces that for every statement, including through views, functions and `search_path`, which a gateway-side SQL parser cannot see through ([spec 06](initial-idea/06-permissions.md))
- **Security benefit:** Multi-tenant databases expose only the schemas the role was granted
- **Operations benefit:** A single database server can serve multiple security domains, one role per domain

---

## 📋 Permissions and Configuration

### YAML-Based Configuration
- **What it does:** Permissions defined in human-readable YAML reviewed via PR — or, when enabled, through the SSO-gated, synchronously audited [admin API](deployment/admin-api.md)
- **How it works:** Config file maps groups → servers → databases → actions with constraints
- **Operations benefit:** No admin UI to maintain; YAML changes tracked in git history, admin-API changes in `permissions_audit`
- **Security benefit:** Changes require code review, not ad-hoc admin panel clicks

### Granular Grant System
- **What it does:** Four-tier permission structure: group × server × database × action
- **How it works:** Each grant names one action: `schema_read`, `query_read`, `query_write` (each implies the one before it) or the standalone `history_read`
- **Flexibility benefit:** Can grant schema-only access to analysts, full access to DBAs
- **Security benefit:** Principle of least privilege enforced at technical level

### Constraint System
- **What it does:** Each grant can specify constraints: `require_reason`, `row_limit`, `statement_timeout_ms`. When several grants match, the most restrictive value of each wins
- **How it works:** Constraints evaluated per-query before execution
- **Compliance benefit:** Production queries automatically require incident ticket numbers
- **Operations benefit:** Different constraints for development vs. production environments

---

## 📊 Audit and Compliance

### Synchronous Audit Log
- **What it does:** Every database query logged before result returned to client
- **What it captures:** User identity, SQL statement, reason (if required), row count, duration, outcome
- **How it works:** Append-only log in gateway's state database, with a configurable retention TTL and an hourly pruner
- **Compliance benefit:** Complete query history for security reviews and compliance audits

### Query History API

- **Status:** Shipped via [#169](https://github.com/developerz-ai/db-mcp-gateway/issues/169). The `get_query_history` MCP tool reads from the same audit log; users see only their own queries.
- **What it does:** Lets a user retrieve their own recent queries (SQL, timestamp, duration, row count, outcome) for a configured `(server, database)`.
- **How it works:** Reads `audit_calls` rows scoped by `user_sub = $1 AND server_name = $2 AND database_name = $3` (the SSO-verified identity, never a client-supplied field). Requires the standalone `history_read` grant.
- **Privacy benefit:** Users see their own history, not teammates' queries
- **Operations benefit:** Self-service audit access reduces support burden

### Retention (hot tier + stdout/syslog streams shipped; archive and OTLP/Kafka on the roadmap)

- **What it does today:** Audit logs live in the gateway's Postgres with a configurable TTL (default 90 days) and an hourly pruner that deletes past it. Operators can also mirror every full audit row out to `stdout` or a syslog receiver via `logging.stream: [{kind: stdout}, {kind: syslog, host: ..., port: ...}]` — see [SIEM Integration](#siem-integration-stdoutsyslog-shipped-otlpkafka-on-the-roadmap) below.
- **Not shipped:** Cold-tier archive (S3/GCS/Azure) and the remaining streaming sink kinds (`otlp`, `kafka`) are [roadmap Phase 4](initial-idea/11-roadmap.md) — there is no `archive` config key yet, and the parser rejects the unshipped `stream` kinds.
- **Operations benefit:** Hot data stays fast today; cold-tier retention lands when Phase 4 ships.

---

## 🤖 MCP Integration

### Complete MCP Tool Surface

- **What it does:** Twelve MCP tools cover all database interaction patterns; sixteen more, listed only under grants of their own, cover clusters and short-lived credentials ([design](initial-idea/15-clusters-and-minting.md))
- **Tools included:**
  - `list_servers` - Enumerate target servers visible to the caller
  - `list_databases` - Enumerate available databases on a server
  - `describe_schema` - Get table/column metadata with types
  - `sample_table` - Preview data with configurable sample size
  - `run_query` - Execute SQL with safety limits; a `fence` refuses a write from a superseded lease holder
  - `advance_fence` - Record a new lease holder's write-fence epoch, so the previous holder's late write is refused
  - `explain` - Get query execution plans
  - `get_query_history` - Retrieve a user's own recent queries from the audit log
  - `table_stats` - Table and index sizes, row estimates, scan and vacuum statistics
  - `db_activity` - The caller's own statements the gateway is running right now (`run_scoped: true`: refuse unless narrowed to the caller's run)
  - `whoami` - Your identity, groups, session expiry and grants
  - `cancel_query` - Cancel one of the caller's own running statements by `request_id` (same `run_scoped`)
  - `k8s_get` - Kubernetes objects; a Secret answers its key names only
  - `k8s_logs` - The tail of a container's log
  - `k8s_events` - Recent events, newest first
  - `k8s_top` - Current CPU and memory of pods or nodes
  - `rollout_status` - Whether a workload finished rolling out
  - `logs_query` - Loki, confined to a namespace
  - `metrics_query` - Prometheus, confined to a namespace
  - `k8s_restart` - Rolling restart of a workload
  - `k8s_scale` - Set a replica count
  - `k8s_delete_pod` - Delete a pod its controller replaces
  - `argocd_sync` - Apply what an Argo CD Application already tracks
  - `job_run` - Start a listed CronJob now
  - `k8s_exec` - Run a listed command in a container
  - `mint_kube_token` - A cluster token for a listed service account, at most an hour
  - `mint_secret` - A random value written into a Secret, answered by fingerprint
  - `release_mints` - End every token the run was given

### Multi-Database Support
- **What it does:** Single gateway instance fronts PostgreSQL, YugabyteDB (YSQL, as a Postgres target), MongoDB and Redis-protocol targets (Redis, Dragonfly, Valkey, KeyDB). MongoDB and Redis are read-only; MySQL/MSSQL are rejected at boot — see [multi-db](usage/multi-db.md)
- **How it works:** Abstracted database drivers with unified MCP interface
- **Operations benefit:** One deployment serves mixed database environments
- **Workflow benefit:** AI agents can cross-reference data across database types

### Claude Code Optimization
- **What it does:** Dedicated integration patterns for Claude Code (Anthropic's AI coding agent)
- **Features:** Project-scoped configs, automatic SSO flow, query attribution in conversations
- **Developer benefit:** `claude mcp add` and start querying, no manual authentication

---

## 🏗️ Deployment and Operations

### Small Deployment Footprint
- **What it does:** Gateway runs as a single Docker container with one Postgres dependency (plus your IdP)
- **How it works:** `docker pull` + YAML config + Postgres state database
- **Operations benefit:** No complex multi-service deployments or Kubernetes clusters required
- **Testing benefit:** Easy to run locally for development and testing

### Health and Readiness Endpoints
- **What it does:** `/readyz` endpoint for load balancer health checks (state-DB reachable + not shutting down); `/healthz` is a plain liveness probe (200 if the binary is up)
- **How it works:** `/readyz` returns 200 when the gateway's **state DB** answers `SELECT 1` within 2 s, 503 otherwise or while shutting down. It does not probe target databases — a target outage shows as `unavailable` on tool calls, not as an unready pod
- **Operations benefit:** Standard load balancer integration for high availability

### Tested Release Images
- **What it does:** Every `v*` git tag publishes the multi-arch image CI already built and tested for that commit
- **How it works:** The release re-tags the tested per-arch images (amd64 + arm64) by digest; it rebuilds only when no tested image exists. Builds are pinned (`--locked`, digest-pinned base images) but not bit-for-bit reproducible
- **Security benefit:** Pin production to an exact version tag or digest; the moving `latest`, `X` and `X.Y` tags only ever move forward ([releasing](deployment/releasing.md))
- **Operations benefit:** Consistent behavior across development, testing, and production

---

## 🔌 Enterprise Integration

### SSO Integration
- **What it does:** SSO via any OIDC-compliant identity provider — the gateway speaks generic OIDC, not provider-specific integrations
- **Security benefit:** No user accounts to manage, leverage existing corporate directory
- **Operations benefit:** User onboarding/offboarding handled centrally, not per application

### SIEM Integration (stdout/syslog shipped; OTLP/Kafka on the roadmap)

- **What it does today:** `logging.stream: [{kind: stdout}]` emits every full audit row as a distinct `target: "audit_stream"` tracing event — separate from the gateway's own operational logs (application logs are JSON-per-line to stdout too, but that's an operational log, not an audit export, and doesn't satisfy this on its own). `logging.stream: [{kind: syslog, host: ..., port: ...}]` sends the same row as an RFC 5424 message over UDP, fire-and-forget — a broken or unreachable receiver never delays or fails the agent's request.
- **Not shipped:** `otlp` and `kafka` sink kinds — the config parser rejects them; [roadmap Phase 4](initial-idea/11-roadmap.md). This list mirrors the retention spec's [`Storage` table](initial-idea/07-logging-retention.md#storage).

### Multi-Cloud Archive (roadmap, not shipped)

- **What it will do:** Archive audit logs to S3, Google Cloud Storage, or Azure Blob Storage past the hot-tier retention window
- **Status:** No archive exporter is implemented and there is no `archive` config key; [roadmap Phase 4](initial-idea/11-roadmap.md).

---

## 🎯 Platform Features

### Time Windows (roadmap, not shipped)
- **What it will do:** Let a grant apply only within a time range (e.g. business hours)
- **Status:** No `time_window` constraint exists yet — the parser rejects it; see the [roadmap](initial-idea/11-roadmap.md)

### Reason Requirement
- **What it does:** Production grants can require human-readable reason per query
- **How it works:** Gateway rejects queries without reason, reason stored in audit log
- **Compliance benefit:** Every production query tied to incident ticket or user story
- **Operations benefit:** Audit reviews can quickly understand query context

### Constraint Evaluation
- **What it does:** All constraints evaluated before query execution, fast rejection
- **How it works:** Grant match, action and `require_reason` are checked before the database is touched; row limits and timeouts bound the query as it runs
- **Performance benefit:** Invalid queries rejected without database round-trip
- **Operations benefit:** Clear error messages help users understand permission boundaries

---

## 🚫 Security by Design

### No Admin UI
- **What it does:** Permissions change only through reviewed YAML or the SSO-gated admin API — there is no web interface
- **Security benefit:** Every admin-API change commits a `permissions_audit` row in the same transaction, or does not happen
- **Operations benefit:** YAML changes have code review and git history; API changes have an audit row naming the admin

### No Credential Exposure
- **What it does:** Database credentials never appear in logs, error messages, or API responses
- **Security benefit:** Logs can be safely shared without redaction
- **Operations benefit:** Debugging and support without credential exposure risks

### No Self-Elevation
- **What it does:** Agents cannot grant themselves additional permissions
- **How it works:** Permission evaluation happens server-side, agents cannot modify gateway config
- **Security benefit:** AI agents limited to defined grants, cannot escape constraints
- **Operations benefit:** Prompt injection cannot expand the agent's server-side permissions or bypass grant constraints
