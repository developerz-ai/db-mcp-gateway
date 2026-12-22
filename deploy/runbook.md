# db-mcp-gateway runbook

One section per alert in [`prometheus/rules.yaml`](prometheus/rules.yaml) (each alert's `runbook_url` points at its heading here) and one per outcome code an agent or an `audit_calls` row can carry. Metric names, types and labels: `src/startup/metrics/catalogue.rs`. `tests/deploy_catalogue.rs` fails when an alert has no section here or a section names an unknown series.

Most first checks read the audit log in the state DB. A query to start from (read-only role; never paste `sql` output into a ticket without reading it first):

```sql
select occurred_at, request_id, user_email, tool, server_name, database_name, outcome, error_message
from audit_calls
where occurred_at > now() - interval '30 minutes' and outcome = '<code>'
order by occurred_at desc
limit 50;
```

Every agent-facing error carries a `request_id`; it matches `audit_calls.request_id` and the `request_id` field of the gateway's log lines.

## Alerts

### GatewayAuditUnavailable

**Means.** The gateway keeps refusing calls: it cannot write their audit rows, and audit is synchronous (MUST #4), so nobody gets an answer. A refusal alone raises only [GatewayAuditWriteFailed](#gatewayauditwritefailed). This one pages when the refusal is not a stall that has passed, for one deployment (`job`, `namespace`, `service`), because either
- the reaper has committed nothing for 4m, or never has: it works on the same state DB every 60 s, so the state DB is unreachable or wedged, or its role lost a right on the audit tables; or
- most calls have been refused for more than about 2m, whichever tools and pods they hit: the state DB answers but takes no audit row (a full disk). A call that was answered has its row, so single refusals among answered calls do not page, nor do two bursts when most calls between them were answered. A single answered call may not be enough: Prometheus sees it together with the refusals of the same scrape. On a gateway with hardly any calls two refusals minutes apart can be most of them.

It pages 3m to 7m into an outage, with at least one refused call. It clears
- in the first case when the reaper commits again, however long that takes, unless Prometheus itself was away for more than 5m in between: then it can clear too early. Refusals stop long before that: about 35 s into the outage `/readyz` has taken the pods out of the Service, and callers get the ingress's 503 instead. So no new refusals does not mean it is over;
- in the second case once most calls are answered again, or 15m after the last refusal while nobody calls. That is no proof: make a call.

**Does not cover.**
- An outage that starts while nobody calls: no call is refused before the pods leave the Service. [GatewayStateDbPoolWait](#gatewaystatedbpoolwait) and then [GatewayAuditReaperStale](#gatewayauditreaperstale) warn.
- Admin API writes failing alone, with the sweeps running: only [GatewayAuditWriteFailed](#gatewayauditwritefailed) fires.
- Refusals more than 15m apart while the sweeps run, and the second case at a scrape interval over 1m.
- Half of the calls refused or fewer while the sweeps run (one pod of several that cannot write): [GatewayAuditWriteFailed](#gatewayauditwritefailed) and, over 5 %, [GatewayToolServerErrorRatio](#gatewaytoolservererrorratio) warn.

**Holds too long.** With an image before 2.10, which reports only whole sweeps: after every pod restarted, the new reaper first walks all retained intents. On a very large audit log that takes minutes: if calls succeed again, it is this.

**First checks.**
- `/readyz` on each replica (`503` = the state DB has not answered, or has taken no writes, for 15 s, or never since the pod started). `error_class=io/ReadOnlyFilesystem` in the logs, once per pool, is the second case: the gateway reaches a standby, so check where the state DB's name points after a failover. The calls refused meanwhile log `pool_timed_out`. Ready pods that refuse calls point at a lost grant or a full disk.
- State DB health: connections (`max_connections`), disk full, a failover in progress, a read-only primary.
- Gateway logs at `ERROR` with `audit write failed`: `class` names the cause (`database/<SQLSTATE>` for a lost grant or a full disk, `pool_timed_out`, `timeout`).
- `state_db_pool_connections_in_use / state_db_pool_size` and [GatewayStateDbPoolWait](#gatewaystatedbpoolwait) — a saturated request pool waits, then fails the write.

**Fixes.** Restore the state DB (free disk, raise `max_connections`, finish the failover). After an upgrade, re-run the role grants in [operations: state DB roles](../website/docs/deployment/operations.md#state-db-roles) — a new table without grants refuses inserts. Raise `STATE_DB_POOL_SIZE` when the pool is the bottleneck. Never disable audit to restore service.

### GatewayAuditWriteFailed

**Means.** The durability of an audit row could not be confirmed. Tool calls were answered `audit_unavailable` (the intent row or the completion row failed), or admin API requests failed. An admin write answers `500 internal` when its audit insert, the cross-replica NOTIFY in the same transaction, or the commit failed: it is rolled back, unless only the reply to its commit was lost, so check `permissions_audit` by request id before repeating it. An audited admin read answers `503 audit_unavailable`. Audit is synchronous (MUST #4), so those callers got no answer. One refusal is enough: a state DB that stalled for a few seconds and recovered leaves this warning and nothing else. While it goes on, [GatewayAuditUnavailable](#gatewayauditunavailable) pages.

**How long it fires.** The alert looks at every scrape of the last 5m, not just the latest, so it clears up to 5m after its cause does, plus one evaluation interval (an evaluation just before the last such scrape leaves the window keeps it until the next one).
- *Process still running.* The replica holds `audit_failure_recent{kind="write"}` at 1 for 15m after its last refusal, timed on its monotonic clock (no wall clock matters), so the alert clears 15m to 20m after the refusal, plus one evaluation interval. A refusal before Prometheus first saw the pod, which `increase()` cannot see, still fires when the first scrape comes within the 15m.
- *Pod replaced or restarted.* The hold is in memory and goes with the process. If a scrape saw it, the alert clears within 5m of the last such scrape, as does `increase()` over 5m, plus one evaluation interval. A resolve right after a rollout or a crash is not proof the state DB recovered; check `/readyz` and the logs.
- *Image 2.4.1 and older* has no gauge, only `increase()`: a refusal before its first scrape is missed ([GatewayOlderThanRules](#gatewayolderthanrules)).

**Does not cover.**
- A failure no scrape saw while its hold lasted: the pod was replaced or restarted first, its first scrape came later than the hold, or a scrape outage (or Prometheus outage) outlasted it. Gateway logs and, for calls with an intent, [GatewayAuditAbandoned](#gatewayauditabandoned) remain.
- A failure at the very end of a shutdown: the metrics listener serves through the drain of in-flight calls (up to 80 s), of detached audit writes (up to 20 s) and the pool closes, then stops with no linger, so one after the last scrape is not seen. A draining pod is scraped only while it stays a target: the chart's and the kustomize base's metrics Service sets `publishNotReadyAddresses` for that. Images 2.6.0 and older stop the listener at `SIGTERM`.
- Scrape or rule evaluation intervals of 5m or more: nothing may fall inside the 5m window. Keep both at 2m or less (the chart scrapes every 30 s).
- A failure before the first scrape of an image without the gauge (2.4.1 and older).
- Admin API failures on images 2.6.0 and older, which set no gauge for them. On later ones they set `audit_failure_recent` but are not in `tool_calls`, so the gauge is their only signal. A deadlock or serialization abort between two admins (`conflict`) is not an audit failure and sets nothing.
- Which deployment: on a Prometheus shared by several gateways the alert is one, without labels. While it fires for one it does not re-fire for another.

**First checks.** Whether it is over: `/readyz`, and `state_db_pool_acquire_wait_seconds` around the time. Then what stalled the state DB: a failover, a checkpoint or autovacuum, a noisy neighbour, a network change. The gateway logs `slow statement` lines with `store: "gateway"` for every state DB statement over 1 s.

**Fixes.** None on the gateway for a single stall. Callers may repeat a read. A write may be in the target already: where the answer carries `write: applied` or `unknown`, or says to check the target, they look there first ([`audit_unavailable`](#audit_unavailable)). Repeated stalls: move the state DB to storage or a node with headroom. Otherwise as [GatewayAuditUnavailable](#gatewayauditunavailable).

### GatewayAuditWriteSlow

**Means.** The completion-row insert's p95 (`audit_write_duration_seconds`) is above 250 ms. Every response waits on it; at 15 s it fails as `audit_unavailable`.

**First checks.** State DB CPU, I/O wait and locks (`pg_stat_activity` where `wait_event_type` is `Lock` or `IO`); an autovacuum on `audit_calls`; the pruner deleting a large backlog (`audit_pruner_runs_total`); network latency between gateway and state DB.

**Fixes.** Give the state DB faster storage or more CPU; move it closer to the gateway; let a long prune finish (it is a one-off after a retention change); tune autovacuum on `audit_calls`.

### GatewayAuditFallbackFailures

**Means.** `audit_fallback_failures_total` rose, or `audit_failure_recent{kind="fallback"}` is 1: a call's fallback audit write failed. Two ways to get there:
- the agent disconnected before the completion row landed, and the detached write of the call's row failed;
- the agent stayed connected, the completion write failed (the call was answered `audit_unavailable`, so [GatewayAuditWriteFailed](#gatewayauditwritefailed) fires too), and its one detached retry failed as well.

**What is recorded.**
- *Recoverable:* calls that committed an intent row before reaching a target (`run_query`, `explain`, `describe_schema`, `sample_table`, `table_stats`, `db_activity`, `cancel_query`). Once the state DB is back, the reaper writes an `abandoned` row for each, about 2m20s after the intent at the earliest, with the caller, target, SQL, reason and access. The real outcome, row count and timing are lost; the `audit write failed` log line has the outcome when the completion write was the one that failed.
- *Not recoverable:* calls with no intent. `list_servers`, `list_databases`, `get_query_history` and `whoami` never commit one; nor does any call that ended before its intent (bad arguments, `forbidden`, `forbidden_sql`, `reason_required`), or whose intent write itself failed. None of these reached a target. No audit row will appear; the gateway's `ERROR` lines for the `request_id` are the only trace.

The gauge holds for 30m after a replica's last such failure and goes with the process, so the alert clears 30m to 35m after it (within 15m, by `increase()`, when the process is gone), plus one evaluation interval. Limits are under [GatewayAuditWriteFailed](#gatewayauditwritefailed).

**First checks.** Same as [GatewayAuditUnavailable](#gatewayauditunavailable) — the state DB was refusing writes at that moment. Check that [GatewayAuditReaperStale](#gatewayauditreaperstale) is not also firing.

**Fixes.** Fix the state DB; the reaper then closes the calls that have an intent. For the rest, keep the log lines.

### GatewayOlderThanRules

**Means.** For 15m the named instance has exported the gateway's `build_info` and `audit_abandoned_total` but no `audit_failure_recent`: its image is older than these rules (2.4.1 and older lack the gauge). Until it is rolled, [GatewayAuditWriteFailed](#gatewayauditwritefailed) and [GatewayAuditFallbackFailures](#gatewayauditfallbackfailures) have only `increase()` for it, so an audit failure before its first scrape is missed. Image 2.3.1 and older export no `build_info`, so this alert does not name them either.

**First checks.** The `version` label of the alert against the image you meant to run; a stalled or paused rollout; a rollback.

**Fixes.** Roll the image. If it has to stay, use the rules shipped with it: `deploy/prometheus/rules.yaml` at that image's tag. Order for every upgrade: the image first, then the rules. The 15m start at the first evaluation of this rule that matches the target (not at its first scrape), so a finished rollout does not rule this out: if the image pin was not bumped (a chart upgrade that keeps the old image), it fires. Check the pin and the running version before the rollout.

### GatewayAuditAbandoned

**Means.** The reaper recorded intent rows with no completion as `abandoned` (`audit_abandoned_total`). A replica crashed, was `SIGKILL`ed mid-drain, or lost the state DB between the intent and the completion write.

**First checks.**
- Pod restarts and `OOMKilled` / exit reasons around the alert.
- `terminationGracePeriodSeconds` ≥ 130 (120 s after `SIGTERM` + preStop sleep): a shorter grace kills slow calls mid-drain on every rollout.
- `select * from audit_calls where outcome = 'abandoned' order by occurred_at desc limit 20;` — `access = 'write'` rows are writes that may or may not have committed: check the target.

**Fixes.** Raise the grace period, the memory limit, or fix the crash. Follow up each abandoned write with its user.

### GatewayAuditReaperStale

**Means.** No reaper sweep completed in 10 minutes (`audit_reaper_last_success_timestamp`, 60 s interval), or none since boot, in one gateway deployment (`job`, `namespace`, `service`; a healthy deployment on the same Prometheus, even another release under the same `job`, never hides it). Crashed calls stay open intents.

**First checks.** Gateway logs for `audit_reaper` errors or `background task panicked; restarting`; the background state-DB pool (fixed size 2) blocked by a long lock on `audit_call_intents`. `audit_reaper_last_progress_timestamp` moves with each batch. Without `audit_reaper` errors in the logs it is the first sweep after a start, or the one a day later, which walk every retained intent and are only long: it ends, and the alert with it. With them a batch fails, and those before it moved the gauge all the same.

**Fixes.** Clear the lock or the state DB fault; the supervisor restarts a panicked reaper after 5 s. A reaper that keeps failing is a bug: file it with the log line.

### GatewayAuditPrunerStale

**Means.** No successful retention prune in 3 hours (hourly, first run within 5 minutes of boot), or none since boot, in one gateway deployment (`job`, `namespace`, `service`). Rows past `AUDIT_RETENTION_DAYS` stay; the audit tables grow.

**First checks.** `audit_pruner_runs_total{result="error"}`; gateway logs at `ERROR` from the pruner. The usual cause: `STATE_DB_URL`'s role lacks `DELETE` on `audit_calls`, `audit_call_intents` or `permissions_audit`.

**Fixes.** Restore `DELETE` for the runtime role ([operations: state DB roles](../website/docs/deployment/operations.md#state-db-roles)); fix the state DB fault. The next hourly run catches up.

### GatewayAuditStreamDropped

**Means.** The syslog audit sink failed deliveries (`audit_stream_dropped_total{sink}`): DNS, connect, TLS or send failures, a 5 s step ceiling, or more than 1,024 rows queued. The state DB row is the record; the SIEM copy has gaps.

**First checks.** Receiver reachability from the pod (NetworkPolicy `egress.extra` must allow it); TLS trust of the receiver's certificate; receiver capacity.

**Fixes.** Restore the receiver or the network path; reconcile the gap from `audit_calls` (consumers dedupe on `audit_id`).

### GatewayLogLinesDropped

**Means.** The bounded non-blocking log queue was full and dropped lines (`log_lines_dropped_total`), stdout audit-stream copies included.

**First checks.** The node's log pipeline (container runtime, log shipper) backing up; `RUST_LOG` left at `debug`/`trace`.

**Fixes.** Restore the log consumer; unset `RUST_LOG` for the default filter; for a SIEM copy that must not drop on a slow stdout, use the syslog sink.

### GatewayConfigReloadFailed

**Means.** A reload on that replica was refused (`config_reloads_total{result="error"}`); it keeps serving its previous config, so replicas may now disagree (`config_info{hash}` differs).

**First checks.** The replica's log line for the reload names the error (`line:column`, an unresolved `${ENV:…}` / `${FILE:…}`, or a boot-fixed setting changed: `admin`, `permissions_store.driver`, the server set while the admin API is on). Validate the file offline: `db-mcp-gateway --check --config config.yml` (add `--no-secrets` in CI).

**Fixes.** Fix the file and reload again. A boot-fixed change needs a rolling restart. Under Kubernetes the chart rolls pods on a config change instead of reloading.

### GatewayHandlerPanics

**Means.** A panic was caught (`handler_panics_total{layer}`): `http` answered `500`, `tool_work` answered and audited `internal`. Each is a bug.

**First checks.** GlitchTip/Sentry event or the `ERROR` log line with the `request_id`; the audit row of that call.

**Fixes.** File a bug with the request id and log line (never the SQL text of someone else's call without reading it). Roll back if a release introduced it ([operations: rollback](../website/docs/deployment/operations.md#rollback)).

### GatewayRequestsShed

**Means.** Requests shed for 10 minutes, by a concurrency cap or for lack of memory for their answer (`requests_shed_total{scope}`): `global` = `MAX_CONCURRENT_REQUESTS` (agents see `service_overloaded`), `identity` = `MAX_CONCURRENT_PER_IDENTITY` (agents see `rate_limited`), `oauth` = the login routes' cap. Shed requests write no audit row, but for two scopes: `answers_identity` and `answers_global` are reads that ran and found no memory for their answer (`ANSWER_MEMORY_MIB`), audited as `unavailable`. An admin list, export or diff refused for the same reason counts there too, with no row.

**First checks.** Which scope; for `identity`, the caller with the most in-flight calls (`select user_email, count(*) from audit_calls where occurred_at > now() - interval '10 minutes' group by 1 order by 2 desc`); slow queries holding slots (`query_duration_seconds`).

**Fixes.** `identity`: an agent fanning out — lower its parallelism or give a service account its own `max_concurrent_requests`. `global`: add replicas (HPA) or raise the cap if the targets have headroom. `oauth`: a login storm or a client retrying `/token` in a loop. `answers_*`: find the client that does not read its answers, or lower its grant's `row_limit`; else raise `ANSWER_MEMORY_MIB` together with the container's memory.

### GatewayTlsCertExpiringSoon

**Means.** The served certificate (`tls_cert_not_after_timestamp`) expires in under 14 days.

**First checks.** Is renewal automated (cert-manager `Certificate` status, ACME logs)? Did a renewal land in the Secret but not in the pod? The gateway re-reads the PEMs only on `SIGHUP` or restart.

**Fixes.** Renew; then restart the pods (`kubectl rollout restart deployment/<name>`) or wire a reloader (`stakater/reloader` annotation in `podAnnotations`). Under Docker, `docker kill --signal=HUP <container>`.

### GatewayTlsCertExpiryCritical

**Means.** Under 2 days left. Agents cannot connect once it lapses.

**First checks / fixes.** As [GatewayTlsCertExpiringSoon](#gatewaytlscertexpiringsoon), now. Issue a certificate by hand if automation is broken, mount it, restart.

### GatewayLoginFailureSpike

**Means.** More than 10 bridge logins refused in 15 minutes for one cause (`login_failures_total{code}`): `email_unverified` (IdP says the email is unverified), `id_token` (signature, issuer, audience or expiry check failed), `idp_exchange` (code exchange at the IdP token endpoint failed), `state_unavailable` (the state DB could not hold the login flow).

**First checks.** `id_token`: clock skew on nodes, a rotated IdP signing key, `OIDC_AUDIENCE` / `OIDC_CLIENT_ID` mismatch. `idp_exchange`: `OIDC_CLIENT_SECRET` rotated or expired, `OIDC_TOKEN_AUTH_METHOD`, `OIDC_REDIRECT_URL` not registered, egress to the IdP (NetworkPolicy `egress.idp`). `state_unavailable`: the state DB. `email_unverified`: the IdP account's email verification.

**Fixes.** Correct the IdP app or the env vars and roll the pods; restore egress or the state DB.

### GatewayPoolSaturated

**Means.** A target pool (`pool_connections_in_use / pool_size`) above 90 % for 10 minutes. The next waiters time out after 5 s as `unavailable`.

**First checks.** Long-running statements on that database (`query_duration_seconds` by tool; `db_activity`); one caller holding many connections; `pool_kind` (`query` vs `write_query` vs the cancel pools).

**Fixes.** Raise `pool.max_connections` on that database (within the target's `max_connections` and the role's `CONNECTION LIMIT`; `db-mcp-gateway --check` prints the connection budget), or lower the grant's `statement_timeout_ms`. Each replica holds its own pool: total = replicas × pool size.

### GatewayPoolAcquireSlow

**Means.** p95 wait for a target connection (`pool_acquire_wait_seconds`) above 1 s; the acquire timeout is 5 s.

**First checks / fixes.** As [GatewayPoolSaturated](#gatewaypoolsaturated). A slow wait with a non-full pool means connection opens are slow: target TLS handshake, DNS, a pooler (pgcat, PgBouncer) queueing in front of it.

### GatewayStateDbPoolSaturated

**Means.** A state DB pool (`state_db_pool_connections_in_use / state_db_pool_size`, `pool` = `request`, `background`, `fence` or `permissions_mysql`) above 90 % for 10 minutes. Audit writes and session lookups queue behind `request`; the audit reaper, the pruner, the write-fence sweep and the auth GC behind `background`, which is fixed at 2; writes with a fence behind `fence`, which is fixed at 4 and holds a connection for as long as the target takes.

**First checks.** State DB latency ([GatewayAuditWriteSlow](#gatewayauditwriteslow)); request concurrency per replica.

**Fixes.** `request`: raise `STATE_DB_POOL_SIZE` (≤ `MAX_CONCURRENT_REQUESTS`) within the state DB's `max_connections`; fix the state DB's latency. `background`: two sweeps are slow at once, so look for a lock or a table without its index. `fence`: fenced writes are slow or many at once, so look at their targets, send fewer in parallel, or add a replica.

### GatewayStateDbPoolWait

**Means.** Of the connections the gateway takes from a state DB pool to try it, one every 15 s the way a request takes one, for 5 minutes more than half either took over 1 s (`state_db_pool_acquire_wait_seconds`; the acquire timeout is 5 s) or did not come (`state_db_pool_acquire_failures_total`: timed out, or refused at once). Every call waits on the `request` pool for its session and its audit row, so all of them are slow, and refused with `audit_unavailable` once the wait passes 5 s or no connection is given. An image before 2.10 exports neither series: this cannot fire for it, and [GatewayOlderThanRules](#gatewayolderthanrules) does not name it.

**First checks.**
- Which of the two: `rate(state_db_pool_acquire_failures_total[5m])` above 0 with short waits is a state DB that refuses. A password that was changed there and not in `STATE_DB_URL`, a name that no longer resolves, a certificate that no longer verifies: `class` in the gateway's `ERROR` and `WARN` lines says which (`database/28P01`, `io/…`, `tls`). Connections opened before that go on working until the pool replaces them, within half an hour.
- `state_db_pool_connections_in_use / state_db_pool_size` near 1: the pool is full. Calls outnumber connections, or statements hold them too long ([GatewayAuditWriteSlow](#gatewayauditwriteslow)).
- A pool with room: opening a connection, or the check of one that sat idle, is slow. Look at the state DB's CPU and `max_connections`, a pooler in front of it, DNS, the network.
- `slow statement` lines with `store: "gateway"` in the gateway log.

**Fixes.** Refused: correct `STATE_DB_URL` (`PERMISSIONS_DB_DSN` for the pool `permissions_mysql`) and restart the pods, since it is read only at boot; or restore DNS or the certificate. Full pool: raise `STATE_DB_POOL_SIZE` within the state DB's `max_connections`. Otherwise restore the state DB's latency, or move it next to the gateway.

### GatewayTargetUnavailable

**Means.** Over 25 % of calls to one database (`tool_calls_by_db{outcome="unavailable"}`) answered `unavailable` for 10 minutes. `/readyz` checks only the state DB, so the pods stay ready.

**First checks.** The database, or memory: `sum by (scope) (rate(requests_shed_total{scope=~"answers_.*"}[10m]))` above 0 counts reads that ran and found no memory for their answer. They are `unavailable` too, with an `audit_calls.error_message` that begins `read, then dropped for lack of memory`. If those are the rows of this database, it is healthy: go to [GatewayRequestsShed](#gatewayrequestsshed). Otherwise see [`unavailable`](#unavailable). `pool_acquire_wait_seconds` for that `db` tells the way to the target from its queries: a slow wait with a pool that is not full is the network, DNS, TLS or a pooler. Target reachable from the pod (NetworkPolicy `egress.targets`); the role's password still valid (a rotated password not yet in the mounted Secret); the target's `max_connections`; a pooler in front of it.

**Fixes.** Restore the target or the path; update the password file and roll (or `SIGHUP`) so pools reopen with it.

### GatewayToolServerErrorRatio

**Means.** Over 5 % of all tool calls ended `internal`, `timeout`, `unavailable` or `audit_unavailable` for 10 minutes.

**First checks.** Break down by outcome and database: `sum by (outcome) (rate(tool_calls[10m]))`, `sum by (db, outcome) (rate(tool_calls_by_db[10m]))`. Then the section of the leading outcome code below.

**Fixes.** Per outcome code.

### GatewayToolDeniedRatio

**Means.** Over 25 % of tool calls ended `forbidden`, `forbidden_sql` or `permission_denied` for 30 minutes. Not an outage: grants, target-role privileges and what agents attempt are out of step. Severity info.

**First checks.** `select user_email, tool, database_name, outcome, count(*) from audit_calls where occurred_at > now() - interval '1 hour' and outcome in ('forbidden','forbidden_sql','permission_denied') group by 1,2,3,4 order by 5 desc;`

**Fixes.** See [`forbidden`](#forbidden), [`forbidden_sql`](#forbidden_sql), [`permission_denied`](#permission_denied). A spike from one identity probing many databases is worth a security look.

### GatewayToolClientErrorRatio

**Means.** Over half of tool calls for 30 minutes ended with a caller-side outcome (`invalid_arguments`, `reason_required`, `syntax_error`, `undefined_object`, `unsupported_backend`). Usually one agent looping on the same bad call. Severity info.

**First checks.** Group the audit rows by `user_email, tool, outcome`; read `error_message` of the top group.

**Fixes.** Point the agent's owner at the error message (every one is self-explaining); for `reason_required`, tell them the grant requires `reason`.

## Outcome codes

The `outcome` label of `tool_calls` / `tool_calls_by_db` and the `audit_calls.outcome` column. Definitions: [spec 03 §Errors](../website/docs/initial-idea/03-mcp-tools.md#errors).

### `success`

The call ran and answered. Nothing to do.

### `dry_run`

A `run_query` write with `dry_run: true` ran and was rolled back. Nothing to do.

### `forbidden`

No grant covers this (identity, server, database, action). **Checks:** the caller's groups (`whoami`; the IdP's groups claim, `OIDC_GROUPS_CLAIM`, `OIDC_GROUPS_PREFIX`); `permissions:` in the YAML or admin-API grants. **Fix:** grant by PR (or the admin API) if the access is intended.

### `forbidden_sql`

The SQL guard refused the statement before it reached the database: a write without `query_write`, DDL, `COPY`, multi-statement, a denied function or relation, a Mongo/Redis command outside the allowlist. **Fix:** none on the gateway — the guard is the policy. If a legitimate read is refused, file it with the statement shape (not the data).

### `permission_denied`

The target role lacks a privilege (SQLSTATE `42501`, `25006`, Redis `NOPERM`, Mongo code 13). **Checks:** `db-mcp-gateway doctor --config config.yml` (privilege drift per role); the target's `GRANT`s for new tables (`ALTER DEFAULT PRIVILEGES`). **Fix:** grant the read role `SELECT` on what the grant allows ([target roles](../website/docs/deployment/target-roles.md)). Never give the read role write privileges.

### `undefined_object`

The statement names a table or column that does not exist. Caller mistake; the answer carries near-miss names. Nothing to do unless a migration dropped something agents rely on.

### `invalid_arguments`

The arguments did not parse or broke a bound (size, identifier shape, unknown key, unknown tool). Caller mistake. A burst with `tool = 'unknown'` is a client calling a tool name this version does not ship.

### `reason_required`

The grant requires `reason` and none was sent. Caller mistake; the agent should pass a reason.

### `timeout`

The statement passed its timeout (grant `statement_timeout_ms`, ceiling 30 s). **Checks:** `query_duration_seconds` by tool; the statement in `audit_calls.sql`. **Fix:** an index, a narrower query, keyset paging; raise `statement_timeout_ms` on the grant only within the 30 s ceiling.

### `syntax_error`

The database rejected the statement (message carries the SQLSTATE in the gateway's wording). Caller mistake.

### `unavailable`

The database was unreachable, refused the role's credentials, had no pooled connection free within 5 s, or rolled back for a retryable reason (`40001`, `40P01`, classes `08`, `53`, `57P`); or the database answered and the gateway had no memory for it (`error_message` begins `read, then dropped for lack of memory`: [GatewayRequestsShed](#gatewayrequestsshed)). A call with a write fence also gets it with a healthy target, and `error_message` then ends `; nothing was sent`: its key was busy for 30 s, no fence connection came free within 5 s, or the state DB did not answer. Retryable only when the body carries no `write` or `write: not_applied` (a read, or a write that never reached a commit). With `write: unknown` the commit may have landed (the connection dropped around the commit): verify the change on the target (the row, the key, the statement in `audit_calls.sql`) before resending, or the write may apply twice. **Checks:** the gateway's `WARN`/`ERROR` lines for that `server`/`db` (they never name the role); pool saturation ([GatewayPoolSaturated](#gatewaypoolsaturated)); credentials (a rotated password); network path. **Fix:** see [GatewayTargetUnavailable](#gatewaytargetunavailable).

### `unsupported_backend`

The tool is not offered on that engine (for example `explain` on Mongo). Caller mistake; `list_databases` lists the tools per database.

### `internal`

A gateway bug, or a tool that panicked. **Checks:** the log line with the `request_id`; GlitchTip. **Fix:** see [GatewayHandlerPanics](#gatewayhandlerpanics).

### `cancelled`

The caller disconnected mid-call (the gateway cancelled the statement on the target), or `cancel_query` stopped it. Expected in small numbers; a rise means clients time out before the gateway does — compare client timeouts with the grant's `statement_timeout_ms`.

### `abandoned`

An intent row the reaper closed because no completion row arrived. Never answered to a client. See [GatewayAuditAbandoned](#gatewayauditabandoned).

### `audit_unavailable`

The audit store refused a write; the call was refused (nothing is returned unaudited). For a write whose completion row failed, the body says `write: applied` or `unknown`: check the target before retrying. See [GatewayAuditUnavailable](#gatewayauditunavailable).

### `stale_fence`

A fenced `run_query` write, or an `advance_fence`, carried an epoch below the one recorded for its key: another holder took the work over, and the statement never reached the target. The fencing working as designed; not counted by any alert. A steady stream from one caller means it keeps writing after losing its lease — a caller bug. **Checks:** `audit_calls.error_message` names both epochs; `SELECT * FROM write_fences WHERE fence_key = '<key>'` on the state DB. See [spec 03 §Write fences](../website/docs/initial-idea/03-mcp-tools.md#write-fences).

### `not_found`

A cluster tool named an object or resource the cluster does not have. Nothing changed; not counted by any alert. See [spec 15](../website/docs/initial-idea/15-clusters-and-minting.md).

### `conflict`

A cluster or minting tool found the object changed or already holding the value, and overwrote nothing. Not counted by any alert. **Checks:** many from one caller mean it retries without reading again.

### `unsafe_operation`

The grant allowed the call; its effect is one the gateway never causes (a deleted claim, a restart that replaces no pod, a token that lives longer than 15 minutes). Nothing changed; not counted by any alert.

### `rate_limited`

HTTP 429, per-identity concurrency cap (`requests_shed_total{scope="identity"}`). Not an audit outcome. See [GatewayRequestsShed](#gatewayrequestsshed).

### `service_overloaded`

HTTP 503, gateway-wide concurrency ceiling (`requests_shed_total{scope="global"}`). Not an audit outcome. See [GatewayRequestsShed](#gatewayrequestsshed).
