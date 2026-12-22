//! Integration tests for the exec-layer cancellation guarantee:
//! when the query future is dropped (agent disconnect), `CancelOnDrop` fires
//! `pg_cancel_backend` on the running Postgres backend so the query terminates
//! promptly rather than running until `statement_timeout`.
//!
//! Two properties under test:
//!
//! 1. **Backend cancelled** — once the task is aborted the backend stops
//!    running the query, long before its 30 s `statement_timeout`.
//!
//! 2. **Audit row** — a full `audit_dispatch` + real `PgAdapter::execute` path
//!    that is aborted mid-query leaves `outcome = "cancelled"` in the audit log.
//!    Both the `CancelOnDrop` (exec layer) and `CancelledAuditGuard` (dispatch
//!    layer) must fire on the same abort.
//!
//! ## What the tests wait for
//!
//! Each test tags its SQL with a unique `/* marker */` comment and finds its
//! backends by that marker, so concurrent tests (and reruns) never capture
//! each other's backends; `pid != pg_backend_pid()` keeps the monitor query,
//! which contains the marker too, out of the match.
//!
//! - **Asleep, not just active.** A read is parsed and described before it
//!   runs, and `pg_stat_activity` shows its text as `active` during that
//!   Parse. An abort landing there leaves no query to cancel, so the tests
//!   wait for the backend to be inside `pg_sleep`.
//! - **The detached work, not a delay.** The cancel and the fallback audit
//!   write run on tracked tasks. The tests drain those, as shutdown does, and
//!   then look.
//! - **One deadline, from before the query started.** It ends short of the
//!   query's own `statement_timeout`, so however slow the box is, a backend
//!   that is free by then was cancelled.

use std::sync::Arc;
use std::time::Duration;

use crate::blackhole_proxy::Proxy;
use crate::common::audit::{DispatchSinks, latest_audit};
use crate::common::cleanup::delete_audit_calls;
use crate::common::env::{state_pool, target_db_url};
use crate::common::log_capture::BufWriter;
use crate::common::pg_target;
use db_mcp_gateway::audit::drain::DetachedTasks;
use db_mcp_gateway::auth::{Identity, SessionId};
use db_mcp_gateway::exec::{
    Access, DEFAULT_POOL_MAX_CONNECTIONS, DbAdapter, ExecError, ExecQuery, ExecResult, PgAdapter,
    PoolSizing,
};
use db_mcp_gateway::mcp::jsonrpc::Response;
use db_mcp_gateway::tools::audit_dispatch::{
    AuditHeader, Outcome, OutcomeCode, Reply, RequestContext, Upstream, audit_dispatch,
};
use serde_json::Value;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use uuid::Uuid;

const STATEMENT_TIMEOUT: Duration = Duration::from_secs(30);
/// Counted from before a query starts, so it ends before that query's
/// [`STATEMENT_TIMEOUT`] can.
const CANCELLED_WITHIN: Duration = Duration::from_secs(25);
const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// `SELECT pg_sleep(30)` tagged with a fresh marker; returns `(marker, sql)`.
fn tagged_sleep(test: &str) -> (String, String) {
    let marker = format!("{test}-{}", Uuid::new_v4().simple());
    let sql = format!(
        "SELECT pg_sleep({}) /* {marker} */",
        STATEMENT_TIMEOUT.as_secs()
    );
    (marker, sql)
}

async fn monitor() -> PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .connect(&target_db_url())
        .await
        .expect("monitor connection to target DB (run `bin/dev up`)")
}

/// An adapter and the set its detached cancels run on.
async fn adapter() -> (Arc<PgAdapter>, DetachedTasks) {
    adapter_at(pg_target::target_port()).await
}

/// [`adapter`], over whatever forwards `port` to the target.
async fn adapter_at(port: u16) -> (Arc<PgAdapter>, DetachedTasks) {
    let cancels = DetachedTasks::new();
    let mut target = pg_target::server();
    target.port = port;
    let adapter = PgAdapter::open(
        &target,
        &pg_target::database(),
        PoolSizing::default(),
        cancels.clone(),
    )
    .await
    .expect("PgAdapter open");
    (Arc::new(adapter), cancels)
}

/// Run `sql` through `adapter` under [`STATEMENT_TIMEOUT`].
async fn execute(adapter: &PgAdapter, sql: &str) -> Result<ExecResult, ExecError> {
    execute_as(adapter, Uuid::new_v4(), sql).await
}

async fn execute_as(
    adapter: &PgAdapter,
    request_id: Uuid,
    sql: &str,
) -> Result<ExecResult, ExecError> {
    adapter
        .execute(ExecQuery {
            sql,
            binds: &[],
            statement_timeout_ms: Some(STATEMENT_TIMEOUT.as_millis() as u32),
            row_limit: 1,
            access: Access::ReadOnly,
            dry_run: false,
            request_id,
        })
        .await
}

/// PIDs of `active` backends whose query carries `marker`; with `asleep`,
/// only those inside its `pg_sleep`.
async fn active_pids(monitor: &PgPool, marker: &str, asleep: bool) -> Vec<i32> {
    // Which wait events YSQL reports is its own business: there, `active`
    // has to do.
    let asleep = asleep && !pg_target::is_yugabyte();
    sqlx::query_scalar(
        "SELECT pid FROM pg_stat_activity \
         WHERE state = 'active' AND pid != pg_backend_pid() \
         AND position($1 in query) > 0 \
         AND (NOT $2 OR wait_event = 'PgSleep')",
    )
    .bind(marker)
    .bind(asleep)
    .fetch_all(monitor)
    .await
    .expect("pg_stat_activity lookup")
}

/// Wait until `count` backends sleep in `marker`'s query.
async fn await_asleep(monitor: &PgPool, marker: &str, count: usize, by: Instant) {
    loop {
        let asleep = active_pids(monitor, marker, true).await;
        if asleep.len() == count {
            return;
        }
        assert!(
            Instant::now() < by,
            "{}/{count} backends asleep in {marker}: {asleep:?}",
            asleep.len()
        );
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// Drop every task's future, as a disconnect does. Aborting only asks for it,
/// so wait until each is gone: the drop guards have run by then.
async fn abort_all<T: std::fmt::Debug>(tasks: Vec<JoinHandle<T>>) {
    for task in &tasks {
        task.abort();
    }
    for task in tasks {
        let ended = task.await;
        assert!(
            ended.as_ref().is_err_and(|err| err.is_cancelled()),
            "the query ended before the abort: {ended:?}"
        );
    }
}

/// The dropped queries' cancels are delivered and no backend runs `marker`'s
/// query any more, all before its `statement_timeout` could have ended it.
async fn assert_cancelled(monitor: &PgPool, marker: &str, cancels: &DetachedTasks, by: Instant) {
    cancels
        .drain(by.saturating_duration_since(Instant::now()))
        .await
        .expect("every cancel reached the server, none queued behind a stuck query");
    let mut last_seen = Vec::new();
    loop {
        let seen = tokio::time::timeout_at(by, active_pids(monitor, marker, false)).await;
        // An answer that comes later shows nothing: by then the statement's
        // own timeout may have ended it.
        let Some(active) = seen.ok().filter(|_| Instant::now() < by) else {
            panic!(
                "backends {last_seen:?} not seen to stop in time: \
                 pg_cancel_backend may not have fired (CancelOnDrop wiring broken)"
            );
        };
        if active.is_empty() {
            return;
        }
        last_seen = active;
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

fn test_identity(user_sub: &str) -> Identity {
    Identity {
        session_id: SessionId::new(),
        user_sub: user_sub.to_string(),
        user_email: "cancel-real-db@example.com".to_string(),
        groups: vec!["test".to_string()],
        issued_at: chrono::Utc::now(),
        kind: db_mcp_gateway::auth::IdentityKind::Sso,
    }
}

/// Verify that dropping a `PgAdapter::execute` future mid-query fires
/// `pg_cancel_backend` and the backend stops actively executing.
#[tokio::test]
#[serial_test::parallel(world)]
async fn pg_cancel_backend_fires_when_execute_future_dropped() {
    let monitor = monitor().await;
    let (adapter, cancels) = adapter().await;
    let (marker, sql) = tagged_sleep("drop-cancel");
    let by = Instant::now() + CANCELLED_WITHIN;
    let task = tokio::spawn(async move { execute(&adapter, &sql).await });
    await_asleep(&monitor, &marker, 1, by).await;

    // Drops the `PgAdapter::execute` future chain:
    //   tokio::time::timeout → run_query → CancelOnDrop::drop fires
    //   → tokio::spawn(pg_cancel_backend(pid))
    abort_all(vec![task]).await;

    assert_cancelled(&monitor, &marker, &cancels, by).await;
}

/// Full-stack cancellation: `audit_dispatch` + real `PgAdapter::execute`
/// aborted mid-query leaves BOTH the DB backend cancelled AND an
/// `outcome = "cancelled"` audit row.
#[tokio::test]
#[serial_test::parallel(world)]
async fn cancelled_dispatch_cancels_pg_backend_and_writes_audit_row() {
    let state_pool = state_pool().await;
    let monitor = monitor().await;
    let (adapter, cancels) = adapter().await;

    let user = format!("cancel-rdb-{}", Uuid::new_v4().simple());
    let request_id = Value::from(Uuid::new_v4().to_string());
    // Unique per test: the intent row is keyed on the gateway request id.
    let ctx = RequestContext {
        request_id: Uuid::new_v4(),
        ip: None,
        agent_client: None,
        upstream: Upstream::default(),
    };

    let (marker, sql) = tagged_sleep("dispatch-cancel");
    let state_pool_task = state_pool.clone();
    let user_task = user.clone();
    let sinks = Arc::new(DispatchSinks::new(&[]));
    let sinks_task = sinks.clone();

    // Spawn a task running a real pg_sleep through the full
    // audit_dispatch → PgAdapter::execute stack.  When the task is aborted:
    //   - CancelledAuditGuard fires → writes outcome="cancelled" to state DB
    //   - CancelOnDrop fires        → pg_cancel_backend stops the backend
    let by = Instant::now() + CANCELLED_WITHIN;
    let task = tokio::spawn(async move {
        let identity = test_identity(&user_task);
        let header = AuditHeader {
            tool: "run_query",
            server: Some("target"),
            database: Some("app"),
            sql: Some(&sql),
            reason: None,
            db_type: Some("postgres"),
        };
        // The work future runs a real DB query; the task will be aborted
        // before it completes.  The Outcome arms are unreachable in normal
        // test execution but must compile for the type to resolve.
        let work = {
            let id_out = request_id.clone();
            let sql = sql.clone();
            async move {
                match execute(&adapter, &sql).await {
                    Ok(_) => Outcome {
                        reply: Reply::Response(Box::new(Response::result(
                            id_out,
                            &serde_json::json!({"ok": true}),
                        ))),
                        code: OutcomeCode::Success,
                        elapsed_ms: Some(0),
                        row_count: Some(0),
                        truncated: Some(false),
                        error_message: None,
                        write: None,
                    },
                    Err(_) => Outcome {
                        reply: Reply::ToolError,
                        code: OutcomeCode::Internal,
                        elapsed_ms: None,
                        row_count: None,
                        truncated: None,
                        error_message: Some("internal error".into()),
                        write: None,
                    },
                }
            }
        };
        audit_dispatch(
            request_id,
            &identity,
            &ctx,
            header,
            sinks_task.store(&state_pool_task),
            work,
        )
        .await
    });
    await_asleep(&monitor, &marker, 1, by).await;

    // Both CancelOnDrop and CancelledAuditGuard fire on the same drop.
    abort_all(vec![task]).await;

    // 1. DB backend must no longer be actively running the query.
    assert_cancelled(&monitor, &marker, &cancels, by).await;

    // 2. Audit row must be present with outcome = "cancelled".
    sinks.settle().await;
    let row = latest_audit(
        &state_pool,
        &user,
        "run_query",
        &format!("user={user} — CancelledAuditGuard did not fire"),
    )
    .await;

    assert_eq!(row.outcome, "cancelled", "audit outcome mismatch");
    assert_eq!(row.server.as_deref(), Some("target"));
    assert_eq!(row.database.as_deref(), Some("app"));
    assert_eq!(row.db_type.as_deref(), Some("postgres"));
    assert_eq!(
        row.error_message.as_deref(),
        Some("client disconnected before completion"),
    );

    // Cleanup so reruns don't accumulate rows for this user.
    delete_audit_calls(&state_pool, &user).await;
}

/// Regression for the "cancel through the pool the stuck queries are pinning"
/// bug (#136). With the fix, `CancelOnDrop` fires on a dedicated cancel pool,
/// so a fully-pinned query pool does NOT block the cancels. This test spawns
/// enough hung queries to saturate the query pool, aborts them all at once,
/// and asserts every backend stops well before `statement_timeout` could
/// plausibly end them.
///
/// Under the pre-fix code, all N cancel spawns would `pool.acquire()` on the
/// query pool — the exact pool whose N slots are held by the N stuck
/// backends the cancels are trying to free. Each `acquire()` would wait for
/// a slot that only opens when its own target's `statement_timeout` fires.
#[tokio::test]
#[serial_test::parallel(world)]
async fn concurrent_aborts_do_not_queue_on_query_pool() {
    let monitor = monitor().await;
    let (adapter, cancels) = adapter().await;

    // Tied to `DEFAULT_POOL_MAX_CONNECTIONS` so resizing the pool can't
    // silently leave this test under-saturated.
    const HUNG_QUERIES: usize = DEFAULT_POOL_MAX_CONNECTIONS as usize;
    let (marker, sql) = tagged_sleep("pool-saturation");
    let by = Instant::now() + CANCELLED_WITHIN;
    let tasks = (0..HUNG_QUERIES)
        .map(|_| {
            let (adapter, sql) = (adapter.clone(), sql.clone());
            tokio::spawn(async move { execute(&adapter, &sql).await })
        })
        .collect();
    // The premise: the pool is FULLY pinned before the drop.
    await_asleep(&monitor, &marker, HUNG_QUERIES, by).await;

    abort_all(tasks).await;

    assert_cancelled(&monitor, &marker, &cancels, by).await;

    // Every slot was released mid-query and went back through the reset
    // hook; the pool must still serve the next caller on a clean connection.
    let next = execute(
        &adapter,
        "SELECT current_setting('application_name') AS app",
    )
    .await
    .expect("query pool serves the next caller after N aborted queries");
    assert_eq!(next.rows.len(), 1);
}

/// A cancel whose pool holds nothing but dead connections has this long: one
/// short wait for all of them, and a login.
const PAST_SILENCE: Duration = Duration::from_secs(3);

/// A call asleep in the target behind a link that has gone silent, as a NAT or
/// a firewall forgets connections: no byte passes any more and neither end is
/// told. Gone with it are both connections of the cancel pool, idle by then.
/// New connections go through.
struct Silenced {
    monitor: PgPool,
    adapter: Arc<PgAdapter>,
    cancels: DetachedTasks,
    request_id: Uuid,
    marker: String,
    call: JoinHandle<Result<ExecResult, ExecError>>,
    by: Instant,
}

impl Silenced {
    async fn start(test: &str) -> Self {
        let monitor = monitor().await;
        let target = (pg_target::TARGET_HOST.to_string(), pg_target::target_port());
        let link = Proxy::start(target).await;
        let (adapter, cancels) = adapter_at(link.addr.port()).await;

        // Side by side, so each opens a connection of its own.
        let nobody = [Uuid::new_v4(), Uuid::new_v4()];
        let cancelled = tokio::join!(
            adapter.cancel_request(nobody[0]),
            adapter.cancel_request(nobody[1])
        );
        assert!(matches!(cancelled, (Ok(false), Ok(false))), "{cancelled:?}");
        let connections: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity WHERE pid <> pg_backend_pid() \
             AND (position($1 in query) > 0 OR position($2 in query) > 0)",
        )
        .bind(nobody[0].simple().to_string())
        .bind(nobody[1].simple().to_string())
        .fetch_one(&monitor)
        .await
        .expect("pg_stat_activity lookup");
        assert_eq!(connections, 2, "the cancel pool is full");

        let request_id = Uuid::new_v4();
        let (marker, sql) = tagged_sleep(test);
        let by = Instant::now() + CANCELLED_WITHIN;
        let call = tokio::spawn({
            let adapter = adapter.clone();
            async move { execute_as(&adapter, request_id, &sql).await }
        });
        await_asleep(&monitor, &marker, 1, by).await;
        // The pool pings a connection once more before it counts as idle, and
        // nothing tells when it has.
        tokio::time::sleep(Duration::from_millis(300)).await;
        link.freeze_all();
        Self {
            monitor,
            adapter,
            cancels,
            request_id,
            marker,
            call,
            by,
        }
    }
}

/// The cancel of a dropped call does not wait for one dead connection after
/// the other while the statement runs on.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_dropped_call_is_cancelled_past_silent_cancel_connections() {
    let silenced = Silenced::start("silent-drop").await;
    let dropped = Instant::now();
    abort_all(vec![silenced.call]).await;
    assert_cancelled(
        &silenced.monitor,
        &silenced.marker,
        &silenced.cancels,
        silenced.by,
    )
    .await;
    let took = dropped.elapsed();
    assert!(took < PAST_SILENCE, "the statement ran on for {took:?}");
}

/// Nor does `cancel_query`, which goes over the same pool.
#[tokio::test]
#[serial_test::parallel(world)]
async fn cancel_query_gets_past_silent_cancel_connections() {
    let silenced = Silenced::start("silent-tool").await;
    let asked = Instant::now();
    let cancelled = silenced.adapter.cancel_request(silenced.request_id).await;
    let took = asked.elapsed();
    assert!(matches!(cancelled, Ok(true)), "{took:?}: {cancelled:?}");
    assert!(took < PAST_SILENCE, "the cancel took {took:?}");
    assert_cancelled(
        &silenced.monitor,
        &silenced.marker,
        &silenced.cancels,
        silenced.by,
    )
    .await;
    // Its own link is silent too: it would wait for its answer until the end.
    abort_all(vec![silenced.call]).await;
}

/// `cancelled` is an answer about a statement that has ended. A transaction
/// that stays idle has none, and Postgres ignores a cancel of it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_idle_transaction_is_not_called_cancelled() {
    let (adapter, _cancels) = adapter().await;
    let request_id = Uuid::new_v4();
    let mut idle = monitor().await.begin().await.expect("a transaction");
    let tag = format!("dbmcp-{}-00000000", request_id.simple());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET LOCAL application_name = '{tag}'"
    )))
    .execute(&mut *idle)
    .await
    .expect("tagged");
    let cancelled = adapter.cancel_request(request_id).await;
    assert!(
        matches!(cancelled, Err(ExecError::Timeout)),
        "{cancelled:?}"
    );
}

/// A signal alone stops nothing: it may arrive when the round trip it was
/// meant for has just ended, and the call goes on to its next. Here the first
/// is lost for certain, and what is told is still so.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_cancel_that_stopped_nothing_is_sent_again() {
    let (adapter, _cancels) = adapter().await;
    let monitor = monitor().await;
    let request_id = Uuid::new_v4();
    let marker = format!("lost-signal-{}", Uuid::new_v4().simple());
    let statement = format!(
        "BEGIN; SET LOCAL application_name = 'dbmcp-{}-00000000'; \
         DO $$ BEGIN /* {marker} */ \
           BEGIN PERFORM pg_sleep(60); EXCEPTION WHEN query_canceled THEN NULL; END; \
           PERFORM pg_sleep(60); \
         END $$; COMMIT",
        request_id.simple()
    );
    let runs_on = monitor.clone();
    let call = tokio::spawn(async move {
        let run = sqlx::raw_sql(sqlx::AssertSqlSafe(statement));
        run.execute(&runs_on).await.map(|_done| ())
    });
    let by = Instant::now() + CANCELLED_WITHIN;
    await_asleep(&monitor, &marker, 1, by).await;
    let cancelled = adapter.cancel_request(request_id).await;
    assert!(matches!(cancelled, Ok(true)), "{cancelled:?}");
    let ended = tokio::time::timeout_at(by, call).await.expect("stopped");
    let err = ended.expect("no panic").expect_err("cancelled");
    let code = err.as_database_error().and_then(|db| db.code());
    assert_eq!(code.as_deref(), Some("57014"), "{err}");
}

/// A statement can catch every cancel and run on.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_statement_that_goes_on_is_not_called_cancelled() {
    let (adapter, _cancels) = adapter().await;
    let monitor = monitor().await;
    let request_id = Uuid::new_v4();
    let marker = format!("deaf-{}", Uuid::new_v4().simple());
    let statement = format!(
        "BEGIN; SET LOCAL application_name = 'dbmcp-{}-00000000'; \
         DO $$ BEGIN /* {marker} */ WHILE clock_timestamp() < now() + interval '9 s' LOOP \
           BEGIN PERFORM pg_sleep(9); EXCEPTION WHEN query_canceled THEN NULL; END; \
         END LOOP; END $$; COMMIT",
        request_id.simple()
    );
    let runs_on = monitor.clone();
    let _call = tokio::spawn(async move {
        let run = sqlx::raw_sql(sqlx::AssertSqlSafe(statement));
        run.execute(&runs_on).await.map(|_done| ())
    });
    await_asleep(&monitor, &marker, 1, Instant::now() + CANCELLED_WITHIN).await;
    let cancelled = adapter.cancel_request(request_id).await;
    assert!(
        matches!(cancelled, Err(ExecError::Timeout)),
        "{cancelled:?}"
    );
}

/// Every login sees the tags in `pg_stat_activity`, and can set one itself. A
/// backend that is not the gateway's own must not stand in a cancel's way:
/// signalling it is refused, and would end the cancel before its turn came.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_copied_tag_does_not_shield_a_statement_from_its_cancel() {
    pg_target::ensure_read_role().await;
    let monitor = monitor().await;
    let by = Instant::now() + CANCELLED_WITHIN;
    let mut other = monitor.acquire().await.expect("another login");
    let cancels = DetachedTasks::new();
    let database = pg_target::writable_database();
    let adapter = PgAdapter::open(
        &pg_target::server(),
        &database,
        PoolSizing::default(),
        cancels.clone(),
    )
    .await
    .expect("PgAdapter open");
    let (marker, sql) = tagged_sleep("copied-tag");
    let call = tokio::spawn(async move { execute(&adapter, &sql).await });
    await_asleep(&monitor, &marker, 1, by).await;
    let copied = "SELECT set_config('application_name', application_name, false) \
                  FROM pg_stat_activity WHERE wait_event = 'PgSleep' AND position($1 in query) > 0";
    let _tag: String = sqlx::query_scalar(copied)
        .bind(&marker)
        .fetch_one(&mut *other)
        .await
        .expect("the tag is seen");
    let logs = BufWriter::default();
    let subscriber = tracing_subscriber::fmt().with_writer(logs.clone()).finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    abort_all(vec![call]).await;
    assert_cancelled(&monitor, &marker, &cancels, by).await;
    // Listed behind the statement, the other is refused all the same.
    let logs = logs.contents();
    assert!(!logs.contains("pg_cancel_backend on drop failed"), "{logs}");
}
