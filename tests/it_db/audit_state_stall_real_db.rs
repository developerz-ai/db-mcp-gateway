//! What the audit path does while the state DB stalls or a pooled connection
//! dies without a word, against the real state DB behind a proxy: requests'
//! audit writes wait the stall out or fail in bounded time, a dead connection
//! gives its pool slot back, and nothing that queues for something else sits
//! on the connections those writes need.

use std::num::NonZeroU32;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::audit_state_support::{ScratchDatabase, StallProxy};
use crate::common::audit::{calls_for_request, find_intent};
use crate::common::cleanup::delete_audit_calls;
use crate::common::env::{state_db_url, state_pool};
use crate::permissions_listener_liveness_real_db::{capture_logs, eventually};
use db_mcp_gateway::audit::reaper::{self, ReapCursor};
use db_mcp_gateway::audit::{self, AuditRow, CallIntent, OutcomeCode};
use db_mcp_gateway::exec::Access;
use db_mcp_gateway::state;
use db_mcp_gateway::state::permissions::pg::notify::{self, Liveness};
use sqlx::PgPool;
use sqlx::postgres::PgConnectOptions;
use tokio::time::timeout;
use uuid::Uuid;

const ONE: NonZeroU32 = NonZeroU32::new(1).expect("1 is non-zero");

fn user() -> String {
    format!("stall-{}", Uuid::new_v4().simple())
}

fn intent(request_id: Uuid, user_sub: &str) -> CallIntent<'_> {
    CallIntent {
        request_id,
        user_sub,
        user_email: "stall@example.com",
        tool: "run_query",
        server: "prod",
        database: "app",
        db_type: Some("postgres"),
        access: Access::ReadOnly,
        sql: Some("SELECT 1"),
        reason: None,
        upstream_actor: None,
        upstream_run_id: None,
    }
}

fn completion(request_id: Uuid, user_sub: &str) -> AuditRow {
    AuditRow {
        id: Uuid::new_v4(),
        request_id: request_id.to_string(),
        user_sub: user_sub.to_owned(),
        user_email: "stall@example.com".into(),
        groups: vec!["test".into()],
        tool: "run_query".into(),
        server: Some("prod".into()),
        database: Some("app".into()),
        sql: Some("SELECT 1".into()),
        reason: None,
        outcome: OutcomeCode::Success,
        elapsed_ms: Some(1),
        row_count: Some(1),
        truncated: Some(false),
        error_message: None,
        agent_client: None,
        ip: None,
        db_type: Some("postgres".into()),
        upstream_actor: None,
        upstream_run_id: None,
        rows_affected: None,
        sql_truncated: false,
        params: None,
    }
}

/// Both audit writes of one call, so that the pool has a connection with
/// both statements prepared.
async fn warm_up(pool: &PgPool, user: &str) {
    let request_id = Uuid::new_v4();
    audit::intent::record(pool, &intent(request_id, user))
        .await
        .expect("intent commits");
    audit::log(pool, &completion(request_id, user))
        .await
        .expect("completion commits");
    returned(pool).await;
}

/// The pool takes a connection back in the background, after checking it.
async fn returned(pool: &PgPool) {
    eventually("the connection is back in the pool", || async {
        pool.num_idle() == 1
    })
    .await;
}

/// A call pays for its two inserts and nothing else: no ping before either.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_warm_audit_write_costs_one_round_trip() {
    let (proxy, user, request_id) = (StallProxy::start().await, user(), Uuid::new_v4());
    let pool = state::connect(&proxy.url(&state_db_url()), ONE)
        .await
        .expect("connects through the proxy");
    warm_up(&pool, &user).await;

    let before = proxy.round_trips();
    audit::intent::record(&pool, &intent(request_id, &user))
        .await
        .expect("intent commits");
    let intent_cost = proxy.round_trips() - before;
    returned(&pool).await;
    let before = proxy.round_trips();
    audit::log(&pool, &completion(request_id, &user))
        .await
        .expect("completion commits");
    let completion_cost = proxy.round_trips() - before;

    assert_eq!((intent_cost, completion_cost), (1, 1));
    delete_audit_calls(&state_pool().await, &user).await;
}

/// The work is done when its completion row is written: a stall that outlasts
/// one try, but not the write's deadline, delays the answer instead of turning
/// it into `audit_unavailable`. However many tries it took, the call has one
/// row.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_completion_write_waits_out_a_stall() {
    let (proxy, user, request_id) = (StallProxy::start().await, user(), Uuid::new_v4());
    let pool = state::connect(&proxy.url(&state_db_url()), ONE)
        .await
        .expect("connects through the proxy");
    warm_up(&pool, &user).await;
    let (logs, _guard) = capture_logs();

    proxy.stall();
    let write = tokio::spawn({
        let (pool, row) = (pool.clone(), completion(request_id, &user));
        async move { audit::log(&pool, &row).await }
    });
    eventually("the write tries again", || async {
        logs.contains("did not serve a call")
    })
    .await;
    proxy.resume();
    write
        .await
        .expect("no panic")
        .expect("the row commits once the stall ends");

    let direct = state_pool().await;
    let rows = calls_for_request(&direct, &request_id.to_string()).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    delete_audit_calls(&direct, &user).await;
}

/// The one connection of the pool dies silently between two calls. The next
/// intent write finds out, replaces it and commits — in one piece, on the
/// first call after the drop.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_intent_write_replaces_a_silently_dead_connection() {
    let (proxy, user, request_id) = (StallProxy::start().await, user(), Uuid::new_v4());
    let pool = state::connect(&proxy.url(&state_db_url()), ONE)
        .await
        .expect("connects through the proxy");
    warm_up(&pool, &user).await;

    proxy.drop_silently();
    audit::intent::record(&pool, &intent(request_id, &user))
        .await
        .expect("the intent commits on a new connection");

    let direct = state_pool().await;
    assert_eq!(
        find_intent(&direct, &request_id.to_string())
            .await
            .as_deref(),
        Some("read")
    );
    delete_audit_calls(&direct, &user).await;
}

/// The driver checks a connection when it comes back to the pool, and waited
/// for that answer without limit: a connection that died in use kept its slot
/// until TCP gave up. With one slot, that was the whole pool.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_connection_that_died_in_use_gives_its_slot_back() {
    let proxy = StallProxy::start().await;
    let pool = state::connect(&proxy.url(&state_db_url()), ONE)
        .await
        .expect("connects through the proxy");
    let in_use = pool.acquire().await.expect("the only connection");
    proxy.drop_silently();
    drop(in_use);

    timeout(Duration::from_secs(4), pool.acquire())
        .await
        .expect("the slot is free well before a caller's acquire timeout")
        .expect("a new connection takes it");
}

/// A sweep that finds no connection within the pool's acquire timeout tries
/// again and finishes: one stall is not a failed sweep, let alone a page.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_reaper_sweep_rides_out_a_pool_timeout() {
    let scratch = ScratchDatabase::create().await;
    state::connect(&scratch.url, ONE)
        .await
        .expect("migrates")
        .close()
        .await;
    let pool = state::connect_background(&scratch.url)
        .await
        .expect("background pool");
    let orphan = Uuid::new_v4();
    audit::intent::record(&pool, &intent(orphan, "stall-reaper"))
        .await
        .expect("intent commits");
    let (logs, _guard) = capture_logs();

    let busy = (pool.acquire().await.unwrap(), pool.acquire().await.unwrap());
    let sweep = tokio::spawn({
        let pool = pool.clone();
        async move { reaper::run_once(&pool, Duration::ZERO, &mut ReapCursor::default()).await }
    });
    eventually("the sweep finds no connection", || async {
        logs.contains("did not serve a call")
    })
    .await;
    drop(busy);

    let reaped = sweep.await.expect("no panic").expect("the sweep recovers");
    assert_eq!(reaped, Some(1));
    pool.close().await;
    scratch.drop_database().await;
}

/// A permissions listener given up for dead is cut off at once. Asking it to
/// `UNLISTEN` first kept the socket, and a task, for as long as the stall.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_dead_listener_is_cut_off_without_a_goodbye() {
    let proxy = StallProxy::start().await;
    let options = PgConnectOptions::from_str(&proxy.url(&state_db_url())).unwrap();
    let liveness = Liveness {
        ping_every: Duration::from_millis(100),
        deadline: Duration::from_millis(700),
    };
    let flushes = Arc::new(AtomicUsize::new(0));
    let listener = tokio::spawn({
        let flushes = flushes.clone();
        notify::listen_with(options, liveness, move |_| {
            let flushes = flushes.clone();
            async move {
                flushes.fetch_add(1, Ordering::SeqCst);
            }
        })
    });
    eventually("the listener subscribes", || async {
        flushes.load(Ordering::SeqCst) > 0
    })
    .await;
    let conns = proxy.conns();
    let listening = conns.iter().find(|conn| conn.has_sent("LISTEN")).unwrap();

    proxy.drop_silently();
    eventually("the dead connection is closed", || async {
        listening.is_closed()
    })
    .await;
    assert!(!listening.has_sent("UNLISTEN"));
    listener.abort();
}
