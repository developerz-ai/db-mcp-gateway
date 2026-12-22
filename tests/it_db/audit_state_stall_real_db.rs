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

use crate::audit_state_support::{Conn, ScratchDatabase, StallProxy};
use crate::common::audit::{calls_for_request, find_intent};
use crate::common::cleanup::delete_audit_calls;
use crate::common::env::{state_db_url, state_pool};
use crate::permissions_listener_liveness_real_db::{capture_logs, eventually};
use db_mcp_gateway::audit::reaper::{self, ReapCursor};
use db_mcp_gateway::audit::{self, AuditRow, CallIntent, OutcomeCode};
use db_mcp_gateway::exec::Access;
use db_mcp_gateway::state;
use db_mcp_gateway::state::permissions::pg::notify::{self, Liveness};
use sqlx::postgres::PgConnectOptions;
use sqlx::{Connection, PgConnection, PgPool};
use tokio::time::{sleep, timeout};
use uuid::Uuid;

const ONE: NonZeroU32 = NonZeroU32::new(1).expect("1 is non-zero");
const TWO: NonZeroU32 = NonZeroU32::new(2).expect("2 is non-zero");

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

/// A read asks its connection first, and that is all its caller waits for. Two
/// more follow the answer, before another call can have the connection: the
/// pool's check, which has a time limit, and the driver's, which has none.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_warm_read_costs_two_round_trips() {
    let proxy = StallProxy::start().await;
    let pool = state::connect(&proxy.url(&state_db_url()), ONE)
        .await
        .expect("connects through the proxy");
    let mut cost = (0, 0);
    returned(&pool).await;
    // The first one prepares the statement.
    for _ in 0..2 {
        let before = proxy.round_trips();
        let session = state::sessions::fetch(&pool, Uuid::new_v4()).await;
        let answered = proxy.round_trips() - before;
        returned(&pool).await;
        cost = (answered, proxy.round_trips() - before);
        assert!(matches!(session, Ok(None)), "{session:?}");
    }
    assert_eq!(cost, (2, 4), "until answered, until returned");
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

    let acquired = pool.acquire().await;
    acquired.expect("a new connection takes the slot before the caller's wait is over");
}

/// While an index on `audit_calls` is built, every audit write waits for its
/// lock. The gateway gives a try up; the backend behind it has to end as well,
/// or each try leaves one behind, beyond what the pool may have.
#[tokio::test]
#[serial_test::parallel(world)]
async fn audit_writes_that_wait_for_a_lock_leave_no_backend_behind() {
    let scratch = ScratchDatabase::create().await;
    let pool = state::connect(&scratch.url, TWO).await.expect("migrates");
    let mut direct = PgConnection::connect(&scratch.url).await.unwrap();
    let mut building = PgConnection::connect(&scratch.url).await.unwrap();
    sqlx::raw_sql("BEGIN; LOCK TABLE audit_calls, audit_call_intents IN SHARE MODE")
        .execute(&mut building)
        .await
        .unwrap();
    let (logs, _guard) = capture_logs();

    let request_id = Uuid::new_v4();
    let writes = tokio::spawn({
        let (pool, row) = (pool.clone(), completion(request_id, "stall-lock"));
        async move {
            let intent = intent(request_id, "stall-lock");
            tokio::join!(
                audit::intent::record(&pool, &intent),
                audit::log(&pool, &row)
            )
        }
    });
    eventually("both writes try again", || async {
        logs.contains("did not serve a call") && logs.contains("audit intent write failed")
    })
    .await;
    for _ in 0..10 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
             WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(&mut direct)
        .await
        .unwrap();
        assert!(waiting <= i64::from(TWO.get()), "{waiting} for a pool of 2");
        sleep(Duration::from_millis(100)).await;
    }

    building.close().await.unwrap();
    let (intent, completion) = writes.await.expect("no panic");
    intent.expect("the intent commits once the lock is free");
    completion.expect("and so does the completion");
    direct.close().await.unwrap();
    pool.close().await;
    scratch.drop_database().await;
}

/// A disconnected write's row says whether it may have committed, which its
/// intent knows. The pooled connections have died without a word. The lookup
/// gives the one it met up like an audit write does, with most of its 15 s
/// left for a new one.
#[tokio::test]
#[serial_test::parallel(world)]
async fn the_lookup_of_an_intents_access_replaces_silent_connections() {
    let (proxy, direct) = (StallProxy::start().await, state_pool().await);
    let request_id = Uuid::new_v4();
    let user = user();
    audit::intent::record(&direct, &intent(request_id, &user))
        .await
        .expect("intent commits");
    let pool = state::connect(&proxy.url(&state_db_url()), TWO)
        .await
        .expect("connects through the proxy");
    drop((pool.acquire().await.unwrap(), pool.acquire().await.unwrap()));
    eventually("both are idle", || async { pool.num_idle() == 2 }).await;

    proxy.drop_silently();
    let request_id = request_id.to_string();
    let access = audit::intent::access_of(&pool, &request_id);
    let access = timeout(Duration::from_secs(10), access)
        .await
        .expect("one silent connection takes 5 s of the lookup's time");
    assert_eq!(access.expect("answered"), Some(Access::ReadOnly));
    delete_audit_calls(&direct, &user).await;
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

/// The server goes on with a batch whose connection was lost, and holds the
/// pruner's lock until it is done. That is no other replica at work: a run that
/// stopped there would leave the backlog to the next hour.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_pruner_waits_for_the_lock_of_its_own_lost_batch() {
    let (scratch, proxy) = (ScratchDatabase::create().await, StallProxy::start().await);
    let direct = state::connect(&scratch.url, TWO).await.expect("migrates");
    sqlx::raw_sql(
        "INSERT INTO audit_calls (id, request_id, user_sub, user_email, tool, outcome, occurred_at) \
         VALUES (gen_random_uuid(), 'expired', 'stall', 'stall@example.com', 'list_servers', \
                 'success', now() - interval '100 days')",
    )
    .execute(&direct)
    .await
    .unwrap();
    let mut held = direct.begin().await.unwrap();
    sqlx::raw_sql("SELECT id FROM audit_calls FOR UPDATE")
        .execute(&mut *held)
        .await
        .unwrap();

    let pool = state::connect_background(&proxy.url(&scratch.url)).await;
    let pool = pool.expect("connects through the proxy");
    let mut run = Box::pin(audit::pruner::run_once(&pool, 90));
    let lose_the_batch = async {
        eventually("the batch waits for the row", || async {
            sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING (pid) \
                 WHERE a.datname = current_database() AND NOT l.granted)",
            )
            .fetch_one(&direct)
            .await
            .unwrap()
        })
        .await;
        proxy.cut();
        eventually("a later try meets the lock", || async {
            let turned_away =
                |conn: &Arc<Conn>| conn.has_sent("pg_try_advisory") && conn.has_sent("ROLLBACK");
            proxy.conns().iter().any(turned_away)
        })
        .await;
    };
    tokio::select! {
        pruned = &mut run => panic!("left the backlog: {pruned:?}"),
        () = lose_the_batch => {}
    }
    held.rollback().await.unwrap();
    run.await.expect("prunes");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_calls")
        .fetch_one(&direct)
        .await
        .unwrap();
    assert_eq!(left, 0);
    pool.close().await;
    direct.close().await;
    scratch.drop_database().await;
}
