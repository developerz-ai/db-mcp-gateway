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

use crate::audit_state_support::{Conn, Fault, ScratchDatabase, StallProxy};
use crate::common::audit::{calls_for_request, find_intent};
use crate::common::cleanup::delete_audit_calls;
use crate::common::env::{state_db_url, state_pool};
use crate::permissions_listener_liveness_real_db::{capture_logs, eventually};
use db_mcp_gateway::audit::reaper::{self, ReapCursor};
use db_mcp_gateway::audit::{self, AuditRow, CallIntent, OutcomeCode};
use db_mcp_gateway::exec::Access;
use db_mcp_gateway::state;
use db_mcp_gateway::state::fences::{
    self, Fence, FenceEpoch, FenceKey, FenceScope, FenceTurn, Patience, Stale, TurnError,
};
use db_mcp_gateway::state::permissions::pg::notify::{self, Liveness};
use sqlx::postgres::PgConnectOptions;
use sqlx::{Connection, PgConnection, PgPool};
use tokio::time::{Instant, sleep, sleep_until, timeout};
use uuid::Uuid;

const ONE: NonZeroU32 = NonZeroU32::new(1).expect("1 is non-zero");
const TWO: NonZeroU32 = NonZeroU32::new(2).expect("2 is non-zero");

/// Less than a call waits for a connection that does not come free, and room
/// for a loaded machine.
const WITHOUT_A_WAIT: Duration = Duration::from_secs(4);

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
        authorization_grants: None,
        permissions_version: None,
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

/// Calls queued on one write fence wait without a connection each, so they
/// cannot starve every other caller's audit writes. Released, they all get
/// their turn.
#[tokio::test]
#[serial_test::parallel(world)]
async fn calls_queued_on_a_fence_leave_the_pool_to_audit_writes() {
    let pool = state::connect(&state_db_url(), TWO)
        .await
        .expect("state DB up");
    let (user, server) = (user(), format!("stall-{}", Uuid::new_v4().simple()));
    let fence = fence_on("work:1");
    let scope = FenceScope {
        server: &server,
        database: "app",
    };
    let first = hold(&pool, scope, &fence).await;
    let queued: Vec<_> = (0..4)
        .map(|_| {
            let (pool, server, fence) = (pool.clone(), server.clone(), fence.clone());
            tokio::spawn(async move {
                let scope = FenceScope {
                    server: &server,
                    database: "app",
                };
                let turn = fences::take_turn(&pool, None, scope, &fence, &mut patience()).await;
                turn.unwrap().unwrap().release().await.unwrap();
            })
        })
        .collect();

    // Many writes, so that the queue has formed for most of them.
    for _ in 0..50 {
        let row = completion(Uuid::new_v4(), &user);
        timeout(WITHOUT_A_WAIT, audit::log(&pool, &row))
            .await
            .expect("an audit write finds a connection beside the queue")
            .expect("and commits");
        sleep(Duration::from_millis(5)).await;
    }
    assert!(
        queued.iter().all(|call| !call.is_finished()),
        "still fenced"
    );

    first.release().await.expect("release");
    for call in queued {
        timeout(Duration::from_secs(10), call)
            .await
            .expect("every queued call gets its turn")
            .expect("no panic");
    }
    forget_fences(&pool, &server).await;
    delete_audit_calls(&pool, &user).await;
}

/// The fence of a write in flight, in the two turns a write takes: others wait
/// for a row they can see, not for one that is still being inserted.
async fn hold(pool: &PgPool, scope: FenceScope<'_>, fence: &Fence) -> FenceTurn {
    let recorded = fences::take_turn(pool, None, scope, fence, &mut patience()).await;
    let recorded = recorded.expect("fence store answers").expect("not stale");
    recorded.release().await.expect("epoch commits");
    let held = fences::take_turn(pool, None, scope, fence, &mut patience()).await;
    held.expect("fence store answers").expect("not stale")
}

/// That of a call which has just begun.
fn patience() -> Patience {
    Patience::until(Instant::now() + Duration::from_secs(30))
}

fn fence_on(key: &str) -> Fence {
    epoch_on(key, 1)
}

fn epoch_on(key: &str, epoch: u64) -> Fence {
    Fence {
        key: FenceKey::parse(key).unwrap(),
        epoch: FenceEpoch::try_from(epoch).unwrap(),
    }
}

/// Fenced writes on different keys do not queue behind each other, and each
/// keeps a connection for as long as its target takes. That is the fence
/// pool's, never the one audit writes need, and when it is empty the next
/// fenced call is refused instead of waiting for a target. `state`: it takes
/// every fence slot of its process.
#[tokio::test]
#[serial_test::serial(world, state)]
async fn fenced_writes_in_flight_leave_the_request_pool_alone() {
    let request = state::connect(&state_db_url(), TWO)
        .await
        .expect("state DB up");
    let fences = state::fence_pool(&request);
    let (user, server) = (user(), format!("stall-{}", Uuid::new_v4().simple()));
    let scope = FenceScope {
        server: &server,
        database: "app",
    };
    let mut in_flight = Vec::new();
    for n in 0..state::FENCE_POOL_SIZE {
        let fence = fence_on(&format!("work:{n}"));
        let turn = fences::take_turn(&fences, None, scope, &fence, &mut patience()).await;
        in_flight.push(turn.expect("fence store answers").expect("not stale"));
    }

    let rows: Vec<_> = (0..10).map(|_| completion(Uuid::new_v4(), &user)).collect();
    let audited = futures::future::join_all(rows.iter().map(|row| audit::log(&request, row)));
    let audited = timeout(WITHOUT_A_WAIT, audited)
        .await
        .expect("no audit write waits for a target");
    assert!(audited.iter().all(Result::is_ok), "{audited:?}");
    // A call has 5 s for a slot, whichever of its turns has to wait for one.
    let (one_more, asked) = (fence_on("work:one more"), Instant::now());
    let mut patience = patience();
    let give_way = async {
        sleep(Duration::from_secs(3)).await;
        in_flight.pop().expect("in flight").release().await
    };
    let first = fences::take_turn(&fences, None, scope, &one_more, &mut patience);
    let (first, gave_way) = tokio::join!(first, give_way);
    gave_way.expect("release");
    let first = first.expect("in time for a slot").expect("not stale");
    let second = fences::take_turn(&fences, None, scope, &one_more, &mut patience).await;
    assert!(matches!(second, Err(TurnError::NoSlot)), "{second:?}");
    let waited = asked.elapsed();
    assert!(waited < state::ACQUIRE_TIMEOUT * 3 / 2, "{waited:?}");
    in_flight.push(first);

    for turn in in_flight {
        turn.release().await.expect("release");
    }
    forget_fences(&request, &server).await;
    delete_audit_calls(&request, &user).await;
}

/// A call waiting its turn on a key asks for it every 50 ms. Each time, the
/// state DB used to log a statement cancelled by its `lock_timeout`.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_call_waiting_on_a_fence_is_no_error_to_the_state_db() {
    let proxy = StallProxy::start().await;
    let pool = state::connect(&proxy.url(&state_db_url()), TWO)
        .await
        .expect("connects through the proxy");
    let server = format!("stall-{}", Uuid::new_v4().simple());
    let scope = FenceScope {
        server: &server,
        database: "app",
    };
    let fence = fence_on("work:1");
    let first = hold(&pool, scope, &fence).await;

    let release_once_asked = async {
        proxy.until_a_fenced_call_is_turned_away().await;
        first.release().await.expect("release");
    };
    let mut patience = patience();
    let waiting = fences::take_turn(&pool, None, scope, &fence, &mut patience);
    let (turn, ()) = tokio::join!(waiting, release_once_asked);
    let turn = turn.expect("gets its turn").expect("not stale");
    turn.release().await.expect("release");
    let conns = proxy.conns();
    assert!(!conns.iter().any(|conn| conn.has_heard("ERROR")));
    forget_fences(&pool, &server).await;
}

/// A turn may meet a connection that died without a word at each of its steps.
/// It takes another, or already knows what it asked for; it never waits for
/// an answer that does not come until its request is cut off.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_silent_connection_costs_a_fenced_call_seconds_not_its_answer() {
    let proxy = StallProxy::start().await;
    let pool = state::connect(&proxy.url(&state_db_url()), TWO)
        .await
        .expect("connects through the proxy");
    let direct = state_pool().await;
    let server = format!("stall-{}", Uuid::new_v4().simple());
    let scope = FenceScope {
        server: &server,
        database: "app",
    };
    let (old, new) = (fence_on("work:1"), epoch_on("work:1", 2));

    // Its first statement is not answered.
    proxy.when_sent("SET LOCAL lock_timeout", Fault::GoSilent);
    let mut patience_of = patience();
    let turn = fences::take_turn(&pool, None, scope, &new, &mut patience_of);
    let turn = timeout(ONE_SILENCE, turn).await.expect("bounded");
    assert!(proxy.fault_met());
    let turn = turn.expect("a second connection").expect("not stale");
    turn.release().await.expect("epoch commits");

    // It has learned that it is stale, and its ROLLBACK is not answered.
    proxy.when_sent("ROLLBACK", Fault::GoSilent);
    let mut patience_of = patience();
    let stale = fences::take_turn(&pool, None, scope, &old, &mut patience_of);
    let stale = timeout(ONE_SILENCE, stale).await.expect("bounded");
    let recorded = new.epoch;
    assert_eq!(stale.expect("answers").err(), Some(Stale { recorded }));
    until_only_live_ones_are_left(&proxy, &pool).await;

    // It is not its turn yet, and the ROLLBACK before the next try is lost.
    let holder = hold(&direct, scope, &new).await;
    proxy.when_sent("ROLLBACK", Fault::GoSilent);
    let release = async {
        eventually("the call is turned away", || async { proxy.fault_met() }).await;
        holder.release().await.expect("release");
    };
    let mut patience_of = patience();
    let waiting = fences::take_turn(&pool, None, scope, &new, &mut patience_of);
    let (turn, ()) = tokio::join!(timeout(ONE_SILENCE, waiting), release);
    let turn = turn.expect("bounded").expect("answers").expect("not stale");
    turn.release().await.expect("epoch commits");
    until_only_live_ones_are_left(&proxy, &pool).await;
    forget_fences(&direct, &server).await;
}

/// More than a try at a turn on a silent connection takes (7 s), and less
/// than two.
const ONE_SILENCE: Duration = Duration::from_secs(12);

/// The connection that went silent is closed: the pool serves nobody with it.
/// The `ROLLBACK` that silenced it may still be on its way. In the end the
/// server hears it, and lets go of the key.
async fn until_only_live_ones_are_left(proxy: &StallProxy, pool: &PgPool) {
    eventually("the silent connection is closed", || async {
        let conns = proxy.conns();
        let mut silent = conns.iter().filter(|conn| conn.is_silent());
        proxy.fault_met() && silent.all(|conn| conn.is_closed())
    })
    .await;
    sqlx::query("SELECT 1").execute(pool).await.expect("serves");
    proxy.resume();
}

/// The last try of a call that waits for a busy key is cut short by the end of
/// its patience. It waited for the key, and says so: it has learned nothing
/// about the state DB. Nor has one that began with too little time left, as
/// the second turn of a write may.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_try_cut_short_by_the_calls_patience_is_a_busy_key() {
    let (proxy, direct) = (StallProxy::start().await, state_pool().await);
    let pool = state::connect(&proxy.url(&state_db_url()), TWO)
        .await
        .expect("connects through the proxy");
    let server = format!("stall-{}", Uuid::new_v4().simple());
    let scope = FenceScope {
        server: &server,
        database: "app",
    };
    let fence = fence_on("work:1");
    let holder = hold(&direct, scope, &fence).await;

    let mut patience = Patience::until(Instant::now() + Duration::from_secs(5));
    let waiting = fences::take_turn(&pool, None, scope, &fence, &mut patience);
    // Once turned away, the call asks again, and that try is not answered
    // before its patience is over.
    let stall = async {
        proxy.until_a_fenced_call_is_turned_away().await;
        proxy.stall();
    };
    let (refused, ()) = tokio::join!(waiting, stall);
    assert!(matches!(refused, Err(TurnError::KeyBusy)), "{refused:?}");
    let mut patience = Patience::until(Instant::now() + Duration::from_millis(100));
    let late = fences::take_turn(&pool, None, scope, &fence, &mut patience).await;
    assert!(matches!(late, Err(TurnError::TooLate)), "{late:?}");
    proxy.resume();
    holder.release().await.expect("release");
    forget_fences(&direct, &server).await;
}

/// A turn that comes too late for its request is not used: reading the grants
/// again took the time that was left.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_write_that_no_longer_fits_its_request_is_not_confirmed() {
    let pool = state_pool().await;
    let server = format!("stall-{}", Uuid::new_v4().simple());
    let scope = FenceScope {
        server: &server,
        database: "app",
    };
    let fence = fence_on("work:1");
    let send_by = Instant::now() + Duration::from_secs(5);
    let mut patience = Patience::until(send_by);
    let turn = fences::take_turn(&pool, None, scope, &fence, &mut patience).await;
    let mut turn = turn.expect("fence store answers").expect("not stale");
    sleep_until(send_by + Duration::from_millis(1)).await;
    let late = turn.confirm().await;
    assert!(matches!(late, Err(TurnError::TooLate)), "{late:?}");
    turn.release().await.expect("release");
    forget_fences(&pool, &server).await;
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

async fn forget_fences(pool: &PgPool, server: &str) {
    sqlx::query("DELETE FROM write_fences WHERE server_name = $1")
        .bind(server)
        .execute(pool)
        .await
        .expect("cleanup");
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
