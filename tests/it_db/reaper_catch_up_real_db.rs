//! Where the reaper's walk over the intents resumes, and what that costs. A
//! restarted replica re-examines every intent retention holds, and each batch
//! must stay a short index range: on a table a few batches long the planner
//! preferred to read all of it, once per batch. One that stays up must miss
//! nothing when the state DB's clock goes back, or an answer is lost.

use std::num::NonZeroU32;
use std::time::Duration;

use crate::audit_state_support::{Fault, ScratchDatabase, StallProxy};
use crate::permissions_listener_liveness_real_db::{capture_logs, eventually};
use db_mcp_gateway::audit::reaper::{self, ReapCursor};
use db_mcp_gateway::state;
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use sqlx::PgPool;

/// Many batches and a bit.
const INTENTS: i64 = 32_000;

/// Rows sequential scans have read from the two tables, once every other
/// session is gone: a backend reports its counts at the latest as it exits.
async fn read_by_seq_scans(watcher: &PgPool) -> i64 {
    eventually("every other session has ended", || async {
        let others: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
               AND backend_type = 'client backend' AND pid <> pg_backend_pid()",
        )
        .fetch_one(watcher)
        .await
        .unwrap();
        others == 0
    })
    .await;
    sqlx::query_scalar(
        "SELECT coalesce(sum(seq_tup_read), 0)::bigint FROM pg_stat_user_tables \
         WHERE relname IN ('audit_calls', 'audit_call_intents')",
    )
    .fetch_one(watcher)
    .await
    .unwrap()
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn catching_up_never_reads_a_whole_audit_table() {
    let scratch = ScratchDatabase::create().await;
    let one = NonZeroU32::new(1).expect("non-zero");
    let setup = state::connect(&scratch.url, one).await.expect("migrates");
    for sql in [
        "INSERT INTO audit_call_intents (request_id, occurred_at, user_sub, user_email, tool, \
           server_name, database_name, access, sql) \
         SELECT 'r' || g, now() - interval '2 hours' + g * interval '1 ms', 'u', 'u@example.com', \
                'run_query', 's', 'd', 'read', repeat('x', 200) \
         FROM generate_series(1, $1) g",
        // Every call but one was completed.
        "INSERT INTO audit_calls (id, request_id, user_sub, user_email, tool, outcome) \
         SELECT gen_random_uuid(), 'r' || g, 'u', 'u@example.com', 'run_query', 'success' \
         FROM generate_series(1, $1) g WHERE g <> 20000",
    ] {
        sqlx::query(sql)
            .bind(INTENTS)
            .execute(&setup)
            .await
            .unwrap();
    }
    sqlx::raw_sql("ANALYZE audit_call_intents; ANALYZE audit_calls")
        .execute(&setup)
        .await
        .unwrap();
    // Loading and analyzing may read the tables themselves.
    setup.close().await;
    let watcher = state::connect(&scratch.url, one).await.expect("watcher");
    let read_before = read_by_seq_scans(&watcher).await;

    let background = state::connect_background(&scratch.url).await.unwrap();
    let reaped = reaper::run_once(
        &background,
        Duration::from_secs(60),
        &mut ReapCursor::default(),
    )
    .await
    .expect("the sweep runs");
    background.close().await;

    let read_after = read_by_seq_scans(&watcher).await;
    let orphan: String =
        sqlx::query_scalar("SELECT request_id FROM audit_calls WHERE outcome = 'abandoned'")
            .fetch_one(&watcher)
            .await
            .unwrap();
    watcher.close().await;
    scratch.drop_database().await;

    assert_eq!(reaped, Some(1));
    assert_eq!(orphan, "r20000");
    assert_eq!(read_after - read_before, 0, "rows read by sequential scans");
}

/// An intent with no completion, stamped `age_secs` before the state DB's now.
async fn orphan(pool: &PgPool, request_id: &str, age_secs: f64) {
    sqlx::query(
        "INSERT INTO audit_call_intents (request_id, occurred_at, user_sub, user_email, tool, \
           server_name, database_name, access) \
         VALUES ($1, now() - make_interval(secs => $2), 'u', 'u@example.com', 'run_query', \
                 's', 'd', 'read')",
    )
    .bind(request_id)
    .bind(age_secs)
    .execute(pool)
    .await
    .unwrap();
}

/// The state DB fails over to a server whose clock is ten minutes behind. The
/// replica's position is then ahead of every intent written from there on, and
/// it must not wait for the clock to catch up with it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_clock_that_goes_back_hides_no_intent_from_the_reaper() {
    let scratch = ScratchDatabase::create().await;
    let one = NonZeroU32::new(1).expect("non-zero");
    let pool = state::connect(&scratch.url, one).await.expect("migrates");
    let mut cursor = ReapCursor::default();

    orphan(&pool, "before", 0.0).await;
    let reaped = reaper::run_once(&pool, Duration::ZERO, &mut cursor).await;
    assert_eq!(reaped.unwrap(), Some(1), "the position is now");

    // Written 200 s ago by the new clock, which has yet to reach the position.
    let grace = Duration::from_secs(140);
    orphan(&pool, "after", 200.0).await;
    let reaped = reaper::run_once(&pool, grace, &mut cursor).await;
    assert_eq!(reaped.unwrap(), Some(1), "the intent written since");
    let again = reaper::run_once(&pool, grace, &mut cursor).await;
    assert_eq!(again.unwrap(), Some(0), "no call is recorded twice");

    // The clock was right again before a sweep could see that it was not.
    orphan(&pool, "unseen", 3.0 * 86_400.0).await;
    let passed_over = reaper::run_once(&pool, grace, &mut cursor).await;
    assert_eq!(passed_over.unwrap(), Some(0), "it is behind the position");
    cursor.start_over();
    let reaped = reaper::run_once(&pool, grace, &mut cursor).await;
    assert_eq!(
        reaped.unwrap(),
        Some(1),
        "found when the reaper starts over"
    );
    pool.close().await;
    scratch.drop_database().await;
}

/// The batch commits, and the connection breaks before the server's answer.
/// The next try finds nothing left to reap, but the row it wrote still counts:
/// `audit_abandoned_total` and the stream sinks go by what a sweep reports.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_lost_answer_to_a_committed_batch_loses_no_row() {
    let (scratch, proxy) = (ScratchDatabase::create().await, StallProxy::start().await);
    let one = NonZeroU32::new(1).expect("non-zero");
    let direct = state::connect(&scratch.url, one).await.expect("migrates");
    orphan(&direct, "orphan", 3600.0).await;
    let background = state::connect_background(&proxy.url(&scratch.url))
        .await
        .expect("connects through the proxy");

    proxy.when_sent("COMMIT", Fault::LoseAnswer);
    let mut cursor = ReapCursor::default();
    let reaped = reaper::run_once(&background, Duration::from_secs(60), &mut cursor).await;
    let answer_lost = proxy.fault_met();
    let next = reaper::run_once(&background, Duration::from_secs(60), &mut cursor).await;

    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_calls WHERE outcome = 'abandoned'")
            .fetch_one(&direct)
            .await
            .unwrap();
    background.close().await;
    direct.close().await;
    scratch.drop_database().await;
    assert!(answer_lost, "the first sweep sent no COMMIT");
    assert_eq!(rows, 1);
    assert_eq!(
        reaped.unwrap(),
        Some(1),
        "reported by the sweep that wrote it"
    );
    assert_eq!(next.unwrap(), Some(0), "and once");
}

/// The value of a series without labels, if it was ever set.
fn sample(handle: &PrometheusHandle, series: &str) -> Option<f64> {
    let body = handle.render();
    let mut words = body.lines().filter_map(|line| line.split_once(' '));
    words
        .find(|(name, _)| *name == series)
        .and_then(|(_, value)| value.parse().ok())
}

/// The second batch of a sweep fails for good. The first one stays committed:
/// its calls are counted, and it is progress, though not a finished sweep.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_sweep_that_fails_midway_reports_the_batches_it_committed() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let _metrics = metrics::set_default_local_recorder(&recorder);
    let (logs, _guard) = capture_logs();
    let scratch = ScratchDatabase::create().await;
    let one = NonZeroU32::new(1).expect("non-zero");
    let pool = state::connect(&scratch.url, one).await.expect("migrates");
    sqlx::raw_sql(
        "INSERT INTO audit_call_intents (request_id, occurred_at, user_sub, user_email, tool, \
           server_name, database_name, access) \
         SELECT 'r' || g, now() - interval '2 hours' + g * interval '1 ms', 'u', 'u@example.com', \
                'run_query', 's', 'd', 'read' \
         FROM generate_series(1, 1001) g; \
         CREATE FUNCTION refuse_row() RETURNS trigger LANGUAGE plpgsql AS \
           $$ BEGIN RAISE EXCEPTION 'refused'; END $$; \
         CREATE TRIGGER refuse_last BEFORE INSERT ON audit_calls FOR EACH ROW \
           WHEN (NEW.request_id = 'r1001') EXECUTE FUNCTION refuse_row()",
    )
    .execute(&pool)
    .await
    .unwrap();

    tokio::select! {
        () = reaper::run(pool.clone()) => unreachable!("the reaper never stops"),
        () = eventually("the second batch fails", || async {
            logs.contains("audit reaper sweep failed")
        }) => {}
    }
    pool.close().await;
    scratch.drop_database().await;
    assert_eq!(sample(&handle, "audit_abandoned_total"), Some(1_000.0));
    assert!(sample(&handle, "audit_reaper_last_progress_timestamp").is_some());
    assert_eq!(sample(&handle, "audit_reaper_last_success_timestamp"), None);
}

/// A batch with nothing to record is progress because its `INSERT` ran all the
/// same: a server that takes no writes refuses it, and the gauge stays unset.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_batch_without_rows_is_progress_only_where_writes_are_taken() {
    const PROGRESS: &str = "audit_reaper_last_progress_timestamp";
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let _metrics = metrics::set_default_local_recorder(&recorder);
    let (logs, _guard) = capture_logs();
    let mut scratch = ScratchDatabase::create().await;
    let one = NonZeroU32::new(1).expect("non-zero");
    let setup = state::connect(&scratch.url, one).await.expect("migrates");
    setup.close().await;
    scratch.set_read_only(true).await;
    // The gateway's own pools hand out no connection to such a server.
    let unchecked = PgPool::connect(&scratch.url).await.unwrap();
    tokio::select! {
        () = reaper::run(unchecked.clone()) => unreachable!("the reaper never stops"),
        () = eventually("the batch is refused", || async {
            logs.contains("class=database/25006")
        }) => {}
    }
    unchecked.close().await;
    assert_eq!(sample(&handle, PROGRESS), None);

    scratch.set_read_only(false).await;
    let background = state::connect_background(&scratch.url).await.unwrap();
    tokio::select! {
        () = reaper::run(background.clone()) => unreachable!("the reaper never stops"),
        () = eventually("an empty batch commits", || async {
            sample(&handle, PROGRESS).is_some()
        }) => {}
    }
    background.close().await;
    scratch.drop_database().await;
}
