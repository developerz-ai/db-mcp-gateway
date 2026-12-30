//! Real-DB test for `audit::pruner::run_once`: insert one ancient row + one
//! fresh row + assert only the ancient one is deleted.
//!
//! Uses a per-test `user_sub` so concurrent runs (and any dev rows from
//! other tests) don't interfere with the assertions.

use crate::audit_state_support::ScratchDatabase;
use crate::common::cleanup::delete_audit_calls;
use crate::common::env::state_pool;
use db_mcp_gateway::audit::{self, AuditRow, OutcomeCode};
use sqlx::Row;
use uuid::Uuid;

fn audit_row(user_sub: &str, request_id: &str) -> AuditRow {
    AuditRow {
        id: Uuid::new_v4(),
        request_id: request_id.to_string(),
        user_sub: user_sub.to_string(),
        user_email: "pruner-test@example.com".to_string(),
        groups: vec!["test".to_string()],
        tool: "list_servers".to_string(),
        server: None,
        database: None,
        sql: None,
        reason: None,
        outcome: OutcomeCode::Success,
        elapsed_ms: None,
        row_count: None,
        truncated: None,
        error_message: None,
        agent_client: None,
        ip: None,
        db_type: None,
        upstream_actor: None,
        upstream_run_id: None,
        rows_affected: None,
        sql_truncated: false,
        params: None,
        authorization_grants: None,
        permissions_version: None,
    }
}

/// An orphaned fence decision stays recoverable past the ordinary TTL.
#[tokio::test]
#[serial_test::serial(world, state)]
async fn pruner_preserves_checkpoints_until_the_intent_has_a_completion() {
    let pool = state_pool().await;
    let request = Uuid::new_v4().to_string();
    let subject = format!("pruner-fence-{request}");
    sqlx::query("INSERT INTO audit_call_intents (request_id, occurred_at, user_sub, user_email, tool, server_name, database_name, access) VALUES ($1, now() - interval '100 days', $2, 'p@example.com', 'run_query', 'target', 'app', 'write')")
        .bind(&request).bind(&subject).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO audit_fence_decisions (request_id, step, occurred_at, authorization_grants, permissions_version) VALUES ($1, 1, now() - interval '100 days', '[]', '{}')")
        .bind(&request).execute(&pool).await.unwrap();
    let checkpoint = || async {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM audit_fence_decisions WHERE request_id = $1)",
        )
        .bind(&request)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    audit::pruner::run_once(&pool, 90).await.unwrap();
    assert!(checkpoint().await);
    audit::log(&pool, &audit_row(&subject, &request))
        .await
        .unwrap();
    audit::pruner::run_once(&pool, 90).await.unwrap();
    assert!(!checkpoint().await);
    delete_audit_calls(&pool, &subject).await;
}

/// The acceptance test: an old row gets deleted; a fresh one stays.
#[tokio::test]
#[serial_test::serial(world, state)]
async fn pruner_deletes_only_rows_older_than_ttl() {
    let p = state_pool().await;
    let user = format!("pruner-test-{}", Uuid::new_v4().simple());

    // Write the fresh row through the real audit writer (occurred_at defaults
    // to now()).
    audit::log(&p, &audit_row(&user, "fresh"))
        .await
        .expect("write fresh row");

    // Backdate one row to 100 days ago. We can't override `occurred_at`
    // through `audit::log` by design — operators write rows for *now*. For
    // the test, a direct UPDATE on this user's freshly-inserted row would
    // also work, but inserting a separate ancient row is clearer.
    sqlx::query(
        "INSERT INTO audit_calls \
         (id, request_id, user_sub, user_email, tool, outcome, occurred_at) \
         VALUES ($1, 'ancient', $2, 'pruner-test@example.com', 'list_servers', \
                 'success', now() - interval '100 days')",
    )
    .bind(Uuid::new_v4())
    .bind(&user)
    .execute(&p)
    .await
    .expect("insert ancient row");

    // Confirm both rows are there before pruning.
    let before: i64 = sqlx::query("SELECT count(*) FROM audit_calls WHERE user_sub = $1")
        .bind(&user)
        .fetch_one(&p)
        .await
        .unwrap()
        .get(0);
    assert_eq!(before, 2, "setup should leave 2 rows for this user");

    // Prune at the 90-day TTL — ancient (100 days old) goes, fresh stays.
    let deleted = audit::pruner::run_once(&p, 90).await.expect("pruner runs");
    assert!(deleted >= 1, "expected ≥1 deletion, got {deleted}");

    let after: i64 = sqlx::query("SELECT count(*) FROM audit_calls WHERE user_sub = $1")
        .bind(&user)
        .fetch_one(&p)
        .await
        .unwrap()
        .get(0);
    assert_eq!(after, 1, "only the fresh row should remain");

    let surviving_request_id: String =
        sqlx::query("SELECT request_id FROM audit_calls WHERE user_sub = $1")
            .bind(&user)
            .fetch_one(&p)
            .await
            .unwrap()
            .get(0);
    assert_eq!(surviving_request_id, "fresh");

    // Cleanup so this test stays idempotent across reruns.
    delete_audit_calls(&p, &user).await;
}

// Tempting to add a `ttl=0 deletes everything` sanity test, but
// `pruner::run_once` doesn't scope by user — a parallel run would
// indiscriminately wipe any audit rows another test was depending on.
// The acceptance above already proves the SQL is shaped correctly.

/// A backlog larger than one batch is drained in one run, intents included,
/// while rows inside the TTL survive.
#[tokio::test]
#[serial_test::serial(world, state)]
async fn pruner_drains_a_backlog_larger_than_one_batch() {
    let p = state_pool().await;
    let user = format!("pruner-batch-{}", Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO audit_calls \
         (id, request_id, user_sub, user_email, tool, outcome, occurred_at) \
         SELECT gen_random_uuid(), gen_random_uuid()::text, $1, 'p@example.com', \
                'list_servers', 'success', now() - interval '200 days' \
         FROM generate_series(1, 5003)",
    )
    .bind(&user)
    .execute(&p)
    .await
    .expect("seed old calls");
    sqlx::query(
        "INSERT INTO audit_call_intents \
         (request_id, occurred_at, user_sub, user_email, tool, server_name, database_name, access) \
         VALUES (gen_random_uuid()::text, now() - interval '200 days', $1, 'p@example.com', \
                 'run_query', 'prod', 'app', 'read'), \
                (gen_random_uuid()::text, now(), $1, 'p@example.com', \
                 'run_query', 'prod', 'app', 'read')",
    )
    .bind(&user)
    .execute(&p)
    .await
    .expect("seed intents");

    let deleted = audit::pruner::run_once(&p, 90).await.expect("pruner runs");
    assert!(deleted >= 5004, "expected the whole backlog, got {deleted}");

    let calls_left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_calls WHERE user_sub = $1")
            .bind(&user)
            .fetch_one(&p)
            .await
            .unwrap();
    let intents_left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_call_intents WHERE user_sub = $1")
            .bind(&user)
            .fetch_one(&p)
            .await
            .unwrap();
    assert_eq!(calls_left, 0);
    assert_eq!(intents_left, 1, "the fresh intent survives");

    sqlx::query("DELETE FROM audit_call_intents WHERE user_sub = $1")
        .bind(&user)
        .execute(&p)
        .await
        .unwrap();
}

/// `permissions_audit` (the admin API's change trail) is pruned with the same
/// cutoff: a row past the TTL goes, rows inside it — even a day short of it —
/// stay.
#[tokio::test]
#[serial_test::serial(world, state)]
async fn pruner_deletes_permissions_audit_rows_older_than_ttl() {
    let p = state_pool().await;
    let actor = Uuid::new_v4();
    for (request_id, age_days) in [("ancient", 100), ("edge", 89), ("fresh", 0)] {
        sqlx::query(
            "INSERT INTO permissions_audit \
             (ts, actor_id, actor_email, action, target_type, target_id, before, after, request_id) \
             VALUES (now() - make_interval(days => $1), $2, 'pruner-test@example.com', \
                     'create', 'user', $3, NULL, '{}'::jsonb, $4)",
        )
        .bind(age_days)
        .bind(actor)
        .bind(Uuid::new_v4())
        .bind(request_id)
        .execute(&p)
        .await
        .expect("seed permissions_audit row");
    }

    let deleted = audit::pruner::run_once(&p, 90).await.expect("pruner runs");
    assert!(deleted >= 1, "expected ≥1 deletion, got {deleted}");

    let mut left: Vec<String> = sqlx::query_scalar(
        "SELECT request_id FROM permissions_audit WHERE actor_id = $1 ORDER BY ts",
    )
    .bind(actor)
    .fetch_all(&p)
    .await
    .expect("read survivors");
    left.sort();
    assert_eq!(left, ["edge", "fresh"], "only the row past the TTL goes");

    sqlx::query("DELETE FROM permissions_audit WHERE actor_id = $1")
        .bind(actor)
        .execute(&p)
        .await
        .expect("cleanup");
}

/// The state DB failed over to a server whose clock is behind: the call's
/// completion is older than its intent. Pruned alone, it would leave the reaper
/// an intent to call abandoned.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_completion_is_kept_while_its_intent_is() {
    // Of its own: one of the runs prunes what is younger than the default.
    let scratch = ScratchDatabase::create().await;
    let two = std::num::NonZeroU32::new(2).expect("non-zero");
    let p = db_mcp_gateway::state::connect(&scratch.url, two)
        .await
        .expect("migrates");
    let user = format!("pruner-test-{}", Uuid::new_v4().simple());
    sqlx::query(
        "WITH intent AS ( \
           INSERT INTO audit_call_intents (request_id, user_sub, user_email, tool, server_name, \
             database_name, access, occurred_at) \
           VALUES ($1, $1, 'pruner-test@example.com', 'run_query', 's', 'd', 'read', \
                   now() - interval '89 days')) \
         INSERT INTO audit_calls (id, request_id, user_sub, user_email, tool, outcome, occurred_at) \
         VALUES (gen_random_uuid(), $1, $1, 'pruner-test@example.com', 'run_query', 'success', \
                 now() - interval '91 days')",
    )
    .bind(&user)
    .execute(&p)
    .await
    .expect("insert the call");
    for (ttl_days, left) in [(90, 1), (88, 0)] {
        audit::pruner::run_once(&p, ttl_days).await.expect("prunes");
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_calls WHERE user_sub = $1")
            .bind(&user)
            .fetch_one(&p)
            .await
            .unwrap();
        assert_eq!(rows, left, "after a run at {ttl_days} days");
    }
    p.close().await;
    scratch.drop_database().await;
}
