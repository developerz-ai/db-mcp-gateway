//! Pure-logic tests for what the guard's fallback row carries at each
//! stage. Real state-DB coverage lives in
//! `tests/it_db/audit_dispatch_cancellation_real_db.rs` and
//! `tests/it_db/audit_two_phase_real_db.rs`.

use serde_json::json;
use uuid::Uuid;

use super::*;
use crate::mcp::jsonrpc::Response;
use crate::tools::audit_dispatch::Reply;

fn row() -> AuditRow {
    AuditRow {
        id: Uuid::new_v4(),
        request_id: "req-1".into(),
        user_sub: "user-1".into(),
        user_email: "u@example.com".into(),
        groups: vec!["g".into()],
        tool: "run_query".into(),
        server: Some("srv".into()),
        database: Some("db".into()),
        sql: Some("SELECT 1".into()),
        reason: None,
        outcome: OutcomeCode::Success,
        elapsed_ms: None,
        row_count: None,
        truncated: None,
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

/// A guard that never armed a pool: `Drop` short-circuits, nothing spawns,
/// so these tests need no runtime.
fn unarmed_guard() -> CancelledAuditGuard {
    CancelledAuditGuard {
        row: row(),
        authorization: Default::default(),
        read: LateRead::default(),
        completed: false,
        state_db: None,
        labels: CallLabels::untargeted("run_query"),
        sinks: StreamSinks::default(),
        tasks: DetachedTasks::new(),
        in_flight: None,
    }
}

fn outcome(code: OutcomeCode, error_message: Option<&str>) -> Outcome {
    Outcome {
        reply: Reply::Response(Box::new(Response::result(json!(1), &json!({"ok": true})))),
        code,
        elapsed_ms: Some(42),
        row_count: Some(3),
        truncated: Some(false),
        error_message: error_message.map(str::to_string),
        write: None,
    }
}

/// What the work named replaces the scope known before it ran, and an unnamed
/// read changes nothing.
#[test]
fn a_read_named_by_the_work_is_what_the_row_stores() {
    let mut guard = unarmed_guard();
    let success = outcome(OutcomeCode::Success, None);
    assert_eq!(
        guard.record_outcome(&success).sql.as_deref(),
        Some("SELECT 1")
    );
    let read = guard.read.clone();
    assert_eq!(read.name("db [sampled]".into()), "db [sampled]");
    assert_eq!(read.name("another".into()), "db [sampled]");
    let row = guard.record_outcome(&success);
    assert_eq!(row.sql.as_deref(), Some("db [sampled]"));
    assert_eq!(guard.row.sql, row.sql, "the fallback row agrees");
}

/// Every audit field mirrors the outcome — on the guard's fallback row AND
/// on the returned primary row, which share one `id` so the two writes stay
/// idempotent.
#[test]
fn record_outcome_mirrors_all_audit_fields_onto_both_rows() {
    let mut guard = unarmed_guard();
    let primary = guard.record_outcome(&outcome(OutcomeCode::Success, None));
    for row in [&guard.row, &primary] {
        assert_eq!(row.outcome, OutcomeCode::Success);
        assert_eq!(row.elapsed_ms, Some(42));
        assert_eq!(row.row_count, Some(3));
        assert_eq!(row.truncated, Some(false));
        assert_eq!(row.error_message, None);
    }
    assert_eq!(guard.row.id, primary.id);
    assert!(guard.completed);
}

#[test]
fn approved_decision_reaches_the_primary_and_fallback_rows() {
    let mut guard = unarmed_guard();
    let grants = json!([{"source":"dynamic", "grant_id":Uuid::new_v4()}]);
    let version = json!({"yaml":"v1:fixture", "dynamic":"v1:before-cancellation"});
    *guard.authorization.lock().unwrap() = Some(super::super::decision::Decision {
        grants: grants.clone(),
        version: version.clone(),
    });
    assert!(!guard.completed);
    let primary = guard.record_outcome(&outcome(OutcomeCode::Success, None));
    for row in [&primary, &guard.row] {
        assert_eq!(row.authorization_grants.as_ref(), Some(&grants));
        assert_eq!(row.permissions_version.as_ref(), Some(&version));
    }
}

/// After a failed primary write the fallback records the code the client
/// saw; the tool's own outcome and message move to `error_message`.
#[test]
fn audit_failure_records_the_client_code_and_keeps_the_tool_outcome() {
    let mut guard = unarmed_guard();
    guard.record_outcome(&outcome(
        OutcomeCode::ForbiddenSql,
        Some("statement type `INSERT` is not allowed"),
    ));
    guard.record_audit_failure(None);
    assert_eq!(guard.row.outcome, OutcomeCode::AuditUnavailable);
    assert_eq!(
        guard.row.error_message.as_deref(),
        Some("tool outcome forbidden_sql: statement type `INSERT` is not allowed")
    );

    let mut guard = unarmed_guard();
    guard.record_outcome(&outcome(OutcomeCode::Success, None));
    guard.record_audit_failure(None);
    assert_eq!(
        guard.row.error_message.as_deref(),
        Some("tool outcome success")
    );
}

/// A write that committed — or may have — before the completion row failed:
/// the fallback row says so once. A write that never applied stays unflagged.
#[test]
fn audit_failure_after_a_write_flags_it_once() {
    let mut guard = unarmed_guard();
    guard.record_outcome(&outcome(OutcomeCode::Success, None));
    guard.record_audit_failure(Some(WriteState::Applied));
    assert_eq!(
        guard.row.error_message.as_deref(),
        Some(format!("tool outcome success ({WRITE_MAY_HAVE_COMMITTED})").as_str())
    );

    let timed_out = format!("query exceeded the statement_timeout ({WRITE_MAY_HAVE_COMMITTED})");
    let mut guard = unarmed_guard();
    guard.record_outcome(&outcome(OutcomeCode::Timeout, Some(&timed_out)));
    guard.record_audit_failure(Some(WriteState::Unknown));
    let message = guard.row.error_message.clone().unwrap_or_default();
    assert_eq!(
        message.matches(WRITE_MAY_HAVE_COMMITTED).count(),
        1,
        "{message}"
    );

    let mut guard = unarmed_guard();
    guard.record_outcome(&outcome(OutcomeCode::SyntaxError, Some("rejected")));
    guard.record_audit_failure(Some(WriteState::NotApplied));
    assert_eq!(
        guard.row.error_message.as_deref(),
        Some("tool outcome syntax_error: rejected")
    );
}

/// The tool panicked while the state DB was away, so its intent could not be
/// read, and then the completion failed: row and client are told that the
/// access is not known, and not in the same breath that it was a write.
#[test]
fn audit_failure_after_an_unknown_access_claims_no_write() {
    let panicked = format!("internal error ({ACCESS_NOT_KNOWN})");
    let mut guard = unarmed_guard();
    guard.record_outcome(&outcome(OutcomeCode::Internal, Some(&panicked)));
    guard.record_audit_failure(Some(WriteState::Unknown));
    assert_eq!(
        guard.row.error_message,
        Some(format!("tool outcome internal: {panicked}"))
    );

    let told = |write, said| super::super::audit_failure_message(write_note(write, said));
    let unknown = told(Some(WriteState::Unknown), &panicked);
    assert!(
        unknown.ends_with(&format!("({ACCESS_NOT_KNOWN})")),
        "{unknown}"
    );
    for claim in ["access: write", "the write may already be"] {
        assert!(!unknown.contains(claim), "{unknown}");
    }
    let landed = told(Some(WriteState::Applied), "");
    assert!(
        landed.ends_with(&format!("({WRITE_MAY_HAVE_COMMITTED})")),
        "{landed}"
    );
}

/// Armed and dropped mid-work, the row says `cancelled` with the
/// distinguishing message, so operators can tell it from a `forbidden`.
#[tokio::test]
async fn armed_row_reads_cancelled_until_an_outcome_is_recorded() {
    let pool = PgPool::connect_lazy("postgres://unused@localhost/unused").expect("lazy pool");
    let guard = CancelledAuditGuard::arm(
        row(),
        LateRead::default(),
        CallLabels::untargeted("run_query"),
        pool,
        StreamSinks::default(),
        DetachedTasks::new(),
    );
    assert_eq!(guard.row.outcome, OutcomeCode::Cancelled);
    assert_eq!(
        guard.row.error_message.as_deref(),
        Some("client disconnected before completion")
    );
    assert!(!guard.completed);
    guard.disarm();
}

/// A pool whose every call fails at once, and for good.
async fn closed_pool() -> PgPool {
    let pool = PgPool::connect_lazy("postgres://unused@localhost/unused").expect("lazy pool");
    pool.close().await;
    pool
}

/// Silence about the access says that nothing was written. A guard that could
/// not ask says that instead.
#[tokio::test]
async fn an_access_that_could_not_be_read_is_not_passed_over() {
    let mut row = row();
    row.error_message = Some(DISCONNECTED.to_string());
    note_write_access(&closed_pool().await, &mut row).await;
    assert_eq!(
        row.error_message,
        Some(format!("{DISCONNECTED} ({ACCESS_NOT_KNOWN})"))
    );
}

/// A state DB that takes connections and says nothing. At shutdown the row that
/// this is about has yet to be written in the time the lookup leaves.
#[tokio::test]
async fn an_access_that_takes_too_long_is_not_waited_for() {
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let pool = PgPool::connect_lazy(&format!("postgres://unused@127.0.0.1:{port}/unused"));
    let mut row = row();
    let asking = async { note_write_access(&pool.expect("lazy pool"), &mut row).await };
    tokio::time::timeout(ACCESS_LOOKUP + Duration::from_secs(3), asking)
        .await
        .expect("the lookup gives up by itself");
    assert!(
        row.error_message
            .is_some_and(|said| said.contains(ACCESS_NOT_KNOWN))
    );
}

/// A failed fallback write holds `audit_failure_recent{kind="fallback"}`.
/// Nothing else in this binary marks it.
#[tokio::test]
async fn a_failed_fallback_write_starts_the_fallback_hold() {
    let recent = || audit_failures().is_recent(FailedAuditWrite::Fallback);
    let pool = closed_pool().await;
    let tasks = DetachedTasks::new();
    let mut guard = unarmed_guard();
    guard.completed = true;
    guard.state_db = Some(pool);
    guard.tasks = tasks.clone();
    assert!(!recent());
    drop(guard);
    tasks
        .drain(std::time::Duration::from_secs(10))
        .await
        .expect("fallback settles");
    assert!(recent());
}
