//! Cancellation drop-guard test for `audit_dispatch` (#58 acceptance).
//!
//! Headline contract: when an agent disconnects mid-query, axum drops
//! the handler future, which drops the in-flight `audit_dispatch`
//! future. The drop-guard inside `audit_dispatch` writes a
//! `outcome = "cancelled"` audit row on a detached `tokio::spawn` so the
//! audit record survives even though the parent future died. CLAUDE.md
//! *§Cancellation safety*: "audit row outcome: cancelled."
//!
//! This test exercises the production code path:
//!   1. Build a real `state_db` pool.
//!   2. Call `audit_dispatch` with a `work` future that pings a `Notify` on
//!      its first poll and then pends forever.
//!   3. Spawn on a tokio task; wait on the notify to prove the dispatch
//!      reached `work.await` (so the guard is armed).
//!   4. Abort the task and await its `JoinHandle` — the returned
//!      `JoinError::is_cancelled` proves the task's drop-guard has run.
//!   5. Drain the tracked tasks, as shutdown does: the guard's write runs on
//!      one, under its own deadline (`AUDIT_WRITE_TIMEOUT`).
//!   6. Assert the row exists with `outcome = "cancelled"`.

use std::sync::Arc;

use crate::common::audit::{DispatchSinks, latest_audit};
use crate::common::cleanup::delete_audit_calls;
use crate::common::env::state_pool;
use crate::common::log_capture::BufWriter;
use db_mcp_gateway::auth::{Identity, SessionId};
use db_mcp_gateway::config::StreamSinkConfig;
use db_mcp_gateway::tools::audit_dispatch::{
    AuditHeader, OutcomeCode, RequestContext, Upstream, audit_dispatch,
};
use serde_json::Value;
use tokio::sync::Notify;
use uuid::Uuid;

/// The `audit_stream` events captured for `request_id`. All of them: spec 07
/// guarantees one record per dispatch, so a duplicate is a regression too.
fn audit_stream_events(captured: &str, request_id: &str) -> Vec<Value> {
    captured
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|v| {
            v["target"].as_str() == Some("audit_stream")
                && v["request_id"].as_str() == Some(request_id)
        })
        .collect()
}

fn identity(user_sub: &str) -> Identity {
    Identity {
        session_id: SessionId::new(),
        user_sub: user_sub.to_string(),
        user_email: "cancel-test@example.com".to_string(),
        groups: vec!["test".to_string()],
        issued_at: chrono::Utc::now(),
        kind: db_mcp_gateway::auth::IdentityKind::Sso,
    }
}

/// The headline #58 acceptance test for cancellation. A dispatch future
/// that never reaches `outcome` MUST still land a `cancelled` audit row.
#[tokio::test]
#[serial_test::parallel(world)]
async fn dropped_dispatch_leaves_cancelled_audit_row() {
    let p = state_pool().await;
    let user = format!("cancel-test-{}", Uuid::new_v4().simple());
    let id = Value::from(Uuid::new_v4().to_string());
    let ctx = RequestContext {
        ip: None,
        agent_client: None,
        request_id: Uuid::new_v4(),
        upstream: Upstream::default(),
    };

    // `armed` signals the moment `work.await` is first polled — at that
    // point `CancelledAuditGuard` is already on the stack (it's built
    // synchronously before the await). Waiting on this notify replaces the
    // old 50 ms guess and makes the test immune to scheduler jitter: if the
    // task never reaches the await, we'd see the notify never fire rather
    // than a silently-passing test that never exercised the drop path.
    let armed = Arc::new(Notify::new());
    let armed_for_work = armed.clone();

    let sinks = Arc::new(DispatchSinks::new(&[]));
    let sinks_in = sinks.clone();
    let pool_for_dispatch = p.clone();
    let id_in = id.clone();
    let user_in = user.clone();
    let task = tokio::spawn(async move {
        let identity = identity(&user_in);
        let header = AuditHeader {
            tool: "run_query",
            server: Some("mongo"),
            database: Some("app"),
            sql: Some(r#"{"find":"users","filter":{}}"#),
            reason: None,
            db_type: Some("mongo"),
        };
        // First poll of this future runs the notify (sync) then parks on
        // `pending().await`. So a `notified().await` from the test proves
        // the dispatch reached `work.await` and the guard is armed.
        let work = async move {
            armed_for_work.notify_one();
            std::future::pending::<db_mcp_gateway::tools::audit_dispatch::Outcome>().await
        };
        let _ = audit_dispatch(
            id_in,
            &identity,
            &ctx,
            header,
            sinks_in.store(&pool_for_dispatch),
            work,
        )
        .await;
    });

    // Wait for the guard to arm, then abort. Awaiting the task (JoinError
    // with `is_cancelled`) proves abort finished tearing the task down,
    // which is what fires `CancelledAuditGuard::drop`, so its write is
    // tracked by now and `settle` waits for it.
    armed.notified().await;
    task.abort();
    let join = task.await;
    assert!(
        join.as_ref().err().is_some_and(|e| e.is_cancelled()),
        "task should have been cancelled, got {join:?}"
    );

    sinks.settle().await;
    let row = latest_audit(&p, &user, "run_query", "dropped dispatch").await;
    assert_eq!(row.outcome, "cancelled");
    assert_eq!(row.user_sub, user);
    assert_eq!(row.tool, "run_query");
    assert_eq!(row.server.as_deref(), Some("mongo"));
    assert_eq!(row.database.as_deref(), Some("app"));
    assert_eq!(row.db_type.as_deref(), Some("mongo"));
    assert_eq!(
        row.error_message.as_deref(),
        Some("client disconnected before completion")
    );

    // Cleanup so reruns don't pile up cancellation rows for this user.
    delete_audit_calls(&p, &user).await;
}

/// Cancellation with a configured `stdout` sink: the detached fallback
/// runs `audit::log` first and then `audit::stream::send`, so the streamed
/// event must be emitted after the durable cancelled row lands. Regression
/// guard for spec 07 — a cancellation must not silently skip SIEM export
/// when the operator has wired stdout streaming.
#[tokio::test]
#[serial_test::parallel(world)]
async fn dropped_dispatch_streams_cancelled_row_when_stdout_configured() {
    let p = state_pool().await;
    let user = format!("cancel-test-stream-{}", Uuid::new_v4().simple());
    let request_id = Uuid::new_v4();
    let id = Value::from(Uuid::new_v4().to_string());
    let ctx = RequestContext {
        request_id,
        ip: None,
        agent_client: None,
        upstream: Upstream::default(),
    };

    let buf = BufWriter::default();
    // Global subscriber so the detached `tokio::spawn` fired from the
    // guard's Drop lands under the same capture — `set_default`'s
    // thread-local guard doesn't cover tasks spawned onto other worker
    // threads, and the multi-thread runtime is where axum actually runs.
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .json()
        .flatten_event(true)
        .with_current_span(false)
        .with_span_list(false)
        .with_target(true)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    // Same synchronization pattern as the sibling test above — see there
    // for why fixed sleeps are unsafe.
    let armed = Arc::new(Notify::new());
    let armed_for_work = armed.clone();

    let sinks = Arc::new(DispatchSinks::new(&[StreamSinkConfig::Stdout]));
    let sinks_in = sinks.clone();
    let pool_for_dispatch = p.clone();
    let id_in = id.clone();
    let user_in = user.clone();
    let task = tokio::spawn(async move {
        let identity = identity(&user_in);
        let header = AuditHeader {
            tool: "run_query",
            server: Some("prod"),
            database: Some("app"),
            sql: Some("SELECT 1"),
            reason: None,
            db_type: Some("postgres"),
        };
        let work = async move {
            armed_for_work.notify_one();
            std::future::pending::<db_mcp_gateway::tools::audit_dispatch::Outcome>().await
        };
        let _ = audit_dispatch(
            id_in,
            &identity,
            &ctx,
            header,
            sinks_in.store(&pool_for_dispatch),
            work,
        )
        .await;
    });

    armed.notified().await;
    task.abort();
    let join = task.await;
    assert!(
        join.as_ref().err().is_some_and(|e| e.is_cancelled()),
        "task should have been cancelled, got {join:?}"
    );

    sinks.settle().await;
    let row = latest_audit(&p, &user, "run_query", "dropped dispatch").await;
    assert_eq!(row.outcome, "cancelled");
    assert_eq!(row.request_id, request_id.to_string());

    // The stream event fires from the same tracked task, right after
    // `audit::log` succeeds, so it has been captured too.
    let captured = buf.contents();
    let events = audit_stream_events(&captured, &request_id.to_string());
    let [event] = &events[..] else {
        panic!(
            "{} audit_stream events for the cancelled row in:\n{captured}",
            events.len()
        );
    };
    assert_eq!(event["outcome"].as_str(), Some("cancelled"));
    assert_eq!(event["user_sub"].as_str(), Some(&*user));

    delete_audit_calls(&p, &user).await;
}

/// Counter-test: a dispatch that *does* complete writes the normal
/// outcome — the guard must NOT fire when `disarm()` runs. Pins that
/// `disarm` actually disarms (regression would be: cancelled row written
/// every successful dispatch).
#[tokio::test]
#[serial_test::parallel(world)]
async fn completed_dispatch_does_not_leave_cancelled_row() {
    use db_mcp_gateway::mcp::jsonrpc::Response;
    use db_mcp_gateway::tools::audit_dispatch::{Outcome, Reply};

    let p = state_pool().await;
    let user = format!("cancel-test-{}", Uuid::new_v4().simple());
    let id = Value::from(Uuid::new_v4().to_string());
    let ctx = RequestContext {
        ip: None,
        agent_client: None,
        request_id: Uuid::new_v4(),
        upstream: Upstream::default(),
    };

    let identity = identity(&user);
    let header = AuditHeader {
        tool: "run_query",
        server: Some("prod"),
        database: Some("app"),
        sql: Some("SELECT 1"),
        reason: None,
        db_type: Some("postgres"),
    };
    let id_for_outcome = id.clone();
    let work = async move {
        Outcome {
            reply: Reply::Response(Box::new(Response::result(
                id_for_outcome,
                &serde_json::json!({"ok":true}),
            ))),
            code: OutcomeCode::Success,
            elapsed_ms: Some(7),
            row_count: Some(1),
            truncated: Some(false),
            error_message: None,
            write: None,
        }
    };
    let _ = audit_dispatch(
        id,
        &identity,
        &ctx,
        header,
        DispatchSinks::new(&[]).store(&p),
        work,
    )
    .await;
    // No wait: a completed dispatch commits its row before returning
    // (MUST #4), so reading it straight away also asserts that.

    let row = latest_audit(&p, &user, "run_query", "run_query dispatch").await;
    assert_eq!(
        row.outcome, "success",
        "completed dispatch must NOT mark cancelled"
    );

    delete_audit_calls(&p, &user).await;
}

/// Regression for the #136 audit finding "audit request_id is the raw
/// client-controlled JSON-RPC id": `audit_calls.request_id` must be a
/// gateway-minted UUID, not derived from the caller's `id` — which is
/// arbitrary JSON (a string with embedded quotes here, exercising the
/// exact shape that used to leak `"` characters straight into the column
/// via `id.to_string()`).
#[tokio::test]
#[serial_test::parallel(world)]
async fn audit_row_request_id_is_gateway_uuid_not_client_id() {
    use db_mcp_gateway::mcp::jsonrpc::Response;
    use db_mcp_gateway::tools::audit_dispatch::{Outcome, Reply};

    let p = state_pool().await;
    let user = format!("cancel-test-{}", Uuid::new_v4().simple());
    // Deliberately hostile client id: embedded quotes, the exact shape that
    // used to end up verbatim (with escaping) in `audit_calls.request_id`
    // under `id.to_string()`.
    let id = Value::from(r#"weird"client"id"#);
    // A real gateway UUID, as the transport mints — `default()` (nil UUID)
    // is used elsewhere in this file where the value doesn't matter; here
    // it's the whole point.
    let ctx = RequestContext {
        request_id: Uuid::new_v4(),
        ip: None,
        agent_client: None,
        upstream: Upstream::default(),
    };
    let expected_request_id = ctx.request_id.to_string();

    let identity = identity(&user);
    let header = AuditHeader {
        tool: "run_query",
        server: Some("prod"),
        database: Some("app"),
        sql: Some("SELECT 1"),
        reason: None,
        db_type: Some("postgres"),
    };
    let id_for_outcome = id.clone();
    let work = async move {
        Outcome {
            reply: Reply::Response(Box::new(Response::result(
                id_for_outcome,
                &serde_json::json!({"ok":true}),
            ))),
            code: OutcomeCode::Success,
            elapsed_ms: Some(1),
            row_count: Some(1),
            truncated: Some(false),
            error_message: None,
            write: None,
        }
    };
    let _ = audit_dispatch(
        id.clone(),
        &identity,
        &ctx,
        header,
        DispatchSinks::new(&[]).store(&p),
        work,
    )
    .await;
    // Synchronous audit: the row is committed by the time dispatch returns.

    let row = latest_audit(&p, &user, "run_query", "run_query dispatch").await;

    assert_eq!(
        row.request_id, expected_request_id,
        "audit row must carry the gateway-minted request_id from RequestContext"
    );
    assert!(
        Uuid::parse_str(&row.request_id).is_ok(),
        "request_id must be a well-formed UUID, got {:?}",
        row.request_id
    );
    assert!(
        !row.request_id.contains('"'),
        "request_id must never carry the raw client id's quoting, got {:?}",
        row.request_id
    );
    assert_ne!(
        row.request_id,
        id.to_string(),
        "request_id must NOT be derived from the client's JSON-RPC id"
    );

    delete_audit_calls(&p, &user).await;
}
