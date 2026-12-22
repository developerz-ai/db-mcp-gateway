//! `/readyz` against the real state DB: a connection that died while idle in
//! the pool says nothing about the database, and must not unready the pod.

use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;

use db_mcp_gateway::config::Config;
use db_mcp_gateway::transport;

use crate::audit_state_support::{Fault, StallProxy};
use crate::common::env::{state_db_url, state_pool};
use crate::common::offline::authless_state;
use crate::permissions_listener_liveness_real_db::{capture_logs, eventually};

/// A pool of one whose only connection the server has since closed: what a
/// failover, or a proxy's idle timeout, leaves behind.
async fn dead_idle_connection() -> PgPool {
    tokio::time::timeout(Duration::from_secs(10), pool_with_a_dead_idle_connection())
        .await
        .expect("the server closes the terminated connection")
}

async fn pool_with_a_dead_idle_connection() -> PgPool {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&state_db_url())
        .await
        .expect("state DB");
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&pool)
        .await
        .expect("backend pid");
    while pool.num_idle() == 0 {
        tokio::task::yield_now().await;
    }
    let other = state_pool().await;
    sqlx::query("SELECT pg_terminate_backend($1)")
        .bind(pid)
        .execute(&other)
        .await
        .expect("terminate");
    let gone = "SELECT NOT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1)";
    while !sqlx::query_scalar::<_, bool>(gone)
        .bind(pid)
        .fetch_one(&other)
        .await
        .expect("activity")
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    pool
}

/// The first probe finds the dead connection and asks a new one. On a slow
/// machine its result comes after the answer it was started for, so what
/// counts is that no probe failed on the way to being ready.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_dead_idle_connection_does_not_unready_the_pod() {
    let mut state = authless_state();
    state.mcp.state_db = dead_idle_connection().await;
    let app = transport::router(&Config::default(), state).expect("router");
    let (logs, _guard) = capture_logs();

    let readyz = || async {
        let request = Request::get("/readyz")
            .body(Body::empty())
            .expect("request");
        let answer: Response = app.clone().oneshot(request).await.expect("readyz answers");
        answer.status()
    };
    eventually("the pod is ready", || async {
        readyz().await == StatusCode::OK
    })
    .await;
    assert!(!logs.contains("readyz: state db query failed"));
}

/// The pool is busy, and a pooler has no place for the probe's own connection.
/// That says nothing about the connections the pool has.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_refused_probe_connection_does_not_unready_a_busy_pod() {
    let proxy = StallProxy::start().await;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&proxy.url(&state_db_url()))
        .await
        .expect("state DB");
    let mut state = authless_state();
    state.mcp.state_db = pool.clone();
    let app = transport::router(&Config::default(), state).expect("router");
    let (logs, _guard) = capture_logs();
    let readyz = || async {
        let request = Request::get("/readyz").body(Body::empty()).unwrap();
        app.clone().oneshot(request).await.unwrap().status()
    };

    eventually("the pod is ready", || async {
        readyz().await == StatusCode::OK
    })
    .await;
    let busy = pool.acquire().await.expect("the only connection");
    // In the message a connection opens with.
    proxy.when_sent("user", Fault::PoolerError("FATAL", "58000"));
    eventually("the probe is refused", || async {
        readyz().await;
        proxy.fault_met()
    })
    .await;
    assert_eq!(readyz().await, StatusCode::OK, "while the pool is busy");
    drop(busy);
    eventually("the pod is still ready", || async {
        readyz().await == StatusCode::OK
    })
    .await;
    // Nor did the refused probe end in another way than on the pool's connection.
    assert!(!logs.contains("readyz: state db"));
}
