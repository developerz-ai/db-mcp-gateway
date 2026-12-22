//! `/readyz` against the real state DB: a connection that died while idle in
//! the pool says nothing about the database, and must not unready the pod.

use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;

use db_mcp_gateway::config::Config;
use db_mcp_gateway::transport;

use crate::common::env::{state_db_url, state_pool};
use crate::common::offline::authless_state;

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

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_dead_idle_connection_does_not_unready_the_pod() {
    let mut state = authless_state();
    state.mcp.state_db = dead_idle_connection().await;
    let app = transport::router(&Config::default(), state).expect("router");

    let response = app
        .oneshot(
            Request::get("/readyz")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("readyz answers");

    assert_eq!(response.status(), StatusCode::OK);
}
