//! Which pool each store of the auth GC asks for its connection, and which
//! session cache it sweeps.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use db_mcp_gateway::auth::{AuthConfig, AuthError, SessionId, SessionStore};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;

use super::{AuthGcTargets, gc_once};

/// A pool, and how often it tried to connect. Each attempt is hung up on,
/// which fails the statement it was for, so every statement makes a new one.
async fn counted_pool() -> (PgPool, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let attempts = Arc::new(AtomicUsize::new(0));
    let counted = attempts.clone();
    tokio::spawn(async move {
        while let Ok((connection, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            drop(connection);
        }
    });
    let url = format!("postgres://app@127.0.0.1:{port}/app?sslmode=disable");
    let pool = PgPoolOptions::new().connect_lazy(&url).unwrap();
    (pool, attempts)
}

#[tokio::test]
async fn the_sweeps_take_their_connections_from_the_background_pool() {
    let (request_db, request) = counted_pool().await;
    let (background_db, background) = counted_pool().await;
    let sessions = SessionStore::new(request_db);
    let targets = AuthGcTargets::new(&sessions, &AuthConfig::default(), &background_db);

    gc_once(&targets).await;

    // Flows, codes, refresh tokens, clients and sessions.
    assert_eq!(background.load(Ordering::SeqCst), 5);
    assert_eq!(request.load(Ordering::SeqCst), 0);
}

/// A full session cache admits nothing until it is swept, so the GC has to
/// sweep the one requests fill.
#[tokio::test]
async fn the_gc_sweeps_the_session_cache_requests_read() {
    let (request_db, request) = counted_pool().await;
    let (background_db, _) = counted_pool().await;
    let sessions = SessionStore::new(request_db);
    let targets = AuthGcTargets::new(&sessions, &AuthConfig::default(), &background_db);

    let id = SessionId::new();
    targets.sessions.committed(None, &[id]).await;

    let seen = sessions.lookup(id).await;
    assert!(matches!(seen, Err(AuthError::RevokedSession)), "{seen:?}");
    assert_eq!(request.load(Ordering::SeqCst), 0, "answered by the cache");
}
