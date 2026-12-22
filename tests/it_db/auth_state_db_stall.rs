//! What logins and bearer checks do while the state DB stops answering: they
//! fail closed, as a retryable outage, inside their own deadline — however
//! many callers queue for the same session — and work again afterwards.
//!
//! Two ways to stall the real state DB without touching what other tests see:
//! a TCP proxy that holds every byte back until released, and the subject lock
//! every grant change waits for.

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use db_mcp_gateway::auth::oauth::{PendingFlows, RefreshTokens};
use db_mcp_gateway::auth::{AuthError, SessionCacheConfig, SessionStore};
use db_mcp_gateway::state;
use db_mcp_gateway::state::oauth::lock_subject;
use futures::future::join_all;
use sqlx::PgPool;
use sqlx::postgres::PgConnectOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use uuid::Uuid;

use crate::common::env::{state_db_url, state_pool};
use crate::oauth_revoke_race_real_db::{
    CHAIN_TTL, SESSION_TTL, chains_of, cleanup_sub, identity, live_grants, mint_chain,
    session_store, token,
};

/// The step deadline (4 s) plus room for a loaded machine; well short of the
/// pool's 5 s acquire timeout paid twice, or the server's 10 s
/// `statement_timeout`.
const ANSWER_BY: Duration = Duration::from_secs(7);

/// Forwards to the state DB, and while stalled holds back every byte both
/// ways: connections stay open and new ones are accepted, but nothing answers.
struct StallingProxy {
    addr: SocketAddr,
    stalled: watch::Sender<bool>,
}

impl StallingProxy {
    async fn start() -> Self {
        let state_db: PgConnectOptions = state_db_url().parse().expect("state DB URL");
        let upstream = (state_db.get_host().to_owned(), state_db.get_port());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (stalled, watch) = watch::channel(false);
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let Ok(server) = TcpStream::connect(upstream.clone()).await else {
                    continue;
                };
                let (from_client, to_client) = client.into_split();
                let (from_server, to_server) = server.into_split();
                tokio::spawn(forward(from_client, to_server, watch.clone()));
                tokio::spawn(forward(from_server, to_client, watch.clone()));
            }
        });
        Self { addr, stalled }
    }

    async fn pool(&self, size: u32) -> PgPool {
        pool_through(&state_db_url(), self.addr, size).await
    }

    fn set_stalled(&self, stalled: bool) {
        self.stalled.send_replace(stalled);
    }
}

/// A pool configured as production's, on `url` through the proxy at `addr`.
pub(crate) async fn pool_through(url: &str, addr: SocketAddr, size: u32) -> PgPool {
    let mut url = url::Url::parse(url).expect("state DB URL");
    url.set_host(Some("127.0.0.1")).expect("host");
    url.set_port(Some(addr.port())).expect("port");
    // In plaintext from the first message on, for a proxy that reads along.
    url.set_query(Some("sslmode=disable"));
    state::connect(url.as_str(), NonZeroU32::new(size).expect("size"))
        .await
        .expect("state DB through the proxy")
}

async fn forward(
    mut from: OwnedReadHalf,
    mut to: OwnedWriteHalf,
    mut stalled: watch::Receiver<bool>,
) {
    let mut buffer = [0u8; 8192];
    while let Ok(n @ 1..) = from.read(&mut buffer).await {
        if stalled.wait_for(|stalled| !stalled).await.is_err() {
            return;
        }
        if to.write_all(&buffer[..n]).await.is_err() {
            return;
        }
    }
}

/// Ten calls of one agent land on a replica that has not cached its session,
/// mid-stall. Each used to wait for the failure of the one ahead of it before
/// starting its own 5 s, so the last answered after most of a minute.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_burst_on_one_session_fails_closed_within_one_deadline_and_recovers() {
    let direct = state_pool().await;
    let sub = format!("stall-lookup-{}", Uuid::new_v4().simple());
    let session = mint_chain(&direct, &sub).await.session;
    let chains = chains_of(&direct, &sub).await;
    let proxy = StallingProxy::start().await;
    let store = session_store(&proxy.pool(2).await);
    store.lookup(session.id).await.expect("live before");

    proxy.set_stalled(true);
    let started = Instant::now();
    let burst = join_all((0..10).map(|_| store.lookup(session.id))).await;
    let waited = started.elapsed();
    for answer in burst {
        assert!(
            matches!(answer, Err(AuthError::StateUnavailable)),
            "a session nobody could check is refused as an outage, got {answer:?}"
        );
    }
    assert!(waited < ANSWER_BY, "the burst waited {waited:?}");

    proxy.set_stalled(false);
    let back = store.lookup(session.id).await.expect("live again");
    assert_eq!(back.user_sub, sub);
    cleanup_sub(&direct, &sub, &chains).await;
}

/// A login step the state DB sits on gives up before the server's own 10 s
/// `statement_timeout`, and rolls back: the refresh token the client is told
/// to retry with still works.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_blocked_grant_change_gives_up_in_time_and_changes_nothing() {
    let pool = state_pool().await;
    let sub = format!("stall-grant-{}", Uuid::new_v4().simple());
    let minted = mint_chain(&pool, &sub).await;
    let chains = chains_of(&pool, &sub).await;
    let refresh = RefreshTokens::with_db(pool.clone(), CHAIN_TTL);
    let store = session_store(&pool);

    let mut blocker = pool.begin().await.expect("begin");
    lock_subject(&mut *blocker, &sub).await.expect("lock");
    let started = Instant::now();
    let (rotated, fresh, logout, revoked) = tokio::join!(
        refresh.rotate(&store, &minted.refresh_token, token(), SESSION_TTL),
        refresh.mint(&store, identity(&sub), token(), SESSION_TTL),
        refresh.end_all_for_sub(&store, &sub),
        refresh.revoke(&store, &minted.refresh_token),
    );
    let waited = started.elapsed();
    blocker.rollback().await.expect("release the lock");

    assert!(matches!(rotated, Err(AuthError::StateUnavailable)));
    assert!(fresh.is_err());
    assert!(matches!(logout, Err(AuthError::StateUnavailable)));
    assert!(matches!(revoked, Err(AuthError::StateUnavailable)));
    assert!(waited < ANSWER_BY, "the grant changes waited {waited:?}");

    assert_eq!(live_grants(&pool, &sub).await, (1, 1), "nothing changed");
    let retried = refresh
        .rotate(&store, &minted.refresh_token, token(), SESSION_TTL)
        .await
        .expect("state DB back");
    assert!(retried.is_some(), "the presented token is still redeemable");
    cleanup_sub(&pool, &sub, &chains).await;
}

/// The sweep that failed during a stall reports nothing and the next one does
/// the work, on the same store. `serial`: it sweeps the whole table.
#[tokio::test]
#[serial_test::serial(world, state)]
async fn the_pending_login_sweep_recovers_after_a_stall() {
    let direct = state_pool().await;
    let proxy = StallingProxy::start().await;
    let key = b"stall-test-signing-key-0123456789".to_vec().into();
    let flows = PendingFlows::with_db(proxy.pool(2).await, &key);
    let state_hash = Uuid::new_v4().into_bytes().to_vec();
    sqlx::query(
        "INSERT INTO oauth_pending_flows (state_hash, expires_at) \
         VALUES ($1, now() - interval '1 minute')",
    )
    .bind(&state_hash)
    .execute(&direct)
    .await
    .expect("seed a lapsed login");

    proxy.set_stalled(true);
    assert_eq!(flows.gc_expired().await, 0, "nothing to report mid-stall");
    assert!(flows.take("any").await.is_err(), "nor is any login found");
    proxy.set_stalled(false);

    assert!(flows.gc_expired().await >= 1, "the next sweep catches up");
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM oauth_pending_flows WHERE state_hash = $1")
            .bind(&state_hash)
            .fetch_one(&direct)
            .await
            .expect("count");
    assert_eq!(left, 0);
}

/// A replica that has the session cached and fresh does not need the state DB,
/// and once the entry is no longer fresh it does.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_cached_session_rides_out_a_stall_until_its_window_ends() {
    let direct = state_pool().await;
    let sub = format!("stall-cached-{}", Uuid::new_v4().simple());
    let session = mint_chain(&direct, &sub).await.session;
    let chains = chains_of(&direct, &sub).await;
    let proxy = StallingProxy::start().await;
    let window = Duration::from_secs(2);
    let config = SessionCacheConfig {
        ttl: window,
        ..SessionCacheConfig::default()
    };
    let store = SessionStore::with_cache_config(proxy.pool(1).await, config);
    let cached_at = Instant::now();
    store.lookup(session.id).await.expect("cache it");

    proxy.set_stalled(true);
    // Only a call from inside the window has to be answered from the cache.
    let fresh = cached_at.elapsed() < window;
    let served = store.lookup(session.id).await;
    if fresh {
        served.expect("served from cache");
    }
    // Whole, from here: the entry's own window began a little after `cached_at`.
    tokio::time::sleep(window).await;
    let stale = store.lookup(session.id).await;
    assert!(
        matches!(stale, Err(AuthError::StateUnavailable)),
        "past its window the entry is worth nothing, got {stale:?}"
    );
    proxy.set_stalled(false);
    store.lookup(session.id).await.expect("live again");
    cleanup_sub(&direct, &sub, &chains).await;
}
