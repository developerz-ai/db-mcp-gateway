use super::*;
use chrono::Duration as ChronoDuration;

fn identity() -> Identity {
    Identity {
        session_id: SessionId::new(),
        user_sub: "sub".into(),
        user_email: "e@example.com".into(),
        groups: vec!["g".into()],
        issued_at: Utc::now(),
        kind: crate::auth::IdentityKind::Sso,
    }
}

fn expires_in(secs: i64) -> DateTime<Utc> {
    Utc::now() + ChronoDuration::seconds(secs)
}

fn cache(ttl_secs: u64, max_entries: usize) -> SessionCache {
    SessionCache::new(SessionCacheConfig {
        ttl: Duration::from_secs(ttl_secs),
        max_entries,
    })
}

#[tokio::test]
async fn fresh_active_session_is_returned() {
    let cache = cache(3600, 16);
    let id = identity();
    let sid = id.session_id;
    cache.insert(id, expires_in(3600), Instant::now()).await;
    assert!(matches!(cache.get(sid, Utc::now()).await, Cached::Live(_)));
}

#[tokio::test]
async fn absent_session_is_a_miss() {
    let cache = cache(3600, 16);
    assert!(matches!(
        cache.get(SessionId::new(), Utc::now()).await,
        Cached::Miss
    ));
}

#[tokio::test]
async fn stale_entry_forces_revalidation() {
    // ttl = 0 → every entry is instantly stale: the cross-replica revocation
    // safety net at its extreme.
    let cache = cache(0, 16);
    let id = identity();
    let sid = id.session_id;
    cache.insert(id, expires_in(3600), Instant::now()).await;
    assert!(matches!(cache.get(sid, Utc::now()).await, Cached::Miss));
}

#[tokio::test]
async fn expired_session_is_gone() {
    let cache = cache(3600, 16);
    let id = identity();
    let sid = id.session_id;
    cache.insert(id, expires_in(-1), Instant::now()).await;
    assert!(matches!(
        cache.get(sid, Utc::now()).await,
        Cached::Gone(Inactive::Expired)
    ));
}

#[tokio::test]
async fn tombstone_rejects_without_db() {
    let cache = cache(3600, 16);
    let sid = SessionId::new();
    cache.tombstone(sid, Inactive::Revoked).await;
    assert!(matches!(
        cache.get(sid, Utc::now()).await,
        Cached::Gone(Inactive::Revoked)
    ));
}

/// The revoke/lookup race: a lookup that read the row before the revoke
/// committed must not re-cache the session over the tombstone.
#[tokio::test]
async fn tombstone_beats_a_racing_insert() {
    let cache = cache(3600, 16);
    let id = identity();
    let sid = id.session_id;
    cache.tombstone(sid, Inactive::Revoked).await;
    cache.insert(id, expires_in(3600), Instant::now()).await;
    assert!(matches!(
        cache.get(sid, Utc::now()).await,
        Cached::Gone(Inactive::Revoked)
    ));
}

/// Even with no freshness TTL the tombstone outlives an in-flight DB read.
#[tokio::test]
async fn tombstone_survives_zero_ttl() {
    let cache = cache(0, 16);
    let id = identity();
    let sid = id.session_id;
    cache.tombstone(sid, Inactive::Revoked).await;
    cache.insert(id, expires_in(3600), Instant::now()).await;
    assert!(matches!(
        cache.get(sid, Utc::now()).await,
        Cached::Gone(Inactive::Revoked)
    ));
}

#[tokio::test]
async fn full_cache_serves_uncached_instead_of_scanning() {
    let cache = cache(3600, 2);
    let (a, b, c) = (identity(), identity(), identity());
    let (sa, sc) = (a.session_id, c.session_id);
    cache.insert(a, expires_in(3600), Instant::now()).await;
    cache.insert(b, expires_in(3600), Instant::now()).await;
    cache.insert(c, expires_in(3600), Instant::now()).await;

    assert_eq!(cache.len().await, 2, "size cap is hard");
    assert!(matches!(cache.get(sa, Utc::now()).await, Cached::Live(_)));
    assert!(matches!(cache.get(sc, Utc::now()).await, Cached::Miss));
}

#[tokio::test]
async fn tombstone_is_admitted_at_capacity() {
    let cache = cache(3600, 1);
    cache
        .insert(identity(), expires_in(3600), Instant::now())
        .await;
    let sid = SessionId::new();
    cache.tombstone(sid, Inactive::Revoked).await;
    assert!(matches!(
        cache.get(sid, Utc::now()).await,
        Cached::Gone(Inactive::Revoked)
    ));
}

#[tokio::test]
async fn sweep_drops_stale_entries_and_keeps_tombstones() {
    let cache = cache(0, 16);
    cache
        .insert(identity(), expires_in(3600), Instant::now())
        .await;
    let sid = SessionId::new();
    cache.tombstone(sid, Inactive::Revoked).await;
    cache.sweep().await;
    assert_eq!(
        cache.len().await,
        1,
        "stale live entry swept, tombstone kept"
    );
    assert!(matches!(
        cache.get(sid, Utc::now()).await,
        Cached::Gone(Inactive::Revoked)
    ));
}

/// The read saw the session live, another replica revoked it, and the revoke
/// was repeated here before the read got to the cache.
#[tokio::test]
async fn a_read_from_before_a_subject_was_forgotten_is_not_cached() {
    let cache = cache(3600, 16);
    let (early, late) = (identity(), identity());
    let (early_sid, late_sid) = (early.session_id, late.session_id);
    let read_at = Instant::now();
    cache.forget_subject(&early.user_sub).await;
    cache.insert(early, expires_in(3600), read_at).await;
    tokio::time::sleep(Duration::from_millis(1)).await;
    cache.insert(late, expires_in(3600), Instant::now()).await;

    assert!(matches!(
        cache.get(early_sid, Utc::now()).await,
        Cached::Miss
    ));
    assert!(matches!(
        cache.get(late_sid, Utc::now()).await,
        Cached::Live(_)
    ));
}

/// What the auth GC calls, whether or not the state DB answers it.
#[tokio::test]
async fn the_stores_gc_makes_room_in_its_cache() {
    let pool = sqlx::PgPool::connect_lazy("postgres://offline.invalid/state").expect("a URL");
    pool.close().await;
    let config = SessionCacheConfig {
        ttl: Duration::ZERO,
        max_entries: 1,
    };
    let store = crate::auth::SessionStore::with_cache_config(pool, config);
    let (stale, next) = (identity(), identity());
    let expires_at = expires_in(3600);
    store.cache.insert(stale, expires_at, Instant::now()).await;

    assert!(store.gc_expired().await.is_err());
    let (sid, before) = (next.session_id, Instant::now());
    store.cache.insert(next, expires_at, Instant::now()).await;
    let found = store.cache.get_since(sid, Utc::now(), before).await;
    assert!(matches!(found, Cached::Live(_)), "{found:?}");
}

#[tokio::test]
async fn zero_capacity_is_clamped_to_one() {
    let cache = cache(3600, 0);
    cache
        .insert(identity(), expires_in(3600), Instant::now())
        .await;
    assert_eq!(cache.len().await, 1);
}

#[tokio::test]
async fn concurrent_flights_share_one_lock() {
    let cache = cache(3600, 16);
    let sid = SessionId::new();
    let a = cache.flight(sid).await;
    let b = cache.flight(sid).await;
    assert!(Arc::ptr_eq(&a, &b));
    cache.end_flight(sid, a).await;
    let c = cache.flight(sid).await;
    assert!(
        Arc::ptr_eq(&b, &c),
        "while one caller waits, a newcomer joins it"
    );
    cache.end_flight(sid, b).await;
    cache.end_flight(sid, c).await;
    assert!(cache.flights.lock().await.is_empty(), "the last one out");
}

/// A caller whose client disconnected never ends its flight; the sweep does.
#[tokio::test]
async fn sweep_forgets_abandoned_flights_only() {
    let cache = cache(3600, 16);
    drop(cache.flight(SessionId::new()).await);
    let held = cache.flight(SessionId::new()).await;
    cache.sweep().await;
    assert_eq!(cache.flights.lock().await.len(), 1);
    drop(held);
}

/// The window runs from when the row was read, so a state DB that took 20 s
/// to answer does not keep a since-revoked session alive 20 s longer.
#[tokio::test]
async fn an_entry_is_as_old_as_the_start_of_its_read() {
    let cache = cache(30, 16);
    let id = identity();
    let sid = id.session_id;
    let read_at = Instant::now()
        .checked_sub(Duration::from_secs(31))
        .expect("an uptime past 31 s");
    cache.insert(id, expires_in(3600), read_at).await;
    assert!(matches!(cache.get(sid, Utc::now()).await, Cached::Miss));
}

/// With a TTL of zero no entry is ever fresh, yet a caller that queued behind
/// a read started after it arrived has nothing to gain from its own.
#[tokio::test]
async fn a_waiter_takes_a_read_started_after_it_arrived() {
    let cache = cache(0, 16);
    let id = identity();
    let sid = id.session_id;
    let before = Instant::now();
    let read_at = before + Duration::from_millis(1);
    cache.insert(id, expires_in(3600), read_at).await;
    let now = Utc::now();
    assert!(matches!(
        cache.get_since(sid, now, before).await,
        Cached::Live(_)
    ));
    let after = read_at + Duration::from_millis(1);
    assert!(matches!(
        cache.get_since(sid, now, after).await,
        Cached::Miss
    ));
}

/// A revoke whose COMMIT has been sent: whatever a lookup reads meanwhile may
/// be overtaken by it, so nothing is served from memory until it is settled.
#[tokio::test]
async fn a_doubted_session_is_never_served_or_cached() {
    let cache = cache(3600, 16);
    let id = identity();
    let sid = id.session_id;
    let (now, read_at) = (Utc::now(), Instant::now());
    cache.insert(id.clone(), expires_in(3600), read_at).await;
    assert!(matches!(cache.get(sid, now).await, Cached::Live(_)));

    cache.doubt(&[sid]).await;
    assert!(matches!(cache.get(sid, now).await, Cached::Miss));
    cache.insert(id, expires_in(3600), Instant::now()).await;
    assert!(matches!(cache.get(sid, now).await, Cached::Miss));
    cache.sweep().await;
    assert_eq!(cache.len().await, 1, "the doubt outlives a sweep");

    cache.tombstone(sid, Inactive::Revoked).await;
    cache.doubt(&[sid]).await;
    assert!(
        matches!(cache.get(sid, now).await, Cached::Gone(Inactive::Revoked)),
        "what is settled stays settled"
    );
}
