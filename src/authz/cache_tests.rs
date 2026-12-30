//! Unit tests for the cache's single flight, per-subject revision and sweep,
//! against a counting in-memory repo.

use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use tokio::sync::Notify;
use uuid::Uuid;

use super::*;
use crate::auth::SessionId;
use crate::state::permissions::{
    GrantAction, LiveGrant, Page, PermissionsDatabase, PermissionsGrant, PermissionsUser, RepoError,
};

#[path = "cache_burst_tests.rs"]
mod burst;

#[derive(Debug, Default)]
struct CountingRepo {
    loads: AtomicUsize,
    /// When set, every load parks until notified — lets a test interleave.
    gate: Option<Arc<Notify>>,
    /// How long every load takes, once past the gate.
    takes: Duration,
    fails: bool,
    /// The wildcard grant's server; `prod` when unset.
    server: Option<&'static str>,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[async_trait]
impl PermissionsRepo for CountingRepo {
    async fn get_user(&self, _: Uuid) -> Result<Option<PermissionsUser>, RepoError> {
        Ok(None)
    }
    async fn list_users(&self, _: Page) -> Result<Vec<PermissionsUser>, RepoError> {
        Ok(Vec::new())
    }
    async fn get_database(&self, _: Uuid) -> Result<Option<PermissionsDatabase>, RepoError> {
        Ok(None)
    }
    async fn list_databases(&self, _: Page) -> Result<Vec<PermissionsDatabase>, RepoError> {
        Ok(Vec::new())
    }
    async fn get_grant(&self, _: Uuid) -> Result<Option<PermissionsGrant>, RepoError> {
        Ok(None)
    }
    async fn list_grants(
        &self,
        _: Option<Uuid>,
        _: Option<Uuid>,
        _: Page,
    ) -> Result<Vec<PermissionsGrant>, RepoError> {
        Ok(Vec::new())
    }
    async fn live_grants_for_sub(&self, _: &str) -> Result<Vec<LiveGrant>, RepoError> {
        let load = self.loads.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(gate) = &self.gate {
            gate.notified().await;
        }
        tokio::time::sleep(self.takes).await;
        if self.fails {
            return Err(RepoError::Sqlx(sqlx::Error::PoolTimedOut));
        }
        Ok(vec![LiveGrant {
            id: Uuid::nil(),
            server: self.server.unwrap_or("prod").into(),
            db_name: None,
            action: GrantAction::QueryRead,
            // Which load a caller was answered from.
            constraints: serde_json::json!({ "row_limit": load }),
            expires_at: self.expires_at,
        }])
    }
}

fn identity(sub: &str) -> Identity {
    Identity {
        session_id: SessionId::new(),
        user_sub: sub.to_string(),
        user_email: "u@example.com".into(),
        groups: Vec::new(),
        issued_at: chrono::Utc::now(),
        kind: crate::auth::IdentityKind::Sso,
    }
}

fn cache_over(repo: &Arc<CountingRepo>, ttl: Duration) -> PermissionsCache {
    PermissionsCache::new(repo.clone(), ttl)
}

#[tokio::test]
async fn hit_skips_the_store_and_invalidation_reloads() {
    let repo = Arc::new(CountingRepo::default());
    let cache = cache_over(&repo, Duration::from_secs(60));
    let alice = identity("alice");

    let old = cache.snapshot_for(&alice).await.unwrap();
    cache.get_for(&alice).await.unwrap();
    assert_eq!(repo.loads.load(Ordering::SeqCst), 1);

    cache.apply(&PermissionsChange::User("bob".into())).await;
    cache.get_for(&alice).await.unwrap();
    assert_eq!(
        repo.loads.load(Ordering::SeqCst),
        1,
        "other subject untouched"
    );

    cache.apply(&PermissionsChange::User("alice".into())).await;
    let new = cache.snapshot_for(&alice).await.unwrap();
    assert_eq!(old.ids, vec![Uuid::nil()]);
    assert_eq!(old.ids, new.ids);
    assert_eq!(old.grants[0].constraints.row_limit, Some(1));
    assert_eq!(new.grants[0].constraints.row_limit, Some(2));
    assert_ne!(old.revision, new.revision);
    assert_eq!(repo.loads.load(Ordering::SeqCst), 2);

    cache.apply(&PermissionsChange::All).await;
    cache.get_for(&alice).await.unwrap();
    assert_eq!(repo.loads.load(Ordering::SeqCst), 3);
}

/// Every subject's at once after a change for all: they are not kept until
/// each of them calls again.
#[tokio::test]
async fn an_invalidation_frees_the_grants() {
    let repo = Arc::new(CountingRepo::default());
    let cache = cache_over(&repo, Duration::from_secs(60));
    let held = Arc::downgrade(&cache.get_for(&identity("alice")).await.unwrap());
    assert!(held.upgrade().is_some(), "cached");
    cache.apply(&PermissionsChange::All).await;
    assert!(held.upgrade().is_none());
}

#[tokio::test]
async fn concurrent_misses_share_one_load() {
    let gate = Arc::new(Notify::new());
    let repo = Arc::new(CountingRepo {
        gate: Some(gate.clone()),
        ..CountingRepo::default()
    });
    let cache = cache_over(&repo, Duration::from_secs(60));
    let waiters: Vec<_> = (0..8)
        .map(|_| {
            let cache = cache.clone();
            tokio::spawn(async move { cache.get_for(&identity("alice")).await })
        })
        .collect();
    while repo.loads.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    gate.notify_one();
    for w in waiters {
        assert_eq!(w.await.unwrap().unwrap().len(), 1);
    }
    assert_eq!(repo.loads.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn load_overtaken_by_invalidation_is_not_cached() {
    let gate = Arc::new(Notify::new());
    let repo = Arc::new(CountingRepo {
        gate: Some(gate.clone()),
        ..CountingRepo::default()
    });
    let cache = cache_over(&repo, Duration::from_secs(60));
    let loader = {
        let cache = cache.clone();
        tokio::spawn(async move { cache.get_for(&identity("alice")).await })
    };
    while repo.loads.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    // The revoke commits while the first load is in flight.
    cache.apply(&PermissionsChange::User("alice".into())).await;
    gate.notify_one();
    // The retry loads again; release it too.
    while repo.loads.load(Ordering::SeqCst) < 2 {
        tokio::task::yield_now().await;
    }
    gate.notify_one();
    loader.await.unwrap().unwrap();
    assert_eq!(repo.loads.load(Ordering::SeqCst), 2, "stale load retried");
    assert!(cache.fresh("alice").await.is_some(), "retry was cached");
}

#[tokio::test]
async fn service_identity_never_reads_the_store() {
    let repo = Arc::new(CountingRepo::default());
    let cache = cache_over(&repo, Duration::from_secs(60));
    let service = Identity {
        kind: crate::auth::IdentityKind::Service,
        ..identity("service:ci-bot")
    };
    let grants = cache.get_for(&service).await.unwrap();
    assert!(grants.is_empty());
    assert_eq!(repo.loads.load(Ordering::SeqCst), 0);
}

/// YAML-only mode has no store to reach: every subject's DB-grant set is
/// empty, nothing is cached, and an invalidation is a no-op.
#[tokio::test]
async fn yaml_only_cache_answers_empty_without_a_store() {
    let cache = PermissionsCache::yaml_only();
    assert!(cache.get_for(&identity("alice")).await.unwrap().is_empty());
    cache.apply(&PermissionsChange::All).await;
    assert!(cache.get_for(&identity("alice")).await.unwrap().is_empty());
    assert_eq!(cache.slot_count().await, 0);
}

#[tokio::test]
async fn insert_sweeps_expired_idle_slots() {
    let repo = Arc::new(CountingRepo::default());
    let cache = cache_over(&repo, Duration::from_millis(1));
    cache.get_for(&identity("a")).await.unwrap();
    cache.get_for(&identity("b")).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while cache.fresh("a").await.is_some() {
        assert!(Instant::now() < deadline, "entry never expired");
        tokio::task::yield_now().await;
    }
    cache.get_for(&identity("c")).await.unwrap();
    assert!(cache.slot_count().await <= 2, "expired slots swept");
}

/// The TTL counts from when the load began. A store that takes seconds to
/// answer (a stalled state DB) must not stretch how long a revoke nobody
/// announced can go unnoticed.
#[tokio::test]
async fn a_slow_load_does_not_stretch_the_ttl() {
    const TTL: Duration = Duration::from_millis(50);
    let gate = Arc::new(Notify::new());
    let repo = Arc::new(CountingRepo {
        gate: Some(gate.clone()),
        ..CountingRepo::default()
    });
    let cache = cache_over(&repo, TTL);
    let loader = {
        let cache = cache.clone();
        tokio::spawn(async move { cache.get_for(&identity("alice")).await })
    };
    while repo.loads.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(TTL).await;
    gate.notify_one();
    let grants = loader.await.unwrap().unwrap();
    assert_eq!(grants.len(), 1, "the caller that waited is still served");
    assert!(
        cache.fresh("alice").await.is_none(),
        "an answer already a TTL old was cached for another"
    );
}

/// The cache holds grants, never decisions: a cached set is judged again at
/// every call, so an expiry inside the TTL ends the grant without a reload.
#[tokio::test]
async fn a_cached_grant_ends_at_its_expiry() {
    use crate::authz::{Decision, evaluate_effective_at};
    let ends = chrono::Utc::now() + chrono::Duration::hours(1);
    let repo = Arc::new(CountingRepo {
        expires_at: Some(ends),
        ..CountingRepo::default()
    });
    let cache = cache_over(&repo, Duration::from_secs(300));
    let alice = identity("alice");
    let asked = ("prod", "app");
    let action = crate::config::Action::QueryRead;
    for (now, allowed) in [(ends - chrono::Duration::seconds(1), true), (ends, false)] {
        let grants = cache.get_for(&alice).await.unwrap();
        let decision = evaluate_effective_at(&alice, action, asked, &[], &grants, now);
        assert_eq!(decision != Decision::Deny, allowed, "{now}");
    }
    assert_eq!(repo.loads.load(Ordering::SeqCst), 1, "both from one load");
}

/// The admin API wrote a wildcard on server `*` before 2.0. It still covers
/// every server, and every load says which grant to replace.
#[tokio::test]
async fn a_wildcard_on_every_server_stands_and_is_logged() {
    use crate::authz::{Decision, evaluate_effective};
    let log = crate::log_capture::BufWriter::default();
    let subscriber = tracing_subscriber::fmt().with_writer(log.clone());
    let _logging = tracing::subscriber::set_default(subscriber.finish());
    for (server, warned) in [("prod", false), ("*", true)] {
        let repo = Arc::new(CountingRepo {
            server: Some(server),
            ..CountingRepo::default()
        });
        let (alice, cache) = (identity("alice"), cache_over(&repo, Duration::ZERO));
        let grants = cache.get_for(&alice).await.expect("loads");
        let action = crate::config::Action::QueryRead;
        let elsewhere = evaluate_effective(&alice, action, "staging", "app", &[], &grants);
        assert_eq!(elsewhere != Decision::Deny, warned, "{server}");
        let logged = log.contents();
        assert_eq!(
            logged.contains(&Uuid::nil().to_string()),
            warned,
            "{logged}"
        );
    }
}
