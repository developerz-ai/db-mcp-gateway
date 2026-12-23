use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::middleware::from_fn_with_state;
use axum::routing::get;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt;
use uuid::Uuid;

use super::*;
use crate::audit::drain::DetachedTasks;
use crate::audit::stream::StreamSinks;
use crate::auth::{IdentityKind, SessionId};
use crate::exec::answer_memory::{AnswerMemory, Full};
use crate::tools::RequestContext;
use crate::tools::audit_dispatch::{AuditHeader, AuditStore, Upstream, audit_dispatch};

#[tokio::test]
async fn global_cap_sheds_when_exhausted() {
    let limiter = ConcurrencyLimiter::with_limits(2, 8, 16);
    let p1 = limiter.try_global().expect("first permit");
    let _p2 = limiter.try_global().expect("second permit");
    assert!(limiter.try_global().is_none(), "third must shed");
    drop(p1);
    assert!(limiter.try_global().is_some(), "freed slot is reusable");
}

#[tokio::test]
async fn per_identity_cap_is_independent_across_users() {
    let limiter = ConcurrencyLimiter::with_limits(100, 1, 16);
    let alice = limiter
        .try_identity("alice", None)
        .await
        .expect("alice slot");
    assert!(
        limiter.try_identity("alice", None).await.is_none(),
        "alice is over her cap"
    );
    // Bob's cap is independent of alice's exhaustion.
    let _bob = limiter.try_identity("bob", None).await.expect("bob slot");
    drop(alice);
    assert!(
        limiter.try_identity("alice", None).await.is_some(),
        "freed alice slot is reusable"
    );
}

#[tokio::test]
async fn idle_identities_are_swept_when_map_is_full() {
    let limiter = ConcurrencyLimiter::with_limits(100, 2, 2);
    // Two identities go idle (acquired then released).
    drop(limiter.try_identity("alice", None).await.expect("alice"));
    drop(limiter.try_identity("bob", None).await.expect("bob"));
    // A third distinct identity triggers a sweep of the two idle entries.
    let _carol = limiter.try_identity("carol", None).await.expect("carol");
    let map = limiter.per_identity.lock().await;
    assert!(map.contains_key("carol"));
    assert!(
        map.len() <= limiter.max_tracked,
        "map stays bounded after sweep: {}",
        map.len()
    );
}

#[tokio::test]
async fn active_identities_survive_a_sweep() {
    let limiter = ConcurrencyLimiter::with_limits(100, 2, 1);
    // alice holds a permit → active, must not be swept when carol arrives.
    let _alice = limiter.try_identity("alice", None).await.expect("alice");
    let _carol = limiter.try_identity("carol", None).await.expect("carol");
    let map = limiter.per_identity.lock().await;
    assert!(
        map.contains_key("alice"),
        "active identity must survive sweep"
    );
}

/// The permit is taken under the map lock, so a sweep triggered by another
/// identity can never orphan a pool that is about to be used: alice's held
/// permit must keep counting against her single slot across any sweep.
#[tokio::test]
async fn a_sweep_never_splits_one_identity_across_two_pools() {
    let limiter = ConcurrencyLimiter::with_limits(100, 1, 1);
    let _alice = limiter.try_identity("alice", None).await.expect("alice");
    for other in ["bob", "carol", "dave"] {
        drop(limiter.try_identity(other, None).await);
    }
    assert!(
        limiter.try_identity("alice", None).await.is_none(),
        "alice's second concurrent request must still hit her cap"
    );
}

#[test]
fn oauth_budget_is_a_bounded_share_of_the_gated_cap() {
    assert_eq!(
        ConcurrencyLimiter::unauthenticated(512)
            .global
            .available_permits(),
        64
    );
    assert_eq!(
        ConcurrencyLimiter::unauthenticated(3)
            .global
            .available_permits(),
        1,
        "never zero: a tiny gated cap still admits one login"
    );
    assert_eq!(
        ConcurrencyLimiter::unauthenticated(512).global_scope,
        ShedScope::Oauth
    );
}

/// A service account's own cap replaces the per-identity default, so a fleet
/// behind one token is not throttled as one user.
#[tokio::test]
async fn account_cap_replaces_the_per_identity_default() {
    let limiter = ConcurrencyLimiter::with_limits(100, 1, 16);
    let held: Vec<_> = held_permits(&limiter, "service:fleet", Some(3)).await;
    assert_eq!(held.len(), 3, "the fleet gets its own cap of three");
    assert!(
        limiter
            .try_identity("service:fleet", Some(3))
            .await
            .is_none(),
        "the fourth is over the account cap"
    );
    let _alice = limiter.try_identity("alice", None).await.expect("alice");
    assert!(
        limiter.try_identity("alice", None).await.is_none(),
        "everyone else keeps the default of one"
    );
}

/// A reload that changes the account cap takes effect on the next request.
#[tokio::test]
async fn a_changed_account_cap_resizes_the_pool() {
    let limiter = ConcurrencyLimiter::with_limits(100, 1, 16);
    let _first = limiter
        .try_identity("service:fleet", Some(1))
        .await
        .expect("first");
    assert!(
        limiter
            .try_identity("service:fleet", Some(1))
            .await
            .is_none()
    );
    let raised = held_permits(&limiter, "service:fleet", Some(2)).await;
    assert_eq!(raised.len(), 2, "the raised cap admits two new requests");
}

/// What an answer from before the reload still takes of its caller's memory is
/// not forgotten when nothing newer is in flight and others need the room.
#[tokio::test]
async fn a_share_outlives_a_reload_of_the_cap_while_an_answer_has_some_of_it() {
    const BUDGET: usize = 1024 * 1024;
    let limiter = ConcurrencyLimiter::with_limits(100, 1, 1).with_answer_memory(BUDGET);
    let answer_for = async |cap| {
        let permit = limiter.try_identity("service:fleet", Some(cap)).await;
        limiter.answers.call(&permit.expect("a place").answers)
    };
    let unread = answer_for(1).await;
    unread.hold(BUDGET / 4).expect("room");
    drop(answer_for(2).await);
    drop(limiter.try_identity("alice", None).await);

    let next = answer_for(2).await.hold(BUDGET / 4);
    assert_eq!(next, Err(Full::Caller), "the rest of the half is less");
    drop(unread);
    assert_eq!(answer_for(2).await.hold(BUDGET / 4), Ok(()));
}

fn caller() -> Identity {
    Identity {
        session_id: SessionId::new(),
        user_sub: "caller".into(),
        user_email: "caller@example.com".into(),
        groups: Vec::new(),
        issued_at: chrono::Utc::now(),
        kind: IdentityKind::Sso,
    }
}

/// A tool's answer is charged no more than the largest there is, 40 MiB, and
/// always fits its caller's half. An admin's is charged all it is.
#[tokio::test]
async fn only_a_tools_answer_is_charged_less_than_it_is() {
    let fits = || async {
        let memory = AnswerMemory::current().expect("a caller");
        memory.hold(60 * 1024 * 1024).is_ok().to_string()
    };
    let limiter = ConcurrencyLimiter::with_limits(4, 4, 16).with_mcp_path("/mcp");
    let app = Router::new()
        .route("/mcp", get(fits))
        .route("/admin", get(fits))
        .layer(from_fn_with_state(Arc::new(limiter), enforce));
    for (path, expected) in [("/mcp", "true"), ("/admin", "false")] {
        let request = Request::get(path).extension(caller()).body(Body::empty());
        let answer = app.clone().oneshot(request.unwrap()).await.unwrap();
        let body = to_bytes(answer.into_body(), 100).await.unwrap();
        assert_eq!(body, expected, "{path}");
    }
}

async fn held_permits(
    limiter: &ConcurrencyLimiter,
    user_sub: &str,
    cap: Option<usize>,
) -> Vec<IdentityPermit> {
    let mut held = Vec::new();
    while let Some(permit) = limiter.try_identity(user_sub, cap).await {
        held.push(permit);
        if held.len() > 64 {
            break;
        }
    }
    held
}

/// A dropped call still owes its audit row. While that is being written the
/// caller has the place: opening and resetting calls in a loop would
/// otherwise start fallback writes without end, against a state DB that is
/// already slow.
#[tokio::test]
async fn a_dropped_call_keeps_its_place_until_its_audit_work_is_done() {
    // A state DB that accepts connections and never says a word.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let state_db = PgPoolOptions::new()
        .connect_lazy_with(PgConnectOptions::new().host("127.0.0.1").port(port));
    let (sinks, tasks) = (StreamSinks::default(), DetachedTasks::new());
    let store = AuditStore {
        pool: &state_db,
        sinks: &sinks,
        tasks: &tasks,
    };
    let identity = caller();
    let request = RequestContext {
        ip: None,
        agent_client: None,
        request_id: Uuid::new_v4(),
        upstream: Upstream::Absent,
    };
    let limiter = ConcurrencyLimiter::with_limits(4, 1, 16);
    let place = limiter.try_identity("caller", None).await.expect("a place");
    let work = std::future::pending();
    let header = AuditHeader::untargeted("run_query");
    let call = audit_dispatch(1.into(), &identity, &request, header, store, work);
    let mut call = Box::pin(InFlight::new(place.permit).scope(call));
    assert!(futures::poll!(&mut call).is_pending());

    drop(call);
    assert!(
        limiter.try_identity("caller", None).await.is_none(),
        "its audit row is still being written"
    );

    state_db.close().await;
    let back = async {
        while limiter.try_identity("caller", None).await.is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), back)
        .await
        .expect("the place comes back with the end of the audit work");
}
