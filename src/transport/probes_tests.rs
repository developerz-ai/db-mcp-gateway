use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::Request;
use axum::routing::get;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tokio::net::TcpListener;
use tower::ServiceExt;

use super::*;
use crate::transport::app_state::offline_for_tests;

/// Bodies in these tests are short fixed strings; an 8KiB cap is more than
/// the real responses ever produce.
const MAX_BODY_BYTES: usize = 8 * 1024;

fn router_with_state(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(state)
}

async fn body_text(response: Response) -> String {
    let bytes = to_bytes(response.into_body(), MAX_BODY_BYTES)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn get_request(uri: &str) -> Request<Body> {
    Request::builder().uri(uri).body(Body::empty()).unwrap()
}

/// State whose DB accepts connections and never says a word, last seen `up`
/// that long ago. The listener comes along: dropped, it would refuse.
async fn stalled_state(up: Option<Duration>) -> (AppState, TcpListener) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut state = offline_for_tests();
    state.mcp.state_db = PgPoolOptions::new()
        .connect_lazy_with(PgConnectOptions::new().host("127.0.0.1").port(port));
    let at = up.map(|ago| Instant::now().checked_sub(ago).unwrap());
    state.readiness.seen.send_replace(Seen {
        probed_at: at,
        up_at: at,
    });
    (state, listener)
}

async fn timed_readyz(state: AppState) -> (StatusCode, Duration) {
    let asked = Instant::now();
    let response = router_with_state(state)
        .oneshot(get_request("/readyz"))
        .await
        .unwrap();
    (response.status(), asked.elapsed())
}

#[tokio::test]
async fn healthz_returns_ok_when_live() {
    let app = router_with_state(offline_for_tests());
    let response = app.oneshot(get_request("/healthz")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_text(response).await, "ok");
}

#[tokio::test]
async fn healthz_returns_503_during_shutdown() {
    let state = offline_for_tests();
    state.shutdown.cancel();
    let app = router_with_state(state);
    let response = app.oneshot(get_request("/healthz")).await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// Unreachable state DB → not ready. Mirrors the boot-window state where
/// the pod is up but hasn't connected to Postgres yet.
#[tokio::test]
async fn readyz_returns_503_without_state_db() {
    let app = router_with_state(offline_for_tests());
    let response = app.oneshot(get_request("/readyz")).await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// A fresh result answers `/readyz` without touching the (here unreachable)
/// state DB.
#[tokio::test]
async fn readyz_answers_from_a_fresh_cached_probe() {
    let state = offline_for_tests();
    state
        .readiness
        .seen
        .send_modify(|seen| *seen = seen.after(true));
    let app = router_with_state(state);
    let response = app.oneshot(get_request("/readyz")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

/// The probe path must not leak DB internals on failure. Cover the
/// boot-window error body — the body must stay generic, no driver name,
/// no role name, no host.
#[tokio::test]
async fn readyz_error_body_does_not_leak_internals() {
    let app = router_with_state(offline_for_tests());
    let response = app.oneshot(get_request("/readyz")).await.unwrap();
    let body = body_text(response).await;
    assert!(
        !body.contains("postgres"),
        "body leaked driver name: {body}"
    );
    assert!(
        !body.contains("password"),
        "body leaked password word: {body}"
    );
}

/// A kubelet gives a probe 1 s by default, and two or three failed probes
/// unready the pod: a stall must be answered in time, and not as a failure
/// while the state DB was up moments ago.
#[tokio::test]
async fn a_stall_is_answered_in_time_and_does_not_unready_the_pod_at_once() {
    let (state, _db) = stalled_state(Some(Duration::from_secs(5))).await;
    let (status, took) = timed_readyz(state).await;
    assert_eq!(status, StatusCode::OK);
    assert!(took < Duration::from_secs(1), "{took:?}");
}

#[tokio::test]
async fn a_stall_past_the_grace_or_from_the_start_is_not_ready() {
    for up in [Some(STALL_GRACE + Duration::from_secs(1)), None] {
        let (state, _db) = stalled_state(up).await;
        let (status, took) = timed_readyz(state).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{up:?}");
        assert!(took < Duration::from_secs(1), "{up:?}: {took:?}");
    }
}

/// The kubelet hangs up on a slow probe. Its result must still land, or every
/// later answer rests on an ever older one.
#[tokio::test]
async fn a_prober_that_hangs_up_does_not_lose_the_result() {
    let (state, db) = stalled_state(None).await;
    let mut results = state.readiness.seen.subscribe();
    let hung_up = tokio::time::timeout(Duration::from_millis(50), timed_readyz(state)).await;
    assert!(hung_up.is_err(), "the probe was still waiting");
    drop(db);
    tokio::time::timeout(PROBE_TIMEOUT + Duration::from_secs(3), results.changed())
        .await
        .expect("the probe outlives its prober")
        .unwrap();
    assert!(results.borrow().probed_at.is_some());
}

#[test]
fn only_an_answer_moves_the_grace() {
    let up = Seen::default().after(true);
    assert!(up.ready());
    let stalled = up.after(false);
    assert!(stalled.ready());
    assert_eq!(stalled.up_at, up.up_at, "a stall must not extend the grace");
    assert!(
        !Seen::default().after(false).ready(),
        "never answered: down, not merely slow"
    );
}
