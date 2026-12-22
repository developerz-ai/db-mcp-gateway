use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::Request;
use axum::routing::get;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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

/// State whose DB accepts connections and never says a word, after probes that
/// showed `state_db`, the last of them a minute ago. The listener comes along:
/// dropped, it would refuse.
async fn stalled_state(state_db: StateDb) -> (AppState, TcpListener) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut state = offline_for_tests();
    state.mcp.state_db = PgPoolOptions::new()
        .connect_lazy_with(PgConnectOptions::new().host("127.0.0.1").port(port));
    state.readiness.seen.send_replace(Seen {
        probed_at: Some(ago(Duration::from_secs(60))),
        state_db,
    });
    (state, listener)
}

fn ago(passed: Duration) -> Instant {
    Instant::now().checked_sub(passed).unwrap()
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
        .send_modify(|seen| *seen = seen.after(Instant::now(), true));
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

/// The answer did not wait for the stalled probe: it came before that one can
/// have ended, which leaves a loaded machine 1.5 s.
fn assert_not_waited_for(took: Duration) {
    assert!(took < PROBE_TIMEOUT, "{took:?}");
}

/// A kubelet gives a probe 1 s by default, and two or three failed probes
/// unready the pod.
#[test]
fn an_answer_leaves_the_kubelet_half_its_patience() {
    assert!(ANSWER_WITHIN * 2 <= Duration::from_secs(1));
}

/// A stall must be answered in time, and not as a failure before probes have
/// failed for the whole grace. A checker that comes once a minute gets that
/// grace too: an answer from its last visit is no sign of a stall since.
#[tokio::test]
async fn a_stall_is_answered_in_time_and_does_not_unready_the_pod_at_once() {
    let failing = StateDb::FailingSince(ago(Duration::from_secs(5)));
    for state_db in [StateDb::Up, failing] {
        let (state, _db) = stalled_state(state_db).await;
        let (status, took) = timed_readyz(state).await;
        assert_eq!(status, StatusCode::OK, "{state_db:?}");
        assert_not_waited_for(took);
    }
}

#[tokio::test]
async fn a_stall_past_the_grace_or_from_the_start_is_not_ready() {
    let failing = StateDb::FailingSince(ago(STALL_GRACE + Duration::from_secs(1)));
    for state_db in [failing, StateDb::NeverAnswered] {
        let (state, _db) = stalled_state(state_db).await;
        let (status, took) = timed_readyz(state).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{state_db:?}");
        assert_not_waited_for(took);
    }
}

/// A server without room for one more connection, and a pool that has none of
/// its own: every call that needs the state DB fails.
#[tokio::test]
async fn a_state_db_that_refuses_the_whole_pool_is_not_up() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            // The startup message, then `FATAL 53300` and goodbye.
            let _ = client.read(&mut [0u8; 1024]).await;
            let fields = b"SFATAL\0VFATAL\0C53300\0Msorry, too many clients already\0\0";
            let mut refusal = vec![b'E'];
            refusal.extend((fields.len() as u32 + 4).to_be_bytes());
            refusal.extend(fields);
            let _ = client.write_all(&refusal).await;
        }
    });
    let pool = PgPoolOptions::new().max_connections(1).connect_lazy_with(
        PgConnectOptions::new()
            .host("127.0.0.1")
            .port(port)
            .ssl_mode(PgSslMode::Disable),
    );
    // A call takes the only slot, and waits for a connection in it.
    let waiting = tokio::spawn({
        let pool = pool.clone();
        async move { pool.acquire().await.map(drop) }
    });
    while pool.size() == 0 {
        tokio::task::yield_now().await;
    }
    assert!(!state_db_answers(&pool).await);
    waiting.abort();
}

/// The kubelet hangs up on a slow probe. Its result must still land, or every
/// later answer rests on an ever older one.
#[tokio::test]
async fn a_prober_that_hangs_up_does_not_lose_the_result() {
    let (state, db) = stalled_state(StateDb::NeverAnswered).await;
    let mut results = state.readiness.seen.subscribe();
    let hung_up = tokio::time::timeout(Duration::from_millis(50), timed_readyz(state)).await;
    assert!(hung_up.is_err(), "the probe was still waiting");
    drop(db);
    tokio::time::timeout(PROBE_TIMEOUT + Duration::from_secs(3), results.changed())
        .await
        .expect("the probe outlives its prober")
        .unwrap();
    let probed_at = results.borrow().probed_at.expect("probed");
    assert!(
        probed_at.elapsed() < Duration::from_secs(60),
        "{probed_at:?}"
    );
}

#[test]
fn the_grace_runs_from_the_first_failed_probe() {
    let up = Seen::default().after(Instant::now(), true);
    assert!(up.ready());
    let first = ago(STALL_GRACE);
    let stalled = up.after(first, false).after(Instant::now(), false);
    assert_eq!(
        stalled.state_db,
        StateDb::FailingSince(first),
        "a later failure must not extend the grace"
    );
    assert!(!stalled.ready());
    assert!(stalled.after(Instant::now(), true).ready(), "it is back");
    assert!(
        !Seen::default().after(Instant::now(), false).ready(),
        "never answered: down, not merely slow"
    );
}
