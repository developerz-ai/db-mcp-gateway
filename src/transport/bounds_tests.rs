use axum::body::Bytes;
use axum::routing::post;
use tower::ServiceExt;

use super::*;

/// The `504` of a request that never finishes on a `bounds` router, with
/// the gateway id it carried.
async fn time_out(bounds: Bounds) -> (GatewayRequestId, Value) {
    let router = Router::new().route("/", post(std::future::pending::<Response>));
    let app = bounds.apply_within(Duration::from_millis(20), router);
    let mut request = Request::post("/").body(Body::empty()).unwrap();
    let id = GatewayRequestId::of(&request);
    request.extensions_mut().insert(id);
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    let body = to_bytes(response.into_body(), 4096).await.unwrap();
    (id, serde_json::from_slice(&body).expect("a JSON body"))
}

#[tokio::test]
async fn a_timed_out_tool_call_is_a_json_rpc_error_naming_the_request() {
    let (id, body) = time_out(Bounds::Mcp).await;
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["error"]["code"], INTERNAL_ERROR);
    let data = &body["error"]["data"];
    assert_eq!(data["code"], "timeout");
    assert_eq!(data["request_id"], id.to_string());
    assert_eq!(data["retryable"], false);
    assert!(data["hint"].as_str().unwrap().contains("check the target"));
}

#[tokio::test]
async fn other_routes_time_out_in_their_own_error_shape() {
    for bounds in [Bounds::Logout, Bounds::Open] {
        let (id, body) = time_out(bounds).await;
        assert_eq!(body["error"]["code"], "timeout", "{bounds:?}");
        assert_eq!(body["request_id"], id.to_string(), "{bounds:?}");
        assert!(body.get("jsonrpc").is_none(), "{bounds:?}: {body}");
    }
    let (_, oauth) = time_out(Bounds::OAuth).await;
    assert_eq!(oauth["error"], "temporarily_unavailable");
    assert!(oauth["error_description"].is_string());
    let (id, admin) = time_out(Bounds::Admin).await;
    assert_eq!(admin["error"]["code"], "timeout");
    assert_eq!(admin["error"]["request_id"], id.to_string());
}

/// A handler counts from where its timeout does, not from its own start: that
/// is after the body, which this client takes its time to send.
#[tokio::test]
async fn a_request_knows_when_its_timeout_began() {
    let waited = |_: Bytes| async { request_clock::began().elapsed().as_millis().to_string() };
    let router = Router::new().route("/", post(waited));
    let app = Bounds::Mcp.apply(router);
    let slow = futures::stream::once(async {
        tokio::time::sleep(Duration::from_millis(30)).await;
        Ok::<_, std::io::Error>("late")
    });
    let request = Request::post("/").body(Body::from_stream(slow)).unwrap();
    let response = app.oneshot(request).await.unwrap();
    let body = to_bytes(response.into_body(), 4096).await.unwrap();
    let elapsed: u64 = std::str::from_utf8(&body).unwrap().parse().unwrap();
    assert!(elapsed >= 30, "{elapsed} ms");
}

#[test]
fn mcp_timeout_outlasts_every_wait_a_call_stacks() {
    let statement = Duration::from_millis(u64::from(DEFAULT_STATEMENT_TIMEOUT_MS) + 500);
    let floor =
        CALLER_SLOT_ALLOWANCE + POOL_ACQUIRE_ALLOWANCE + statement + 2 * AUDIT_WRITE_TIMEOUT;
    assert!(MCP_TIMEOUT > floor, "{MCP_TIMEOUT:?} <= {floor:?}");
}

/// Operator docs quote 75 s (and an 80 s drain built on it).
#[test]
fn mcp_timeout_is_the_documented_75_seconds() {
    assert_eq!(MCP_TIMEOUT, Duration::from_secs(75));
}

/// The login handler's own IdP budget must run out first, with room for
/// the session write, or the router answers the callback with a raw 504.
#[test]
fn oauth_timeout_outlasts_the_idp_login_budget() {
    let floor = LOGIN_IDP_BUDGET + Duration::from_secs(5);
    assert!(OAUTH_TIMEOUT >= floor, "{OAUTH_TIMEOUT:?} < {floor:?}");
    assert_eq!(OAUTH_TIMEOUT, Duration::from_secs(60));
}

/// The compiler holds the sum below the limit; this holds the room left
/// for the round trips and the answer itself.
#[test]
fn a_slow_form_and_a_slow_redemption_leave_time_to_answer() {
    let answered_by = OAUTH_BODY_DEADLINE + REDEMPTION_BUDGET;
    assert!(answered_by + Duration::from_secs(3) <= OAUTH_TIMEOUT);
}
