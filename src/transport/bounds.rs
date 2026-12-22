//! Per-router time and size bounds (plan 101 slice 09 step 2).
//!
//! Every router gets a whole-request timeout, a request-body deadline and an
//! explicit body-size limit. A request past its timeout is dropped — for
//! `/mcp` that is the same path as a client disconnect (target query
//! cancelled, audit row `cancelled`) — and answered `504`, in the error shape
//! of its routes. A body that has not fully arrived by the deadline fails
//! extraction, which frees the concurrency permit a slow-loris sender would
//! otherwise pin. The OAuth routes read the body before taking a permit at all
//! ([`buffer_oauth_body`]).

use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use tower_http::timeout::RequestBodyDeadlineLayer;

use super::admin::error::AdminError;
use super::request_id::GatewayRequestId;
use crate::audit::AUDIT_WRITE_TIMEOUT;
use crate::auth::oidc::LOGIN_IDP_BUDGET;
use crate::exec::DEFAULT_STATEMENT_TIMEOUT_MS;
use crate::mcp::jsonrpc::{self, ErrorObject, INTERNAL_ERROR};

/// Time for a client to deliver a whole request body.
const BODY_READ_DEADLINE: Duration = Duration::from_secs(10);
/// OAuth forms are a few hundred bytes; a sender still dribbling after this
/// is not a real client.
const OAUTH_BODY_DEADLINE: Duration = Duration::from_secs(5);

/// `/mcp`: the waits one call can stack in sequence — the caller's pool
/// share, then a pool connection (both bounded at 5 s by the adapters), the
/// statement ceiling, the intent and outcome audit writes — plus slack for
/// the adapters' 0.5 s past the ceiling, authz, serialisation and opening the
/// transaction: one round trip, though a target that never answers may take
/// 5 s over it. 75 s.
pub const MCP_TIMEOUT: Duration = Duration::from_millis(
    DEFAULT_STATEMENT_TIMEOUT_MS as u64
        + CALLER_SLOT_ALLOWANCE.as_millis() as u64
        + POOL_ACQUIRE_ALLOWANCE.as_millis() as u64
        + 2 * AUDIT_WRITE_TIMEOUT.as_millis() as u64
        + SLACK.as_millis() as u64,
);
const CALLER_SLOT_ALLOWANCE: Duration = Duration::from_secs(5);
const POOL_ACQUIRE_ALLOWANCE: Duration = Duration::from_secs(5);
/// Covers the exec layer's 0.5 s timer slack past the statement ceiling.
const SLACK: Duration = Duration::from_secs(5);

/// OAuth / login routes: `/auth/callback` waits on the IdP — discovery, the
/// code exchange, a JWKS fetch — which `auth::oidc` bounds as a whole, then
/// writes the session. The handler has to give up first: it still redirects
/// the browser back to the client, where this deadline can only answer `504`.
/// 60 s.
const OAUTH_TIMEOUT: Duration =
    Duration::from_secs(LOGIN_IDP_BUDGET.as_secs() + AFTER_IDP_ALLOWANCE.as_secs());
/// State-DB writes and the response after the IdP has answered.
const AFTER_IDP_ALLOWANCE: Duration = Duration::from_secs(10);
/// Admin API: a handful of state-DB statements in one transaction.
const ADMIN_TIMEOUT: Duration = Duration::from_secs(30);
/// Probes and discovery documents: in-memory, or `/readyz`, which answers within 0.5 s.
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);

/// SQL text plus arguments; generous for any hand-written query.
const MCP_BODY_LIMIT: usize = 1024 * 1024;
/// OAuth forms and DCR metadata are a few hundred bytes.
const OAUTH_BODY_LIMIT: usize = 16 * 1024;
/// Admin JSON bodies: one user, database or grant.
const ADMIN_BODY_LIMIT: usize = 64 * 1024;
/// Probes and discovery are GETs.
const OPEN_BODY_LIMIT: usize = 1024;

#[derive(Debug, Clone, Copy)]
pub(super) enum Bounds {
    Mcp,
    OAuth,
    Admin,
    Open,
}

impl Bounds {
    fn timeout(self) -> Duration {
        match self {
            Self::Mcp => MCP_TIMEOUT,
            Self::OAuth => OAUTH_TIMEOUT,
            Self::Admin => ADMIN_TIMEOUT,
            Self::Open => OPEN_TIMEOUT,
        }
    }

    fn body_limit(self) -> usize {
        match self {
            Self::Mcp => MCP_BODY_LIMIT,
            Self::OAuth => OAUTH_BODY_LIMIT,
            Self::Admin => ADMIN_BODY_LIMIT,
            Self::Open => OPEN_BODY_LIMIT,
        }
    }

    /// Wrap every route already on `router`. Apply after the route layers so
    /// the timeout also covers authentication and the concurrency wait.
    pub(super) fn apply<S>(self, router: Router<S>) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        self.apply_within(self.timeout(), router)
    }

    fn apply_within<S>(self, limit: Duration, router: Router<S>) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        router
            .layer(DefaultBodyLimit::max(self.body_limit()))
            .layer(RequestBodyDeadlineLayer::new(BODY_READ_DEADLINE))
            .layer(middleware::from_fn_with_state((self, limit), deadline))
    }

    /// The `504` of a request that ran past [`Self::timeout`].
    fn timed_out(self, request_id: GatewayRequestId) -> Response {
        match self {
            Self::Mcp | Self::Open => {
                let error = ErrorObject::with_data(
                    INTERNAL_ERROR,
                    format!(
                        "the request ran past {} s and was stopped",
                        self.timeout().as_secs()
                    ),
                    json!({
                        "code": "timeout",
                        "request_id": request_id.to_string(),
                        "retryable": false,
                        "hint": TIMED_OUT_HINT,
                    }),
                );
                let body = jsonrpc::Response::error(Value::Null, error);
                (StatusCode::GATEWAY_TIMEOUT, Json(body)).into_response()
            }
            Self::OAuth => oauth_refusal(
                StatusCode::GATEWAY_TIMEOUT,
                "temporarily_unavailable",
                "the request took too long; try again",
            ),
            Self::Admin => AdminError::timeout()
                .with_request_id(request_id.to_string())
                .into_response(),
        }
    }
}

/// A tool call can only get here by stacking slow waits, and it may be a
/// write whose commit was on its way.
const TIMED_OUT_HINT: &str = "if this call writes, check the target state before sending it \
                              again; otherwise narrow the query";

/// Drop a request that runs past its timeout, and tell the client so: an empty
/// `504` reads as a broken proxy.
async fn deadline(
    State((bounds, limit)): State<(Bounds, Duration)>,
    req: Request,
    next: Next,
) -> Response {
    let request_id = GatewayRequestId::of(&req);
    match tokio::time::timeout(limit, next.run(req)).await {
        Ok(response) => response,
        Err(_elapsed) => {
            tracing::warn!(%request_id, routes = ?bounds, "request ran past its timeout; dropped");
            bounds.timed_out(request_id)
        }
    }
}

/// Read the whole body (≤ [`OAUTH_BODY_LIMIT`], within
/// [`OAUTH_BODY_DEADLINE`]) before the OAuth budget's permit is taken.
/// Those routes are open, so without this 64 slow senders would hold every
/// permit and shed each real login and refresh.
pub(super) async fn buffer_oauth_body(req: Request, next: Next) -> Response {
    let (parts, body) = req.into_parts();
    let read = tokio::time::timeout(OAUTH_BODY_DEADLINE, to_bytes(body, OAUTH_BODY_LIMIT)).await;
    match read {
        Ok(Ok(bytes)) => {
            next.run(Request::from_parts(parts, Body::from(bytes)))
                .await
        }
        // Over the limit, or the outer body deadline fired first.
        Ok(Err(_)) => oauth_refusal(
            StatusCode::PAYLOAD_TOO_LARGE,
            "invalid_request",
            "request body too large or unreadable",
        ),
        Err(_) => oauth_refusal(
            StatusCode::REQUEST_TIMEOUT,
            "invalid_request",
            "request body not received in time",
        ),
    }
}

/// RFC 6749 §5.2 shape, as the OAuth handlers answer an undecodable body.
fn oauth_refusal(status: StatusCode, error: &str, description: &str) -> Response {
    let body = json!({ "error": error, "error_description": description });
    (status, Json(body)).into_response()
}

#[cfg(test)]
mod tests {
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
        let (_, oauth) = time_out(Bounds::OAuth).await;
        assert_eq!(oauth["error"], "temporarily_unavailable");
        assert!(oauth["error_description"].is_string());
        let (id, admin) = time_out(Bounds::Admin).await;
        assert_eq!(admin["error"]["code"], "timeout");
        assert_eq!(admin["error"]["request_id"], id.to_string());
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
}
