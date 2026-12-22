//! The answers [`super::enforce`] gives: a shed request's rejection and an
//! admitted MCP request's budget headers.

use std::fmt::Display;

use axum::Json;
use axum::extract::Request;
use axum::http::header::RETRY_AFTER;
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::{Value, json};

use super::ShedScope;
use crate::auth::Identity;
use crate::exec::answer_memory::Full;
use crate::mcp::jsonrpc::{ErrorObject, Response as JsonRpcResponse, SERVER_OVERLOADED};
use crate::transport::request_id::GatewayRequestId;

/// Coarse back-off hint: permits free the instant in-flight requests finish,
/// so a short delay is enough.
const RETRY_AFTER_S: u64 = 1;

/// The caller's per-identity cap, and what was left of it at admission.
const CONCURRENCY_LIMIT_HEADER: HeaderName = HeaderName::from_static("x-dbmcp-concurrency-limit");
const CONCURRENCY_REMAINING_HEADER: HeaderName =
    HeaderName::from_static("x-dbmcp-concurrency-remaining");

pub(super) fn insert_budget(response: &mut Response, limit: usize, remaining: usize) {
    let headers = response.headers_mut();
    headers.insert(CONCURRENCY_LIMIT_HEADER, HeaderValue::from(limit));
    headers.insert(CONCURRENCY_REMAINING_HEADER, HeaderValue::from(remaining));
}

/// Stable-coded rejection: on the MCP endpoint a JSON-RPC error carrying the
/// code in `data`; elsewhere the `{ error: { category, code } }` shape the
/// auth middleware returns, plus the request id.
pub(super) fn limited(req: &Request, scope: ShedScope, mcp: bool) -> Response {
    let (status, category, code) = match scope {
        ShedScope::Identity => (
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "concurrency_limit_exceeded",
        ),
        ShedScope::Global | ShedScope::Oauth => (
            StatusCode::SERVICE_UNAVAILABLE,
            "overloaded",
            "service_overloaded",
        ),
    };
    let request_id = GatewayRequestId::of(req);
    let user_sub = req.extensions().get::<Identity>().map(|i| &*i.user_sub);
    tracing::warn!(
        %request_id,
        user_sub,
        scope = scope.as_str(),
        path = req.uri().path(),
        "request shed by concurrency cap"
    );
    metrics::counter!("requests_shed_total", "scope" => scope.as_str()).increment(1);
    let mut response = if mcp {
        let error = ErrorObject::with_data(
            SERVER_OVERLOADED,
            shed_message(scope),
            json!({
                "code": code,
                "category": category,
                // Nothing ran: always safe to send again.
                "retryable": true,
                "retry_after_s": RETRY_AFTER_S,
                "request_id": request_id.to_string(),
            }),
        );
        // The body was never read, so its id is unknown: JSON-RPC says null.
        (status, Json(JsonRpcResponse::error(Value::Null, error))).into_response()
    } else {
        let body = json!({
            "error": { "category": category, "code": code },
            "request_id": request_id.to_string(),
        });
        (status, Json(body)).into_response()
    };
    response
        .headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(RETRY_AFTER_S));
    response
}

/// `body`, the JSON-RPC error of a call that ran and whose answer there was no
/// memory for, as the answer to a shed request. Its audit row says so.
pub(in crate::transport) fn no_memory(
    full: Full,
    body: &impl Serialize,
    request_id: impl Display,
) -> Response {
    let (status, scope) = match full {
        Full::Caller => (StatusCode::TOO_MANY_REQUESTS, "answers_identity"),
        Full::Process => (StatusCode::SERVICE_UNAVAILABLE, "answers_global"),
    };
    tracing::warn!(%request_id, scope, "answer dropped: no memory for it");
    metrics::counter!("requests_shed_total", "scope" => scope).increment(1);
    let retry_after = [(RETRY_AFTER, HeaderValue::from(RETRY_AFTER_S))];
    (status, retry_after, Json(body)).into_response()
}

/// [`no_memory`] for the admin API, in the shape of every shed request there.
/// Nothing was told yet, so no audit row says that it was.
pub(in crate::transport) fn no_memory_for_admin(full: Full, request_id: &str) -> Response {
    let (category, code) = match full {
        Full::Caller => ("rate_limited", "concurrency_limit_exceeded"),
        Full::Process => ("overloaded", "service_overloaded"),
    };
    let body = json!({
        "error": { "category": category, "code": code },
        "request_id": request_id,
    });
    no_memory(full, &body, request_id)
}

fn shed_message(scope: ShedScope) -> String {
    let what = match scope {
        ShedScope::Identity => "too many of your requests are in flight",
        ShedScope::Global | ShedScope::Oauth => "the gateway is at capacity",
    };
    format!("{what}; retry after {RETRY_AFTER_S} s")
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};

    use super::*;

    /// Agents are told to resend only what says `retryable`.
    #[tokio::test]
    async fn a_shed_mcp_request_says_that_it_can_be_sent_again() {
        for (scope, code) in [
            (ShedScope::Identity, "concurrency_limit_exceeded"),
            (ShedScope::Global, "service_overloaded"),
        ] {
            let response = limited(&Request::new(Body::empty()), scope, true);
            let body = to_bytes(response.into_body(), 4096).await.expect("a body");
            let body: Value = serde_json::from_slice(&body).expect("JSON");
            let data = &body["error"]["data"];
            assert_eq!(data["code"], code, "{body}");
            assert_eq!(data["retryable"], true, "{body}");
        }
    }
}
