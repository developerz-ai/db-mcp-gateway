//! `POST <mcp_path>`: one client→server JSON-RPC message per request.
//!
//! Framing only — parse, apply the spec 02 id rule, then hand `tools/call` and
//! `tools/list` to `crate::tools` and everything else to the pure
//! [`super::dispatch`]. The transport never evaluates a grant or runs SQL.

use std::convert::Infallible;

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{FromRequestParts, State};
use axum::http::header::{ALLOW, USER_AGENT};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde_json::Value;

use super::app_state::McpState;
use super::client_ip::ClientIp;
use super::dispatch;
use super::limit;
use super::mcp_headers;
use super::request_id::{ClientRequestId, GatewayRequestId};
use super::upstream;
use crate::audit::prefix_at_char_boundary;
use crate::auth::{Identity, ServicePolicy};
use crate::exec::answer_memory::AnswerMemory;
use crate::mcp::jsonrpc::{self, ErrorObject, Request, RequestId, SERVER_OVERLOADED};
use crate::mcp::protocol::PROTOCOL_VERSION;
use crate::tools;

const TOOLS_CALL: &str = "tools/call";
const TOOLS_LIST: &str = "tools/list";
const INITIALIZE: &str = "initialize";
const MCP_CLIENT_HEADER: HeaderName = HeaderName::from_static("x-mcp-client");
/// Bytes of the caller's `method` a log line or an answer keeps; the body may
/// hold 1 MiB.
const LOGGED_METHOD_BYTES: usize = 64;
/// The longest `id`, as JSON. Clients count, or send a UUID; one that filled
/// the body would make every small answer a large one.
const MAX_ID_BYTES: usize = 4 * 1024;

/// Who `bearer_auth` authenticated: the `Identity` (absent only on the
/// auth-less `test_router`) and, for a service token, its account policy.
#[derive(Debug)]
pub(super) struct Caller {
    identity: Option<Identity>,
    policy: Option<ServicePolicy>,
}

impl<S: Send + Sync> FromRequestParts<S> for Caller {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Infallible> {
        Ok(Self {
            identity: parts.extensions.get::<Identity>().cloned(),
            policy: parts.extensions.get::<ServicePolicy>().copied(),
        })
    }
}

/// Handle one JSON-RPC message.
pub(super) async fn post_handler(
    State(state): State<McpState>,
    Extension(request_id): Extension<GatewayRequestId>,
    client_request_id: Option<Extension<ClientRequestId>>,
    caller: Caller,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let body = match body {
        Ok(body) => body,
        Err(rejection) => {
            let message = format!("request body could not be read: {}", rejection.body_text());
            return (
                rejection.status(),
                Json(jsonrpc::Response::error(
                    Value::Null,
                    ErrorObject::invalid_request_with(message),
                )),
            )
                .into_response();
        }
    };
    if !mcp_headers::is_json_content_type(&headers) {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(jsonrpc::Response::error(
                Value::Null,
                ErrorObject::invalid_request_with("Content-Type must be application/json"),
            )),
        )
            .into_response();
    }
    let request = match parse(&body) {
        Ok(request) => request,
        Err(response) => return Json(response).into_response(),
    };
    // `initialize` is what negotiates the version, so only later requests are
    // held to it.
    if request.method != INITIALIZE && !mcp_headers::is_supported_protocol_version(&headers) {
        return (
            StatusCode::BAD_REQUEST,
            Json(jsonrpc::Response::error(
                request.id.response_id(),
                ErrorObject::invalid_request_with(format!(
                    "unsupported MCP-Protocol-Version; this gateway speaks {PROTOCOL_VERSION}"
                )),
            )),
        )
            .into_response();
    }

    let Caller { identity, policy } = caller;
    let user_sub = identity
        .as_ref()
        .map_or("anonymous", |i| i.user_sub.as_str());
    let method = prefix_at_char_boundary(&request.method, LOGGED_METHOD_BYTES);
    tracing::debug!(
        method,
        %user_sub,
        %request_id,
        client_request_id = client_request_id.as_ref().map(|c| c.as_str()),
        "mcp request"
    );

    let id = match checked_id(&request.id) {
        Ok(Some(id)) => id,
        Ok(None) => {
            // `tools/call` has no notification form: its outcome only reaches
            // the caller in the response body, so running it would execute a
            // query nobody can see (#136). Every notification is acknowledged
            // with 202 and nothing runs.
            if request.method == TOOLS_CALL {
                tracing::warn!(%user_sub, %request_id, "tools/call sent as a notification; declined");
            }
            return StatusCode::ACCEPTED.into_response();
        }
        Err(response) => {
            tracing::warn!(%user_sub, %request_id, method, "rejected request id");
            return Json(response).into_response();
        }
    };

    if request.method == TOOLS_LIST {
        let config = state.config.load();
        let list = tools::advertised_extra(identity.as_ref(), &config);
        return answer(jsonrpc::Response::result(id, &list), None);
    }
    if request.method != TOOLS_CALL {
        return Json(dispatch::dispatch(id, method)).into_response();
    }

    // `bearer_auth` guarantees an identity on the production router; a
    // missing one is a defined internal error, never a panic.
    let Some(identity) = identity else {
        return Json(jsonrpc::Response::error(
            id,
            ErrorObject::internal("missing identity"),
        ))
        .into_response();
    };
    let request_ctx = tools::RequestContext {
        ip,
        agent_client: agent_client(&headers),
        request_id: request_id.as_uuid(),
        upstream: upstream::from_headers(&headers, &identity, policy.as_ref()),
    };
    // One config / sink snapshot for the whole call, even across a reload.
    let config = state.config.load();
    let audit_sinks = state.audit_sinks.load();
    let ctx = tools::ToolCtx {
        identity: &identity,
        config: &config,
        registry: &state.adapter_registry,
        permissions_cache: &state.permissions_cache,
        state_db: &state.state_db,
        fence_db: &state.fence_db,
        audit_sinks: &audit_sinks,
        detached: &state.detached,
        request: &request_ctx,
    };
    let mut response = tools::dispatch_call(id, ctx, request.params).await;
    let memory = AnswerMemory::current();
    if let Some(error) = &mut response.error {
        if error.code == SERVER_OVERLOADED
            && let Some(full) = memory.as_ref().and_then(AnswerMemory::refused)
        {
            return limit::no_memory(full, &response, request_id);
        }
        complete_refusal(error, request_id);
    }
    answer(response, memory)
}

/// `GET <mcp_path>`: the gateway never initiates server→client messages, so
/// it offers no SSE stream (MCP 2025-06-18 Streamable HTTP permits `405`).
/// Answered before authentication — there is nothing behind it to protect.
pub(super) async fn get_not_allowed() -> Response {
    (StatusCode::METHOD_NOT_ALLOWED, [(ALLOW, "POST")]).into_response()
}

/// Parse a body into one JSON-RPC request. JSON that is not a single request
/// object is `invalid_request` (echoing the id when it can be recovered);
/// a batch array is refused explicitly — MCP 2025-06-18 removed batching.
fn parse(body: &[u8]) -> Result<Request, Box<jsonrpc::Response>> {
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return Err(rejection(Value::Null, ErrorObject::parse_error()));
    };
    if value.is_array() {
        return Err(rejection(
            Value::Null,
            ErrorObject::invalid_request_with("batch requests are not supported"),
        ));
    }
    // Every answer repeats the id, and none is charged for it
    // (`exec::answer_memory`).
    if value["id"].to_string().len() > MAX_ID_BYTES {
        let message = format!("the id is longer than {MAX_ID_BYTES} bytes");
        let error = ErrorObject::invalid_request_with(message);
        return Err(rejection(Value::Null, error));
    }
    let recovered_id = match value.get("id") {
        Some(id) if !id.is_null() => id.clone(),
        _ => Value::Null,
    };
    let invalid = || rejection(recovered_id.clone(), ErrorObject::invalid_request());
    if !value.is_object() {
        return Err(invalid());
    }
    let request: Request = serde_json::from_value(value).map_err(|_| invalid())?;
    if request.jsonrpc != jsonrpc::JSONRPC_VERSION {
        return Err(invalid());
    }
    Ok(request)
}

/// The caller's self-description for the audit row: `User-Agent`, else
/// `x-mcp-client`. Caller-controlled and copied into every audit row and
/// stream sink, so it is cut to the same 128-byte bound as the other upstream
/// headers, on a char boundary.
fn agent_client(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get(USER_AGENT)
        .or_else(|| headers.get(MCP_CLIENT_HEADER))
        .and_then(|v| v.to_str().ok())?;
    let mut end = raw.len().min(upstream::UPSTREAM_MAX_BYTES);
    while !raw.is_char_boundary(end) {
        end -= 1;
    }
    Some(raw[..end].to_owned())
}

/// The spec 02 three-way id rule, in one place: an absent id is a
/// notification (`Ok(None)`); an explicit `null` or a type MCP does not allow
/// (`string | integer` only) is `invalid_request` before any method work; any
/// other id is echoed back.
fn checked_id(id: &RequestId) -> Result<Option<Value>, Box<jsonrpc::Response>> {
    match id {
        RequestId::Absent => Ok(None),
        RequestId::Null => Err(rejection(Value::Null, ErrorObject::invalid_request())),
        id if id.is_invalid_type() => {
            Err(rejection(id.response_id(), ErrorObject::invalid_request()))
        }
        RequestId::Present(value) => Ok(Some(value.clone())),
    }
}

fn rejection(id: Value, error: ErrorObject) -> Box<jsonrpc::Response> {
    Box::new(jsonrpc::Response::error(id, error))
}

#[path = "mcp_answer.rs"]
mod answer;
use answer::{answer, complete_refusal};

#[cfg(test)]
#[path = "mcp_handler_tests.rs"]
mod tests;
