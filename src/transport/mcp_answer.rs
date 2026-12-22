//! How a dispatched call becomes the HTTP response.

use std::convert::Infallible;

use axum::Json;
use axum::body::Body;
use axum::http::HeaderValue;
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use futures::stream;
use serde_json::{Value, json};

use crate::audit::OutcomeCode;
use crate::exec::answer_memory::AnswerMemory;
use crate::mcp::jsonrpc::{self, ErrorObject, INVALID_PARAMS};
use crate::transport::request_id::GatewayRequestId;

/// A refused argument is a JSON-RPC error (spec 03 §Errors), not a tool error
/// body, but the agent has the same questions: which code, is it worth
/// repeating, which request to quote. Whatever `data` already says stays.
pub(super) fn complete_refusal(error: &mut ErrorObject, request_id: GatewayRequestId) {
    let code = match error.code {
        INVALID_PARAMS => OutcomeCode::InvalidArguments,
        _ => OutcomeCode::Internal,
    };
    let data = error.data.get_or_insert_with(|| json!({}));
    let Some(data) = data.as_object_mut() else {
        return;
    };
    for (key, value) in [
        ("code", json!(code.as_str())),
        ("retryable", json!(false)),
        ("request_id", json!(request_id.to_string())),
    ] {
        data.entry(key).or_insert(value);
    }
}

/// `response` as the HTTP body, rendered as the client reads it. `memory` is
/// what the call holds for its answer: less with every frame.
pub(super) fn answer(response: jsonrpc::Response, memory: Option<AnswerMemory>) -> Response {
    let (bytes, frames) = match response.into_frames() {
        Ok(framed) => framed,
        Err(err) => {
            let error = ErrorObject::internal(err.to_string());
            return Json(jsonrpc::Response::error(Value::Null, error)).into_response();
        }
    };
    let frames = frames.map(move |frame| {
        if let Some(memory) = &memory {
            memory.sending(frame.left);
        }
        Ok::<_, Infallible>(frame.bytes)
    });
    let headers = [
        (CONTENT_TYPE, HeaderValue::from_static("application/json")),
        (CONTENT_LENGTH, HeaderValue::from(bytes)),
    ];
    (headers, Body::from_stream(stream::iter(frames))).into_response()
}

#[cfg(test)]
#[path = "mcp_answer_tests.rs"]
mod tests;
