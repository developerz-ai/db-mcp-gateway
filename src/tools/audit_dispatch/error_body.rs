//! The spec 03 tool error body: what went wrong (`code`, `message`), and
//! what the agent can do next (`retryable`, `retry_after_s`, `hint`, `limit`), and where in
//! the statement it went wrong (`position`, `db_hint`, `near_misses`,
//! `location`).

use serde_json::Value;
use uuid::Uuid;

use crate::exec::answer_memory::Full;
use crate::mcp::jsonrpc::{ErrorObject, Response, SERVER_OVERLOADED};
use crate::mcp::protocol::{CallToolResult, TextContent};

use crate::exec::sql_guard::SqlLocation;

use super::later::retry_after_s;
use super::next_step::UNPARSED;
use super::types::RejectionDetail;
use super::{HitLimit, Later, OutcomeCode, Reply, WriteState};

/// Everything in a tool error body but the `request_id`, which only the
/// chokepoint knows.
#[derive(Debug, Clone, Copy)]
pub(super) struct ToolErrorBody<'a> {
    pub code: OutcomeCode,
    pub message: &'a str,
    /// Set for a call that ran with write access, and only then in the body.
    pub write: Option<WriteState>,
    pub elapsed_ms: Option<i64>,
    pub detail: ErrorDetail<'a>,
}

/// The one optional block a tool error body carries beyond the common fields.
#[derive(Debug, Clone, Copy, Default)]
pub(super) enum ErrorDetail<'a> {
    #[default]
    None,
    Limit(HitLimit, Option<&'a str>),
    Rejection(&'a RejectionDetail),
    Location(SqlLocation),
    Hint(&'a str),
    Later(Later),
}

impl<'a> ErrorDetail<'a> {
    pub(super) fn of(reply: &'a Reply) -> Self {
        match reply {
            Reply::Response(_) | Reply::ToolError | Reply::Overloaded(_) => Self::None,
            Reply::LimitHit(limit, hint) => Self::Limit(*limit, hint.as_deref()),
            Reply::Rejected(rejection) => Self::Rejection(rejection),
            Reply::Unparsed(location) => Self::Location(*location),
            Reply::Hinted(hint) => Self::Hint(hint),
            Reply::Directed(hint) => Self::Hint(hint),
            Reply::Later(later) => Self::Later(*later),
        }
    }

    /// The next step this very error has, when it is not its code's usual one.
    fn next_step(&self) -> Option<&'a str> {
        match self {
            Self::Hint(hint) => Some(hint),
            Self::Rejection(rejection) => rejection.next_step,
            Self::Location(_) => Some(UNPARSED),
            Self::Later(later) => later.hint(),
            Self::Limit(_, hint) => *hint,
            Self::None => None,
        }
    }
}

/// Build a structured tool error response per spec 03 §Errors. The body's
/// `request_id` is the gateway UUID — the value in `audit_calls.request_id`
/// and the `x-request-id` header — so the id an agent pastes back to ops
/// finds the row. `id` is the client's JSON-RPC id, echoed in the envelope
/// only. Called only by the chokepoint, the one place that knows both.
pub(super) fn tool_error(id: Value, request_id: Uuid, body: ToolErrorBody<'_>) -> Response {
    // What a write left behind outranks advice about the call.
    let hint = write_hint(body.write)
        .or(body.detail.next_step())
        .unwrap_or_else(|| hint(body.code));
    let retryable = retryable(body.code, body.write);
    let mut wire = serde_json::json!({
        "request_id": request_id.to_string(),
        "code": body.code.as_str(),
        "message": body.message,
        "retryable": retryable,
        "hint": hint,
    });
    if retryable {
        let later = match body.detail {
            ErrorDetail::Later(later) => Some(later),
            _ => None,
        };
        wire["retry_after_s"] = retry_after_s(body.code, later, body.elapsed_ms).into();
    }
    if let Some(write) = body.write {
        wire["write"] = serde_json::json!(write);
    }
    if let Some(elapsed_ms) = body.elapsed_ms {
        wire["elapsed_ms"] = serde_json::json!(elapsed_ms);
    }
    match body.detail {
        ErrorDetail::None | ErrorDetail::Hint(_) => {}
        ErrorDetail::Limit(limit, _) => wire["limit"] = serde_json::json!(limit),
        ErrorDetail::Later(later) => {
            if let Some(limit) = later.limit() {
                wire["limit"] = serde_json::json!(limit);
            }
        }
        ErrorDetail::Location(location) => wire["location"] = serde_json::json!(location),
        ErrorDetail::Rejection(rejection) => {
            if let Some(position) = rejection.position {
                wire["position"] = serde_json::json!(position);
            }
            if let Some(db_hint) = &rejection.db_hint {
                wire["db_hint"] = serde_json::json!(db_hint);
            }
            if !rejection.near_misses.is_empty() {
                wire["near_misses"] = serde_json::json!(rejection.near_misses);
            }
        }
    }
    Response::result(
        id,
        &CallToolResult {
            content: vec![TextContent::new(wire.to_string())],
            is_error: true,
        },
    )
}

/// A read whose answer there is no memory for, in the shape of a request
/// shed by a concurrency cap (spec 03 §Resource safety). Only ever a read's: a
/// write is answered without its rows instead ([`super::written_outcome`]).
pub(super) fn overloaded(id: Value, request_id: Uuid, full: Full, message: &str) -> Response {
    let (code, category) = match full {
        Full::Caller => ("concurrency_limit_exceeded", "rate_limited"),
        Full::Process => ("service_overloaded", "overloaded"),
    };
    let data = serde_json::json!({
        "code": code,
        "category": category,
        "retry_after_s": 1,
        "retryable": true,
        "request_id": request_id.to_string(),
        // For every tool: no argument is named, since none is taken by all.
        "hint": "read the answers you have open, or ask for less (fewer rows, columns, objects \
                 or lines), then call again",
    });
    Response::error(id, ErrorObject::with_data(SERVER_OVERLOADED, message, data))
}

/// Whether the same call, unchanged, may succeed if sent again: only for a
/// fault in the path to the data, never the call itself — and never when a
/// write may already be in the target, where a retry could write twice.
fn retryable(code: OutcomeCode, write: Option<WriteState>) -> bool {
    if matches!(write, Some(WriteState::Applied | WriteState::Unknown)) {
        return false;
    }
    matches!(
        code,
        OutcomeCode::Unavailable | OutcomeCode::AuditUnavailable | OutcomeCode::Cancelled
    )
}

/// The next step when a write may already be in the target: whatever went
/// wrong, resending could write twice, so the caller checks first.
fn write_hint(write: Option<WriteState>) -> Option<&'static str> {
    match write? {
        WriteState::Applied => {
            Some("the write committed: do not resend it; check the target state for what it did")
        }
        WriteState::Unknown => Some(
            "the write may have committed: do not resend it unless you check the target state \
                 and find that it is not there",
        ),
        WriteState::NotApplied => None,
    }
}

/// The next step for each code, short enough to act on without the spec.
pub(super) fn hint(code: OutcomeCode) -> &'static str {
    match code {
        OutcomeCode::Forbidden => {
            "see list_servers / list_databases for the servers and databases you can use"
        }
        OutcomeCode::ForbiddenSql => {
            "send one statement your grant covers (read-only unless it grants query_write)"
        }
        OutcomeCode::PermissionDenied => {
            "the database role cannot do this; pick an object describe_schema lists"
        }
        OutcomeCode::UndefinedObject => "check the table and column names with describe_schema",
        OutcomeCode::InvalidArguments => "fix the named argument and call again",
        OutcomeCode::ReasonRequired => {
            "call again with `reason`: one sentence on why you need this, kept in the audit log; \
             ask the user if you do not know"
        }
        OutcomeCode::Timeout => {
            "ask for less (a filter, LIMIT, indexed columns); on Postgres, explain shows the plan \
             of a statement without running it"
        }
        OutcomeCode::SyntaxError => {
            "fix the statement and call again; describe_schema lists the real names"
        }
        OutcomeCode::Unavailable | OutcomeCode::AuditUnavailable => {
            "transient: wait `retry_after_s` seconds, then call again"
        }
        OutcomeCode::UnsupportedBackend => {
            "this tool is not offered on this server's kind; `tools` in list_databases names \
             those that are"
        }
        OutcomeCode::Cancelled => {
            "it was stopped on the server, by cancel_query or an operator; call again if still \
             needed"
        }
        OutcomeCode::StaleFence => {
            "another holder owns this work now; stop, and do not resend this write"
        }
        OutcomeCode::NotFound => "check the name; nothing by it exists there",
        OutcomeCode::Conflict => "read the object again before deciding to retry",
        OutcomeCode::UnsafeOperation => "the gateway never does this; do not retry",
        OutcomeCode::Internal | OutcomeCode::Abandoned => {
            "a gateway fault: report the request_id to the gateway operator"
        }
        OutcomeCode::Success | OutcomeCode::DryRun => "",
    }
}

#[cfg(test)]
#[path = "error_body_tests.rs"]
mod tests;
