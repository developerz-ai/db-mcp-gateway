//! What the client is told of an outcome, once its audit row is written or
//! could not be.

use serde_json::Value;
use uuid::Uuid;

use crate::mcp::jsonrpc::Response;

use super::audit_failure_message;
use super::cancel_guard::write_note;
use super::error_body::{ErrorDetail, ToolErrorBody, overloaded, tool_error};
use super::{Outcome, OutcomeCode, Reply};

pub(super) fn audited(id: Value, request_id: Uuid, outcome: Outcome) -> Response {
    let message = outcome.error_message.as_deref().unwrap_or_default();
    if let Reply::Overloaded(full) = outcome.reply {
        return overloaded(id, request_id, full, message);
    }
    if let Reply::Response(response) = outcome.reply {
        return *response;
    }
    let body = ToolErrorBody {
        code: outcome.code,
        message,
        write: outcome.write.map(|w| w.state),
        elapsed_ms: outcome.elapsed_ms,
        detail: ErrorDetail::of(&outcome.reply),
    };
    tool_error(id, request_id, body)
}

/// The completion row failed: the result is withheld, and only what a write
/// may have left in the target is told.
pub(super) fn unaudited(id: Value, request_id: Uuid, outcome: &Outcome) -> Response {
    let write = outcome.write.map(|w| w.state);
    let said = outcome.error_message.as_deref().unwrap_or_default();
    let message = audit_failure_message(write_note(write, said));
    let body = ToolErrorBody {
        code: OutcomeCode::AuditUnavailable,
        message: &message,
        write,
        elapsed_ms: outcome.elapsed_ms,
        detail: ErrorDetail::None,
    };
    tool_error(id, request_id, body)
}

#[cfg(test)]
#[path = "answer_tests.rs"]
mod tests;
