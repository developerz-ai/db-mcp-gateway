//! Typed errors for `/admin/v1/*` endpoints (#52).
//!
//! Maps to stable JSON shapes the spec ties to per-error HTTP codes. CLAUDE.md
//! non-negotiable #1: a response body NEVER embeds a sqlx error, a DSN, or
//! anything that traces back to target-DB credentials — every variant here
//! ends up as a hand-written, secret-free message.
//!
//! Each response carries the per-request id (when known) so operators can
//! paste it into Loki/dashboards. The middleware extracts/synthesizes the
//! id at the top of the request and stamps it onto every error it returns;
//! handlers thread `AdminActor.request_id` through `with_request_id` so the
//! happy-path id and the failure-path id agree.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value as JsonValue, json};

use crate::exec::answer_memory::Full;
use crate::transport::errors::retry_later;
use crate::transport::limit::no_memory;

/// Admin-API failure modes. Variants map 1:1 to stable JSON error codes:
/// `forbidden`, `unauthorized`, `not_found`, `invalid_request`, `conflict`,
/// `internal`, `session_too_old`, `audit_unavailable`, `payload_too_large`,
/// `timeout`.
#[derive(Debug)]
pub enum AdminErrorKind {
    /// Caller authenticated but is not in the configured admin group.
    Forbidden,
    /// Caller did not pass `bearer_auth` (or middleware ran without `auth`).
    Unauthorized,
    /// Session was issued too long ago — admin requires a fresher login so that
    /// group membership changes from the IdP take effect within the configured
    /// `admin.session_max_age_secs` window.
    SessionTooOld,
    /// The requested entity does not exist (or is soft-deleted).
    NotFound,
    /// Request body fails validation (empty fields, malformed UUID, etc.).
    Invalid(String),
    /// The body passed the route's byte bound (64 KiB on most routes).
    PayloadTooLarge,
    /// The write raced another one: an `expected_updated_at` precondition
    /// failed, or Postgres aborted the transaction to break a deadlock. Safe
    /// to re-read and retry.
    Conflict(String),
    /// The audit row for an admin read could not be written, so the read is
    /// refused (CLAUDE.md MUST #4). Retryable once the state DB recovers.
    AuditUnavailable,
    /// There is no room for the answer. It is refused in the shape of every shed
    /// request here (spec 03 §Resource safety), not in that of the others.
    NoMemory(Full),
    /// The request ran past the admin routes' deadline and was dropped.
    Timeout,
    /// Anything we can't classify — DB outage, audit-write failure, encoder
    /// bug. Logged with the source; the user-facing body is generic.
    Internal,
}

/// Response-shaped admin error. The `request_id` is rendered into the JSON
/// body so an operator can paste it from a failing client and join it to the
/// matching tracing span / audit row.
#[derive(Debug)]
pub struct AdminError {
    kind: AdminErrorKind,
    request_id: Option<String>,
}

impl AdminError {
    const fn new(kind: AdminErrorKind) -> Self {
        Self {
            kind,
            request_id: None,
        }
    }

    pub const fn forbidden() -> Self {
        Self::new(AdminErrorKind::Forbidden)
    }

    pub const fn unauthorized() -> Self {
        Self::new(AdminErrorKind::Unauthorized)
    }

    pub const fn session_too_old() -> Self {
        Self::new(AdminErrorKind::SessionTooOld)
    }

    pub const fn not_found() -> Self {
        Self::new(AdminErrorKind::NotFound)
    }

    pub fn invalid(msg: impl Into<String>) -> Self {
        Self::new(AdminErrorKind::Invalid(msg.into()))
    }

    pub const fn payload_too_large() -> Self {
        Self::new(AdminErrorKind::PayloadTooLarge)
    }

    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::new(AdminErrorKind::Conflict(msg.into()))
    }

    pub const fn audit_unavailable() -> Self {
        Self::new(AdminErrorKind::AuditUnavailable)
    }

    pub const fn no_memory(full: Full) -> Self {
        Self::new(AdminErrorKind::NoMemory(full))
    }

    pub const fn timeout() -> Self {
        Self::new(AdminErrorKind::Timeout)
    }

    pub const fn internal() -> Self {
        Self::new(AdminErrorKind::Internal)
    }

    /// Prefix an `invalid_request` message (e.g. with the batch entry it came
    /// from); every other kind is returned unchanged.
    pub fn prefixed(self, prefix: &str) -> Self {
        match self.kind {
            AdminErrorKind::Invalid(msg) => Self {
                kind: AdminErrorKind::Invalid(format!("{prefix}{msg}")),
                request_id: self.request_id,
            },
            kind => Self { kind, ..self },
        }
    }

    /// Stamp the per-request id onto this error. Idempotent — the most recent
    /// caller wins, which matches the handler pattern where the inner-most
    /// stage knows the actor and overwrites whatever default the middleware
    /// set up.
    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        self.request_id = Some(request_id.into());
        self
    }

    fn status(&self) -> StatusCode {
        match &self.kind {
            AdminErrorKind::Forbidden => StatusCode::FORBIDDEN,
            AdminErrorKind::Unauthorized => StatusCode::UNAUTHORIZED,
            AdminErrorKind::SessionTooOld => StatusCode::FORBIDDEN,
            AdminErrorKind::NotFound => StatusCode::NOT_FOUND,
            AdminErrorKind::Invalid(_) => StatusCode::BAD_REQUEST,
            AdminErrorKind::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            AdminErrorKind::Conflict(_) => StatusCode::CONFLICT,
            AdminErrorKind::NoMemory(Full::Caller) => StatusCode::TOO_MANY_REQUESTS,
            AdminErrorKind::NoMemory(Full::Process) | AdminErrorKind::AuditUnavailable => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            AdminErrorKind::Timeout => StatusCode::GATEWAY_TIMEOUT,
            AdminErrorKind::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn code(&self) -> &'static str {
        match &self.kind {
            AdminErrorKind::Forbidden => "forbidden",
            AdminErrorKind::Unauthorized => "unauthorized",
            AdminErrorKind::SessionTooOld => "session_too_old",
            AdminErrorKind::NotFound => "not_found",
            AdminErrorKind::Invalid(_) => "invalid_request",
            AdminErrorKind::PayloadTooLarge => "payload_too_large",
            AdminErrorKind::Conflict(_) => "conflict",
            AdminErrorKind::AuditUnavailable => "audit_unavailable",
            AdminErrorKind::NoMemory(Full::Caller) => "concurrency_limit_exceeded",
            AdminErrorKind::NoMemory(Full::Process) => "service_overloaded",
            AdminErrorKind::Timeout => "timeout",
            AdminErrorKind::Internal => "internal",
        }
    }

    fn message(&self) -> String {
        match &self.kind {
            AdminErrorKind::Forbidden => "admin group required".to_string(),
            AdminErrorKind::Unauthorized => "authentication required".to_string(),
            AdminErrorKind::SessionTooOld => {
                "session is too old for admin operations; re-authenticate".to_string()
            }
            AdminErrorKind::NotFound => "not found".to_string(),
            AdminErrorKind::PayloadTooLarge => {
                "request body exceeds this route's size limit".to_string()
            }
            // The constructors of `Invalid` / `Conflict` are responsible for
            // not embedding sensitive values — field-name level only.
            AdminErrorKind::Invalid(msg) | AdminErrorKind::Conflict(msg) => msg.clone(),
            AdminErrorKind::AuditUnavailable => {
                "audit log unavailable; the read was not performed".to_string()
            }
            // Answers in flight may have taken the room, or it is too large
            // for all there is.
            AdminErrorKind::NoMemory(_) => "no memory for this answer now; if that stays so, ask \
                 a list for less with `limit`, or have ANSWER_MEMORY_MIB raised for an export or \
                 a diff"
                .to_string(),
            // Dropped mid-commit, a write may still have landed.
            AdminErrorKind::Timeout => {
                "the request took too long and was stopped; re-read before repeating a write"
                    .to_string()
            }
            AdminErrorKind::Internal => "internal error".to_string(),
        }
    }
}

impl IntoResponse for AdminError {
    fn into_response(self) -> Response {
        if let AdminErrorKind::NoMemory(full) = self.kind {
            let category = match full {
                Full::Caller => "rate_limited",
                Full::Process => "overloaded",
            };
            let request_id = self.request_id.as_deref().unwrap_or_default();
            let error = json!({
                "category": category, "code": self.code(), "message": self.message(),
            });
            let body = json!({ "error": error, "request_id": request_id });
            return no_memory(full, &body, request_id);
        }
        // Build the object directly so the error path stays panic-free —
        // `json!({...})` + `as_object_mut().expect(...)` would panic if the
        // macro ever returned a non-object value. CLAUDE.md: no expect/unwrap
        // outside main/tests.
        let mut err = serde_json::Map::with_capacity(3);
        err.insert("code".to_string(), json!(self.code()));
        err.insert("message".to_string(), json!(self.message()));
        if let Some(rid) = self.request_id.as_deref() {
            // Top-level `request_id` mirrors the audit-row column and the
            // tracing span field of the same name — operators paste it once
            // and grep all three.
            err.insert("request_id".to_string(), json!(rid));
        }
        let body = json!({ "error": JsonValue::Object(err) });
        let response = (self.status(), Json(body)).into_response();
        match self.kind {
            AdminErrorKind::AuditUnavailable => retry_later(response),
            _ => response,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    async fn body_json(resp: Response) -> serde_json::Value {
        let bytes = to_bytes(resp.into_body(), 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn response_includes_request_id_when_set() {
        let resp = AdminError::forbidden()
            .with_request_id("req-42")
            .into_response();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = body_json(resp).await;
        assert_eq!(body["error"]["code"], "forbidden");
        assert_eq!(body["error"]["request_id"], "req-42");
    }

    #[tokio::test]
    async fn response_omits_request_id_when_absent() {
        let resp = AdminError::internal().into_response();
        let body = body_json(resp).await;
        assert_eq!(body["error"]["code"], "internal");
        assert!(
            body["error"].get("request_id").is_none(),
            "absent id must not render an empty/null field"
        );
    }

    #[tokio::test]
    async fn conflict_renders_409_with_stable_code() {
        let resp = AdminError::conflict("changed concurrently")
            .with_request_id("r2")
            .into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let body = body_json(resp).await;
        assert_eq!(body["error"]["code"], "conflict");
        assert_eq!(body["error"]["request_id"], "r2");
    }

    #[tokio::test]
    async fn invalid_renders_message_verbatim() {
        let resp = AdminError::invalid("user_email must be non-empty")
            .with_request_id("r1")
            .into_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = body_json(resp).await;
        assert_eq!(body["error"]["code"], "invalid_request");
        assert_eq!(body["error"]["message"], "user_email must be non-empty");
        assert_eq!(body["error"]["request_id"], "r1");
    }
}
