//! Spec 03 outcome codes as a closed set. Tools pick a variant; the string
//! form exists only at the edges — the client error payload, the metric
//! label, the log line and the `audit_calls.outcome` column.

/// `"success"`, `"dry_run"` (a write that ran and was rolled back) or a
/// spec 03 error code. `Cancelled` is stamped by the drop guard on a row
/// whose work never finished, and returned by a tool whose statement another
/// call stopped (`cancel_query`). Two variants are never returned by a tool:
/// `Abandoned` (the reaper stamps it on an intent that never got a
/// completion row) and `AuditUnavailable` (the chokepoint answers it when the
/// audit store refuses a write).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeCode {
    Success,
    DryRun,
    Forbidden,
    ForbiddenSql,
    PermissionDenied,
    UndefinedObject,
    InvalidArguments,
    ReasonRequired,
    Timeout,
    SyntaxError,
    Unavailable,
    UnsupportedBackend,
    Internal,
    Cancelled,
    Abandoned,
    AuditUnavailable,
    /// A fenced write whose epoch is below the one recorded for its key:
    /// another holder owns the work now (spec 03 §Write fences).
    StaleFence,
    /// The cluster holds no such object.
    NotFound,
    /// The object changed since it was read, or is already there.
    Conflict,
    /// Granted, but its effect is one the gateway never causes (a deleted
    /// claim, a restart that replaces nothing, a token that lives too long).
    UnsafeOperation,
}

impl OutcomeCode {
    const ALL: [Self; 20] = [
        Self::Success,
        Self::DryRun,
        Self::Forbidden,
        Self::ForbiddenSql,
        Self::PermissionDenied,
        Self::UndefinedObject,
        Self::InvalidArguments,
        Self::ReasonRequired,
        Self::Timeout,
        Self::SyntaxError,
        Self::Unavailable,
        Self::UnsupportedBackend,
        Self::Internal,
        Self::Cancelled,
        Self::Abandoned,
        Self::AuditUnavailable,
        Self::StaleFence,
        Self::NotFound,
        Self::Conflict,
        Self::UnsafeOperation,
    ];

    /// The wire / `audit_calls.outcome` spelling (spec 03 §Errors).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::DryRun => "dry_run",
            Self::Forbidden => "forbidden",
            Self::ForbiddenSql => "forbidden_sql",
            Self::PermissionDenied => "permission_denied",
            Self::UndefinedObject => "undefined_object",
            Self::InvalidArguments => "invalid_arguments",
            Self::ReasonRequired => "reason_required",
            Self::Timeout => "timeout",
            Self::SyntaxError => "syntax_error",
            Self::Unavailable => "unavailable",
            Self::UnsupportedBackend => "unsupported_backend",
            Self::Internal => "internal",
            Self::Cancelled => "cancelled",
            Self::Abandoned => "abandoned",
            Self::AuditUnavailable => "audit_unavailable",
            Self::StaleFence => "stale_fence",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::UnsafeOperation => "unsafe_operation",
        }
    }

    /// Inverse of [`Self::as_str`], for reading `audit_calls.outcome` back.
    pub fn parse(spelling: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|code| code.as_str() == spelling)
    }
}

impl std::fmt::Display for OutcomeCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lets tests compare a row's outcome against the spec spelling directly.
impl PartialEq<&str> for OutcomeCode {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

#[cfg(test)]
mod tests {
    use super::OutcomeCode;

    /// Pins every spelling against spec 03 §Errors — a renamed variant must
    /// not silently change what lands in `audit_calls.outcome`.
    #[test]
    fn spellings_match_spec_03() {
        let expected = [
            (OutcomeCode::Success, "success"),
            (OutcomeCode::DryRun, "dry_run"),
            (OutcomeCode::Forbidden, "forbidden"),
            (OutcomeCode::ForbiddenSql, "forbidden_sql"),
            (OutcomeCode::PermissionDenied, "permission_denied"),
            (OutcomeCode::UndefinedObject, "undefined_object"),
            (OutcomeCode::InvalidArguments, "invalid_arguments"),
            (OutcomeCode::ReasonRequired, "reason_required"),
            (OutcomeCode::Timeout, "timeout"),
            (OutcomeCode::SyntaxError, "syntax_error"),
            (OutcomeCode::Unavailable, "unavailable"),
            (OutcomeCode::UnsupportedBackend, "unsupported_backend"),
            (OutcomeCode::Internal, "internal"),
            (OutcomeCode::Cancelled, "cancelled"),
            (OutcomeCode::Abandoned, "abandoned"),
            (OutcomeCode::AuditUnavailable, "audit_unavailable"),
            (OutcomeCode::StaleFence, "stale_fence"),
            (OutcomeCode::NotFound, "not_found"),
            (OutcomeCode::Conflict, "conflict"),
            (OutcomeCode::UnsafeOperation, "unsafe_operation"),
        ];
        assert_eq!(expected.len(), OutcomeCode::ALL.len());
        for (code, spelling) in expected {
            assert_eq!(code.as_str(), spelling);
            assert_eq!(OutcomeCode::parse(spelling), Some(code));
            // The serde form feeds the stream sinks; it must match the column.
            assert_eq!(
                serde_json::to_value(code).unwrap(),
                serde_json::Value::from(spelling)
            );
        }
        assert_eq!(OutcomeCode::parse("ok"), None);
    }
}
