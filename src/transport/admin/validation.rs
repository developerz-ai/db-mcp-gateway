//! Input validation and error mapping shared by every `/admin/v1/*` handler,
//! so the three entity families cannot drift apart on wording or redaction.

use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::config::ConfigFile;
use crate::exec::answer_memory::AnswerMemory;
use crate::state::permissions::RepoError;

use super::error::AdminError;

/// A body the JSON extractor refused, surfaced in the stable admin envelope
/// instead of Axum's default: `payload_too_large` (413) past the route's
/// byte bound, `invalid_request` (400) for anything malformed. One there was no
/// memory for, which is charged as it is read, is neither.
pub(super) fn invalid_body(rejection: &JsonRejection, request_id: &str) -> AdminError {
    let refused = AnswerMemory::current().and_then(|memory| memory.refused());
    let error = if let Some(full) = refused {
        AdminError::no_memory(full)
    } else if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        AdminError::payload_too_large()
    } else {
        AdminError::invalid("invalid JSON body")
    };
    error.with_request_id(request_id)
}

/// A malformed UUID in `{id}`.
pub(super) fn invalid_id(entity: &str, request_id: &str) -> AdminError {
    AdminError::invalid(format!("invalid {entity} id")).with_request_id(request_id)
}

pub(super) fn not_found(request_id: &str) -> AdminError {
    AdminError::not_found().with_request_id(request_id)
}

pub(super) fn trimmed_non_empty(
    value: &str,
    field: &str,
    request_id: &str,
) -> Result<String, AdminError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(
            AdminError::invalid(format!("{field} must be non-empty")).with_request_id(request_id)
        );
    }
    Ok(trimmed.to_string())
}

/// [`trimmed_non_empty`] that also rejects the bare `*`: the authz evaluator
/// treats `*` as "any", so a server or database literally named `*` would
/// turn every grant on it into a wildcard.
pub(super) fn routing_name(
    value: &str,
    field: &str,
    request_id: &str,
) -> Result<String, AdminError> {
    let trimmed = trimmed_non_empty(value, field, request_id)?;
    if trimmed == "*" {
        return Err(AdminError::invalid(format!(
            "{field} cannot be the literal `*` — that string is reserved for wildcard grants \
             (see db_name_wildcard on /admin/v1/grants)"
        ))
        .with_request_id(request_id));
    }
    Ok(trimmed)
}

/// A server name the gateway config declares. Admin rows on any other server
/// would sit dormant until a later config change silently armed them.
pub(super) fn declared_server(
    server: String,
    known_servers: &[String],
    request_id: &str,
) -> Result<String, AdminError> {
    if known_servers.contains(&server) {
        return Ok(server);
    }
    Err(
        AdminError::invalid("server must name a server declared in the gateway config")
            .with_request_id(request_id),
    )
}

/// A `(server, db_name)` pair the live gateway config declares. A row naming
/// any other database would grant nothing today and silently start granting
/// when a later reload added that database.
pub(super) fn declared_database(
    config: &ConfigFile,
    server: &str,
    db_name: &str,
    request_id: &str,
) -> Result<(), AdminError> {
    let declared = config
        .servers
        .iter()
        .filter(|s| s.name == server)
        .flat_map(|s| &s.databases)
        .any(|db| db.name == db_name);
    if declared {
        return Ok(());
    }
    Err(AdminError::invalid(format!(
        "db_name `{db_name}` is not a database the gateway config declares on server `{server}`"
    ))
    .with_request_id(request_id))
}

/// The `id` a PATCH body may repeat is that of its path. With another, or
/// `null`, it is the body of another row, and would change this one.
pub(super) fn same_id(
    body: Option<Option<Uuid>>,
    path: Uuid,
    request_id: &str,
) -> Result<(), AdminError> {
    if body.is_none_or(|id| id == Some(path)) {
        return Ok(());
    }
    Err(
        AdminError::invalid("id in the body is not the one in the path")
            .with_request_id(request_id),
    )
}

/// Optimistic-concurrency precondition: when the caller names the
/// `updated_at` it last read, a row changed since then is a 409.
pub(super) fn check_unchanged(
    expected: Option<DateTime<Utc>>,
    actual: DateTime<Utc>,
    request_id: &str,
) -> Result<(), AdminError> {
    match expected {
        Some(expected) if expected != actual => Err(AdminError::conflict(
            "row changed since expected_updated_at; re-read and retry",
        )
        .with_request_id(request_id)),
        _ => Ok(()),
    }
}

/// A deadlock or serialization abort: another admin's write won.
pub(super) fn is_conflict(err: &RepoError) -> bool {
    matches!(
        err,
        RepoError::Sqlx(sqlx::Error::Database(db_err))
            if matches!(db_err.code().as_deref(), Some("40P01" | "40001"))
    )
}

/// Map a store failure: a deadlock or serialization abort is a retryable
/// `conflict`, more rows than there is memory for a refusal; everything else
/// is a redacted `internal`.
pub(super) fn store_error(stage: &'static str, err: RepoError, request_id: &str) -> AdminError {
    if let RepoError::NoMemory(full) = err {
        return AdminError::no_memory(full).with_request_id(request_id);
    }
    if is_conflict(&err) {
        return AdminError::conflict("concurrent admin change; retry").with_request_id(request_id);
    }
    internal(stage, err, request_id)
}

/// Build an `internal` admin error and trace the failure.
///
/// Logs only `stage`, `error_type` and `request_id` — never `%err`. A
/// Postgres error's `Display` embeds `detail`/`constraint` text that can
/// quote emails, group names or server/database names. CLAUDE.md MUST #1.
pub(super) fn internal<E>(stage: &'static str, _err: E, request_id: &str) -> AdminError {
    let error_type = std::any::type_name::<E>();
    tracing::error!(stage, error_type, %request_id, "admin endpoint failed");
    AdminError::internal().with_request_id(request_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trimmed_non_empty_trims_and_rejects_blank() {
        assert_eq!(trimmed_non_empty("  a  ", "f", "r").unwrap(), "a");
        assert!(trimmed_non_empty("", "f", "r").is_err());
        assert!(trimmed_non_empty(" \t\n", "f", "r").is_err());
    }

    /// Regression for #136: a `server`/`db_name` of exactly `*` (padded or
    /// not) must never reach `permissions_databases`.
    #[test]
    fn routing_name_rejects_bare_wildcard_sentinel() {
        for value in ["*", "  *  "] {
            let err = routing_name(value, "db_name", "r").unwrap_err();
            assert!(format!("{err:?}").contains("reserved for wildcard grants"));
        }
    }

    #[test]
    fn routing_name_allows_names_containing_asterisk() {
        assert_eq!(
            routing_name("prod-*-shard", "db_name", "r").unwrap(),
            "prod-*-shard"
        );
    }

    #[test]
    fn check_unchanged_passes_absent_or_equal_and_rejects_drift() {
        let t = Utc::now();
        assert!(check_unchanged(None, t, "r").is_ok());
        assert!(check_unchanged(Some(t), t, "r").is_ok());
        let err = check_unchanged(Some(t - chrono::Duration::seconds(1)), t, "r").unwrap_err();
        assert!(format!("{err:?}").contains("Conflict"));
    }
}
