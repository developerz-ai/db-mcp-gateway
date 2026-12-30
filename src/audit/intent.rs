//! Phase one of the two-phase audit write: the intent row a dispatch commits
//! before it reaches a target database. The `audit_calls` row written after
//! the work is phase two; an intent left without one is reaped as
//! `abandoned` (see [`super::reaper`]).

use sqlx::PgPool;
use uuid::Uuid;

use crate::exec::sql_guard::Access;

use super::AuditError;

/// What the dispatch is about to do, recorded before it does it.
#[derive(Debug, Clone, Copy)]
pub struct CallIntent<'a> {
    /// The dispatch's `request_id` — the key the completion row shares.
    pub request_id: Uuid,
    pub user_sub: &'a str,
    pub user_email: &'a str,
    pub tool: &'static str,
    pub server: &'a str,
    pub database: &'a str,
    pub db_type: Option<&'static str>,
    /// Whether the call may write; an abandoned write may have committed.
    pub access: Access,
    /// What the call runs, as the completion row would record it (capped at
    /// [`super::AUDIT_SQL_MAX_BYTES`] on insert), so an `abandoned` row still
    /// says what may have run.
    pub sql: Option<&'a str>,
    pub reason: Option<&'a str>,
    /// The caller's claimed upstream attribution, carried so an `abandoned`
    /// row keeps it (see [`crate::audit::AuditRow::upstream_actor`]).
    pub upstream_actor: Option<&'a str>,
    pub upstream_run_id: Option<&'a str>,
}

/// Commit the intent row, under the same deadline as the completion write.
/// Callers MUST refuse the target call on `Err`. Nothing has run yet, so only
/// a lost connection or a lock that did not come free is tried again; when the
/// state DB has no connection to give, the caller learns it after one wait for
/// the pool.
pub async fn record(pool: &PgPool, intent: &CallIntent<'_>) -> Result<(), AuditError> {
    record_with_params(pool, intent, None).await
}

/// [`record`] for a call that binds positional `params`: stored capped as
/// the completion row stores them, so an `abandoned` row keeps the values.
pub async fn record_with_params(
    pool: &PgPool,
    intent: &CallIntent<'_>,
    params: Option<&[serde_json::Value]>,
) -> Result<(), AuditError> {
    record_authorized(pool, intent, params, None).await
}

pub(crate) async fn record_fence_decision(
    pool: &PgPool,
    request_id: Uuid,
    step: i32,
    grants: &serde_json::Value,
    version: &serde_json::Value,
) -> Result<(), AuditError> {
    super::write::commit_intent(|| {
        crate::state::audit::insert_fence_decision(pool, request_id, step, grants, version)
    })
    .await
}

pub(crate) async fn record_authorized(
    pool: &PgPool,
    intent: &CallIntent<'_>,
    params: Option<&[serde_json::Value]>,
    authorization: Option<(&serde_json::Value, &serde_json::Value)>,
) -> Result<(), AuditError> {
    let params = params.map(super::cap_stored_params);
    super::write::commit_intent(|| {
        crate::state::audit::insert_authorized_intent(pool, intent, params.as_ref(), authorization)
    })
    .await
}

/// Appended to the `error_message` of a write-access call whose outcome is
/// unknown (`timeout`, `cancelled`): the statement may have committed before
/// the gateway stopped waiting. This wording is the timeout/cancelled note;
/// the reaper's `abandoned` row words it differently — `no completion
/// recorded before the gateway stopped (access: …)` — but records the same
/// access, so `access: write` there signals the same uncertainty.
pub const WRITE_MAY_HAVE_COMMITTED: &str = "access: write; the statement may have committed";

/// Appended instead when the intent could not be read: silence would say that
/// nothing was written.
pub const ACCESS_NOT_KNOWN: &str =
    "access: not known; if it was a write, the statement may have committed";

/// The access the intent of `request_id` recorded, asked for as patiently as
/// a completion is written. `None` when no intent was committed: the call
/// never reached the target.
pub async fn access_of(pool: &PgPool, request_id: &str) -> Result<Option<Access>, AuditError> {
    super::write::persist("intent_access", || {
        crate::state::audit::select_intent_access(pool, request_id)
    })
    .await
}

pub(crate) async fn details_of(
    pool: &PgPool,
    request_id: &str,
) -> Result<Option<crate::state::audit::IntentDetails>, AuditError> {
    super::write::persist("intent_access", || {
        crate::state::audit::select_intent_details(pool, request_id)
    })
    .await
}
