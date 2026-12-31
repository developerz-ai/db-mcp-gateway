//! The `audit_calls` row every admin *read* that discloses grants or audit
//! history writes before its response leaves — explain, export, diff and the
//! audit-call stream. Writes audit `permissions_audit` instead
//! ([`super::audited_tx`]). Synchronous: no row, no response (MUST #4).

use crate::audit::drain::DetachedTasks;
use crate::mcp::in_flight::InFlight;
use sqlx::PgPool;
use uuid::Uuid;

use crate::audit::{self, AuditRow, OutcomeCode};
use crate::tools::audit_dispatch::failure_hold::{FailedAuditWrite, audit_failures};

use super::error::AdminError;
use super::middleware::AdminActor;

/// `audit_calls.tool` of each audited admin read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AdminRead {
    Explain,
    Export,
    Diff,
    AuditCalls,
    VerifyResult,
}

impl AdminRead {
    pub(super) fn tool(self) -> &'static str {
        match self {
            Self::Explain => "admin.explain",
            Self::Export => "admin.permissions_export",
            Self::Diff => "admin.permissions_diff",
            Self::AuditCalls => "admin.audit_calls",
            Self::VerifyResult => "admin.audit_result_verify",
        }
    }
}

/// What one read touched, for the row's `server` / `database` / `row_count`.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct ReadScope<'a> {
    pub server: Option<&'a str>,
    pub database: Option<&'a str>,
    pub row_count: Option<i64>,
    /// What the caller asked for (filters, disclosure flags), stored in the
    /// row's `params` so two reads of one scope stay distinguishable.
    pub request: Option<&'a serde_json::Value>,
}

pub(super) async fn audit_read(
    pool: &PgPool,
    actor: &AdminActor,
    read: AdminRead,
    scope: ReadScope<'_>,
) -> Result<(), AdminError> {
    audit_read_outcome(pool, actor, read, scope, OutcomeCode::Success).await
}

pub(super) async fn audit_read_outcome(
    pool: &PgPool,
    actor: &AdminActor,
    read: AdminRead,
    scope: ReadScope<'_>,
    outcome: OutcomeCode,
) -> Result<(), AdminError> {
    persist(pool, &read_row(actor, read, scope, outcome)).await
}

fn read_row(
    actor: &AdminActor,
    read: AdminRead,
    scope: ReadScope<'_>,
    outcome: OutcomeCode,
) -> AuditRow {
    AuditRow {
        id: Uuid::new_v4(),
        request_id: actor.request_id.clone(),
        user_sub: actor.sub.clone(),
        user_email: actor.email.clone(),
        groups: actor.groups.clone(),
        tool: read.tool().to_string(),
        server: scope.server.map(str::to_string),
        database: scope.database.map(str::to_string),
        sql: None,
        params: scope.request.cloned(),
        authorization_grants: None,
        permissions_version: None,
        reason: None,
        outcome,
        elapsed_ms: None,
        row_count: scope.row_count,
        truncated: None,
        error_message: None,
        agent_client: None,
        ip: None,
        db_type: None,
        upstream_actor: None,
        upstream_run_id: None,
        rows_affected: None,
        sql_truncated: false,
    }
}

async fn persist(pool: &PgPool, row: &AuditRow) -> Result<(), AdminError> {
    audit::log(pool, row).await.map_err(|err| {
        audit_failures().mark(FailedAuditWrite::Write);
        tracing::error!(
            tool = %row.tool,
            cause = %err.class(),
            request_id = %row.request_id,
            "admin read refused: audit write failed"
        );
        AdminError::audit_unavailable().with_request_id(row.request_id.as_str())
    })
}

/// Armed before a state read, retained through the synchronous completion write.
pub(super) struct ReadAuditGuard {
    row: AuditRow,
    pool: Option<PgPool>,
    tasks: DetachedTasks,
    in_flight: Option<InFlight>,
}

impl ReadAuditGuard {
    pub(super) fn arm(
        pool: &PgPool,
        tasks: &DetachedTasks,
        actor: &AdminActor,
        read: AdminRead,
        scope: ReadScope<'_>,
    ) -> Self {
        Self {
            row: read_row(actor, read, scope, OutcomeCode::Cancelled),
            pool: Some(pool.clone()),
            tasks: tasks.clone(),
            in_flight: InFlight::current(),
        }
    }

    pub(super) async fn complete(mut self, outcome: OutcomeCode) -> Result<(), AdminError> {
        self.row.outcome = outcome;
        if let Some(pool) = &self.pool
            && let Err(error) = persist(pool, &self.row).await
        {
            self.row.outcome = OutcomeCode::AuditUnavailable;
            return Err(error);
        }
        self.pool = None;
        Ok(())
    }
}

impl Drop for ReadAuditGuard {
    fn drop(&mut self) {
        let Some(pool) = self.pool.take() else { return };
        // Same primary key as the synchronous write: a commit racing with
        // cancellation cannot produce a second completion.
        let row = self.row.clone();
        let in_flight = self.in_flight.take();
        self.tasks.spawn(async move {
            let _in_flight = in_flight;
            if persist(&pool, &row).await.is_err() {
                audit_failures().mark(FailedAuditWrite::Fallback);
            }
        });
    }
}
