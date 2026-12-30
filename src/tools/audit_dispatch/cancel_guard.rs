//! Drop-fired fallback audit write: the reason no dispatch — cancelled
//! mid-work or failed mid-audit — ends without an attempted audit row.

use std::time::Duration;

use metrics::counter;
use sqlx::PgPool;

use crate::audit::drain::{DRAIN_TIMEOUT, DetachedTasks};
use crate::audit::intent::{ACCESS_NOT_KNOWN, WRITE_MAY_HAVE_COMMITTED};
use crate::audit::stream::StreamSinks;
use crate::audit::{self, AuditRow, OutcomeCode};
use crate::exec::Access;
use crate::mcp::in_flight::InFlight;

use super::failure_hold::{FailedAuditWrite, audit_failures};
use super::metric_names::{ACCESS_UNKNOWN, AUDIT_FALLBACK_FAILURES, CallLabels};
use super::{LateRead, Outcome, WriteState};

const DISCONNECTED: &str = "client disconnected before completion";

/// What a fallback may spend on reading the call's intent: at shutdown the
/// other half of the drain is for its row.
const ACCESS_LOOKUP: Duration = Duration::from_secs(DRAIN_TIMEOUT.as_secs() / 2);

/// Drop-fired guard that writes the dispatch's audit row if the dispatch
/// future is dropped before `disarm()` is called.
///
/// Why this shape: when an agent disconnects, axum drops the handler
/// future, which drops the in-flight `audit_dispatch` future mid-`.await`.
/// Without a guard, the audit row is never written. There is no async
/// `Drop`, so the write runs on [`DetachedTasks`]: it outlives the
/// cancelled request, and `main` drains it at shutdown instead of dropping
/// it with the runtime.
///
/// Server-side query cancellation is handled separately, in the exec layer:
/// `PgAdapter` captures the backend PID and fires `pg_cancel_backend` from a
/// detached task on drop, because dropping a `sqlx::Transaction` only closes
/// the socket — it does NOT stop the query already running on the backend.
/// (Mongo relies on `maxTimeMS` plus cursor-drop.) This guard's only job is
/// the audit row.
pub(super) struct CancelledAuditGuard {
    /// The row the fallback writes. Starts as the `cancelled` row; the
    /// recorders overwrite it as the dispatch progresses.
    pub(super) row: AuditRow,
    pub(super) authorization: std::sync::Arc<std::sync::Mutex<Option<super::decision::Decision>>>,
    /// Replaces the row's `sql` once the work has named what it reads.
    pub(super) read: LateRead,
    /// `false` while the work is still running — the only state in which
    /// the drop path, not the dispatch, counts the call.
    pub(super) completed: bool,
    /// `Some` while armed; `disarm()` clears it and `Drop` then writes
    /// nothing. `PgPool` is `Arc`-internally so cloning is cheap.
    pub(super) state_db: Option<PgPool>,
    /// The call metrics' labels; `row.tool` is an owned copy for the write.
    pub(super) labels: CallLabels,
    pub(super) sinks: StreamSinks,
    pub(super) tasks: DetachedTasks,
    /// Kept until the fallback is done: a caller that drops every call would
    /// otherwise start fallbacks without end, each a place on the state DB,
    /// while its concurrency cap counts none of them.
    pub(super) in_flight: Option<InFlight>,
}

impl CancelledAuditGuard {
    /// Arm the guard on `row`, stamped `cancelled` until an outcome is
    /// recorded.
    pub(super) fn arm(
        mut row: AuditRow,
        read: LateRead,
        labels: CallLabels,
        state_db: PgPool,
        sinks: StreamSinks,
        tasks: DetachedTasks,
    ) -> Self {
        row.outcome = OutcomeCode::Cancelled;
        row.error_message = Some(DISCONNECTED.to_string());
        Self {
            labels,
            row,
            authorization: Default::default(),
            read,
            completed: false,
            state_db: Some(state_db),
            sinks,
            tasks,
            in_flight: InFlight::current(),
        }
    }

    pub(super) fn disarm(mut self) {
        self.state_db = None;
    }

    /// Record the tool's actual outcome and return the row the primary write
    /// persists. The guard keeps an identical copy (same `id`), so a fallback
    /// fired by a drop during the primary write is idempotent with it.
    pub(super) fn record_outcome(&mut self, outcome: &Outcome) -> AuditRow {
        let row = &mut self.row;
        self.read.apply(row);
        if let Some(decision) = self
            .authorization
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            decision.apply(row);
        }
        row.outcome = outcome.code;
        row.elapsed_ms = outcome.elapsed_ms;
        row.row_count = outcome.row_count;
        row.truncated = outcome.truncated;
        row.error_message = outcome.error_message.clone();
        row.rows_affected = outcome.write.and_then(|w| w.rows_affected);
        self.completed = true;
        row.clone()
    }

    /// The primary write failed, so the client is told `audit_unavailable`.
    /// The fallback row records that — the code the client saw — and keeps
    /// the tool's own outcome in `error_message`, flagged when a write may
    /// be in the target (a timed-out write's message already is).
    pub(super) fn record_audit_failure(&mut self, write: Option<WriteState>) {
        let row = &mut self.row;
        let mut tool_outcome = match row.error_message.take() {
            Some(message) => format!("tool outcome {}: {message}", row.outcome),
            None => format!("tool outcome {}", row.outcome),
        };
        if let Some(note) = write_note(write, &tool_outcome)
            && !tool_outcome.contains(note)
        {
            tool_outcome.push_str(&format!(" ({note})"));
        }
        row.outcome = OutcomeCode::AuditUnavailable;
        row.error_message = Some(tool_outcome);
    }
}

impl Drop for CancelledAuditGuard {
    fn drop(&mut self) {
        let Some(pool) = self.state_db.take() else {
            return;
        };
        if !self.completed {
            // Mid-work drop: the dispatch never reached its own count.
            // The access is decided inside the dropped work.
            self.labels.count(OutcomeCode::Cancelled, ACCESS_UNKNOWN);
        }
        let mut row = self.row.clone();
        self.read.apply(&mut row);
        if !self.completed
            && let Some(decision) = self
                .authorization
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
        {
            decision.apply(&mut row);
        }
        let sinks = self.sinks.clone();
        let tasks = self.tasks.clone();
        let dropped_mid_work = !self.completed;
        let in_flight = self.in_flight.take();
        // `audit::log` and the intent lookup have their own deadlines, so
        // this cannot run unbounded. Nobody awaits it — the client is gone
        // or already got its error — so a failure is surfaced by log line
        // and counter only.
        self.tasks.spawn(async move {
            let _in_flight = in_flight;
            if dropped_mid_work {
                note_write_access(&pool, &mut row).await;
            }
            match audit::log(&pool, &row).await {
                Ok(()) => sinks.send(&row, &tasks),
                Err(err) => {
                    counter!(AUDIT_FALLBACK_FAILURES).increment(1);
                    audit_failures().mark(FailedAuditWrite::Fallback);
                    tracing::error!(
                        %err,
                        class = %err.class(),
                        request_id = %row.request_id,
                        outcome = %row.outcome,
                        "fallback audit row write failed"
                    );
                }
            }
        });
    }
}

/// What has to be said of a call that ends in `write`, after `said`, the
/// tool's own words: nothing, that it may have written, or that not even its
/// access is known. Only those words tell the last two apart.
pub(super) fn write_note(write: Option<WriteState>, said: &str) -> Option<&'static str> {
    match write? {
        WriteState::NotApplied => None,
        WriteState::Applied | WriteState::Unknown if said.contains(ACCESS_NOT_KNOWN) => {
            Some(ACCESS_NOT_KNOWN)
        }
        WriteState::Applied | WriteState::Unknown => Some(WRITE_MAY_HAVE_COMMITTED),
    }
}

/// A dispatch can disappear after the intent commits but before the work
/// publishes the decision in memory. Recover that decision along with access.
async fn note_write_access(pool: &PgPool, row: &mut AuditRow) {
    let asked = tokio::time::timeout(
        ACCESS_LOOKUP,
        audit::intent::details_of(pool, &row.request_id),
    )
    .await;
    let note = match asked {
        Ok(Ok(Some(intent))) => {
            // A captured decision can include later fence checkpoints.
            if row.authorization_grants.is_none()
                && row.permissions_version.is_none()
                && let Some((grants, version)) = intent.authorization
            {
                row.authorization_grants = Some(grants);
                row.permissions_version = Some(version);
            }
            note_for_access(Ok(Some(intent.access)), &row.request_id)
        }
        Ok(Ok(None)) => None,
        Ok(Err(err)) => note_for_access(Err(err), &row.request_id),
        Err(_) => Some(ACCESS_NOT_KNOWN),
    };
    let Some(note) = note else {
        return;
    };
    let message = row.error_message.as_deref().unwrap_or(DISCONNECTED);
    row.error_message = Some(format!("{message} ({note})"));
}

/// What the row of a call that ended without saying how far it got must say
/// about its access. Nothing for a read, or a call that never reached its
/// target.
pub(super) async fn access_note(pool: &PgPool, request_id: &str) -> Option<&'static str> {
    note_for_access(audit::intent::access_of(pool, request_id).await, request_id)
}

fn note_for_access(
    access: Result<Option<Access>, audit::AuditError>,
    request_id: &str,
) -> Option<&'static str> {
    match access {
        Ok(Some(Access::ReadWrite)) => Some(WRITE_MAY_HAVE_COMMITTED),
        Ok(Some(Access::ReadOnly) | None) => None,
        Err(err) => {
            tracing::warn!(
                %err,
                class = %err.class(),
                request_id,
                "intent access lookup failed; the row says so"
            );
            Some(ACCESS_NOT_KNOWN)
        }
    }
}

#[cfg(test)]
#[path = "cancel_guard_tests.rs"]
mod tests;
