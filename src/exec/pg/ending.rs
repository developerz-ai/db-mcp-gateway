//! How a call's transaction ends, and what the call may say when that is not
//! answered.
//!
//! From the moment a write's `COMMIT` is sent until the server's answer is
//! read, the change may be in the target. Whatever ends that wait says so:
//! [`Ending::unanswered`] at the deadline, [`classify_commit`] for a lost
//! connection or an answer that is not the server's own, and for a dropped
//! call the audit row, from the access its intent recorded.

use sqlx::{Postgres, Transaction};

use super::super::adapter::ExecError;
use super::super::query::ExecQuery;
use super::super::sql_guard::Access;
use super::error::{classify, classify_commit};
use super::run::RunCtx;
use super::truncate::roll_back_truncated;

/// What ends the transaction of a statement that ran.
#[derive(Debug, Clone, Copy)]
pub(super) enum Ending {
    /// `ROLLBACK` of a read cut at its cap, `finished` if its statement has
    /// ended (see `truncate`).
    Cut { finished: bool },
    /// `ROLLBACK`: the statement ran to completion, its effect is discarded.
    DryRun,
    /// `COMMIT`. A write is never cut short: its stream was drained, so the
    /// statement completed, and it commits whether or not the `RETURNING`
    /// rows were truncated.
    Commit,
}

impl Ending {
    /// End `tx`, the transaction of `query`. Whether the server confirmed it:
    /// only a cut read, whose rows are the answer either way, is `Ok` without.
    /// A failed commit is an error, never success after a rollback; so is a
    /// dry run's failed rollback, though nothing of it can stand.
    pub(super) async fn run(
        self,
        tx: Transaction<'_, Postgres>,
        ctx: &RunCtx<'_>,
        query: &ExecQuery<'_>,
    ) -> Result<bool, ExecError> {
        let origin = &ctx.origin;
        match self {
            Self::Cut { finished } => {
                return Ok(roll_back_truncated(tx, finished, ctx.cancel_pool, &ctx.tag).await);
            }
            Self::DryRun => tx
                .rollback()
                .await
                .map_err(|e| classify(e, origin, query.sql))?,
            Self::Commit => tx
                .commit()
                .await
                .map_err(|e| classify_commit(e, query.access, origin, query.sql))?,
        }
        Ok(true)
    }

    /// The same when the deadline passed before the answer came.
    pub(super) fn unanswered(
        self,
        ctx: &RunCtx<'_>,
        query: &ExecQuery<'_>,
    ) -> Result<bool, ExecError> {
        match (self, query.access) {
            (Self::Cut { .. }, _) => {
                tracing::warn!(backend = %ctx.tag, "ending a truncated read timed out");
                Ok(false)
            }
            (Self::Commit, Access::ReadWrite) => {
                tracing::warn!(backend = %ctx.tag, "the commit of a write was not answered in time");
                Err(ExecError::CommitIndeterminate)
            }
            // No `COMMIT` of a change was sent, so none is in the target.
            (Self::DryRun, _) | (Self::Commit, Access::ReadOnly) => Err(ExecError::Timeout),
        }
    }
}
