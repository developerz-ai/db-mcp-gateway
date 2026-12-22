//! Per-query transaction orchestration: open the transaction in the caller's
//! access mode, tagged and under the DB-side `statement_timeout`; then arm
//! the cancel guard, stream rows up to the budget, and commit, roll back
//! (`dry_run`) or cancel.
//!
//! Every step here is a round trip the caller waits for, and against a target
//! in another region they are all of its latency. A warm read costs five —
//! open, describe, parse, run, commit — and `tests/it_db/
//! pg_round_trips_real_db.rs` counts them.

use std::time::{Duration, Instant};

use sqlx::{Connection, Executor, PgConnection, PgPool, Postgres, Transaction};
use tokio::sync::Semaphore;

use crate::audit::drain::DetachedTasks;

use super::super::adapter::{ExecError, ExecResult, effective_timeout_ms};
use super::super::query::{ExecQuery, QueryParam};
use super::super::sql_guard::Access;
use super::cancel::{BackendTag, CancelOnDrop};
use super::describe::{Described, Shape, describe_read};
use super::error::{Origin, classify, classify_commit};
use super::stream::stream_rows;
use super::truncate::roll_back_truncated;

/// Postgres' own fallback for a locale that does not say.
const DEFAULT_MONEY_DIGITS: u8 = 2;

/// One statement to run: `params` are the caller's, bound after
/// `query.binds`.
#[derive(Clone, Copy)]
pub(super) struct Call<'a> {
    pub(super) query: &'a ExecQuery<'a>,
    pub(super) params: &'a [QueryParam],
    pub(super) shape: Shape,
}

/// What one run needs besides the call: where cancels go and run, where its
/// errors are logged from (and the role name to redact from server
/// messages), and the adapter's large-row gate.
pub(super) struct RunCtx<'a> {
    pub(super) cancel_pool: &'a PgPool,
    pub(super) origin: Origin<'a>,
    pub(super) detached: &'a DetachedTasks,
    pub(super) large_rows: &'a Semaphore,
    /// The tag [`open_transaction`] opened the transaction with.
    pub(super) tag: BackendTag,
    /// When it began to: the opening counts against the call's time.
    pub(super) started: Instant,
}

/// Open `query`'s transaction on `conn`: one message, so one round trip and
/// no moment where a statement could run without its pins. The read-only
/// transaction is the database's own enforcement of a read grant — the SQL
/// guard is the second layer, not the only one. Every interpolated value is a
/// number or a `BackendTag`, which renders no quote. The lexing pin is
/// repeated here because behind a transaction-mode pooler the session-level
/// pin may have landed on a different server connection than this one.
pub(super) async fn open_transaction<'c>(
    conn: &'c mut PgConnection,
    query: &ExecQuery<'_>,
    tag: &BackendTag,
) -> Result<Transaction<'c, Postgres>, sqlx::Error> {
    let mode = match query.access {
        Access::ReadOnly => "READ ONLY",
        Access::ReadWrite => "READ WRITE",
    };
    let ms = effective_timeout_ms(query.statement_timeout_ms);
    let opening = format!(
        "BEGIN {mode}; SET LOCAL statement_timeout = {ms}; \
         SET LOCAL application_name = '{tag}'; \
         SET LOCAL standard_conforming_strings = on"
    );
    conn.begin_with(sqlx::AssertSqlSafe(opening)).await
}

/// Run `call` in `tx` and end it.
pub(super) async fn run_query(
    tx: Transaction<'_, Postgres>,
    ctx: &RunCtx<'_>,
    call: Call<'_>,
) -> Result<ExecResult, ExecError> {
    // A drop (agent disconnect) must cancel the backend running our query —
    // dropping `tx` alone won't stop it. The guard holds the *cancel* pool so
    // the cancel can always acquire, even when every connection in the query
    // pool is pinned.
    let mut cancel = CancelOnDrop::armed(
        ctx.cancel_pool.clone(),
        ctx.tag.clone(),
        ctx.detached.clone(),
    );
    // By the time this resolves — Ok OR Err — the backend has stopped
    // executing our query, so we disarm before returning. The guard stays
    // armed ONLY if this future is dropped while awaiting (agent disconnect
    // / outer `tokio::time::timeout`): the one case where the backend is
    // still running and must be cancelled.
    let result = answer(tx, ctx, call).await;
    cancel.disarm();
    let budget_ms = effective_timeout_ms(call.query.statement_timeout_ms);
    result.map_err(|err| cancelled_before_budget(err, ctx.started.elapsed(), budget_ms))
}

/// A read whose columns the caller chose is described first (see
/// [`describe`](super::describe)): when a column's type has no binary form
/// the driver can take, the text-cast statement runs instead of it — once.
async fn answer(
    mut tx: Transaction<'_, Postgres>,
    ctx: &RunCtx<'_>,
    call: Call<'_>,
) -> Result<ExecResult, ExecError> {
    let Call { query, params, .. } = call;
    let origin = &ctx.origin;
    let reads = query.access == Access::ReadOnly;
    let mut described = match (reads, call.shape) {
        (true, Shape::Asked) => Some(describe_read(&mut tx, query, params, origin).await?),
        (true, Shape::Known) | (false, _) => None,
    };
    let money_digits = if may_return_money(call, described.as_ref()) {
        money_digits(&mut tx, origin).await?
    } else {
        DEFAULT_MONEY_DIGITS
    };
    let sql = described
        .as_ref()
        .and_then(|described| described.recast.as_deref())
        .unwrap_or(query.sql);
    let to_run = ExecQuery { sql, ..*query };
    let collected = stream_rows(
        &mut tx,
        &to_run,
        params,
        origin,
        ctx.large_rows,
        money_digits,
    )
    .await?;
    // A zero-row read has no row to name its columns (#136): its description
    // does.
    let unnamed = reads && collected.columns.is_empty();
    if unnamed && described.is_none() {
        described = Some(describe_read(&mut tx, query, params, origin).await?);
    }
    let (columns, column_types) = match described {
        Some(described) if unnamed => (described.columns, described.column_types),
        _ => (collected.columns, collected.column_types),
    };
    if reads && collected.truncated {
        roll_back_truncated(tx, collected.finished, ctx.cancel_pool, &ctx.tag).await;
    } else if query.dry_run {
        // The statement ran to completion; its effect is discarded. A failed
        // rollback is an error: the change must not be reported as undone
        // unless it was.
        tx.rollback()
            .await
            .map_err(|e| classify(e, origin, query.sql))?;
    } else {
        // A write is never cut short: the stream was drained, so the
        // statement completed, and it commits whether or not the `RETURNING`
        // rows were truncated. A failed commit is an error — never success
        // after a rollback.
        tx.commit()
            .await
            .map_err(|e| classify_commit(e, query.access, origin, query.sql))?;
    }
    Ok(ExecResult {
        columns,
        column_types,
        rows: collected.rows,
        truncated: collected.truncated,
        elapsed_ms: ctx.started.elapsed().as_millis() as u64,
        rows_affected: (!reads).then_some(collected.rows_affected),
    })
}

/// Whether a `money` value may come back. A read's description says; a write
/// is not described, and is asked for only when it can return a row at all.
fn may_return_money(call: Call<'_>, described: Option<&Described>) -> bool {
    match call.query.access {
        Access::ReadOnly => described.is_some_and(|described| described.money),
        Access::ReadWrite => may_return_rows(call.query.sql),
    }
}

/// `false` for an `INSERT`, `UPDATE`, `DELETE` or `MERGE` that nowhere says
/// `RETURNING`; anything else may.
fn may_return_rows(sql: &str) -> bool {
    let sql = sql.trim_start().to_ascii_lowercase();
    let changes_rows = ["insert", "update", "delete", "merge"]
        .iter()
        .any(|verb| sql.starts_with(verb));
    !changes_rows || sql.contains("returning")
}

/// How many of a `money` value's digits are its fraction: the wire form is a
/// bare count of minor units, and the session's `lc_monetary` says the rest.
/// Asked in the transaction that returns the value, over the simple protocol:
/// one round trip.
async fn money_digits(
    tx: &mut Transaction<'_, Postgres>,
    origin: &Origin<'_>,
) -> Result<u8, ExecError> {
    let row = (&mut **tx)
        .fetch_one("SELECT scale(1::money::numeric)::text")
        .await
        .map_err(|e| classify(e, origin, ""))?;
    let digits: String = sqlx::Row::try_get(&row, 0).map_err(|e| classify(e, origin, ""))?;
    // Postgres itself falls back to 2 outside 0..=10.
    Ok(digits
        .parse()
        .ok()
        .filter(|digits| *digits <= 10)
        .unwrap_or(DEFAULT_MONEY_DIGITS))
}

/// `statement_timeout` and `pg_cancel_backend` both raise SQLSTATE `57014`.
/// The timeout cannot fire before its budget, so a `57014` earlier than that
/// is a cancel: the `cancel_query` tool, or an operator.
fn cancelled_before_budget(err: ExecError, elapsed: Duration, budget_ms: u32) -> ExecError {
    match err {
        ExecError::Timeout if elapsed < Duration::from_millis(u64::from(budget_ms)) => {
            ExecError::Cancelled
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_early_query_canceled_is_a_cancel_not_a_timeout() {
        let early = cancelled_before_budget(ExecError::Timeout, Duration::from_millis(10), 1_000);
        assert!(matches!(early, ExecError::Cancelled), "{early:?}");
        let late = cancelled_before_budget(ExecError::Timeout, Duration::from_millis(1_000), 1_000);
        assert!(matches!(late, ExecError::Timeout), "{late:?}");
        let other = cancelled_before_budget(ExecError::Sql, Duration::ZERO, 1_000);
        assert!(matches!(other, ExecError::Sql), "{other:?}");
    }

    #[test]
    fn only_a_change_without_returning_can_answer_no_row() {
        for sql in [
            "UPDATE t SET a = 1",
            "  insert into t values (1)",
            "DELETE FROM t",
            "MERGE INTO t USING s ON true WHEN MATCHED THEN DELETE",
        ] {
            assert!(!may_return_rows(sql), "{sql}");
        }
        for sql in [
            "UPDATE t SET a = 1 Returning price",
            "SELECT price FROM t",
            "WITH x AS (DELETE FROM t RETURNING price) SELECT * FROM x",
            "/* c */ UPDATE t SET a = 1",
            "TABLE t",
        ] {
            assert!(may_return_rows(sql), "{sql}");
        }
    }
}
