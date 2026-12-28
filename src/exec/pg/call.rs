//! One call on one tier, from the caller's share of the pool to its answer:
//! take a connection, open the transaction on it, run the statement under the
//! Tokio-side deadline, and — when the target refused the statement — find
//! out what would help the next one.
//!
//! The driver pings a connection that sat idle before handing it out: a round
//! trip in front of every call, to learn what the call's own first message
//! says anyway. So idle connections are taken unpinged and the opening of the
//! transaction is their test: nothing of the caller's has been sent by then,
//! so a connection the server or a middlebox closed is dropped and the call
//! starts over on another. One a middlebox forgot without a word never
//! answers, so the idle ones get [`IDLE_ANSWER`] between them, and then the
//! call goes to a new one. Only a connection opened for this call may fail it.
//!
//! The call's time runs from the opening on the connection that carries it.
//! Finding that connection comes before, the trial of dead idle ones
//! included, and has bounds of its own. An opening that takes up all of the
//! call's time is `unavailable`, not `timeout`: nothing of the caller's was
//! sent, so a write is known not to have run. It is how a transaction-mode
//! pooler with no server connection to give looks from here.

use std::time::{Duration, Instant};

use sqlx::pool::PoolConnection;
use sqlx::postgres::Postgres;
use sqlx::{PgConnection, Transaction};
use uuid::Uuid;

use super::super::adapter::{ExecError, ExecResult, TOKIO_TIMEOUT_SLACK_MS, effective_timeout_ms};
use super::super::query::ExecQuery;
use super::cancel::BackendTag;
use super::error::{classify, error_kind};
use super::run::{Answered, Call, RunCtx, open_transaction, run_query};
use super::tier::{Tier, TierKind};
use super::{POOL_ACQUIRE_TIMEOUT, PgAdapter, pool_metrics};

/// How long the idle connections have to open a call's transaction, all of
/// them together. The opening takes no lock and reads no table: it is one
/// round trip, and the longest one still healthy is two packets lost in a row
/// on a 300 ms link, 1.8 s with the kernel's resends. A target slower than
/// that costs the call the one connection it waited on, never the others.
pub(super) const IDLE_ANSWER: Duration = Duration::from_secs(2);

impl PgAdapter {
    /// Run `call` on `tier`'s query pool. The transaction mode comes from
    /// `call.query.access`, not from the tier: `explain` of a write runs on
    /// the write tier in a read-only transaction.
    pub(super) async fn run(&self, tier: &Tier, call: Call<'_>) -> Result<ExecResult, ExecError> {
        let query = call.query;
        let budget = time_budget(query);
        let idle_answer = IDLE_ANSWER.min(budget);
        // The caller's share of the pool first, so a caller at its share
        // waits on itself rather than taking the connection others need.
        let _slot = tier.callers.take(POOL_ACQUIRE_TIMEOUT).await?;
        // Of the time every opening of this call shares: the request's own
        // timeout has room for one POOL_ACQUIRE_TIMEOUT of them, not more.
        let mut spent = Duration::ZERO;
        loop {
            let (mut conn, sat_idle) = if spent < idle_answer {
                self.checkout(tier, query.request_id).await?
            } else {
                (self.checkout_new(tier, query.request_id).await?, false)
            };
            let share = if sat_idle {
                idle_answer
            } else {
                POOL_ACQUIRE_TIMEOUT
            };
            let bound = share.saturating_sub(spent).min(budget);
            let tag = BackendTag::for_request(query.request_id);
            let started = Instant::now();
            let ran = match open(&mut conn, query, &tag, bound).await {
                Ok(tx) => Ok(self.run_in(tx, tier, call, tag, started).await),
                Err(err) => Err(err),
            };
            let failed = match ran {
                Ok(Ok(Answered { result, ended })) => {
                    if !ended {
                        drop(conn.detach());
                    }
                    return Ok(result);
                }
                Ok(Err(ExecError::Rejected(rejection))) => {
                    // A lookup runs as the read role, whoever ran the
                    // statement.
                    let of_read_role = (tier.kind == TierKind::Read).then_some(conn);
                    let advised = self
                        .advise(of_read_role, rejection, query.sql, query.request_id)
                        .await;
                    return Err(ExecError::Rejected(advised));
                }
                Ok(Err(err)) => return Err(err),
                Err(err) => err,
            };
            // Its state is unknown, so it does not go back to the pool.
            drop(conn.detach());
            if !sat_idle {
                return Err(classify(failed, &self.origin(tier, query.request_id), ""));
            }
            tracing::info!(
                error_kind = error_kind(&failed),
                request_id = %query.request_id,
                server = self.server,
                db = self.database,
                "an idle target connection was lost; taking another"
            );
            spent += started.elapsed();
        }
    }

    /// A connection of `tier`'s query pool, and whether it sat idle there,
    /// untested. Each idle one is offered once, so a caller of this that
    /// drops the dead ones comes to a fresh one.
    pub(super) async fn checkout(
        &self,
        tier: &Tier,
        request_id: Uuid,
    ) -> Result<(PoolConnection<Postgres>, bool), ExecError> {
        if let Some(conn) = tier.pool.try_acquire() {
            pool_metrics::record_acquire_wait(
                &self.db_label,
                tier.pool_kind(&tier.pool),
                Duration::ZERO,
            );
            return Ok((conn, true));
        }
        let conn = self.acquire(tier, &tier.pool, request_id).await?;
        Ok((conn, false))
    }

    /// A connection for a call whose idle ones did not answer: a new one, in
    /// the place of the last it dropped. The rest of the idle ones first go
    /// back through the pool's reset, which keeps those that answer and closes
    /// the others — left where they are, the pool would offer them next,
    /// behind a ping of its own that has no bound.
    async fn checkout_new(
        &self,
        tier: &Tier,
        request_id: Uuid,
    ) -> Result<PoolConnection<Postgres>, ExecError> {
        // All of them in hand before the first goes back, so none comes twice.
        let idle: Vec<_> = std::iter::from_fn(|| tier.pool.try_acquire()).collect();
        drop(idle);
        self.acquire(tier, &tier.pool, request_id).await
    }

    /// Run `call` in `tx`, a transaction of `tier` whose opening began at
    /// `started`, under the Tokio-side deadline.
    async fn run_in(
        &self,
        tx: Transaction<'_, Postgres>,
        tier: &Tier,
        call: Call<'_>,
        tag: BackendTag,
        started: Instant,
    ) -> Result<Answered, ExecError> {
        let ctx = RunCtx {
            cancel_pool: &tier.cancel_pool,
            origin: self.origin(tier, call.query.request_id),
            detached: &self.detached,
            large_rows: &self.large_rows,
            tag,
            started,
            deadline: tokio::time::Instant::from_std(started) + time_budget(call.query),
        };
        run_query(tx, &ctx, call).await
    }
}

/// What a call may take, from the opening of its transaction to its end.
/// Belt-and-suspenders: a Tokio-side deadline so even a misapplied SET LOCAL
/// (or a DB that ignores it) still bounds the call. Same effective value as
/// the DB-side cap the transaction is opened with.
fn time_budget(query: &ExecQuery<'_>) -> Duration {
    let effective_ms = effective_timeout_ms(query.statement_timeout_ms);
    Duration::from_millis(u64::from(effective_ms) + TOKIO_TIMEOUT_SLACK_MS)
}

/// [`open_transaction`], given up after `bound`: over a link that died
/// silently it would never answer.
async fn open<'c>(
    conn: &'c mut PgConnection,
    query: &ExecQuery<'_>,
    tag: &BackendTag,
    bound: Duration,
) -> Result<Transaction<'c, Postgres>, sqlx::Error> {
    match tokio::time::timeout(bound, open_transaction(conn, query, tag)).await {
        Ok(opened) => opened,
        Err(_elapsed) => Err(sqlx::Error::PoolTimedOut),
    }
}
