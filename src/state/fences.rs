//! Write fences (spec 03 §Write fences): the highest epoch recorded per
//! `(server, database, key)`, and the row lock a fenced write holds while it
//! reaches the target.
//!
//! The target is a separate database, so the guarantee is ordering, not
//! cross-database atomicity: once epoch N is recorded, no write fenced below N
//! passes the fence check afterwards. A write that already passed it can still
//! reach the target after N is recorded, through the edges documented
//! below. Two steps give it:
//!
//! 1. A turn ([`take_turn`]) records `max(recorded, epoch)` and is released at
//!    once, which commits it. The record survives even when the caller
//!    disconnects mid-write, so a write that may have landed can never be
//!    undercut by a lower epoch later. This step is all of `advance_fence`.
//! 2. A second turn repeats that and is held: its row lock stays until
//!    [`FenceTurn::release`], which the caller runs only after the target call
//!    returns. A concurrent turn on the same key waits for that lock, so it
//!    cannot record a higher epoch between this write's check and its send.
//!
//! Every fenced call on one key therefore runs one at a time. A refused call
//! touches the target not at all.
//!
//! A held turn keeps its connection for as long as the target takes, so
//! callers pass the pool made for it ([`super::fence_pool`]), never the one
//! every caller's audit writes go through. One caller may hold all of its
//! connections but one (`share`). When none is left, or none of the
//! caller's share, the next call fails with `PoolTimedOut`. A call waiting its
//! turn on a key holds none: it asks, and gives the connection back.
//!
//! A dropped call (client disconnect) rolls the held turn back while its
//! target statement is being cancelled; one already committing can then land
//! after a newer epoch is recorded. So can a commit whose answer the gateway
//! stopped waiting for: the target call is over, and the turn with it. Step 1
//! still keeps every lower epoch out.
//!
//! The lock is only as durable as the turn's state session: a failover,
//! restart or killed backend ends it. [`FenceTurn::confirm`] checks the
//! session right before the send. A session lost after that check, while the
//! statement waits for a target connection or runs, frees the lock: a newer
//! holder can record its epoch and commit its write first, and the old write,
//! already past the check, still lands after it. Only enforcing the epoch
//! inside the target transaction would close that, and the gateway writes
//! nothing to a target but the caller's statement.

use std::time::Duration;

use sqlx::{PgPool, Postgres, Transaction};
use tokio::time::Instant;

use super::stall::{READ_DEADLINE, is_lock_not_available, ride_out, within};

mod share;
mod types;

pub use types::{FENCE_EPOCH_MAX, FENCE_KEY_MAX_BYTES, Fence, FenceEpoch, FenceError, FenceKey};

/// How every fence transaction opens, in one round trip. The request pool's
/// 30 s idle-in-transaction timeout would end a hold mid-send — releasing the
/// lock while the write is in flight, so a newer epoch could be recorded
/// before an older write lands. 120 s is above the longest fenced send:
/// target pool acquire and caller slot (5 s each), plus the 30 s statement
/// ceiling. `lock_timeout` bounds the one wait [`TAKE_SQL`] can still meet: a
/// key's first two callers, both inserting its row.
const BEGIN_SQL: &str = "BEGIN; SET LOCAL idle_in_transaction_session_timeout = '120s'; \
     SET LOCAL lock_timeout = '100ms'";

/// How long a fenced call waits its turn on a key, and how often it asks.
/// The request timeout is shorter and ends the wait of a caller that is gone.
const TURN_PATIENCE: Duration = Duration::from_secs(120);
const TURN_POLL: Duration = Duration::from_millis(50);

/// How long a turn's session has to answer. The write waits on its proof,
/// and the write's own audit row waits on its release.
const HOLD_DEADLINE: Duration = Duration::from_secs(5);

/// Lock the key's row and move its epoch. No row comes back while another call
/// holds the lock. Waiting for it, or failing on it (`NOWAIT`, a
/// `lock_timeout`), would log an `ERROR` in the state DB for every try of
/// every waiting call.
const TAKE_SQL: &str = "INSERT INTO write_fences (server_name, database_name, fence_key, epoch) \
     WITH free AS MATERIALIZED ( \
       SELECT 1 FROM write_fences \
       WHERE server_name = $1 AND database_name = $2 AND fence_key = $3 \
       FOR UPDATE SKIP LOCKED) \
     SELECT $1, $2, $3, $4 \
     WHERE EXISTS (SELECT 1 FROM free) \
        OR NOT EXISTS (SELECT 1 FROM write_fences \
             WHERE server_name = $1 AND database_name = $2 AND fence_key = $3) \
     ON CONFLICT (server_name, database_name, fence_key) DO UPDATE \
       SET epoch = GREATEST(write_fences.epoch, EXCLUDED.epoch), touched_at = now() \
     RETURNING epoch";

/// The `(server, database)` a fence key lives on.
#[derive(Debug, Clone, Copy)]
pub struct FenceScope<'a> {
    pub server: &'a str,
    pub database: &'a str,
}

/// The recorded epoch is above the caller's: another holder owns the work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stale {
    pub recorded: FenceEpoch,
}

/// An open fence transaction: it holds the key's row lock and has moved the
/// row's epoch. Dropping it rolls both back.
#[derive(Debug)]
pub struct FenceTurn {
    tx: Transaction<'static, Postgres>,
    /// Given back after the connection it stands for.
    _place: Option<share::Place>,
}

impl FenceTurn {
    /// Prove the turn's session is still alive, so the row lock is still
    /// held. Call immediately before the target send: a session lost since
    /// [`take_turn`] (a state-DB failover or restart, a killed backend)
    /// released the lock with it, and a newer epoch may already be recorded.
    /// `Err` means the write MUST NOT be sent.
    pub async fn confirm(&mut self) -> Result<(), sqlx::Error> {
        let proof = sqlx::query("SELECT 1").execute(&mut *self.tx);
        within(HOLD_DEADLINE, proof).await.map(|_| ())
    }

    /// Commit the epoch and release the row lock. A turn held for a write:
    /// only once the target call is over, whatever its outcome.
    pub async fn release(self) -> Result<(), sqlx::Error> {
        within(HOLD_DEADLINE, self.tx.commit()).await
    }
}

/// Wait for this call's turn on the key and record `max(recorded, epoch)` in
/// the transaction handed back open. `Err(Stale)` inside `Ok` when a higher
/// epoch is already recorded: that changes nothing, not even `touched_at`, so
/// a caller retrying a stale epoch does not postpone the row's retention.
///
/// `caller` counts the connection against that caller's share of the pool:
/// name it for a turn held until a target has answered. `None` for one
/// released at once.
///
/// While another call holds the key, the connection and the place in the
/// share go back between tries.
pub async fn take_turn(
    pool: &PgPool,
    caller: Option<&str>,
    scope: FenceScope<'_>,
    fence: &Fence,
) -> Result<Result<FenceTurn, Stale>, sqlx::Error> {
    let give_up_at = Instant::now() + TURN_PATIENCE;
    loop {
        let place = match caller {
            Some(caller) => Some(share::take(caller).await?),
            None => None,
        };
        let mut tx = pool.begin_with(BEGIN_SQL).await?;
        match within(READ_DEADLINE, take(&mut tx, scope, fence)).await {
            Ok(Some(Ok(()))) => return Ok(Ok(FenceTurn { tx, _place: place })),
            Ok(Some(Err(stale))) => {
                tx.rollback().await?;
                return Ok(Err(stale));
            }
            Ok(None) => {}
            Err(err) if is_lock_not_available(&err) => {}
            Err(err) => return Err(err),
        }
        tx.rollback().await?;
        drop(place);
        if Instant::now() > give_up_at {
            return Err(sqlx::Error::PoolTimedOut);
        }
        tokio::time::sleep(TURN_POLL).await;
    }
}

/// `None` while another call holds the key.
async fn take(
    tx: &mut Transaction<'static, Postgres>,
    scope: FenceScope<'_>,
    fence: &Fence,
) -> Result<Option<Result<(), Stale>>, sqlx::Error> {
    let recorded: Option<i64> = sqlx::query_scalar(TAKE_SQL)
        .bind(scope.server)
        .bind(scope.database)
        .bind(fence.key.as_str())
        .bind(fence.epoch.0)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(recorded.map(|recorded| {
        if recorded > fence.epoch.0 {
            return Err(Stale {
                recorded: FenceEpoch(recorded),
            });
        }
        Ok(())
    }))
}

/// Rows per retention batch: one batch commits in milliseconds.
const PRUNE_BATCH_ROWS: i64 = 5_000;

/// Delete fences no call has touched for `idle_days`, in batches, and return
/// how many went. Rows a fenced call holds are skipped, never waited on.
pub async fn prune_idle(pool: &PgPool, idle_days: i32) -> Result<u64, sqlx::Error> {
    let mut deleted = 0;
    loop {
        let batch = ride_out("write_fences", || {
            sqlx::query(
                "DELETE FROM write_fences WHERE (server_name, database_name, fence_key) IN ( \
                   SELECT server_name, database_name, fence_key FROM write_fences \
                   WHERE touched_at < now() - make_interval(days => $1) \
                   ORDER BY touched_at LIMIT $2 FOR UPDATE SKIP LOCKED)",
            )
            .bind(idle_days)
            .bind(PRUNE_BATCH_ROWS)
            .execute(pool)
        })
        .await?
        .rows_affected();
        deleted += batch;
        if batch < PRUNE_BATCH_ROWS.unsigned_abs() {
            return Ok(deleted);
        }
    }
}
