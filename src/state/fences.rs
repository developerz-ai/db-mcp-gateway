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
//! caller's share, the next call fails with [`TurnError::NoSlot`]. A call
//! waiting its turn on a key holds none: it asks, and gives the connection
//! back. Both waits, over both turns, come out of the call's [`Patience`].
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
use tokio::time::{Instant, timeout};

use super::ACQUIRE_TIMEOUT;
use super::stall::{close_idle, is_connection_lost, is_lock_not_available, ride_out, within};

mod share;
mod types;

pub use types::{
    FENCE_EPOCH_MAX, FENCE_KEY_MAX_BYTES, Fence, FenceEpoch, FenceError, FenceKey, FenceScope,
    Stale, TurnError,
};

/// How every fence transaction opens, in one round trip. The request pool's
/// 30 s idle-in-transaction timeout would end a hold mid-send — releasing the
/// lock while the write is in flight, so a newer epoch could be recorded
/// before an older write lands. 120 s is above the longest fenced send:
/// target pool acquire and caller slot (5 s each), plus the 30 s statement
/// ceiling. `lock_timeout` bounds the one wait [`TAKE_SQL`] can still meet: a
/// key's first two callers, both inserting its row.
const BEGIN_SQL: &str = "BEGIN; SET LOCAL idle_in_transaction_session_timeout = '120s'; \
     SET LOCAL lock_timeout = '100ms'";

/// How often a waiting call asks for its turn on a key: less often the longer
/// it has `waited`. Nobody queues: a key that comes free goes to whoever asks
/// next. `advance_fence`, which shuts an old holder out, asks more often than
/// a write that has waited as long.
fn ask_every(caller: Option<&str>, waited: Duration) -> Duration {
    let write = (waited / 10).clamp(Duration::from_millis(50), Duration::from_millis(500));
    caller.map_or(write * 2 / 5, |_| write)
}

/// One try at a turn: the wait for a connection to the state DB (5 s), and
/// three round trips, milliseconds each. On one that went silent the call
/// would otherwise hang until its request is cut off, its place still taken.
const TRY_DEADLINE: Duration = Duration::from_secs(7);

/// How long a turn's session has to answer. The write waits on its proof.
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

/// How long one fenced call may still wait, whichever of its turns it is at.
#[derive(Debug)]
pub struct Patience {
    /// Past this, too little of the request is left for the longest send.
    send_by: Instant,
    /// For a free fence connection and a place in the caller's share.
    for_slot: Duration,
}

impl Patience {
    pub fn until(send_by: Instant) -> Self {
        Self {
            send_by,
            for_slot: ACQUIRE_TIMEOUT,
        }
    }

    async fn slot(&mut self, caller: Option<&str>) -> Result<share::Place, TurnError> {
        let asked = Instant::now();
        let limit = self.for_slot.min(self.left());
        let place = timeout(limit, share::take(caller)).await;
        self.for_slot = self.for_slot.saturating_sub(asked.elapsed());
        place.map_err(|_| TurnError::NoSlot)
    }

    fn left(&self) -> Duration {
        self.send_by.saturating_duration_since(Instant::now())
    }
}

/// An open fence transaction: it holds the key's row lock and has moved the
/// row's epoch. Dropping it rolls both back: the pool sends the `ROLLBACK`
/// with its check of the returning connection, and closes one that does not
/// answer within 2 s.
#[derive(Debug)]
pub struct FenceTurn {
    tx: Transaction<'static, Postgres>,
    /// Given back after the connection it stands for.
    _place: share::Place,
    send_by: Instant,
}

impl FenceTurn {
    /// Prove the turn's session is still alive, so the row lock is still
    /// held. Call immediately before the target send: a session lost since
    /// [`take_turn`] (a state-DB failover or restart, a killed backend)
    /// released the lock with it, and a newer epoch may already be recorded.
    /// Refused too once the call's [`Patience`] is over: reading the grants
    /// again can take long as well. `Err` means the write MUST NOT be sent.
    pub async fn confirm(&mut self) -> Result<(), TurnError> {
        let proof = sqlx::query("SELECT 1").execute(&mut *self.tx);
        within(HOLD_DEADLINE, proof).await?;
        if Instant::now() > self.send_by {
            return Err(TurnError::TooLate);
        }
        Ok(())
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
/// name it for a write. `None` for `advance_fence`, whose turn is released at
/// once and which asks more often.
///
/// While another call holds the key, the connection and the place in the
/// share go back between tries.
pub async fn take_turn(
    pool: &PgPool,
    caller: Option<&str>,
    scope: FenceScope<'_>,
    fence: &Fence,
    patience: &mut Patience,
) -> Result<Result<FenceTurn, Stale>, TurnError> {
    let asked = Instant::now();
    let (mut key_busy, mut lost_one) = (false, false);
    loop {
        if patience.left().is_zero() {
            return Err(if key_busy {
                TurnError::KeyBusy
            } else {
                TurnError::TooLate
            });
        }
        match try_turn(pool, caller, scope, fence, patience).await {
            Ok(Some(answer)) => return Ok(answer),
            Ok(None) => {
                key_busy = true;
                let pause = ask_every(caller, asked.elapsed());
                tokio::time::sleep(pause.min(patience.left())).await;
            }
            // The end of the call's patience cut this try short, nothing that
            // happened to the state DB or the pool.
            Err(_) if patience.left().is_zero() => {}
            // After a restart or a failover the pool may hold only broken
            // connections. Nothing is committed yet, so asking again is safe.
            Err(TurnError::State(err)) if is_connection_lost(&err) && !lost_one => {
                close_idle(pool);
                lost_one = true;
            }
            Err(err) => return Err(err),
        }
    }
}

/// One try at [`take_turn`]; `None` while another call holds the key. A
/// transaction that is not kept is dropped, never waited for: what the call
/// has learned stands, whatever becomes of its `ROLLBACK`.
async fn try_turn(
    pool: &PgPool,
    caller: Option<&str>,
    scope: FenceScope<'_>,
    fence: &Fence,
    patience: &mut Patience,
) -> Result<Option<Result<FenceTurn, Stale>>, TurnError> {
    let place = patience.slot(caller).await?;
    let limit = TRY_DEADLINE.min(patience.left());
    let (tx, recorded) = match within(limit, ask(pool, scope, fence)).await {
        Ok((tx, Some(recorded))) => (tx, recorded),
        Ok((_, None)) => return Ok(None),
        Err(err) if is_lock_not_available(&err) => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    if recorded > fence.epoch {
        return Ok(Some(Err(Stale { recorded })));
    }
    Ok(Some(Ok(FenceTurn {
        tx,
        _place: place,
        send_by: patience.send_by,
    })))
}

/// Ask for the key once: the epoch now recorded, or `None` while another call
/// holds the key, and the transaction that knows.
async fn ask(
    pool: &PgPool,
    scope: FenceScope<'_>,
    fence: &Fence,
) -> Result<(Transaction<'static, Postgres>, Option<FenceEpoch>), sqlx::Error> {
    let mut tx = pool.begin_with(BEGIN_SQL).await?;
    let recorded: Option<i64> = sqlx::query_scalar(TAKE_SQL)
        .bind(scope.server)
        .bind(scope.database)
        .bind(fence.key.as_str())
        .bind(fence.epoch.0)
        .fetch_optional(&mut *tx)
        .await?;
    Ok((tx, recorded.map(FenceEpoch)))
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

#[cfg(test)]
#[test]
fn a_call_asks_less_often_the_longer_it_waits_and_advance_fence_the_most_often() {
    let at = |caller| [0, 1, 30].map(|s| ask_every(caller, Duration::from_secs(s)).as_millis());
    assert_eq!(at(Some("user")), [50, 100, 500]);
    assert_eq!(at(None), [20, 40, 200]);
}
