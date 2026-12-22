//! Write fences (spec 03 §Write fences): the highest epoch recorded per
//! `(server, database, key)`, and the row lock a fenced write holds while it
//! reaches the target.
//!
//! The target is a separate database, so the guarantee is ordering, not
//! cross-database atomicity: once epoch N is recorded, no write fenced below N
//! passes the fence check afterwards. A write that already passed it can still
//! reach the target after N is recorded, through the two edges documented
//! below. Two steps give it:
//!
//! 1. [`advance`] records `max(recorded, epoch)` in its own committed
//!    transaction. The record survives even when the caller disconnects
//!    mid-write, so a write that may have landed can never be undercut by a
//!    lower epoch later.
//! 2. [`hold`] repeats the advance inside a transaction it keeps open: the
//!    upsert's row lock stays held until [`FenceHold::release`], which the
//!    caller runs only after the target call returns. A concurrent advance for
//!    the same key waits on that lock, so it cannot record a higher epoch
//!    between this write's check and its send.
//!
//! Every fenced call on one key therefore runs one at a time. A refused call
//! touches the target not at all.
//!
//! A dropped call (client disconnect) rolls the hold back while its target
//! statement is being cancelled; one already committing can then land after a
//! newer epoch is recorded. Step 1 still keeps every lower epoch out.
//!
//! The lock is only as durable as the hold's state session: a failover,
//! restart or killed backend ends it. [`FenceHold::confirm`] checks the
//! session right before the send. A session lost after that check, while the
//! statement waits for a target connection or runs, frees the lock: a newer
//! holder can record its epoch and commit its write first, and the old write,
//! already past the check, still lands after it. Only enforcing the epoch inside the target transaction
//! would close that, and the gateway writes nothing to a target but the
//! caller's statement.

use sqlx::{PgPool, Postgres, Transaction};

/// Longest byte length of a fence key.
pub const FENCE_KEY_MAX_BYTES: usize = 256;

/// Highest epoch accepted: 2^53 - 1, the largest integer a JSON number keeps
/// exactly in a client that parses numbers as doubles (JavaScript). Above it,
/// two epochs can reach the gateway as one value and an old lease would pass
/// as the new one.
pub const FENCE_EPOCH_MAX: u64 = (1 << 53) - 1;

/// `SET LOCAL` for every fence transaction. The request pool's 10 s
/// statement timeout and 4.5 s lock timeout would fail an advance queued
/// behind a fenced write that is still running, and its 30 s
/// idle-in-transaction timeout would end a
/// hold mid-send — releasing the lock while the write is in flight, so a
/// newer epoch could be recorded before an older write lands. 120 s is above
/// the longest fenced send: target pool acquire and caller slot (5 s each),
/// plus the 30 s statement ceiling.
const FENCE_TX_SQL: &str = "SET LOCAL statement_timeout = '120s'; SET LOCAL lock_timeout = '120s'; \
     SET LOCAL idle_in_transaction_session_timeout = '120s'";

const ADVANCE_SQL: &str = "INSERT INTO write_fences (server_name, database_name, fence_key, epoch) \
     VALUES ($1, $2, $3, $4) \
     ON CONFLICT (server_name, database_name, fence_key) DO UPDATE \
       SET epoch = GREATEST(write_fences.epoch, EXCLUDED.epoch), touched_at = now() \
     RETURNING epoch";

/// A caller-chosen name for one unit of work: 1 to [`FENCE_KEY_MAX_BYTES`]
/// bytes, no control character.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FenceKey(String);

/// A holder's epoch: 0 to [`FENCE_EPOCH_MAX`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FenceEpoch(i64);

/// Why a caller's fence is not one the gateway accepts.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FenceError {
    #[error("`fence.key` must not be empty")]
    EmptyKey,
    #[error("`fence.key` exceeds {FENCE_KEY_MAX_BYTES} bytes")]
    KeyTooLong,
    #[error("`fence.key` contains a control character")]
    ControlCharacter,
    #[error("`fence.epoch` exceeds {FENCE_EPOCH_MAX} (2^53 - 1)")]
    EpochTooLarge,
}

impl FenceKey {
    pub fn parse(raw: &str) -> Result<Self, FenceError> {
        if raw.is_empty() {
            return Err(FenceError::EmptyKey);
        }
        if raw.len() > FENCE_KEY_MAX_BYTES {
            return Err(FenceError::KeyTooLong);
        }
        if raw.chars().any(char::is_control) {
            return Err(FenceError::ControlCharacter);
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<u64> for FenceEpoch {
    type Error = FenceError;

    fn try_from(raw: u64) -> Result<Self, FenceError> {
        if raw > FENCE_EPOCH_MAX {
            return Err(FenceError::EpochTooLarge);
        }
        i64::try_from(raw)
            .map(Self)
            .map_err(|_| FenceError::EpochTooLarge)
    }
}

impl FenceEpoch {
    pub fn get(self) -> u64 {
        // Non-negative by construction and by the column's CHECK.
        self.0.unsigned_abs()
    }
}

impl std::fmt::Display for FenceEpoch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// A validated fence: the key and the epoch its holder claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fence {
    pub key: FenceKey,
    pub epoch: FenceEpoch,
}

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

/// An open fence transaction holding the key's row lock. Dropping it rolls
/// back and releases the lock; the epoch [`advance`] committed stays.
#[derive(Debug)]
pub struct FenceHold(Transaction<'static, Postgres>);

impl FenceHold {
    /// Prove the hold's session is still alive, so the row lock is still
    /// held. Call immediately before the target send: a session lost since
    /// [`hold`] (a state-DB failover or restart, a killed backend) released
    /// the lock with it, and a newer epoch may already be recorded. `Err`
    /// means the write MUST NOT be sent.
    pub async fn confirm(&mut self) -> Result<(), sqlx::Error> {
        sqlx::query("SELECT 1")
            .execute(&mut *self.0)
            .await
            .map(|_| ())
    }

    /// Commit and release the row lock. Call only once the target call is
    /// over, whatever its outcome.
    pub async fn release(self) -> Result<(), sqlx::Error> {
        self.0.commit().await
    }
}

/// Record `max(recorded, fence.epoch)` and commit. `Err(Stale)` inside `Ok`
/// when a higher epoch is already recorded; the record is left unchanged.
pub async fn advance(
    pool: &PgPool,
    scope: FenceScope<'_>,
    fence: &Fence,
) -> Result<Result<(), Stale>, sqlx::Error> {
    let mut tx = begin(pool).await?;
    let verdict = upsert(&mut tx, scope, fence).await?;
    // A refusal changes nothing, not even `touched_at`: a caller retrying a
    // stale epoch must not postpone the row's retention.
    match verdict {
        Ok(()) => tx.commit().await?,
        Err(_) => tx.rollback().await?,
    }
    Ok(verdict)
}

/// [`advance`], then keep the row lock until [`FenceHold::release`]. A stale
/// fence rolls back at once and returns `Err(Stale)` inside `Ok`.
pub async fn hold(
    pool: &PgPool,
    scope: FenceScope<'_>,
    fence: &Fence,
) -> Result<Result<FenceHold, Stale>, sqlx::Error> {
    if let Err(stale) = advance(pool, scope, fence).await? {
        return Ok(Err(stale));
    }
    // A higher epoch may land between the commit above and this lock: the
    // upsert below checks again under the lock it keeps.
    let mut tx = begin(pool).await?;
    match upsert(&mut tx, scope, fence).await? {
        Ok(()) => Ok(Ok(FenceHold(tx))),
        Err(stale) => {
            tx.rollback().await?;
            Ok(Err(stale))
        }
    }
}

async fn begin(pool: &PgPool) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::raw_sql(FENCE_TX_SQL).execute(&mut *tx).await?;
    Ok(tx)
}

async fn upsert(
    tx: &mut Transaction<'static, Postgres>,
    scope: FenceScope<'_>,
    fence: &Fence,
) -> Result<Result<(), Stale>, sqlx::Error> {
    let recorded: i64 = sqlx::query_scalar(ADVANCE_SQL)
        .bind(scope.server)
        .bind(scope.database)
        .bind(fence.key.as_str())
        .bind(fence.epoch.0)
        .fetch_one(&mut **tx)
        .await?;
    if recorded > fence.epoch.0 {
        return Ok(Err(Stale {
            recorded: FenceEpoch(recorded),
        }));
    }
    Ok(Ok(()))
}

/// Rows per retention batch: one batch commits in milliseconds.
const PRUNE_BATCH_ROWS: i64 = 5_000;

/// Delete fences no call has touched for `idle_days`, in batches, and return
/// how many went. Rows a fenced call holds are skipped, never waited on.
pub async fn prune_idle(pool: &PgPool, idle_days: i32) -> Result<u64, sqlx::Error> {
    let mut deleted = 0;
    loop {
        let batch = sqlx::query(
            "DELETE FROM write_fences WHERE (server_name, database_name, fence_key) IN ( \
               SELECT server_name, database_name, fence_key FROM write_fences \
               WHERE touched_at < now() - make_interval(days => $1) \
               ORDER BY touched_at LIMIT $2 FOR UPDATE SKIP LOCKED)",
        )
        .bind(idle_days)
        .bind(PRUNE_BATCH_ROWS)
        .execute(pool)
        .await?
        .rows_affected();
        deleted += batch;
        if batch < PRUNE_BATCH_ROWS.unsigned_abs() {
            return Ok(deleted);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_is_bounded_and_free_of_control_characters() {
        assert_eq!(FenceKey::parse(""), Err(FenceError::EmptyKey));
        let long = "k".repeat(FENCE_KEY_MAX_BYTES + 1);
        assert_eq!(FenceKey::parse(&long), Err(FenceError::KeyTooLong));
        assert_eq!(FenceKey::parse("a\nb"), Err(FenceError::ControlCharacter));
        let max = "k".repeat(FENCE_KEY_MAX_BYTES);
        assert_eq!(FenceKey::parse(&max).map(|k| k.0), Ok(max.clone()));
        assert_eq!(FenceKey::parse("task:42").unwrap().as_str(), "task:42");
    }

    #[test]
    fn epoch_stops_at_the_largest_exact_json_double() {
        assert_eq!(FenceEpoch::try_from(0).map(FenceEpoch::get), Ok(0));
        let max = FENCE_EPOCH_MAX;
        assert_eq!(max, 9_007_199_254_740_991);
        assert_eq!(FenceEpoch::try_from(max).map(FenceEpoch::get), Ok(max));
        for over in [max + 1, max + 2, u64::MAX] {
            assert_eq!(FenceEpoch::try_from(over), Err(FenceError::EpochTooLarge));
        }
        assert!(FenceEpoch::try_from(2).unwrap() > FenceEpoch::try_from(1).unwrap());
    }
}
