//! What a state-DB call does while the database stalls or its connection has
//! died. The server's own `statement_timeout` ends only a statement it is
//! still able to run, and nothing at all ends a wait on a connection a
//! firewall dropped without a word, so every bound here is kept on this side.

use std::future::Future;
use std::time::Duration;

use sqlx::error::DatabaseError;
use sqlx::pool::PoolConnection;
use sqlx::postgres::PgArguments;
use sqlx::query::{Query, QueryScalar};
use sqlx::{Database, PgPool, Pool, Postgres};
use tokio::time::Instant;

use super::connect_error_class;
use super::pool::{OwnDatabase, connection};
use crate::pg_error;

/// A read a request waits on: the wait for a pooled connection (5 s) and the
/// request pool's statement ceiling (10 s).
pub(crate) const READ_DEADLINE: Duration = Duration::from_secs(15);

/// One try at an audit insert, or at reading back the row it wrote, once it
/// has its connection. A healthy one takes milliseconds.
const WRITE_DEADLINE: Duration = Duration::from_secs(5);

/// How long one try of a repeated call may take, and the mean pauses between
/// two, doubling from the first to the longest.
struct Pace {
    per_try: Duration,
    first_pause: Duration,
    longest_pause: Duration,
    /// Log every retry, not only a call's first.
    log_each: bool,
}

/// One statement or short transaction of a background sweep: the wait for a
/// connection, the background pool's 60 s ceiling, and slack.
const SWEEP_PACE: Pace = Pace {
    per_try: Duration::from_secs(70),
    first_pause: Duration::from_secs(1),
    longest_pause: Duration::from_secs(30),
    log_each: true,
};

/// One short statement: the wait for a connection, [`WRITE_DEADLINE`], and
/// slack, so that [`execute_or_drop`] gives up first and drops the connection.
/// A request may be waiting, so the pauses stay short: ten tries and more, of
/// every call that is under way when a failover starts.
const INSIST_PACE: Pace = Pace {
    per_try: Duration::from_secs(12),
    first_pause: Duration::from_millis(100),
    longest_pause: Duration::from_secs(2),
    log_each: false,
};

/// A sweep that has failed for this long has met an outage, not a stall.
const STALL_PATIENCE: Duration = Duration::from_secs(300);

/// Longest pause between two batches of one sweep.
const BATCH_PAUSE_MAX: Duration = Duration::from_secs(1);

/// The class of a call this side gave up on: `io/TimedOut`.
pub(crate) fn gave_up() -> sqlx::Error {
    sqlx::Error::Io(std::io::ErrorKind::TimedOut.into())
}

/// `call`, or an `io/TimedOut` error once `limit` has passed.
pub(crate) async fn within<T>(
    limit: Duration,
    call: impl Future<Output = Result<T, sqlx::Error>>,
) -> Result<T, sqlx::Error> {
    tokio::time::timeout(limit, call)
        .await
        .unwrap_or_else(|_| Err(gave_up()))
}

/// Run one write on a pooled connection. One that finds its connection lost,
/// or gets no answer within [`WRITE_DEADLINE`], takes the connection with it:
/// whatever holds this write up holds up the next one there too.
pub(crate) async fn execute_or_drop(
    pool: &PgPool,
    write: Query<'_, Postgres, PgArguments>,
) -> Result<(), sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let done = within(WRITE_DEADLINE, write.execute(&mut *conn)).await;
    keep_unless_lost(pool, conn, done).map(drop)
}

/// Read one value of the row an audit write is about, as [`execute_or_drop`]
/// writes it.
pub(crate) async fn fetch_or_drop<T>(
    pool: &PgPool,
    read: QueryScalar<'_, Postgres, T, PgArguments>,
) -> Result<Option<T>, sqlx::Error>
where
    T: Send + Unpin,
    (T,): for<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow>,
{
    let mut conn = pool.acquire().await?;
    let found = within(WRITE_DEADLINE, read.fetch_optional(&mut *conn)).await;
    keep_unless_lost(pool, conn, found)
}

fn keep_unless_lost<T>(
    pool: &PgPool,
    mut conn: PoolConnection<Postgres>,
    answer: Result<T, sqlx::Error>,
) -> Result<T, sqlx::Error> {
    if answer.as_ref().is_err_and(is_connection_lost) {
        conn.close_on_drop();
        close_idle(pool);
    }
    answer
}

/// Run one read a caller waits on, within [`READ_DEADLINE`], on a
/// [`connection`] that has just answered. If that one breaks all the same,
/// `statement` runs once more, on another.
pub(crate) async fn read<DB, T, F, Fut>(pool: &Pool<DB>, statement: F) -> Result<T, sqlx::Error>
where
    DB: OwnDatabase,
    F: Fn(PoolConnection<DB>) -> Fut,
    Fut: Future<Output = Result<T, sqlx::Error>>,
{
    let once = || async { statement(connection(pool).await?).await };
    let answer = async {
        match once().await {
            Err(err) if is_connection_lost(&err) => {
                tracing::info!(
                    class = %connect_error_class(&err),
                    "state DB connection lost under a read; trying a new one"
                );
                close_idle(pool);
                once().await
            }
            answered => answered,
        }
    };
    within(READ_DEADLINE, answer).await
}

/// Close the connections waiting in `pool`. A restart or a failover breaks
/// all of them at once, and the next try must not draw another broken one.
pub(crate) fn close_idle<DB: Database>(pool: &Pool<DB>) {
    for _ in 0..pool.num_idle() {
        if let Some(mut idle) = pool.try_acquire() {
            idle.close_on_drop();
        }
    }
}

/// Whether the connection, not the statement, failed: the same statement on
/// another connection may well succeed.
pub(crate) fn is_connection_lost(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Io(_) => true,
        // Class 08, the three ways a server says it is going or coming, and a
        // write refused as read-only: after a failover the name can still
        // point at the old primary, now a standby, for a while. Behind a
        // pooler, whatever that one says in the server's place.
        sqlx::Error::Database(db) => {
            db.code().is_some_and(|code| {
                code.starts_with("08") || matches!(&*code, "25006" | "57P01" | "57P02" | "57P03")
            }) || (pg_error::not_the_statements(&**db) && !refuses_a_login(&**db))
        }
        _ => false,
    }
}

/// Whether the server itself turned a new session away, for its password, its
/// database, its rights or its number: also a `FATAL`, but it says nothing
/// against the connections already open, and a wrong password stays wrong.
fn refuses_a_login(db: &dyn DatabaseError) -> bool {
    pg_error::has_source_location(db)
        && db
            .code()
            .is_some_and(|code| matches!(code.get(..2), Some("28" | "3D" | "42" | "53")))
}

/// Whether waiting may cure `err`: a lost connection, no free one, or a
/// statement the server cut off (deadlock, lock or statement timeout).
pub(crate) fn is_transient(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::PoolTimedOut => true,
        sqlx::Error::Database(db) => {
            is_connection_lost(err)
                || db.code().is_some_and(|code| {
                    matches!(&*code, "40001" | "40P01" | "53300" | "55P03" | "57014")
                })
        }
        _ => is_connection_lost(err),
    }
}

/// Whether a `lock_timeout` ran out: SQLSTATE 55P03.
pub(crate) fn is_lock_not_available(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|db| db.code())
        .is_some_and(|code| code == "55P03")
}

/// Run one statement of a background sweep, retrying a transient failure with
/// growing, jittered pauses for [`STALL_PATIENCE`]. A stall is then a few
/// `WARN` lines and a late sweep; the `Err` a caller reports as `ERROR` means
/// an outage, or a failure no wait can cure. `statement` must be safe to
/// repeat: a lost answer does not say whether the last try committed.
pub(crate) async fn ride_out<T, F, Fut>(sweep: &'static str, statement: F) -> Result<T, sqlx::Error>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, sqlx::Error>>,
{
    retry(sweep, &SWEEP_PACE, STALL_PATIENCE, statement).await
}

/// Run one call that a finished piece of work depends on, retrying a transient
/// failure until `patience` is used up, however fast each one comes: a standby
/// refuses a write in milliseconds, and the failover that makes it one takes
/// seconds. `Err` is the last failure. The caller bounds the whole, since the
/// last try may outlast `patience`. `call` must be safe to repeat.
pub(crate) async fn insist<T, F, Fut>(
    name: &'static str,
    patience: Duration,
    call: F,
) -> Result<T, sqlx::Error>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, sqlx::Error>>,
{
    retry(name, &INSIST_PACE, patience, call).await
}

async fn retry<T, F, Fut>(
    name: &'static str,
    pace: &Pace,
    patience: Duration,
    mut call: F,
) -> Result<T, sqlx::Error>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, sqlx::Error>>,
{
    let give_up_at = Instant::now() + patience;
    let mut backoff = pace.first_pause;
    let mut logged = false;
    loop {
        let err = match within(pace.per_try, call()).await {
            Ok(value) => return Ok(value),
            Err(err) => err,
        };
        let pause = jittered(backoff);
        if !is_transient(&err) || Instant::now() + pause > give_up_at {
            return Err(err);
        }
        if pace.log_each || !logged {
            tracing::warn!(
                call = name,
                class = %connect_error_class(&err),
                retry_in_ms = u64::try_from(pause.as_millis()).unwrap_or(u64::MAX),
                "state DB did not serve a call; retrying"
            );
            logged = true;
        }
        tokio::time::sleep(pause).await;
        backoff = (backoff * 2).min(pace.longest_pause);
    }
}

/// `mean` give or take half, so replicas that failed together do not all come
/// back to a recovering server at once.
fn jittered(mean: Duration) -> Duration {
    let spread = getrandom::u32().unwrap_or(u32::MAX / 2);
    mean.mul_f64(0.5 + f64::from(spread) / f64::from(u32::MAX))
}

/// Between two batches of one sweep, stand back for as long as the last one
/// took, at most [`BATCH_PAUSE_MAX`]: however long the backlog, live requests'
/// audit writes get their turns.
pub(crate) async fn make_way(batch_took: Duration) {
    tokio::time::sleep(batch_took.min(BATCH_PAUSE_MAX)).await;
}

#[cfg(test)]
#[path = "stall_tests.rs"]
mod tests;
