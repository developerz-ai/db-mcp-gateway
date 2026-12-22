//! What a state-DB call does while the database stalls or its connection has
//! died. The server's own `statement_timeout` ends only a statement it is
//! still able to run, and nothing at all ends a wait on a connection a
//! firewall dropped without a word, so every bound here is kept on this side.

use std::future::Future;
use std::time::Duration;

use sqlx::postgres::PgArguments;
use sqlx::query::Query;
use sqlx::{Database, PgPool, Pool, Postgres};
use tokio::time::Instant;

use super::connect_error_class;

/// A read a request waits on: the wait for a pooled connection (5 s) and the
/// request pool's statement ceiling (10 s).
pub(crate) const READ_DEADLINE: Duration = Duration::from_secs(15);

/// One try at an audit insert, once it has its connection. A healthy one takes
/// milliseconds.
const WRITE_DEADLINE: Duration = Duration::from_secs(5);

/// How long one try of a repeated call may take, and the mean pauses between
/// two, doubling from the first to the longest.
struct Pace {
    per_try: Duration,
    first_pause: Duration,
    longest_pause: Duration,
}

/// One statement or short transaction of a background sweep: the wait for a
/// connection, the background pool's 60 s ceiling, and slack.
const SWEEP_PACE: Pace = Pace {
    per_try: Duration::from_secs(70),
    first_pause: Duration::from_secs(1),
    longest_pause: Duration::from_secs(30),
};

/// One short statement: the wait for a connection, [`WRITE_DEADLINE`], and
/// slack, so that [`execute_or_drop`] gives up first and drops the connection.
/// A request may be waiting, so the pauses stay short.
const INSIST_PACE: Pace = Pace {
    per_try: Duration::from_secs(12),
    first_pause: Duration::from_millis(100),
    longest_pause: Duration::from_secs(2),
};

/// A sweep that has failed for this long has met an outage, not a stall.
const STALL_PATIENCE: Duration = Duration::from_secs(300);

/// Longest pause between two batches of one sweep.
const BATCH_PAUSE_MAX: Duration = Duration::from_secs(1);

/// The class of a call this side gave up on: `io/TimedOut`.
fn gave_up() -> sqlx::Error {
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
    if done.as_ref().is_err_and(is_connection_lost) {
        conn.close_on_drop();
        close_idle(pool);
    }
    done.map(drop)
}

/// Run one read a caller waits on, within [`READ_DEADLINE`]. The pool hands
/// out a connection it used moments ago without a ping, so after a restart of
/// the state DB the read may be what finds it broken: `statement` then runs
/// once more, on a new one.
pub(crate) async fn read<DB, T, F, Fut>(pool: &Pool<DB>, statement: F) -> Result<T, sqlx::Error>
where
    DB: Database,
    F: Fn() -> Fut,
    Fut: Future<Output = Result<T, sqlx::Error>>,
{
    let answer = async {
        match statement().await {
            Err(err) if is_connection_lost(&err) => {
                tracing::info!(
                    class = %connect_error_class(&err),
                    "state DB connection lost under a read; trying a new one"
                );
                close_idle(pool);
                statement().await
            }
            answered => answered,
        }
    };
    within(READ_DEADLINE, answer).await
}

/// Close the connections waiting in `pool`. A restart or a failover breaks
/// all of them at once, and the next try must not draw another broken one.
fn close_idle<DB: Database>(pool: &Pool<DB>) {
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
        // point at the old primary, now a standby, for a while.
        sqlx::Error::Database(db) => db.code().is_some_and(|code| {
            code.starts_with("08") || matches!(&*code, "25006" | "57P01" | "57P02" | "57P03")
        }),
        _ => false,
    }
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
    loop {
        let err = match within(pace.per_try, call()).await {
            Ok(value) => return Ok(value),
            Err(err) => err,
        };
        let pause = jittered(backoff);
        if !is_transient(&err) || Instant::now() + pause > give_up_at {
            return Err(err);
        }
        tracing::warn!(
            call = name,
            class = %connect_error_class(&err),
            retry_in_ms = u64::try_from(pause.as_millis()).unwrap_or(u64::MAX),
            "state DB did not serve a call; retrying"
        );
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
/// took: however long the backlog, live requests' audit writes get at least
/// every other turn.
pub(crate) async fn make_way(batch_took: Duration) {
    tokio::time::sleep(batch_took.min(BATCH_PAUSE_MAX)).await;
}

#[cfg(test)]
#[path = "stall_tests.rs"]
mod tests;
