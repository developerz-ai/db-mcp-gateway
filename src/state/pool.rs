//! The state-DB pools: the session every connection starts with, and the proof
//! of life each one gives before and after it serves a caller.

use std::io::ErrorKind;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::future::BoxFuture;
use sqlx::pool::{PoolConnection, PoolOptions};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{
    Connection, Database, Executor, MySql, MySqlConnection, PgConnection, PgPool, Pool, Postgres,
};

use super::{StateDbError, connect_error_class, stall};

/// Session settings `SET` on every new state-DB connection. The request pool
/// (session lookup, authz read, audit insert) gets a 10 s statement ceiling,
/// bounding how long a wedged statement holds a connection a caller waits on;
/// the background pool runs batched prunes and reaper sweeps and gets 60 s.
/// Both end a session left idle inside a transaction after 30 s, so it cannot
/// hold row locks against the next writer.
///
/// A request waits 4.5 s for a lock. This side gives an audit write up after
/// 5 s and closes its connection, which a backend asleep on a lock does not
/// notice: during an index build on `audit_calls` every try left one behind,
/// and the server held two or three times the pool's size. Above the 4 s a
/// login step gets, so that such a step still ends as an unusable state DB.
pub(super) const REQUEST_SESSION_SQL: &str = "SET statement_timeout = '10s'; \
     SET lock_timeout = '4500ms'; SET idle_in_transaction_session_timeout = '30s'";
const BACKGROUND_SESSION_SQL: &str =
    "SET statement_timeout = '60s'; SET idle_in_transaction_session_timeout = '30s'";
/// Background work (pruner, fence sweep, reaper) is sequential and low-rate;
/// two connections keep it off the request pool without competing with it.
const BACKGROUND_POOL_SIZE: u32 = 2;
/// Fenced writes that may be in flight at once: each keeps a connection until
/// its target has answered.
pub const FENCE_POOL_SIZE: u32 = 4;
/// How many of them may be one caller's.
pub const FENCE_SHARE: u32 = FENCE_POOL_SIZE - 1;
/// How long a state-DB caller waits for a pooled connection.
pub const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

/// A connection that answered this recently is handed out without asking
/// again: the ping is a round trip of its own, and it doubled what each of a
/// call's audit writes cost. Far below any NAT or firewall idle timeout, so
/// what it can miss is a server that went away seconds ago. An audit write
/// finds that itself and tries again; what else a request waits on starts on a
/// [`connection`].
const TRUSTED_FOR: Duration = Duration::from_secs(5);

/// How long a connection has to answer a ping. The driver's own pings have no
/// bound: on a connection that died silently the one before a statement ate
/// the caller's whole acquire timeout, and the one after it kept the pool slot
/// until TCP gave up, minutes later.
const PING_DEADLINE: Duration = Duration::from_secs(2);

/// The timeouts are `SET` per connection in `after_connect`, not sent as the
/// startup `options` parameter: a deployment may reach the state DB through
/// pgcat, which does not forward `options`. In a session-mode pool a session
/// `SET` stays with this client's server connection.
///
/// `Err` once `timeout` has passed without a first connection.
pub(super) async fn open_pg(
    url: &str,
    max_connections: u32,
    session_sql: &'static str,
    timeout: Duration,
) -> Result<PgPool, StateDbError> {
    let options = PgConnectOptions::from_str(url).map_err(StateDbError::Connect)?;
    let refusals = Arc::<Refusals>::default();
    let opening =
        pg_options(max_connections, session_sql, Arc::clone(&refusals)).connect_with(options);
    let err = match tokio::time::timeout(timeout, opening).await {
        Ok(Ok(pool)) => return Ok(pool),
        Ok(Err(err)) => err,
        Err(_) => sqlx::Error::PoolTimedOut,
    };
    // The driver replaces a refused connection until the time is up, and then
    // says no more than that.
    let only_a_standby =
        matches!(err, sqlx::Error::PoolTimedOut) && refusals.read_only.load(Ordering::Relaxed);
    Err(StateDbError::Connect(if only_a_standby {
        read_only()
    } else {
        err
    }))
}

/// Connect the small **background** pool (pruner, fence sweep, reaper).
/// Call after [`super::connect`]: it does not migrate.
pub async fn connect_background(url: &str) -> Result<PgPool, StateDbError> {
    let (size, session_sql) = (BACKGROUND_POOL_SIZE, BACKGROUND_SESSION_SQL);
    open_pg(url, size, session_sql, ACQUIRE_TIMEOUT).await
}

/// The pool for write fences ([`super::fences`]), on the server and with the
/// session of the `request` pool. Apart from it, because a fenced write keeps
/// its connection for as long as the target takes: on the request pool, a few
/// slow ones left nothing for every other caller's audit writes. Opens no
/// connection before the first fenced call.
pub fn fence_pool(request: &PgPool) -> PgPool {
    pg_options(FENCE_POOL_SIZE, REQUEST_SESSION_SQL, Arc::default())
        .connect_lazy_with((*request.connect_options()).clone())
}

/// What became of a pool's new connections since the last one that was let in.
#[derive(Debug, Default)]
struct Refusals {
    logged: AtomicBool,
    /// The last one to answer reached a server that takes no writes.
    read_only: AtomicBool,
}

fn pg_options(
    max_connections: u32,
    session_sql: &'static str,
    refusals: Arc<Refusals>,
) -> PgPoolOptions {
    bounded_checks(PgPoolOptions::new())
        .max_connections(max_connections)
        .acquire_timeout(ACQUIRE_TIMEOUT)
        .after_connect(move |conn, _meta| {
            let refusals = Arc::clone(&refusals);
            Box::pin(async move { admit(conn, session_sql, &refusals).await })
        })
}

/// The check of [`bounded_checks`] for a new connection, which the driver
/// hands out without it. While a failover lasts the name can lead to a
/// standby, and that one must serve nobody: a session it has not heard of is
/// not unknown, one it still knows may be revoked. On an `Err` the driver
/// connects again until the caller's acquire timeout, so a short failover
/// costs a wait, and a longer one an answer: unavailable.
///
/// The driver pauses 10 ms, then twice as long each time up to 1 s, and logs
/// each refusal as an `ERROR`, which the default log filter leaves out; here is
/// the one line for each pool and failover.
async fn admit(
    conn: &mut PgConnection,
    session_sql: &'static str,
    refusals: &Refusals,
) -> Result<(), sqlx::Error> {
    let answer = match conn.execute(session_sql).await {
        Ok(_) => ping(conn).await,
        Err(err) => Err(err),
    };
    let read_only = answer.as_ref().is_err_and(is_read_only);
    refusals.read_only.store(read_only, Ordering::Relaxed);
    match &answer {
        Ok(()) => refusals.logged.store(false, Ordering::Relaxed),
        Err(err) if !refusals.logged.swap(true, Ordering::Relaxed) => {
            tracing::warn!(
                error_class = %connect_error_class(err),
                "the state DB's address leads to a server that takes no writes, or none that \
                 answers; trying again until it leads to one that does"
            );
        }
        Err(_) => {}
    }
    answer
}

fn read_only() -> sqlx::Error {
    sqlx::Error::Io(ErrorKind::ReadOnlyFilesystem.into())
}

fn is_read_only(err: &sqlx::Error) -> bool {
    matches!(err, sqlx::Error::Io(io) if io.kind() == ErrorKind::ReadOnlyFilesystem)
}

/// One round trip on an already-acquired state-DB connection. `Err` too when
/// the server takes no writes: no call is served without its audit row, and a
/// connection made to a standby right after a failover would otherwise stay in
/// the pool, answering every read. The caller owns acquisition policy.
pub async fn ping(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    let refuses_writes: bool =
        sqlx::query_scalar("SELECT current_setting('transaction_read_only')::bool")
            .fetch_one(conn)
            .await?;
    if refuses_writes {
        return Err(read_only());
    }
    Ok(())
}

/// A database of the gateway's own, and what shows that a connection to it can
/// serve.
pub(crate) trait OwnDatabase: Database {
    fn check(conn: &mut Self::Connection) -> BoxFuture<'_, Result<(), sqlx::Error>>;
}

impl OwnDatabase for Postgres {
    fn check(conn: &mut PgConnection) -> BoxFuture<'_, Result<(), sqlx::Error>> {
        Box::pin(ping(conn))
    }
}

/// The permissions store. Nothing is written there, so a read-only server will
/// do.
impl OwnDatabase for MySql {
    fn check(conn: &mut MySqlConnection) -> BoxFuture<'_, Result<(), sqlx::Error>> {
        Box::pin(conn.ping())
    }
}

/// Replace the driver's unbounded ping on every acquire with a check that is
/// skipped while [`TRUSTED_FOR`] holds and gives up after [`PING_DEADLINE`],
/// and put the same check in front of the driver's ping on release.
pub(super) fn bounded_checks<DB: OwnDatabase>(options: PoolOptions<DB>) -> PoolOptions<DB> {
    options
        .test_before_acquire(false)
        .before_acquire(|conn, meta| {
            Box::pin(
                async move { Ok(meta.idle_for < TRUSTED_FOR || passes(DB::check(conn)).await) },
            )
        })
        .after_release(|conn, _meta| Box::pin(async move { Ok(passes(DB::check(conn)).await) }))
}

/// A connection that has just answered: what a read, a login step and an admin
/// change start on. The pool hands out one it used moments ago without asking
/// it. When the server restarts, or its host is gone without a word, all of
/// those are broken at once, and as many calls would fail, or wait for an
/// answer until their time was up. So an idle one is asked here: found broken,
/// it is closed, the other idle ones with it, and the caller gets a new one. One
/// the pool has to open, or gets back while the caller waits, it asks itself.
pub(crate) async fn connection<DB: OwnDatabase>(
    pool: &Pool<DB>,
) -> Result<PoolConnection<DB>, sqlx::Error> {
    if let Some(mut idle) = pool.try_acquire() {
        if passes(DB::check(&mut idle)).await {
            return Ok(idle);
        }
        idle.close_on_drop();
        drop(idle);
        stall::close_idle(pool);
    }
    pool.acquire().await
}

/// Whether a connection may serve. One that may not is closed, and another
/// opened in its place.
async fn passes(check: BoxFuture<'_, Result<(), sqlx::Error>>) -> bool {
    match stall::within(PING_DEADLINE, check).await {
        Ok(()) => true,
        Err(err) => {
            tracing::info!(
                class = %connect_error_class(&err),
                "state DB connection is dead or read-only; replacing it"
            );
            false
        }
    }
}
