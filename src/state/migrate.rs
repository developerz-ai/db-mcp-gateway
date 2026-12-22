//! Boot-time schema migrations for the state DB and the MySQL permissions
//! store.
//!
//! Versions applied by a newer image are tolerated, so a one-release rollback
//! boots: a drop lands only after the release that stopped using the object
//! runs everywhere (expand/contract, plan 101 slice 03), so release N-1 runs on
//! schema N. A known migration whose checksum changed, or a failed one, still
//! refuses boot.

use std::time::Duration;

use sqlx::migrate::{MigrateError, Migrator};
use sqlx::{Connection, Executor, MySqlPool, PgConnection, PgPool};
use tokio::time::Instant;

use super::stall::{is_transient, read, within};
use super::{ACQUIRE_TIMEOUT, connect_error_class, ping};

const NEWEST_APPLIED_SQL: &str = "SELECT max(version) FROM _sqlx_migrations";

/// A migration's own session. No statement ceiling: the request pool's 10 s
/// aborted a backfill or an index build on a large `audit_calls`, and every
/// boot after it met the same wall. A lock is waited for only briefly
/// instead: while an `ALTER TABLE` queues behind a long reader, every audit
/// insert of the release still running queues behind the `ALTER TABLE`.
const MIGRATION_SESSION_SQL: &str = "SET statement_timeout = 0; SET lock_timeout = '3s'";

/// One replica migrates at a time, under a lock of its own and not the
/// driver's, which belongs to the session: a pooler in front of the state DB
/// may keep the server's session when its client goes, and pgcat hands it on
/// with the lock. A boot that failed there, or was killed, would lock every
/// later one out. Letting go of all of a session's locks is no cure: a killed
/// process does not come to it, and they need not all be the gateway's. A
/// transaction ends with its client, whoever is in between.
///
/// It is open for as long as the migrations take, and says nothing meanwhile.
const TURN_SQL: &str = "BEGIN; SET LOCAL lock_timeout = '3s'; SET LOCAL statement_timeout = 0; \
     SET LOCAL idle_in_transaction_session_timeout = 0";
const TAKE_TURN_SQL: &str =
    "SELECT pg_advisory_xact_lock(hashtextextended('state_db_migrations', 0))";

/// How long boot keeps coming back for a lock it did not get, the turn itself
/// (another replica is migrating) included, or after a connection it did not
/// get or lost, and the pause that lets the writers queued behind a try
/// through.
const LOCK_PATIENCE: Duration = Duration::from_secs(60);
const LOCK_RETRY_EVERY: Duration = Duration::from_secs(1);

pub(super) async fn state_db(pool: &PgPool) -> Result<(), MigrateError> {
    let mut migrator = sqlx_macros::migrate!("./migrations");
    migrator.set_ignore_missing(true);
    migrator.set_locking(false);
    let give_up_at = Instant::now() + LOCK_PATIENCE;
    while let Err(err) = migrate_in_turn(pool, &migrator).await {
        let Some(cause) = may_pass(&err).filter(|_| Instant::now() <= give_up_at) else {
            return Err(err);
        };
        tracing::warn!(
            error_class = %connect_error_class(cause),
            "the state DB could not be migrated yet; trying again"
        );
        tokio::time::sleep(LOCK_RETRY_EVERY).await;
    }
    let newest_applied = read(pool, |mut conn| async move {
        sqlx::query_scalar(NEWEST_APPLIED_SQL)
            .fetch_one(&mut *conn)
            .await
    });
    warn_if_schema_ahead("state DB", &migrator, newest_applied.await?);
    Ok(())
}

/// The turn is held on a second connection, not one of the pool, which may
/// have room for only one: each migration commits a transaction of its own.
async fn migrate_in_turn(pool: &PgPool, migrator: &Migrator) -> Result<(), MigrateError> {
    let options = pool.connect_options();
    let connect = async {
        let mut conn = PgConnection::connect_with(&options).await?;
        // As the pool asks each of its own: a standby gives out the lock as
        // well, and there it keeps nobody waiting who migrates the primary.
        ping(&mut conn).await?;
        Ok(conn)
    };
    let mut own = within(ACQUIRE_TIMEOUT, connect).await?;
    let mut turn = within(ACQUIRE_TIMEOUT, own.begin_with(TURN_SQL)).await?;
    let take = sqlx::query(TAKE_TURN_SQL).execute(&mut *turn);
    within(ACQUIRE_TIMEOUT, take).await?;
    run_on_own_connection(pool, migrator).await?;
    // Migrated, whatever becomes of the lock: it ends with the connection.
    let _ = within(ACQUIRE_TIMEOUT, turn.rollback()).await;
    Ok(())
}

/// Migrate on a connection that never goes back to the pool: its settings are
/// not a request's.
async fn run_on_own_connection(pool: &PgPool, migrator: &Migrator) -> Result<(), MigrateError> {
    let mut conn = pool.acquire().await?;
    conn.close_on_drop();
    conn.execute(MIGRATION_SESSION_SQL).await?;
    migrator.run(&mut *conn).await
}

/// Why a try failed, if waiting may cure it. The turn is over then, and a
/// migration that ran into its `lock_timeout`, or whose connection was lost,
/// rolled back whole: the next try starts from the turn.
fn may_pass(err: &MigrateError) -> Option<&sqlx::Error> {
    match err {
        MigrateError::Execute(source) | MigrateError::ExecuteMigration(source, _)
            if is_transient(source) =>
        {
            Some(source)
        }
        _ => None,
    }
}

/// Another replica was still migrating the MySQL store when the wait for it
/// was over. The source of a [`MigrateError::Source`].
#[derive(Debug, thiserror::Error)]
#[error("another replica was still migrating after {} s", LOCK_PATIENCE.as_secs())]
pub struct StillMigrating;

pub(super) async fn permissions_mysql(pool: &MySqlPool) -> Result<(), MigrateError> {
    let mut migrator = sqlx_macros::migrate!("./migrations-mysql");
    migrator.set_ignore_missing(true);
    // The driver's own lock, taken here: by itself it waits for it without an
    // end and without a word. It belongs to the session, and goes with it.
    migrator.set_locking(false);
    let mut conn = pool.acquire().await?;
    conn.close_on_drop();
    mysql_turn(sqlx::migrate::Migrate::lock(&mut *conn), LOCK_PATIENCE).await?;
    migrator.run(&mut *conn).await?;
    drop(conn);
    let newest_applied = sqlx::query_scalar(NEWEST_APPLIED_SQL)
        .fetch_one(pool)
        .await
        .map_err(MigrateError::Execute)?;
    warn_if_schema_ahead("permissions store", &migrator, newest_applied);
    Ok(())
}

/// Wait for `lock`, and say so when it is not there at once.
async fn mysql_turn(
    lock: impl Future<Output = Result<(), MigrateError>>,
    patience: Duration,
) -> Result<(), MigrateError> {
    let mut lock = std::pin::pin!(lock);
    if let Ok(taken) = tokio::time::timeout(LOCK_RETRY_EVERY, &mut lock).await {
        return taken;
    }
    tracing::warn!("another replica is migrating the MySQL permissions store; waiting for it");
    tokio::time::timeout(patience, lock)
        .await
        .unwrap_or_else(|_| Err(MigrateError::Source(Box::new(StillMigrating))))
}

/// Booting on a schema a newer release migrated is allowed, but loudly: an
/// operator who rolled back further than one release must see it at boot.
fn warn_if_schema_ahead(store: &'static str, migrator: &Migrator, newest_applied: Option<i64>) {
    let newest_known = migrator.iter().map(|m| m.version).max();
    if let (Some(applied), Some(known)) = (newest_applied, newest_known)
        && applied > known
    {
        tracing::warn!(
            store,
            applied,
            known,
            "schema was migrated by a newer gateway release; running on it as a rollback"
        );
    }
}

#[cfg(test)]
mod mysql_turn_tests {
    use super::*;

    #[tokio::test]
    async fn a_lock_that_never_comes_free_is_given_up() {
        let held = std::future::pending();
        let refused = mysql_turn(held, Duration::ZERO).await.expect_err("held");
        let MigrateError::Source(why) = &refused else {
            panic!("{refused:?}");
        };
        assert!(why.is::<StillMigrating>(), "{refused:?}");
    }
}
